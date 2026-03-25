package ioc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"
	"go.uber.org/zap"

	"github.com/adserosecurity/bellator-agent/internal/config"
	"github.com/adserosecurity/bellator-agent/pkg/models"
)

// Matcher checks files and network indicators against known IOC databases.
//
// IOC types supported:
//   - File hashes (SHA256) — matched on file create/modify
//   - Domain names — matched against DNS queries / outbound connections
//   - IP addresses — matched against outbound connections
type Matcher struct {
	logger *zap.Logger
	cfg    config.CollectorConfig
	dbPath string

	hashSet   map[string]IOCEntry // SHA256 → IOC metadata
	domainSet map[string]IOCEntry // domain → IOC metadata
	ipSet     map[string]IOCEntry // IP → IOC metadata

	mu     sync.RWMutex
	events chan *models.Event
	cancel context.CancelFunc

	filesScanned atomic.Int64
	detections   atomic.Int64
	lastScanMs   atomic.Int64
}

// IOCEntry represents a single indicator of compromise.
type IOCEntry struct {
	Indicator string `json:"indicator"`
	Type      string `json:"type"`      // hash, domain, ip
	Source    string `json:"source"`    // abuse.ch, otx, etc.
	ThreatTag string `json:"threat_tag"` // e.g., "emotet", "cobalt_strike"
	Severity  string `json:"severity"`  // critical, high, medium
	FirstSeen string `json:"first_seen"`
}

func NewMatcher(cfg config.CollectorConfig, logger *zap.Logger) *Matcher {
	dbPath := "/var/lib/bellator/signatures/ioc.json"
	if v, ok := cfg.Options["db_path"]; ok {
		if s, ok := v.(string); ok && s != "" {
			dbPath = s
		}
	}

	return &Matcher{
		logger:    logger.Named("ioc_matcher"),
		cfg:       cfg,
		dbPath:    dbPath,
		hashSet:   make(map[string]IOCEntry),
		domainSet: make(map[string]IOCEntry),
		ipSet:     make(map[string]IOCEntry),
		events:    make(chan *models.Event, 4096),
	}
}

func (m *Matcher) Name() string { return "ioc" }

func (m *Matcher) Events() <-chan *models.Event { return m.events }

func (m *Matcher) Start(ctx context.Context) error {
	ctx, m.cancel = context.WithCancel(ctx)

	if err := m.loadDatabase(); err != nil {
		m.logger.Warn("no IOC database loaded — matcher will activate when database is available",
			zap.String("path", m.dbPath), zap.Error(err))
	}

	go m.run(ctx)
	return nil
}

func (m *Matcher) Stop() error {
	if m.cancel != nil {
		m.cancel()
	}
	return nil
}

// run watches configured directories for new/modified files and checks their hashes.
func (m *Matcher) run(ctx context.Context) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		m.logger.Error("failed to create fsnotify watcher, falling back to polling", zap.Error(err))
		m.pollLoop(ctx)
		return
	}
	defer watcher.Close()

	for _, dir := range m.watchDirs() {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			if err := watcher.Add(dir); err != nil {
				m.logger.Debug("could not watch directory", zap.String("path", dir), zap.Error(err))
			} else {
				m.logger.Info("watching directory for IOC hash checks", zap.String("path", dir))
			}
		}
	}

	// Also do a periodic poll for database reloads
	reloadTicker := time.NewTicker(5 * time.Minute)
	defer reloadTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-watcher.Events:
			if !ok {
				return
			}
			if event.Op&(fsnotify.Create|fsnotify.Write) != 0 {
				// Small delay to let the file finish writing
				time.Sleep(100 * time.Millisecond)
				m.CheckFileHash(event.Name)
			}
		case err, ok := <-watcher.Errors:
			if !ok {
				return
			}
			m.logger.Error("ioc watcher error", zap.Error(err))
		case <-reloadTicker.C:
			if err := m.ReloadDatabase(); err != nil {
				m.logger.Debug("ioc database reload failed", zap.Error(err))
			}
		}
	}
}

// pollLoop is a fallback if fsnotify is unavailable. It scans watch directories
// every 30 seconds for files modified since the last scan.
func (m *Matcher) pollLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	lastScan := time.Now()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cutoff := lastScan
			lastScan = time.Now()
			for _, dir := range m.watchDirs() {
				m.scanDir(dir, cutoff)
			}
		}
	}
}

// scanDir walks a directory and checks files modified after cutoff.
func (m *Matcher) scanDir(dir string, modifiedAfter time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.ModTime().After(modifiedAfter) {
			m.CheckFileHash(filepath.Join(dir, entry.Name()))
		}
	}
}

// watchDirs returns directories to watch for new files.
func (m *Matcher) watchDirs() []string {
	if v, ok := m.cfg.Options["watch_dirs"]; ok {
		if dirs, ok := v.([]interface{}); ok {
			var result []string
			for _, d := range dirs {
				if s, ok := d.(string); ok {
					result = append(result, expandHome(s))
				}
			}
			if len(result) > 0 {
				return result
			}
		}
	}

	// Platform-specific defaults
	home, _ := os.UserHomeDir()
	dirs := []string{os.TempDir()}
	if home != "" {
		dirs = append(dirs, filepath.Join(home, "Downloads"))
	}
	switch runtime.GOOS {
	case "linux":
		dirs = append(dirs, "/tmp", "/var/tmp")
	case "darwin":
		dirs = append(dirs, "/tmp")
	}
	return dirs
}

// CheckFileHash computes SHA256 of a file and checks against the IOC hash database.
func (m *Matcher) CheckFileHash(path string) {
	hash, err := sha256File(path)
	if err != nil {
		return
	}

	m.filesScanned.Add(1)

	m.mu.RLock()
	entry, found := m.hashSet[hash]
	m.mu.RUnlock()

	m.lastScanMs.Store(time.Now().UnixMilli())

	if found {
		m.detections.Add(1)
		m.emit(&models.Event{
			ID:        fmt.Sprintf("evt_%d", time.Now().UnixNano()),
			Type:      models.EventIOCMatch,
			Timestamp: time.Now(),
			Payload: models.IOCMatchEvent{
				MatchType: "hash",
				Indicator: hash,
				FilePath:  path,
				Source:    entry.Source,
				ThreatTag: entry.ThreatTag,
				Severity:  entry.Severity,
			},
		})
		m.logger.Warn("IOC hash match",
			zap.String("file", path),
			zap.String("hash", hash),
			zap.String("threat", entry.ThreatTag),
			zap.String("severity", entry.Severity),
		)
	}
}

// CheckDomain checks a domain name against the IOC domain database.
func (m *Matcher) CheckDomain(domain string) {
	m.mu.RLock()
	entry, found := m.domainSet[domain]
	m.mu.RUnlock()

	if found {
		m.detections.Add(1)
		m.emit(&models.Event{
			ID:        fmt.Sprintf("evt_%d", time.Now().UnixNano()),
			Type:      models.EventIOCMatch,
			Timestamp: time.Now(),
			Payload: models.IOCMatchEvent{
				MatchType: "domain",
				Indicator: domain,
				Source:    entry.Source,
				ThreatTag: entry.ThreatTag,
				Severity:  entry.Severity,
			},
		})
		m.logger.Warn("IOC domain match",
			zap.String("domain", domain),
			zap.String("threat", entry.ThreatTag),
			zap.String("severity", entry.Severity),
		)
	}
}

// CheckIP checks an IP address against the IOC IP database.
func (m *Matcher) CheckIP(ip string) {
	m.mu.RLock()
	entry, found := m.ipSet[ip]
	m.mu.RUnlock()

	if found {
		m.detections.Add(1)
		m.emit(&models.Event{
			ID:        fmt.Sprintf("evt_%d", time.Now().UnixNano()),
			Type:      models.EventIOCMatch,
			Timestamp: time.Now(),
			Payload: models.IOCMatchEvent{
				MatchType: "ip",
				Indicator: ip,
				Source:    entry.Source,
				ThreatTag: entry.ThreatTag,
				Severity:  entry.Severity,
			},
		})
		m.logger.Warn("IOC IP match",
			zap.String("ip", ip),
			zap.String("threat", entry.ThreatTag),
			zap.String("severity", entry.Severity),
		)
	}
}

// Health returns the current health status of the IOC matcher.
func (m *Matcher) Health() models.EngineStatus {
	m.mu.RLock()
	hashCount := len(m.hashSet)
	domainCount := len(m.domainSet)
	ipCount := len(m.ipSet)
	m.mu.RUnlock()

	state := "degraded"
	if hashCount > 0 || domainCount > 0 || ipCount > 0 {
		state = "running"
	}

	return models.EngineStatus{
		State:          state,
		RuleCount:      hashCount + domainCount + ipCount,
		LastScanTimeMs: m.lastScanMs.Load(),
		FilesScanned:   m.filesScanned.Load(),
		DetectionCount: m.detections.Load(),
	}
}

// ReloadDatabase hot-reloads IOC data from the database file.
func (m *Matcher) ReloadDatabase() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.loadDatabase()
}

// loadDatabase reads the IOC JSON file and populates hashSet, domainSet, ipSet.
// The file format is a JSON array of IOCEntry objects.
func (m *Matcher) loadDatabase() error {
	data, err := os.ReadFile(m.dbPath)
	if err != nil {
		if os.IsNotExist(err) {
			m.logger.Warn("IOC database file not found — running with empty IOC sets",
				zap.String("path", m.dbPath))
			return nil
		}
		return fmt.Errorf("read IOC database %s: %w", m.dbPath, err)
	}

	var entries []IOCEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return fmt.Errorf("parse IOC database %s: %w", m.dbPath, err)
	}

	// Clear existing sets
	newHash := make(map[string]IOCEntry)
	newDomain := make(map[string]IOCEntry)
	newIP := make(map[string]IOCEntry)

	for _, entry := range entries {
		switch entry.Type {
		case "hash":
			newHash[entry.Indicator] = entry
		case "domain":
			newDomain[entry.Indicator] = entry
		case "ip":
			newIP[entry.Indicator] = entry
		default:
			m.logger.Debug("unknown IOC entry type", zap.String("type", entry.Type))
		}
	}

	m.hashSet = newHash
	m.domainSet = newDomain
	m.ipSet = newIP

	m.logger.Info("IOC database loaded",
		zap.String("path", m.dbPath),
		zap.Int("hashes", len(newHash)),
		zap.Int("domains", len(newDomain)),
		zap.Int("ips", len(newIP)),
		zap.Int("total", len(entries)),
	)

	return nil
}

// emit sends an event on the events channel. If the channel is full, the event
// is dropped and a warning is logged.
func (m *Matcher) emit(evt *models.Event) {
	select {
	case m.events <- evt:
	default:
		m.logger.Warn("ioc collector event channel full, dropping event",
			zap.String("type", evt.Type))
	}
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}

func expandHome(path string) string {
	if len(path) > 0 && path[0] == '~' {
		home, err := os.UserHomeDir()
		if err != nil {
			return path
		}
		return filepath.Join(home, path[1:])
	}
	return path
}
