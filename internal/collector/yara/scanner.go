package yara

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/adserosecurity/bellator-agent/internal/config"
	"github.com/adserosecurity/bellator-agent/pkg/models"
)

// Scanner performs YARA-based file scanning for malware detection.
//
// Supports three scanning modes:
//   - On-access: triggered by filesystem events (file create/modify)
//   - Scheduled: full scan of configured paths on a timer
//   - On-demand: triggered by dashboard or CLI command
//
// Uses a pure-Go YARA rule parser (no CGO/libyara dependency).
type Scanner struct {
	logger    *zap.Logger
	cfg       config.CollectorConfig
	rulesDir  string
	scanPaths []string
	schedule  time.Duration

	rules []*YaraRule
	mu    sync.RWMutex // Protects rules during hot-reload

	filesScanned atomic.Int64
	detections   atomic.Int64
	lastScanMs   atomic.Int64

	events chan *models.Event
	cancel context.CancelFunc
}

func NewScanner(cfg config.CollectorConfig, logger *zap.Logger) *Scanner {
	rulesDir := "/var/lib/bellator/signatures/yara"
	if v, ok := cfg.Options["rules_dir"]; ok {
		if s, ok := v.(string); ok && s != "" {
			rulesDir = s
		}
	}

	scanPaths := []string{
		expandHome("~/Downloads"),
		"/tmp",
	}
	if v, ok := cfg.Options["scan_paths"]; ok {
		if paths, ok := v.([]interface{}); ok {
			scanPaths = nil
			for _, p := range paths {
				if s, ok := p.(string); ok {
					scanPaths = append(scanPaths, expandHome(s))
				}
			}
		}
	}

	schedule := 24 * time.Hour
	if cfg.Interval > 0 {
		schedule = cfg.Interval
	}

	return &Scanner{
		logger:    logger.Named("yara_scanner"),
		cfg:       cfg,
		rulesDir:  rulesDir,
		scanPaths: scanPaths,
		schedule:  schedule,
		events:    make(chan *models.Event, 4096),
	}
}

func (s *Scanner) Name() string { return "yara_scanner" }

func (s *Scanner) Events() <-chan *models.Event { return s.events }

func (s *Scanner) Start(ctx context.Context) error {
	ctx, s.cancel = context.WithCancel(ctx)

	// Load compiled rules
	if err := s.loadRules(); err != nil {
		s.logger.Warn("no YARA rules loaded — scanner will activate when rules are available", zap.Error(err))
	}

	// Start scheduled scanner
	go s.runScheduled(ctx)

	return nil
}

func (s *Scanner) Stop() error {
	if s.cancel != nil {
		s.cancel()
	}
	return nil
}

// emit sends an event on the events channel. If the channel is full, the event
// is dropped and a warning is logged.
func (s *Scanner) emit(evt *models.Event) {
	select {
	case s.events <- evt:
	default:
		s.logger.Warn("yara collector event channel full, dropping event",
			zap.String("type", evt.Type))
	}
}

// ScanFile scans a single file against all loaded YARA rules.
// Called by the filesystem watcher for on-access scanning.
func (s *Scanner) ScanFile(ctx context.Context, path string) {
	s.mu.RLock()
	rules := s.rules
	s.mu.RUnlock()

	if len(rules) == 0 {
		return
	}

	// Skip files > 100MB
	info, err := os.Stat(path)
	if err != nil {
		s.logger.Debug("cannot stat file for scan", zap.String("path", path), zap.Error(err))
		return
	}
	if info.Size() > 100*1024*1024 {
		return
	}

	// Apply a 30-second timeout per file scan
	scanCtx, scanCancel := context.WithTimeout(ctx, 30*time.Second)
	defer scanCancel()

	data, err := readFileWithContext(scanCtx, path)
	if err != nil {
		s.logger.Debug("cannot read file for scan", zap.String("path", path), zap.Error(err))
		return
	}

	s.filesScanned.Add(1)

	// Compute SHA256
	h := sha256.Sum256(data)
	fileHash := hex.EncodeToString(h[:])

	for _, rule := range rules {
		if scanCtx.Err() != nil {
			return
		}

		if rule.Match(data) {
			s.detections.Add(1)
			severity := rule.Meta["severity"]
			if severity == "" {
				severity = "medium"
			}

			s.emit(&models.Event{
				ID:        fmt.Sprintf("evt_%d", time.Now().UnixNano()),
				Type:      models.EventMalwareDetected,
				Timestamp: time.Now(),
				Payload: models.MalwareDetection{
					FilePath:   path,
					RuleName:   rule.Name,
					RuleSource: rule.Source,
					Engine:     "yara",
					Severity:   severity,
					Action:     "detected",
					SHA256:     fileHash,
				},
			})

			s.logger.Warn("YARA match detected",
				zap.String("rule", rule.Name),
				zap.String("file", path),
				zap.String("severity", severity),
			)
		}
	}

	s.lastScanMs.Store(time.Now().UnixMilli())
}

// ScanDirectory recursively scans all files in a directory.
func (s *Scanner) ScanDirectory(ctx context.Context, dir string) error {
	return filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // Skip inaccessible files
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			return nil
		}

		// Skip files that are too large (>100MB)
		info, err := d.Info()
		if err != nil || info.Size() > 100*1024*1024 {
			return nil
		}

		// Only scan executable/document file types
		if shouldScan(path) {
			s.ScanFile(ctx, path)
		}

		return nil
	})
}

// ReloadRules hot-reloads YARA rules from the rules directory.
// Called by the signature manager after downloading new rules.
func (s *Scanner) ReloadRules() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadRules()
}

func (s *Scanner) loadRules() error {
	rules, err := LoadRulesFromDir(s.rulesDir)
	if err != nil {
		return fmt.Errorf("load YARA rules from %s: %w", s.rulesDir, err)
	}
	s.rules = rules
	s.logger.Info("YARA rules loaded", zap.String("dir", s.rulesDir), zap.Int("count", len(rules)))
	return nil
}

func (s *Scanner) runScheduled(ctx context.Context) {
	ticker := time.NewTicker(s.schedule)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.logger.Info("starting scheduled YARA scan")
			for _, dir := range s.scanPaths {
				if err := s.ScanDirectory(ctx, dir); err != nil {
					s.logger.Error("scan directory failed", zap.String("dir", dir), zap.Error(err))
				}
			}
			s.logger.Info("scheduled YARA scan complete")
		}
	}
}

// shouldScan returns true if the file extension is worth scanning.
func shouldScan(path string) bool {
	ext := filepath.Ext(path)
	switch ext {
	case ".exe", ".dll", ".sys", ".scr", ".com",
		".sh", ".bash", ".py", ".pl", ".rb", ".js",
		".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".wsf",
		".docm", ".xlsm", ".pptm", ".dotm",
		".jar", ".class",
		".elf", ".so", ".dylib",
		".msi", ".pkg", ".dmg", ".app",
		"":
		return true
	}
	return false
}

func expandHome(path string) string {
	if len(path) > 1 && path[0] == '~' {
		home, err := os.UserHomeDir()
		if err != nil {
			return path
		}
		return filepath.Join(home, path[1:])
	}
	return path
}

// Health returns the current health status of the YARA scanner.
func (s *Scanner) Health() models.EngineStatus {
	s.mu.RLock()
	ruleCount := len(s.rules)
	s.mu.RUnlock()

	state := "stopped"
	if ruleCount > 0 {
		state = "running"
	}

	return models.EngineStatus{
		State:          state,
		RuleCount:      ruleCount,
		LastScanTimeMs: s.lastScanMs.Load(),
		FilesScanned:   s.filesScanned.Load(),
		DetectionCount: s.detections.Load(),
	}
}

// readFileWithContext reads a file, respecting context cancellation.
func readFileWithContext(ctx context.Context, path string) ([]byte, error) {
	// Check context before reading
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}

	return data, nil
}
