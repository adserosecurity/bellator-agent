package fim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"
	"go.uber.org/zap"

	"github.com/adserosecurity/bellator-agent/internal/config"
	"github.com/adserosecurity/bellator-agent/pkg/models"
)

// Monitor watches critical system files for unauthorized modifications.
// On start, it computes a baseline of SHA256 hashes for all monitored files.
// When a file changes, it recomputes the hash and emits an alert if different.
type Monitor struct {
	logger   *zap.Logger
	cfg      config.CollectorConfig
	watcher  *fsnotify.Watcher
	baseline map[string]string // path → SHA256 hash
	events   chan *models.Event
	cancel   context.CancelFunc

	changes    atomic.Int64
	lastScanMs atomic.Int64
}

func NewMonitor(cfg config.CollectorConfig, logger *zap.Logger) *Monitor {
	return &Monitor{
		logger:   logger.Named("fim"),
		cfg:      cfg,
		baseline: make(map[string]string),
		events:   make(chan *models.Event, 4096),
	}
}

func (m *Monitor) Name() string { return "fim" }

func (m *Monitor) Events() <-chan *models.Event { return m.events }

func (m *Monitor) Start(ctx context.Context) error {
	ctx, m.cancel = context.WithCancel(ctx)

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	m.watcher = watcher

	// Add platform-specific critical paths
	for _, path := range criticalPaths() {
		if _, err := os.Stat(path); err == nil {
			// Compute baseline hash
			hash, err := hashFile(path)
			if err == nil {
				m.baseline[path] = hash
			}
			// Watch for changes
			if err := watcher.Add(path); err != nil {
				m.logger.Debug("could not watch", zap.String("path", path), zap.Error(err))
			}
		}
	}

	m.logger.Info("file integrity monitoring started", zap.Int("files_monitored", len(m.baseline)))

	go m.run(ctx)
	return nil
}

func (m *Monitor) Stop() error {
	if m.cancel != nil {
		m.cancel()
	}
	if m.watcher != nil {
		return m.watcher.Close()
	}
	return nil
}

func (m *Monitor) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-m.watcher.Events:
			if !ok {
				return
			}
			if event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Remove) != 0 {
				m.handleChange(event.Name, event.Op.String())
			}
		case err, ok := <-m.watcher.Errors:
			if !ok {
				return
			}
			m.logger.Error("fim watcher error", zap.Error(err))
		}
	}
}

func (m *Monitor) handleChange(path string, op string) {
	oldHash, tracked := m.baseline[path]
	if !tracked {
		return
	}

	newHash, err := hashFile(path)
	if err != nil {
		// File may have been deleted
		newHash = "<deleted>"
	}

	if newHash != oldHash {
		m.changes.Add(1)
		m.lastScanMs.Store(time.Now().UnixMilli())
		m.emit(&models.Event{
			ID:        fmt.Sprintf("evt_%d", time.Now().UnixNano()),
			Type:      models.EventFIMChange,
			Timestamp: time.Now(),
			Payload: models.FIMChangeEvent{
				Path:      path,
				Operation: op,
				OldHash:   oldHash,
				NewHash:   newHash,
			},
		})

		// Update baseline
		if newHash != "<deleted>" {
			m.baseline[path] = newHash
		}
	}
}

// Health returns the current health status of the FIM monitor.
func (m *Monitor) Health() models.EngineStatus {
	state := "stopped"
	if m.watcher != nil {
		state = "running"
	}

	return models.EngineStatus{
		State:          state,
		LastScanTimeMs: m.lastScanMs.Load(),
		DetectionCount: m.changes.Load(),
		MonitoredFiles: len(m.baseline),
		RecentChanges:  int(m.changes.Load()),
	}
}

// emit sends an event on the events channel. If the channel is full, the event
// is dropped and a warning is logged.
func (m *Monitor) emit(evt *models.Event) {
	select {
	case m.events <- evt:
	default:
		m.logger.Warn("fim collector event channel full, dropping event",
			zap.String("type", evt.Type))
	}
}

func criticalPaths() []string {
	switch runtime.GOOS {
	case "linux":
		return []string{
			"/etc/passwd",
			"/etc/shadow",
			"/etc/sudoers",
			"/etc/ssh/sshd_config",
			"/etc/crontab",
			"/etc/hosts",
			"/etc/resolv.conf",
			"/etc/ld.so.conf",
			"/etc/ld.so.preload",
		}
	case "darwin":
		return []string{
			"/etc/passwd",
			"/etc/sudoers",
			"/etc/ssh/sshd_config",
			"/etc/hosts",
			"/Library/LaunchDaemons",
			"/Library/LaunchAgents",
		}
	case "windows":
		return []string{
			`C:\Windows\System32\drivers\etc\hosts`,
			`C:\Windows\System32\config\SAM`,
		}
	default:
		return nil
	}
}

func hashFile(path string) (string, error) {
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
