package clamav

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/adserosecurity/bellator-agent/internal/config"
	"github.com/adserosecurity/bellator-agent/pkg/models"
)

const (
	defaultSocketPath = "/var/lib/bellator/clamav/clamd.sock"
	maxFileSize       = 100 * 1024 * 1024 // 100MB
	scanInterval      = 1 * time.Hour
	availCheckInterval = 5 * time.Minute
	connectTimeout    = 5 * time.Second
)

// Engine integrates with ClamAV for signature-based antimalware scanning.
//
// Uses clamd (ClamAV daemon) via Unix socket for scan requests.
// This approach avoids embedding libclamav via cgo and allows ClamAV
// to be updated independently of the agent.
//
// The agent does NOT manage the clamd lifecycle — it expects clamd
// to be installed and running independently. If clamd is unavailable,
// the collector remains dormant and re-checks periodically.
type Engine struct {
	logger     *zap.Logger
	cfg        config.CollectorConfig
	socketPath string
	events     chan *models.Event
	cancel     context.CancelFunc

	filesScanned atomic.Int64
	detections   atomic.Int64
	lastScanMs   atomic.Int64
	available    atomic.Bool
}

// NewEngine creates a new ClamAV collector. The collector is opt-in and
// gracefully handles clamd being unavailable.
func NewEngine(cfg config.CollectorConfig, logger *zap.Logger) *Engine {
	socketPath := defaultSocketPath
	if opts := cfg.Options; opts != nil {
		if sp, ok := opts["socket_path"].(string); ok && sp != "" {
			socketPath = sp
		}
	}

	return &Engine{
		logger:     logger.Named("clamav"),
		cfg:        cfg,
		socketPath: socketPath,
		events:     make(chan *models.Event, 4096),
	}
}

func (e *Engine) Name() string { return "clamav" }

func (e *Engine) Events() <-chan *models.Event { return e.events }

func (e *Engine) Start(ctx context.Context) error {
	ctx, e.cancel = context.WithCancel(ctx)

	if e.isAvailable() {
		e.logger.Info("ClamAV engine started — clamd available", zap.String("socket", e.socketPath))
	} else {
		e.logger.Warn("ClamAV engine started — clamd not available, will re-check periodically",
			zap.String("socket", e.socketPath))
	}

	go e.run(ctx)
	return nil
}

func (e *Engine) Stop() error {
	if e.cancel != nil {
		e.cancel()
	}
	return nil
}

// run is the main loop. It waits for clamd to become available, then runs
// scheduled scans. If clamd goes away, it returns to dormant polling.
func (e *Engine) run(ctx context.Context) {
	for {
		// Phase 1: wait for clamd to become available
		if !e.waitForAvailability(ctx) {
			return // context cancelled
		}

		e.logger.Info("clamd became available, starting scheduled scans")

		// Phase 2: run scheduled scans until clamd goes away or context is cancelled
		if !e.scanLoop(ctx) {
			return // context cancelled
		}

		// clamd went away — loop back to Phase 1
		e.logger.Warn("clamd became unavailable, returning to dormant mode")
	}
}

// waitForAvailability polls until clamd responds to PING. Returns false if
// the context is cancelled.
func (e *Engine) waitForAvailability(ctx context.Context) bool {
	if e.isAvailable() {
		return true
	}

	ticker := time.NewTicker(availCheckInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
			if e.isAvailable() {
				return true
			}
		}
	}
}

// scanLoop runs periodic scans. Returns false if the context is cancelled,
// true if clamd became unavailable.
func (e *Engine) scanLoop(ctx context.Context) bool {
	// Run an initial scan immediately
	e.runScheduledScan()

	ticker := time.NewTicker(scanInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
			if !e.isAvailable() {
				return true // clamd went away
			}
			e.runScheduledScan()
		}
	}
}

// runScheduledScan scans the default directories (~/Downloads and /tmp).
func (e *Engine) runScheduledScan() {
	dirs := scanDirectories()
	for _, dir := range dirs {
		if _, err := os.Stat(dir); err != nil {
			continue
		}
		e.logger.Debug("scanning directory", zap.String("path", dir))
		e.scanDirectory(dir)
	}
}

// scanDirectories returns the list of directories to scan on a schedule.
func scanDirectories() []string {
	var dirs []string

	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(home, "Downloads"))
	}

	dirs = append(dirs, os.TempDir())
	return dirs
}

// scanDirectory walks a directory and scans each file.
func (e *Engine) scanDirectory(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		e.logger.Debug("could not read directory", zap.String("path", dir), zap.Error(err))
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

		// Skip files larger than 100MB
		if info.Size() > maxFileSize {
			continue
		}

		path := filepath.Join(dir, entry.Name())
		e.filesScanned.Add(1)
		result, err := e.ScanFile(path)
		if err != nil {
			e.logger.Debug("scan error", zap.String("path", path), zap.Error(err))
			continue
		}

		e.lastScanMs.Store(time.Now().UnixMilli())

		if result != nil && result.Infected {
			e.detections.Add(1)
			e.logger.Warn("malware detected",
				zap.String("path", result.Path),
				zap.String("signature", result.Signature),
			)
			evt := result.ToEvent()
			e.emit(&evt)
		}
	}
}

// ping checks if clamd is responsive by sending a PING command.
func (e *Engine) ping() bool {
	conn, err := net.DialTimeout("unix", e.socketPath, connectTimeout)
	if err != nil {
		return false
	}
	defer conn.Close()

	// Set a read deadline so we don't hang forever
	conn.SetDeadline(time.Now().Add(connectTimeout))

	fmt.Fprintf(conn, "PING\n")

	scanner := bufio.NewScanner(conn)
	if scanner.Scan() {
		return strings.TrimSpace(scanner.Text()) == "PONG"
	}
	return false
}

// isAvailable returns true if the clamd socket exists and responds to PING.
func (e *Engine) isAvailable() bool {
	if _, err := os.Stat(e.socketPath); err != nil {
		e.available.Store(false)
		return false
	}
	avail := e.ping()
	e.available.Store(avail)
	return avail
}

// ScanFile sends a single file to clamd for scanning via the SCAN command.
func (e *Engine) ScanFile(path string) (*ScanResult, error) {
	conn, err := net.DialTimeout("unix", e.socketPath, connectTimeout)
	if err != nil {
		return nil, fmt.Errorf("connect to clamd: %w", err)
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(30 * time.Second))

	// Send SCAN command
	fmt.Fprintf(conn, "SCAN %s\n", path)

	// Read response
	scanner := bufio.NewScanner(conn)
	if scanner.Scan() {
		line := scanner.Text()
		return parseClamdResponse(line), nil
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read clamd response: %w", err)
	}

	return nil, fmt.Errorf("no response from clamd")
}

// ScanResult holds the result of a ClamAV scan.
type ScanResult struct {
	Path      string
	Infected  bool
	Signature string // Name of matching signature, if infected
}

func parseClamdResponse(line string) *ScanResult {
	// clamd response format: "/path/to/file: Eicar-Test-Signature FOUND"
	// or: "/path/to/file: OK"
	result := &ScanResult{}

	parts := strings.SplitN(line, ": ", 2)
	if len(parts) != 2 {
		return result
	}

	result.Path = parts[0]

	if strings.HasSuffix(parts[1], " FOUND") {
		result.Infected = true
		result.Signature = strings.TrimSuffix(parts[1], " FOUND")
	}

	return result
}

// ToEvent converts a ClamAV scan result to a Bellator event.
func (r *ScanResult) ToEvent() models.Event {
	return models.Event{
		ID:        fmt.Sprintf("evt_%d", time.Now().UnixNano()),
		Type:      models.EventMalwareDetected,
		Timestamp: time.Now(),
		Payload: models.MalwareDetection{
			FilePath:   r.Path,
			RuleName:   r.Signature,
			RuleSource: "clamav",
			Engine:     "clamav",
			Severity:   "critical",
			Action:     "detected",
		},
	}
}

// Health returns the current health status of the ClamAV engine.
func (e *Engine) Health() models.EngineStatus {
	state := "stopped"
	if e.available.Load() {
		state = "running"
	}

	return models.EngineStatus{
		State:          state,
		LastScanTimeMs: e.lastScanMs.Load(),
		FilesScanned:   e.filesScanned.Load(),
		DetectionCount: e.detections.Load(),
	}
}

// emit sends an event on the events channel. If the channel is full, the event
// is dropped and a warning is logged.
func (e *Engine) emit(evt *models.Event) {
	select {
	case e.events <- evt:
	default:
		e.logger.Warn("clamav collector event channel full, dropping event",
			zap.String("type", evt.Type))
	}
}
