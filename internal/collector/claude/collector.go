package claude

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/shirou/gopsutil/v3/process"
	"go.uber.org/zap"

	"github.com/adserosecurity/bellator-agent/internal/config"
	"github.com/adserosecurity/bellator-agent/internal/store"
	"github.com/adserosecurity/bellator-agent/pkg/models"
)

// Collector monitors Claude Code AI activity by watching the filesystem
// for data files written by Claude Code (~/.claude/) and scanning for
// claude processes. It is the primary differentiator of the Bellator2 agent.
//
// Data sources:
//   - Process table: detect running claude processes via gopsutil
//   - ~/.claude/projects/<hash>/<session>.jsonl: conversation history
//   - ~/.claude/statsCache.json: token/cost usage
//   - ~/.claude/claude.json: MCP server configurations
//   - ~/.claude/.claude/settings.json: permissions and settings
type Collector struct {
	logger   *zap.Logger
	cfg      config.CollectorConfig
	store    *store.Store
	parser   *parser
	events   chan *models.Event
	watcher  *fsnotify.Watcher

	// watchPaths holds the base directories to watch for Claude Code data.
	watchPaths []string

	// knownPIDs tracks Claude processes already reported to avoid duplicates.
	knownPIDs map[int32]bool
	pidMu     sync.Mutex

	cancel context.CancelFunc
}

// NewCollector creates a new Claude Code collector.
func NewCollector(cfg config.CollectorConfig, st *store.Store, logger *zap.Logger) *Collector {
	watchPaths := []string{expandHome("~/.claude")}

	// Allow overriding watch paths from config
	if opts := cfg.Options; opts != nil {
		if wp, ok := opts["watch_paths"]; ok {
			if paths, ok := wp.([]interface{}); ok {
				watchPaths = nil
				for _, p := range paths {
					if s, ok := p.(string); ok {
						watchPaths = append(watchPaths, expandHome(s))
					}
				}
			}
		}
	}

	return &Collector{
		logger:     logger.Named("claude_collector"),
		cfg:        cfg,
		store:      st,
		parser:     newParser(logger),
		events:     make(chan *models.Event, 4096),
		watchPaths: watchPaths,
		knownPIDs:  make(map[int32]bool),
	}
}

func (c *Collector) Name() string { return "claude" }

func (c *Collector) Events() <-chan *models.Event { return c.events }

// Start begins watching for Claude Code activity. It performs an initial scan
// of existing data files, then sets up filesystem watches and periodic process scanning.
func (c *Collector) Start(ctx context.Context) error {
	ctx, c.cancel = context.WithCancel(ctx)

	// Set up filesystem watcher
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	c.watcher = watcher

	// Initial scan of existing data
	c.scanExistingData()

	// Add watches on all known Claude Code directories
	c.addWatches()

	// Start filesystem event loop
	go c.watchLoop(ctx)

	// Start periodic process scanner
	interval := c.cfg.Interval
	if interval == 0 {
		interval = 5 * time.Second
	}
	go c.processScanner(ctx, interval)

	// Start periodic check for new directories (Claude Code creates project dirs dynamically)
	go c.directoryScanner(ctx, 30*time.Second)

	c.logger.Info("claude collector started",
		zap.Strings("watch_paths", c.watchPaths),
		zap.Duration("scan_interval", interval),
	)

	return nil
}

// Stop shuts down the collector and releases all resources.
func (c *Collector) Stop() error {
	if c.cancel != nil {
		c.cancel()
	}
	if c.watcher != nil {
		return c.watcher.Close()
	}
	return nil
}

// scanExistingData performs an initial read of all known Claude Code data files,
// using stored offsets to avoid re-processing previously seen data.
func (c *Collector) scanExistingData() {
	for _, base := range c.watchPaths {
		// Scan all JSONL conversation files recursively under projects/
		projectsDir := filepath.Join(base, "projects")
		filepath.WalkDir(projectsDir, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil // skip inaccessible dirs
			}
			if !d.IsDir() && strings.HasSuffix(d.Name(), ".jsonl") {
				c.parseConversationFile(path)
			}
			return nil
		})

		// Scan stats cache
		statsPath := filepath.Join(base, "statsCache.json")
		c.parseStatsFile(statsPath)

		// Scan MCP config
		for _, mcpFile := range []string{"claude.json", ".claude.json"} {
			mcpPath := filepath.Join(base, mcpFile)
			c.parseMCPFile(mcpPath)
		}
	}
}

// parseConversationFile reads a conversation file from the stored offset
// and emits any new events.
func (c *Collector) parseConversationFile(path string) {
	offset := c.store.GetOffset(path)
	events, newOffset, err := c.parser.ParseConversation(path, offset)
	if err != nil {
		c.logger.Debug("parse conversation error", zap.String("path", path), zap.Error(err))
		return
	}

	for _, evt := range events {
		c.emit(evt)
	}

	if newOffset != offset {
		c.store.SetOffset(path, newOffset)
	}
}

// parseStatsFile reads and emits events from the stats cache file.
func (c *Collector) parseStatsFile(path string) {
	events, err := c.parser.ParseStats(path)
	if err != nil {
		c.logger.Debug("parse stats error", zap.String("path", path), zap.Error(err))
		return
	}

	for _, evt := range events {
		c.emit(evt)
	}
}

// parseMCPFile reads and emits events from an MCP configuration file.
func (c *Collector) parseMCPFile(path string) {
	events, err := c.parser.ParseMCPConfig(path)
	if err != nil {
		c.logger.Debug("parse mcp config error", zap.String("path", path), zap.Error(err))
		return
	}

	for _, evt := range events {
		c.emit(evt)
	}
}

// addWatches registers filesystem watches on all known Claude Code directories.
func (c *Collector) addWatches() {
	for _, base := range c.watchPaths {
		c.addDirWatch(base)

		// Recursively watch all directories under projects/ so we catch
		// JSONL files at any depth (e.g. <project>/<session>/subagents/).
		projectsDir := filepath.Join(base, "projects")
		filepath.WalkDir(projectsDir, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				c.addDirWatch(path)
			}
			return nil
		})
	}
}

// addDirWatch adds a directory to the filesystem watcher, ignoring errors
// for directories that don't exist yet.
func (c *Collector) addDirWatch(path string) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return
	}
	if err := c.watcher.Add(path); err != nil {
		c.logger.Debug("watch add failed", zap.String("path", path), zap.Error(err))
	}
}

// watchLoop processes filesystem events from the watcher.
func (c *Collector) watchLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return

		case event, ok := <-c.watcher.Events:
			if !ok {
				return
			}
			c.handleFSEvent(event)

		case err, ok := <-c.watcher.Errors:
			if !ok {
				return
			}
			c.logger.Error("watcher error", zap.Error(err))
		}
	}
}

// handleFSEvent processes a single filesystem event, routing to the appropriate
// parser based on the file path and type.
func (c *Collector) handleFSEvent(event fsnotify.Event) {
	path := event.Name

	// If a new directory was created, add a watch on it
	if event.Op&fsnotify.Create != 0 {
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			c.addDirWatch(path)
			c.logger.Debug("watching new directory", zap.String("path", path))
			return
		}
	}

	// Only process writes and creates on files
	if event.Op&(fsnotify.Write|fsnotify.Create) == 0 {
		return
	}

	baseName := filepath.Base(path)

	switch {
	case strings.HasSuffix(baseName, ".jsonl"):
		c.parseConversationFile(path)

	case baseName == "statsCache.json":
		c.parseStatsFile(path)

	case baseName == "claude.json" || baseName == ".claude.json":
		c.parseMCPFile(path)
	}
}

// processScanner periodically scans the process table for Claude processes.
func (c *Collector) processScanner(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	// Scan immediately on start
	c.scanProcesses()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.scanProcesses()
		}
	}
}

// scanProcesses looks for running Claude Code processes and emits events
// for newly detected ones.
func (c *Collector) scanProcesses() {
	procs, err := process.Processes()
	if err != nil {
		c.logger.Debug("process scan error", zap.Error(err))
		return
	}

	// Track which PIDs are still alive
	alivePIDs := make(map[int32]bool)

	for _, proc := range procs {
		name, err := proc.Name()
		if err != nil {
			continue
		}

		if !isClaudeProcess(name) {
			continue
		}

		pid := proc.Pid
		alivePIDs[pid] = true

		c.pidMu.Lock()
		alreadyKnown := c.knownPIDs[pid]
		c.pidMu.Unlock()

		if alreadyKnown {
			continue
		}

		// New Claude process detected
		cmdline, _ := proc.Cmdline()
		username, _ := proc.Username()
		cwd, _ := proc.Cwd()

		payload := models.ClaudeProcessPayload{
			PID:         pid,
			Name:        name,
			CommandLine: cmdline,
			Username:    username,
			CWD:         cwd,
		}

		c.emit(&models.Event{
			ID:        generateEventID(),
			Type:      models.EventProcessDetect,
			Timestamp: time.Now(),
			ToolName:  "claude_code",
			Payload:   payload,
		})

		c.pidMu.Lock()
		c.knownPIDs[pid] = true
		c.pidMu.Unlock()

		c.logger.Info("detected claude process",
			zap.Int32("pid", pid),
			zap.String("cmdline", cmdline),
		)
	}

	// Clean up PIDs that are no longer running
	c.pidMu.Lock()
	for pid := range c.knownPIDs {
		if !alivePIDs[pid] {
			delete(c.knownPIDs, pid)
		}
	}
	c.pidMu.Unlock()
}

// directoryScanner periodically checks for new Claude Code project directories
// and adds filesystem watches on them.
func (c *Collector) directoryScanner(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.addWatches()
		}
	}
}

// emit sends an event on the events channel. If the channel is full, the event
// is dropped and a warning is logged.
func (c *Collector) emit(evt *models.Event) {
	select {
	case c.events <- evt:
	default:
		c.logger.Warn("claude collector event channel full, dropping event",
			zap.String("type", evt.Type))
	}
}

// isClaudeProcess returns true if the process name matches known Claude Code process names.
func isClaudeProcess(name string) bool {
	lower := strings.ToLower(name)
	claudeNames := []string{
		"claude",
		"claude-code",
		"claude_code",
	}
	for _, cn := range claudeNames {
		if lower == cn || strings.HasPrefix(lower, cn) {
			return true
		}
	}
	return false
}

// expandHome replaces a leading ~/ with the user's home directory.
func expandHome(path string) string {
	if len(path) > 1 && path[0] == '~' && (path[1] == '/' || path[1] == os.PathSeparator) {
		home, err := os.UserHomeDir()
		if err != nil {
			return path
		}
		return filepath.Join(home, path[2:])
	}
	return path
}
