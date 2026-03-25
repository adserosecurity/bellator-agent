package behavioral

import (
	"context"
	"fmt"
	"math/rand"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shirou/gopsutil/v3/process"
	"go.uber.org/zap"

	"github.com/adserosecurity/bellator-agent/internal/config"
	"github.com/adserosecurity/bellator-agent/pkg/models"
)

const EventBehavioralDetection = "ai_behavioral_detection"

// BehavioralDetectionPayload describes a process flagged as a likely AI coding agent
// based on behavioral heuristics rather than predefined tool signatures.
type BehavioralDetectionPayload struct {
	PID            int32    `json:"pid"`
	ProcessName    string   `json:"process_name"`
	CommandLine    string   `json:"command_line,omitempty"`
	Username       string   `json:"username,omitempty"`
	CWD            string   `json:"cwd,omitempty"`
	Score          int      `json:"score"`
	Signals        []string `json:"signals"`
	ChildSpawnRate int      `json:"child_spawn_rate"`
	FileOpsRate    int      `json:"file_ops_rate"`
	UptimeSeconds  int64    `json:"uptime_seconds"`
	SuspectedTool  string   `json:"suspected_tool,omitempty"`
}

// processState tracks behavioral metrics for a single process over time.
type processState struct {
	pid       int32
	name      string
	firstSeen time.Time

	// childSpawns records timestamps of child process spawns within the sliding window.
	childSpawns []time.Time

	// fileOps records timestamps of file operations within the sliding window.
	fileOps []time.Time

	// burstHistory tracks alternating idle/active periods for conversational pattern detection.
	burstHistory []burstRecord

	// alerted tracks whether we already emitted an event for this process.
	alerted bool
}

// burstRecord captures a period of activity or inactivity.
type burstRecord struct {
	active    bool
	timestamp time.Time
}

// Collector detects AI coding agent activity through behavioral heuristics.
// It monitors process trees, file I/O bursts, and activity patterns to identify
// processes that behave like AI agents without relying on known tool signatures.
type Collector struct {
	logger *zap.Logger
	cfg    config.CollectorConfig
	events chan *models.Event

	mu     sync.Mutex
	states map[int32]*processState // pid -> state

	// prevChildren caches parent->child PID sets from previous scan for delta detection.
	prevChildren map[int32]map[int32]bool

	detections atomic.Int64
	lastScanMs atomic.Int64

	cancel context.CancelFunc
}

// excludedProcessNames contains process names that should never be flagged.
var excludedProcessNames = map[string]bool{
	"launchd":          true,
	"systemd":          true,
	"init":             true,
	"sshd":             true,
	"bash":             true,
	"zsh":              true,
	"fish":             true,
	"sh":               true,
	"dash":             true,
	"tcsh":             true,
	"csh":              true,
	"terminal":         true,
	"iterm2":           true,
	"hyper":            true,
	"windowsterminal":  true,
	"wezterm":          true,
	"alacritty":        true,
	"kitty":            true,
	"tmux":             true,
	"screen":           true,
	"login":            true,
	"getty":            true,
	"explorer.exe":     true,
	"finder":           true,
	"dock":             true,
	"windowserver":     true,
	"kernel_task":      true,
	"kworker":          true,
	"code helper":      true,
}

const (
	childSpawnWindow  = 60 * time.Second
	fileOpsWindow     = 30 * time.Second
	longLivedThresh   = 5 * time.Minute
	childSpawnThresh  = 10
	fileOpsThresh     = 20
	scoreThreshold    = 60

	scoreChildSpawn   = 40
	scoreFileIOBurst  = 30
	scoreLongLived    = 20
	scoreNetworkConns = 10
)

// NewCollector creates a new behavioral detection collector.
func NewCollector(cfg config.CollectorConfig, logger *zap.Logger) *Collector {
	return &Collector{
		logger:       logger.Named("behavioral_collector"),
		cfg:          cfg,
		events:       make(chan *models.Event, 4096),
		states:       make(map[int32]*processState),
		prevChildren: make(map[int32]map[int32]bool),
	}
}

func (c *Collector) Name() string { return "behavioral" }

func (c *Collector) Events() <-chan *models.Event { return c.events }

// Start begins behavioral analysis loops. It returns immediately and runs
// background goroutines for process tree analysis and file I/O burst detection.
func (c *Collector) Start(ctx context.Context) error {
	ctx, c.cancel = context.WithCancel(ctx)

	go c.processTreeLoop(ctx)
	go c.fileIOLoop(ctx)

	c.logger.Info("behavioral collector started")
	return nil
}

// Stop gracefully shuts down the collector.
func (c *Collector) Stop() error {
	if c.cancel != nil {
		c.cancel()
	}
	return nil
}

// processTreeLoop runs process tree analysis every 5 seconds.
func (c *Collector) processTreeLoop(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	// Run immediately on start.
	c.analyzeProcessTree()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.analyzeProcessTree()
		}
	}
}

// fileIOLoop runs file I/O burst detection every 10 seconds.
func (c *Collector) fileIOLoop(ctx context.Context) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		c.logger.Info("file I/O burst detection not supported on this platform, skipping")
		return
	}

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.analyzeFileIO()
		}
	}
}

// analyzeProcessTree enumerates all processes, builds parent-child relationships,
// and tracks child spawn rates to identify AI agent behavior.
func (c *Collector) analyzeProcessTree() {
	procs, err := process.Processes()
	if err != nil {
		c.logger.Debug("failed to enumerate processes", zap.Error(err))
		return
	}

	now := time.Now()

	// Build current parent -> children map.
	currentChildren := make(map[int32]map[int32]bool)
	procByPID := make(map[int32]*process.Process, len(procs))

	for _, p := range procs {
		procByPID[p.Pid] = p
		ppid, err := p.Ppid()
		if err != nil {
			continue
		}
		if currentChildren[ppid] == nil {
			currentChildren[ppid] = make(map[int32]bool)
		}
		currentChildren[ppid][p.Pid] = true
	}

	// Detect new child spawns by comparing with previous snapshot.
	c.mu.Lock()
	alivePIDs := make(map[int32]bool)

	for parentPID, children := range currentChildren {
		parentProc, exists := procByPID[parentPID]
		if !exists {
			continue
		}

		name, err := parentProc.Name()
		if err != nil {
			continue
		}

		if c.isExcluded(parentProc, name) {
			continue
		}

		alivePIDs[parentPID] = true

		// Find newly spawned children since last scan.
		prev := c.prevChildren[parentPID]
		newSpawns := 0
		for childPID := range children {
			if prev == nil || !prev[childPID] {
				newSpawns++
			}
		}

		if newSpawns > 0 {
			state := c.getOrCreateState(parentPID, name, now)
			for i := 0; i < newSpawns; i++ {
				state.childSpawns = append(state.childSpawns, now)
			}
		}
	}

	// Update previous children snapshot.
	c.prevChildren = currentChildren

	// Prune sliding windows and remove dead processes.
	for pid, state := range c.states {
		if !alivePIDs[pid] {
			delete(c.states, pid)
			continue
		}
		state.childSpawns = pruneWindow(state.childSpawns, now, childSpawnWindow)
		state.fileOps = pruneWindow(state.fileOps, now, fileOpsWindow)
	}

	// Score all tracked processes.
	for pid, state := range c.states {
		if state.alerted {
			continue
		}
		c.scoreAndEmit(pid, state, procByPID[pid], now)
	}

	c.mu.Unlock()

	c.lastScanMs.Store(time.Now().UnixMilli())
}

// analyzeFileIO checks flagged processes for open file handles to code files.
func (c *Collector) analyzeFileIO() {
	c.mu.Lock()
	pids := make([]int32, 0, len(c.states))
	for pid := range c.states {
		pids = append(pids, pid)
	}
	c.mu.Unlock()

	now := time.Now()

	for _, pid := range pids {
		proc, err := process.NewProcess(pid)
		if err != nil {
			continue
		}

		files, err := proc.OpenFiles()
		if err != nil {
			continue
		}

		codeFileCount := 0
		for _, f := range files {
			if isCodeFile(f.Path) {
				codeFileCount++
			}
		}

		if codeFileCount > 0 {
			c.mu.Lock()
			state, exists := c.states[pid]
			if exists {
				for i := 0; i < codeFileCount; i++ {
					state.fileOps = append(state.fileOps, now)
				}
			}
			c.mu.Unlock()
		}
	}
}

// scoreAndEmit calculates the behavioral score for a process and emits an event
// if the score meets the threshold.
func (c *Collector) scoreAndEmit(pid int32, state *processState, proc *process.Process, now time.Time) {
	score := 0
	var signals []string

	// Heuristic 1: High child spawn rate.
	childRate := len(state.childSpawns)
	if childRate > childSpawnThresh {
		score += scoreChildSpawn
		signals = append(signals, fmt.Sprintf("high_child_spawn_rate:%d/60s", childRate))
	}

	// Heuristic 2: File I/O burst.
	fileOpsRate := len(state.fileOps)
	if fileOpsRate > fileOpsThresh {
		score += scoreFileIOBurst
		signals = append(signals, fmt.Sprintf("file_io_burst:%d/30s", fileOpsRate))
	}

	// Heuristic 3: Long-lived process with periodic bursts.
	uptime := now.Sub(state.firstSeen)
	if uptime > longLivedThresh {
		// Check if there are bursts (child spawns or file ops present).
		if childRate > 0 || fileOpsRate > 0 {
			score += scoreLongLived
			signals = append(signals, fmt.Sprintf("long_lived_with_bursts:uptime=%ds", int64(uptime.Seconds())))
		}
	}

	// Heuristic 4: Network connections to external IPs.
	if proc != nil {
		if hasExternalConnections(proc) {
			score += scoreNetworkConns
			signals = append(signals, "external_network_connections")
		}
	}

	if score < scoreThreshold {
		return
	}

	state.alerted = true

	var cmdline, username, cwd string
	if proc != nil {
		cmdline, _ = proc.Cmdline()
		username, _ = proc.Username()
		cwd, _ = proc.Cwd()
	}

	payload := BehavioralDetectionPayload{
		PID:            pid,
		ProcessName:    state.name,
		CommandLine:    cmdline,
		Username:       username,
		CWD:            cwd,
		Score:          score,
		Signals:        signals,
		ChildSpawnRate: childRate,
		FileOpsRate:    fileOpsRate,
		UptimeSeconds:  int64(uptime.Seconds()),
		SuspectedTool:  guessTool(cmdline, state.name),
	}

	evt := &models.Event{
		ID:        generateEventID(),
		Type:      EventBehavioralDetection,
		Timestamp: now,
		Payload:   payload,
	}

	c.detections.Add(1)
	c.emit(evt)

	c.logger.Info("behavioral AI agent detection",
		zap.Int32("pid", pid),
		zap.String("process", state.name),
		zap.Int("score", score),
		zap.Strings("signals", signals),
	)
}

// isExcluded returns true if the process should be excluded from analysis.
func (c *Collector) isExcluded(proc *process.Process, name string) bool {
	lower := strings.ToLower(name)
	if excludedProcessNames[lower] {
		return true
	}

	// Exclude system/root-owned processes on Unix.
	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		uids, err := proc.Uids()
		if err == nil && len(uids) > 0 {
			// UID 0 is root on Unix systems.
			if uids[0] == 0 {
				return true
			}
			// On macOS, system accounts typically have UIDs below 500.
			if runtime.GOOS == "darwin" && uids[0] < 500 {
				return true
			}
			// On Linux, system accounts typically have UIDs below 1000.
			if runtime.GOOS == "linux" && uids[0] < 1000 {
				return true
			}
		}
	}

	return false
}

// getOrCreateState returns the processState for a PID, creating one if needed.
// Must be called with c.mu held.
func (c *Collector) getOrCreateState(pid int32, name string, now time.Time) *processState {
	state, exists := c.states[pid]
	if !exists {
		state = &processState{
			pid:       pid,
			name:      name,
			firstSeen: now,
		}
		c.states[pid] = state
	}
	return state
}

// Health returns the current health status of the behavioral collector.
func (c *Collector) Health() models.EngineStatus {
	return models.EngineStatus{
		State:          "running",
		LastScanTimeMs: c.lastScanMs.Load(),
		FilesScanned:   0,
		DetectionCount: c.detections.Load(),
	}
}

// emit sends an event on the events channel, dropping if full.
func (c *Collector) emit(evt *models.Event) {
	select {
	case c.events <- evt:
	default:
		c.logger.Warn("behavioral collector event channel full, dropping event",
			zap.String("type", evt.Type))
	}
}

// hasExternalConnections checks whether a process has network connections
// to non-private, non-loopback IP addresses.
func hasExternalConnections(proc *process.Process) bool {
	conns, err := proc.Connections()
	if err != nil {
		return false
	}

	for _, conn := range conns {
		if conn.Status == "ESTABLISHED" || conn.Status == "SYN_SENT" {
			ip := net.ParseIP(conn.Raddr.IP)
			if ip == nil {
				continue
			}
			if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() {
				continue
			}
			return true
		}
	}
	return false
}

// isCodeFile returns true if the file path looks like a source code file.
func isCodeFile(path string) bool {
	codeExtensions := []string{
		".go", ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".rs", ".rb",
		".c", ".cpp", ".h", ".hpp", ".cs", ".swift", ".kt", ".scala",
		".php", ".vue", ".svelte", ".html", ".css", ".scss", ".sass",
		".yaml", ".yml", ".json", ".toml", ".xml", ".sql", ".sh",
		".md", ".txt", ".cfg", ".conf", ".ini", ".env",
		".tf", ".hcl", ".dockerfile", ".proto", ".graphql",
	}
	lower := strings.ToLower(path)
	for _, ext := range codeExtensions {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	// Also match Dockerfile, Makefile, etc.
	base := strings.ToLower(path)
	if idx := strings.LastIndex(base, "/"); idx >= 0 {
		base = base[idx+1:]
	}
	switch base {
	case "dockerfile", "makefile", "rakefile", "gemfile", "podfile", "vagrantfile":
		return true
	}
	return false
}

// guessTool attempts to identify the AI coding tool based on process name
// and command line arguments.
func guessTool(cmdline, name string) string {
	lower := strings.ToLower(cmdline + " " + name)

	guesses := []struct {
		pattern string
		tool    string
	}{
		{"claude", "claude-code"},
		{"cursor", "cursor"},
		{"copilot", "github-copilot"},
		{"aider", "aider"},
		{"cody", "sourcegraph-cody"},
		{"continue", "continue-dev"},
		{"windsurf", "windsurf"},
		{"devin", "devin"},
		{"sweep", "sweep"},
		{"codegen", "codegen"},
		{"openinterpreter", "open-interpreter"},
		{"interpreter", "open-interpreter"},
		{"autogpt", "auto-gpt"},
		{"gpt-engineer", "gpt-engineer"},
		{"smol-developer", "smol-developer"},
	}

	for _, g := range guesses {
		if strings.Contains(lower, g.pattern) {
			return g.tool
		}
	}
	return ""
}

// pruneWindow removes entries older than the window duration from a sorted timestamp slice.
func pruneWindow(timestamps []time.Time, now time.Time, window time.Duration) []time.Time {
	cutoff := now.Add(-window)
	idx := 0
	for idx < len(timestamps) && timestamps[idx].Before(cutoff) {
		idx++
	}
	if idx == 0 {
		return timestamps
	}
	// Compact the slice to avoid unbounded growth.
	remaining := make([]time.Time, len(timestamps)-idx)
	copy(remaining, timestamps[idx:])
	return remaining
}

// generateEventID creates a unique event identifier.
func generateEventID() string {
	return fmt.Sprintf("beh_%d_%08x", time.Now().UnixNano(), rand.Uint32())
}
