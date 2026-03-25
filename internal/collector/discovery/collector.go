package discovery

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/adserosecurity/bellator-agent/internal/config"
	"github.com/adserosecurity/bellator-agent/pkg/models"
)

// Event type constant for AI tool discovery.
const EventAIToolDiscovered = "ai_tool_discovered"

// ToolDiscoveryPayload is the event payload emitted when an AI coding tool
// is discovered on the endpoint.
type ToolDiscoveryPayload struct {
	ToolName    string `json:"tool_name"`
	ToolSlug    string `json:"tool_slug"`
	Version     string `json:"version,omitempty"`
	InstallPath string `json:"install_path"`
	ConfigPath  string `json:"config_path,omitempty"`
	DetectedVia string `json:"detected_via"` // "filesystem", "process", "vscode_extension", "wsl"
	IsWSL       bool   `json:"is_wsl,omitempty"`
	WSLDistro   string `json:"wsl_distro,omitempty"`
	Username    string `json:"username,omitempty"`
}

// discoveryKey uniquely identifies an already-reported tool discovery so
// we do not emit duplicate events across scan cycles.
type discoveryKey struct {
	slug        string
	installPath string
	wslDistro   string
}

// Collector discovers AI coding tools installed on the endpoint by
// scanning the filesystem, VSCode extension directories, and (on Linux)
// WSL environments. It implements collector.Collector.
type Collector struct {
	logger   *zap.Logger
	cfg      config.CollectorConfig
	events   chan *models.Event
	cancel   context.CancelFunc

	// reported tracks tools already emitted to avoid duplicates.
	reported map[discoveryKey]bool
	mu       sync.Mutex

	// scanInterval is the time between periodic re-scans.
	scanInterval time.Duration
}

// NewCollector creates a new AI tool discovery collector.
func NewCollector(cfg config.CollectorConfig, logger *zap.Logger) *Collector {
	interval := cfg.Interval
	if interval == 0 {
		interval = 5 * time.Minute
	}

	return &Collector{
		logger:       logger.Named("discovery_collector"),
		cfg:          cfg,
		events:       make(chan *models.Event, 4096),
		reported:     make(map[discoveryKey]bool),
		scanInterval: interval,
	}
}

func (c *Collector) Name() string { return "discovery" }

func (c *Collector) Events() <-chan *models.Event { return c.events }

// Start performs an initial full scan and then rescans on a timer.
func (c *Collector) Start(ctx context.Context) error {
	ctx, c.cancel = context.WithCancel(ctx)

	// Initial scan
	c.runScan()

	// Periodic rescan
	go c.scanLoop(ctx)

	c.logger.Info("discovery collector started",
		zap.Duration("scan_interval", c.scanInterval),
	)

	return nil
}

// Stop gracefully shuts down the collector.
func (c *Collector) Stop() error {
	if c.cancel != nil {
		c.cancel()
	}
	return nil
}

// scanLoop runs periodic rescans at the configured interval.
func (c *Collector) scanLoop(ctx context.Context) {
	ticker := time.NewTicker(c.scanInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.runScan()
		}
	}
}

// runScan performs a full discovery sweep across all known signatures.
func (c *Collector) runScan() {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		c.logger.Error("cannot determine home directory", zap.Error(err))
		return
	}

	username := ""
	if u, err := user.Current(); err == nil {
		username = u.Username
	}

	isWSL := c.detectWSL()

	for i := range knownSignatures {
		sig := &knownSignatures[i]

		// 1. Check config/data paths (filesystem detection)
		c.scanFilesystemPaths(sig, homeDir, username, isWSL)

		// 2. Check VSCode extension directories
		c.scanVSCodeExtensions(sig, homeDir, username, isWSL)
	}

	// 3. On Linux hosts, if not inside WSL, enumerate WSL distros
	if runtime.GOOS == "linux" && !isWSL {
		c.scanWSLDistros()
	}
}

// scanFilesystemPaths checks config and data paths for a signature.
func (c *Collector) scanFilesystemPaths(sig *AIToolSignature, homeDir, username string, isWSL bool) {
	// Check config paths first
	for _, rel := range sig.ConfigPaths {
		fullPath := filepath.Join(homeDir, rel)
		matches, err := filepath.Glob(fullPath)
		if err != nil {
			continue
		}
		if len(matches) == 0 {
			// Also try direct stat for non-glob paths
			if _, serr := os.Stat(fullPath); serr != nil {
				continue
			}
			matches = []string{fullPath}
		}

		for _, match := range matches {
			key := discoveryKey{slug: sig.Slug, installPath: match}
			if c.alreadyReported(key) {
				continue
			}

			c.emitDiscovery(ToolDiscoveryPayload{
				ToolName:    sig.Name,
				ToolSlug:    sig.Slug,
				InstallPath: match,
				ConfigPath:  match,
				DetectedVia: "filesystem",
				IsWSL:       isWSL,
				Username:    username,
			})
			c.markReported(key)

			c.logger.Info("discovered AI tool via filesystem",
				zap.String("tool", sig.Name),
				zap.String("path", match),
			)
		}
	}

	// Also check data paths if no config path was found
	for _, rel := range sig.DataPaths {
		fullPath := filepath.Join(homeDir, rel)
		matches, err := filepath.Glob(fullPath)
		if err != nil {
			continue
		}
		if len(matches) == 0 {
			if _, serr := os.Stat(fullPath); serr != nil {
				continue
			}
			matches = []string{fullPath}
		}

		for _, match := range matches {
			key := discoveryKey{slug: sig.Slug, installPath: match}
			if c.alreadyReported(key) {
				continue
			}

			c.emitDiscovery(ToolDiscoveryPayload{
				ToolName:    sig.Name,
				ToolSlug:    sig.Slug,
				InstallPath: match,
				DetectedVia: "filesystem",
				IsWSL:       isWSL,
				Username:    username,
			})
			c.markReported(key)
		}
	}
}

// scanVSCodeExtensions checks VSCode extension directories for known extensions.
func (c *Collector) scanVSCodeExtensions(sig *AIToolSignature, homeDir, username string, isWSL bool) {
	if len(sig.VSCodeExtensions) == 0 {
		return
	}

	for _, extDir := range vscodeExtensionDirs {
		extBase := filepath.Join(homeDir, extDir)

		entries, err := os.ReadDir(extBase)
		if err != nil {
			continue // directory doesn't exist or is unreadable
		}

		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}

			dirName := strings.ToLower(entry.Name())

			for _, prefix := range sig.VSCodeExtensions {
				if strings.HasPrefix(dirName, strings.ToLower(prefix)) {
					extPath := filepath.Join(extBase, entry.Name())
					key := discoveryKey{slug: sig.Slug, installPath: extPath}
					if c.alreadyReported(key) {
						continue
					}

					version := extractVersionFromExtDir(entry.Name(), prefix)

					c.emitDiscovery(ToolDiscoveryPayload{
						ToolName:    sig.Name,
						ToolSlug:    sig.Slug,
						Version:     version,
						InstallPath: extPath,
						DetectedVia: "vscode_extension",
						IsWSL:       isWSL,
						Username:    username,
					})
					c.markReported(key)

					c.logger.Info("discovered AI tool via VSCode extension",
						zap.String("tool", sig.Name),
						zap.String("extension", entry.Name()),
						zap.String("path", extPath),
					)
				}
			}
		}
	}
}

// scanWSLDistros enumerates WSL distributions on a Linux host and probes
// inside each for AI tool installations. On non-Linux platforms this is a no-op.
func (c *Collector) scanWSLDistros() {
	// wsl.exe is available on Windows and inside certain Linux/WSL host setups.
	// We try to enumerate distros; if wsl.exe isn't present, we skip silently.
	out, err := exec.Command("wsl.exe", "--list", "--quiet").Output()
	if err != nil {
		return
	}

	distros := parseWSLDistroList(string(out))
	for _, distro := range distros {
		c.probeWSLDistro(distro)
	}
}

// probeWSLDistro runs a scan inside a WSL distribution by examining its
// filesystem root at /mnt/wsl or via wsl.exe.
func (c *Collector) probeWSLDistro(distro string) {
	// Attempt to get the home directory inside the WSL distro.
	out, err := exec.Command("wsl.exe", "-d", distro, "--", "sh", "-c", "echo $HOME").Output()
	if err != nil {
		c.logger.Debug("wsl probe failed", zap.String("distro", distro), zap.Error(err))
		return
	}

	wslHome := strings.TrimSpace(string(out))
	if wslHome == "" {
		return
	}

	username := ""
	if uOut, err := exec.Command("wsl.exe", "-d", distro, "--", "whoami").Output(); err == nil {
		username = strings.TrimSpace(string(uOut))
	}

	for i := range knownSignatures {
		sig := &knownSignatures[i]

		for _, rel := range sig.ConfigPaths {
			testPath := filepath.Join(wslHome, rel)
			checkCmd := fmt.Sprintf("test -e %q && echo EXISTS", testPath)
			result, err := exec.Command("wsl.exe", "-d", distro, "--", "sh", "-c", checkCmd).Output()
			if err != nil || !strings.Contains(string(result), "EXISTS") {
				continue
			}

			key := discoveryKey{slug: sig.Slug, installPath: testPath, wslDistro: distro}
			if c.alreadyReported(key) {
				continue
			}

			c.emitDiscovery(ToolDiscoveryPayload{
				ToolName:    sig.Name,
				ToolSlug:    sig.Slug,
				InstallPath: testPath,
				ConfigPath:  testPath,
				DetectedVia: "wsl",
				IsWSL:       true,
				WSLDistro:   distro,
				Username:    username,
			})
			c.markReported(key)

			c.logger.Info("discovered AI tool in WSL distro",
				zap.String("tool", sig.Name),
				zap.String("distro", distro),
				zap.String("path", testPath),
			)
		}
	}
}

// detectWSL checks whether the current process is running inside WSL.
func (c *Collector) detectWSL() bool {
	if runtime.GOOS != "linux" {
		return false
	}

	f, err := os.Open("/proc/version")
	if err != nil {
		return false
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	if scanner.Scan() {
		line := strings.ToLower(scanner.Text())
		return strings.Contains(line, "microsoft") || strings.Contains(line, "wsl")
	}
	return false
}

// emitDiscovery sends a tool discovery event on the events channel.
func (c *Collector) emitDiscovery(payload ToolDiscoveryPayload) {
	evt := &models.Event{
		ID:        generateEventID(),
		Type:      EventAIToolDiscovered,
		Timestamp: time.Now(),
		ToolName:  payload.ToolSlug,
		Payload:   payload,
	}

	select {
	case c.events <- evt:
	default:
		c.logger.Warn("discovery collector event channel full, dropping event",
			zap.String("tool", payload.ToolName))
	}
}

// alreadyReported checks whether a discovery has already been emitted.
func (c *Collector) alreadyReported(key discoveryKey) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reported[key]
}

// markReported records a discovery so it will not be emitted again.
func (c *Collector) markReported(key discoveryKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reported[key] = true
}

// generateEventID creates a unique event identifier.
func generateEventID() string {
	return fmt.Sprintf("evt_%d", time.Now().UnixNano())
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

// extractVersionFromExtDir attempts to extract a version string from a
// VSCode extension directory name. Extension directories typically follow
// the pattern "publisher.extension-name-X.Y.Z".
func extractVersionFromExtDir(dirName, prefix string) string {
	// Directory names look like: "github.copilot-1.234.567"
	lower := strings.ToLower(dirName)
	lowerPrefix := strings.ToLower(prefix)

	if !strings.HasPrefix(lower, lowerPrefix) {
		return ""
	}

	rest := dirName[len(prefix):]
	// The version is usually separated by a hyphen: "-1.2.3"
	if len(rest) > 0 && rest[0] == '-' {
		return rest[1:]
	}
	return ""
}

// parseWSLDistroList parses the output of "wsl --list --quiet" into
// a slice of distro names, filtering out empty lines and BOM characters.
func parseWSLDistroList(raw string) []string {
	var distros []string
	for _, line := range strings.Split(raw, "\n") {
		// Remove BOM and carriage returns that Windows likes to add.
		name := strings.TrimSpace(strings.Trim(line, "\r\ufeff\x00"))
		if name != "" {
			distros = append(distros, name)
		}
	}
	return distros
}
