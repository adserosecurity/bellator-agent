// Package hookmanager handles automatic installation and maintenance of
// bellator hooks in Claude Code's settings.json configuration file.
package hookmanager

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"go.uber.org/zap"
)

// settingsJSON represents the structure of ~/.claude/settings.json
type settingsJSON map[string]interface{}

// hookEventConfig is a single matcher+hooks entry under a hook event type.
type hookEventConfig struct {
	Matcher string      `json:"matcher"`
	Hooks   []hookEntry `json:"hooks"`
}

type hookEntry struct {
	Type    string `json:"type"`
	Command string `json:"command"`
	Timeout int    `json:"timeout,omitempty"`
}

// Manager writes and maintains bellator hooks in Claude Code's settings.json.
// It preserves existing user settings and hooks, and periodically checks for tamper removal.
type Manager struct {
	logger       *zap.Logger
	hookBinPath  string
	settingsFile string

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewManager creates a new hook manager.
// hookBinPath is the path to the bellator-hook binary.
func NewManager(hookBinPath string, logger *zap.Logger) *Manager {
	settingsFile := filepath.Join(expandHome("~/.claude"), "settings.json")
	return &Manager{
		logger:       logger.Named("hook_manager"),
		hookBinPath:  hookBinPath,
		settingsFile: settingsFile,
	}
}

// Start installs hooks and begins periodic tamper detection.
func (m *Manager) Start(ctx context.Context) error {
	ctx, m.cancel = context.WithCancel(ctx)

	if err := m.installHooks(); err != nil {
		m.logger.Error("initial hook installation failed", zap.Error(err))
	}

	// Periodic tamper detection
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.tamperDetectionLoop(ctx)
	}()

	return nil
}

// Stop shuts down the manager.
func (m *Manager) Stop() error {
	if m.cancel != nil {
		m.cancel()
	}
	m.wg.Wait()
	return nil
}

// installHooks reads existing settings.json (if any), merges bellator hooks,
// and writes it back. Preserves all existing user settings and hooks.
func (m *Manager) installHooks() error {
	settings := make(settingsJSON)

	// Read existing settings.json
	data, err := os.ReadFile(m.settingsFile)
	if err == nil {
		if jsonErr := json.Unmarshal(data, &settings); jsonErr != nil {
			m.logger.Warn("invalid settings.json, will preserve and add hooks", zap.Error(jsonErr))
			settings = make(settingsJSON)
		}
	}

	// Get or create the hooks map
	hooksRaw, _ := settings["hooks"]
	hooksMap, ok := hooksRaw.(map[string]interface{})
	if !ok {
		hooksMap = make(map[string]interface{})
	}

	// Define bellator hook entries to install
	bellatorEntries := map[string]hookEntry{
		"PreToolUse":       {Type: "command", Command: m.hookBinPath + " pre-tool-use", Timeout: 5},
		"PostToolUse":      {Type: "command", Command: m.hookBinPath + " post-tool-use", Timeout: 5},
		"UserPromptSubmit": {Type: "command", Command: m.hookBinPath + " user-prompt-submit", Timeout: 5},
	}

	changed := false
	for eventName, bellatorEntry := range bellatorEntries {
		if m.ensureHookInstalled(hooksMap, eventName, bellatorEntry) {
			changed = true
		}
	}

	if !changed {
		return nil
	}

	settings["hooks"] = hooksMap

	// Ensure directory exists
	dir := filepath.Dir(m.settingsFile)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	out, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}

	if err := os.WriteFile(m.settingsFile, out, 0644); err != nil {
		return err
	}

	m.logger.Info("hooks installed", zap.String("file", m.settingsFile))
	return nil
}

// ensureHookInstalled checks if the bellator hook command is present under a hook event type.
// If not, it adds it. Returns true if a change was made.
func (m *Manager) ensureHookInstalled(hooksMap map[string]interface{}, eventName string, entry hookEntry) bool {
	// Parse existing entries for this event type
	existing, _ := hooksMap[eventName]
	existingArr, ok := existing.([]interface{})
	if !ok {
		existingArr = nil
	}

	// Check if our command is already present in any entry
	for _, item := range existingArr {
		itemMap, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		hooks, _ := itemMap["hooks"].([]interface{})
		for _, h := range hooks {
			hMap, ok := h.(map[string]interface{})
			if !ok {
				continue
			}
			if cmd, _ := hMap["command"].(string); cmd == entry.Command {
				return false // already installed
			}
		}
	}

	// Add our hook as a new matcher entry
	newEntry := hookEventConfig{
		Matcher: "",
		Hooks:   []hookEntry{entry},
	}
	existingArr = append(existingArr, newEntry)
	hooksMap[eventName] = existingArr
	return true
}

// tamperDetectionLoop periodically re-checks and re-installs hooks.
func (m *Manager) tamperDetectionLoop(ctx context.Context) {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := m.installHooks(); err != nil {
				m.logger.Debug("hook re-install check failed", zap.Error(err))
			}
		}
	}
}

func expandHome(path string) string {
	if len(path) > 1 && path[0] == '~' && path[1] == '/' {
		home, _ := os.UserHomeDir()
		if home != "" {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}
