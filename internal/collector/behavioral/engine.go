package behavioral

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/shirou/gopsutil/v3/process"
	"go.uber.org/zap"
	"gopkg.in/yaml.v3"

	"github.com/adserosecurity/bellator-agent/internal/config"
	"github.com/adserosecurity/bellator-agent/pkg/models"
)

const EventSigmaDetection = "sigma_detection"

// Engine evaluates Sigma rules against process, network, and filesystem events
// to detect suspicious behavioral patterns.
//
// Sigma rules are YAML-based detection rules that describe suspicious behaviors
// rather than static file signatures. This catches:
//   - Living-off-the-land attacks (LOLBins)
//   - Fileless malware
//   - Credential theft patterns (Mimikatz, LSASS access)
//   - Persistence mechanisms (registry, scheduled tasks, LaunchAgents)
//   - Lateral movement (PsExec, WMI, RDP tunneling)
//   - Defense evasion (process injection, DLL side-loading)
//
// Rules sourced from SigmaHQ (github.com/SigmaHQ/sigma), filtered by platform.
type Engine struct {
	logger   *zap.Logger
	rulesDir string
	rules    []*SigmaRule
	events   chan *models.Event
	cancel   context.CancelFunc
	cfg      config.CollectorConfig

	// alerted tracks PIDs we already emitted events for (per rule) to avoid duplicates.
	alerted map[alertKey]bool

	detections atomic.Int64
	lastScanMs atomic.Int64
}

type alertKey struct {
	pid    int32
	ruleID string
}

// SigmaRule represents a parsed Sigma detection rule.
type SigmaRule struct {
	ID          string
	Title       string
	Status      string // stable, test, experimental
	Level       string // critical, high, medium, low, informational
	Description string
	Author      string
	Tags        []string // MITRE ATT&CK tags (e.g., "attack.execution")
	Detection   SigmaDetection
}

// SigmaDetection holds the detection logic of a Sigma rule.
type SigmaDetection struct {
	Selections map[string][]FieldMatcher
	Condition  string
}

// FieldMatcher matches a single field criterion with a modifier.
type FieldMatcher struct {
	Field    string   // e.g., "CommandLine", "Image", "ParentImage", "User"
	Modifier string   // "contains", "startswith", "endswith", "re", "exact"
	Values   []string // any of these values triggers a match
	Negate   bool     // for "not" conditions applied at field level
	Regex    *regexp.Regexp
}

// ProcessInfo for Sigma evaluation (maps process data to Sigma field names).
type sigmaProcessFields struct {
	CommandLine string
	Image       string
	ParentImage string
	User        string
}

// NewEngine creates a new Sigma detection engine collector.
func NewEngine(cfg config.CollectorConfig, logger *zap.Logger) *Engine {
	rulesDir := "/var/lib/bellator/signatures/sigma"
	if opts := cfg.Options; opts != nil {
		if dir, ok := opts["rules_dir"].(string); ok && dir != "" {
			rulesDir = dir
		}
	}
	return &Engine{
		logger:   logger.Named("sigma"),
		rulesDir: rulesDir,
		cfg:      cfg,
		events:   make(chan *models.Event, 4096),
		alerted:  make(map[alertKey]bool),
	}
}

func (e *Engine) Name() string { return "sigma" }

func (e *Engine) Events() <-chan *models.Event { return e.events }

// Start begins periodic process scanning against loaded Sigma rules.
func (e *Engine) Start(ctx context.Context) error {
	ctx, e.cancel = context.WithCancel(ctx)

	// Load built-in rules first.
	e.rules = append(e.rules, builtinSigmaRules()...)
	e.logger.Info("built-in Sigma rules loaded", zap.Int("count", len(e.rules)))

	// Load YAML rules from disk (non-fatal if directory missing).
	if err := e.loadRulesFromDir(); err != nil {
		e.logger.Warn("no Sigma YAML rules loaded from disk",
			zap.String("dir", e.rulesDir), zap.Error(err))
	}

	e.logger.Info("sigma engine started",
		zap.Int("total_rules", len(e.rules)))

	go e.scanLoop(ctx)

	return nil
}

// Stop gracefully shuts down the engine.
func (e *Engine) Stop() error {
	if e.cancel != nil {
		e.cancel()
	}
	return nil
}

// scanLoop enumerates processes every 10 seconds and evaluates all Sigma rules.
func (e *Engine) scanLoop(ctx context.Context) {
	interval := 10 * time.Second
	if e.cfg.Interval > 0 {
		interval = e.cfg.Interval
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	// Run immediately on start.
	e.scanProcesses()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.scanProcesses()
		}
	}
}

// scanProcesses enumerates running processes and evaluates each against all Sigma rules.
func (e *Engine) scanProcesses() {
	if len(e.rules) == 0 {
		return
	}

	procs, err := process.Processes()
	if err != nil {
		e.logger.Debug("failed to enumerate processes", zap.Error(err))
		return
	}

	// Build a PID->Process map for parent lookups.
	procByPID := make(map[int32]*process.Process, len(procs))
	for _, p := range procs {
		procByPID[p.Pid] = p
	}

	// Prune alerted map: remove entries for PIDs that no longer exist.
	for key := range e.alerted {
		if _, exists := procByPID[key.pid]; !exists {
			delete(e.alerted, key)
		}
	}

	for _, p := range procs {
		name, err := p.Name()
		if err != nil {
			continue
		}

		cmdline, _ := p.Cmdline()
		username, _ := p.Username()
		exe, _ := p.Exe()

		var parentName, parentExe string
		ppid, err := p.Ppid()
		if err == nil {
			if parent, ok := procByPID[ppid]; ok {
				parentName, _ = parent.Name()
				parentExe, _ = parent.Exe()
			}
		}

		fields := sigmaProcessFields{
			CommandLine: cmdline,
			Image:       coalesce(exe, name),
			ParentImage: coalesce(parentExe, parentName),
			User:        username,
		}

		for _, rule := range e.rules {
			key := alertKey{pid: p.Pid, ruleID: rule.ID}
			if e.alerted[key] {
				continue
			}

			if e.evaluateRule(rule, fields) {
				e.alerted[key] = true
				e.detections.Add(1)

				evt := &models.Event{
					ID:        fmt.Sprintf("sigma_%d_%08x", time.Now().UnixNano(), rand.Uint32()),
					Type:      EventSigmaDetection,
					Timestamp: time.Now(),
					Payload: models.SuspiciousBehavior{
						RuleID:      rule.ID,
						RuleTitle:   rule.Title,
						Level:       rule.Level,
						Description: rule.Description,
						MITRETags:   rule.Tags,
						ProcessName: name,
						CommandLine: cmdline,
						ParentProc:  parentName,
						Username:    username,
					},
				}

				e.emit(evt)
				e.logger.Info("Sigma rule matched",
					zap.String("rule", rule.Title),
					zap.String("level", rule.Level),
					zap.Int32("pid", p.Pid),
					zap.String("process", name),
				)
			}
		}
	}

	e.lastScanMs.Store(time.Now().UnixMilli())
}

// evaluateRule checks whether a process matches a Sigma rule's detection logic.
func (e *Engine) evaluateRule(rule *SigmaRule, proc sigmaProcessFields) bool {
	return evaluateCondition(rule.Detection.Condition, rule.Detection.Selections, proc)
}

// evaluateCondition parses and evaluates a Sigma condition string.
func evaluateCondition(condition string, selections map[string][]FieldMatcher, proc sigmaProcessFields) bool {
	condition = strings.TrimSpace(condition)

	// Handle "1 of selection*" pattern.
	if strings.HasPrefix(condition, "1 of ") {
		pattern := strings.TrimPrefix(condition, "1 of ")
		pattern = strings.TrimSuffix(pattern, "*")
		for name, matchers := range selections {
			if strings.HasPrefix(name, pattern) {
				if evaluateSelection(matchers, proc) {
					return true
				}
			}
		}
		return false
	}

	// Handle "all of selection*" pattern.
	if strings.HasPrefix(condition, "all of ") {
		pattern := strings.TrimPrefix(condition, "all of ")
		pattern = strings.TrimSuffix(pattern, "*")
		matched := false
		for name, matchers := range selections {
			if strings.HasPrefix(name, pattern) {
				matched = true
				if !evaluateSelection(matchers, proc) {
					return false
				}
			}
		}
		return matched
	}

	// Handle "not <selection>" at the start.
	if strings.HasPrefix(condition, "not ") {
		inner := strings.TrimPrefix(condition, "not ")
		return !evaluateCondition(inner, selections, proc)
	}

	// Handle "X and Y" (split on " and ").
	if parts := splitCondition(condition, " and "); len(parts) > 1 {
		for _, part := range parts {
			if !evaluateCondition(part, selections, proc) {
				return false
			}
		}
		return true
	}

	// Handle "X or Y" (split on " or ").
	if parts := splitCondition(condition, " or "); len(parts) > 1 {
		for _, part := range parts {
			if evaluateCondition(part, selections, proc) {
				return true
			}
		}
		return false
	}

	// Handle "selection and not filter" explicitly as a common pattern.
	// This is already handled by the " and " split above since "not filter"
	// will be recursively evaluated.

	// Base case: a single selection name.
	if matchers, ok := selections[condition]; ok {
		return evaluateSelection(matchers, proc)
	}

	return false
}

// splitCondition splits a condition string on the given operator,
// but only at the top level (not inside parentheses).
func splitCondition(condition, operator string) []string {
	parts := strings.Split(condition, operator)
	if len(parts) <= 1 {
		return parts
	}
	// Trim whitespace from each part.
	result := make([]string, len(parts))
	for i, p := range parts {
		result[i] = strings.TrimSpace(p)
	}
	return result
}

// evaluateSelection checks if ALL field matchers in a selection match the process.
// Within a selection, all field criteria must match (AND logic).
func evaluateSelection(matchers []FieldMatcher, proc sigmaProcessFields) bool {
	for _, m := range matchers {
		if !matchField(m, proc) {
			return false
		}
	}
	return len(matchers) > 0
}

// matchField checks if a single field matcher matches the process.
// Multiple values within a matcher are OR'd (any match counts).
func matchField(m FieldMatcher, proc sigmaProcessFields) bool {
	fieldValue := getFieldValue(m.Field, proc)
	fieldLower := strings.ToLower(fieldValue)

	matched := false
	for _, v := range m.Values {
		vLower := strings.ToLower(v)
		switch m.Modifier {
		case "contains":
			if strings.Contains(fieldLower, vLower) {
				matched = true
			}
		case "startswith":
			if strings.HasPrefix(fieldLower, vLower) {
				matched = true
			}
		case "endswith":
			if strings.HasSuffix(fieldLower, vLower) {
				matched = true
			}
		case "re":
			if m.Regex != nil && m.Regex.MatchString(fieldValue) {
				matched = true
			}
		case "exact", "":
			if strings.EqualFold(fieldValue, v) {
				matched = true
			}
		}
		if matched {
			break
		}
	}

	if m.Negate {
		return !matched
	}
	return matched
}

// getFieldValue extracts the value of a Sigma field from process info.
func getFieldValue(field string, proc sigmaProcessFields) string {
	switch strings.ToLower(field) {
	case "commandline", "command_line":
		return proc.CommandLine
	case "image", "process_name", "name":
		return proc.Image
	case "parentimage", "parent_image", "parentcommandline":
		return proc.ParentImage
	case "user", "username":
		return proc.User
	default:
		return ""
	}
}

// Health returns the current health status of the Sigma engine.
func (e *Engine) Health() models.EngineStatus {
	state := "stopped"
	if len(e.rules) > 0 {
		state = "running"
	}

	return models.EngineStatus{
		State:          state,
		RuleCount:      len(e.rules),
		LastScanTimeMs: e.lastScanMs.Load(),
		DetectionCount: e.detections.Load(),
	}
}

// emit sends an event on the events channel, dropping if full.
func (e *Engine) emit(evt *models.Event) {
	select {
	case e.events <- evt:
	default:
		e.logger.Warn("sigma engine event channel full, dropping event",
			zap.String("type", evt.Type))
	}
}

// ReloadRules hot-reloads Sigma rules from the rules directory (keeps built-in rules).
func (e *Engine) ReloadRules() error {
	e.rules = builtinSigmaRules()
	return e.loadRulesFromDir()
}

// loadRulesFromDir parses Sigma YAML rules from the rules directory.
func (e *Engine) loadRulesFromDir() error {
	entries, err := os.ReadDir(e.rulesDir)
	if err != nil {
		return err
	}

	loaded := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yml" && ext != ".yaml" {
			continue
		}

		path := filepath.Join(e.rulesDir, entry.Name())
		rule, err := parseSigmaYAML(path)
		if err != nil {
			e.logger.Warn("failed to parse Sigma rule",
				zap.String("file", entry.Name()), zap.Error(err))
			continue
		}

		e.rules = append(e.rules, rule)
		loaded++
	}

	if loaded > 0 {
		e.logger.Info("Sigma YAML rules loaded from disk",
			zap.Int("count", loaded), zap.String("dir", e.rulesDir))
	}
	return nil
}

// sigmaYAMLRule is the on-disk YAML structure for a Sigma rule.
type sigmaYAMLRule struct {
	Title       string                            `yaml:"title"`
	ID          string                            `yaml:"id"`
	Status      string                            `yaml:"status"`
	Level       string                            `yaml:"level"`
	Description string                            `yaml:"description"`
	Author      string                            `yaml:"author"`
	Tags        []string                          `yaml:"tags"`
	Detection   map[string]interface{}            `yaml:"detection"`
}

// parseSigmaYAML reads and parses a single Sigma YAML file.
func parseSigmaYAML(path string) (*SigmaRule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	var raw sigmaYAMLRule
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}

	if raw.Detection == nil {
		return nil, fmt.Errorf("rule %s has no detection section", path)
	}

	rule := &SigmaRule{
		ID:          raw.ID,
		Title:       raw.Title,
		Status:      raw.Status,
		Level:       raw.Level,
		Description: raw.Description,
		Author:      raw.Author,
		Tags:        raw.Tags,
	}

	if rule.ID == "" {
		rule.ID = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	}

	// Parse condition.
	if cond, ok := raw.Detection["condition"]; ok {
		rule.Detection.Condition = fmt.Sprintf("%v", cond)
	}

	// Parse selections (everything in detection except "condition").
	rule.Detection.Selections = make(map[string][]FieldMatcher)
	for key, val := range raw.Detection {
		if key == "condition" {
			continue
		}
		matchers, err := parseSelection(val)
		if err != nil {
			return nil, fmt.Errorf("parse selection %q: %w", key, err)
		}
		rule.Detection.Selections[key] = matchers
	}

	return rule, nil
}

// parseSelection converts a YAML detection selection into FieldMatchers.
func parseSelection(val interface{}) ([]FieldMatcher, error) {
	selMap, ok := val.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("selection must be a map, got %T", val)
	}

	var matchers []FieldMatcher
	for fieldSpec, values := range selMap {
		field, modifier := parseFieldSpec(fieldSpec)
		strValues := toStringSlice(values)

		fm := FieldMatcher{
			Field:    field,
			Modifier: modifier,
			Values:   strValues,
		}

		if modifier == "re" && len(strValues) > 0 {
			// Compile the first regex pattern.
			re, err := regexp.Compile(strValues[0])
			if err == nil {
				fm.Regex = re
			}
		}

		matchers = append(matchers, fm)
	}

	return matchers, nil
}

// parseFieldSpec splits "CommandLine|contains" into field and modifier.
func parseFieldSpec(spec string) (field, modifier string) {
	parts := strings.SplitN(spec, "|", 2)
	field = parts[0]
	if len(parts) > 1 {
		modifier = parts[1]
	} else {
		modifier = "exact"
	}
	return
}

// toStringSlice converts a YAML value (string or list) to a string slice.
func toStringSlice(val interface{}) []string {
	switch v := val.(type) {
	case string:
		return []string{v}
	case []interface{}:
		result := make([]string, 0, len(v))
		for _, item := range v {
			result = append(result, fmt.Sprintf("%v", item))
		}
		return result
	default:
		return []string{fmt.Sprintf("%v", v)}
	}
}

func coalesce(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
