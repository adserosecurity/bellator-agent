package hookdaemon

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"

	"go.uber.org/zap"

	"github.com/adserosecurity/bellator-agent/pkg/hookipc"
)

// Evaluator performs local policy evaluation against hook requests.
// It checks a subset of policy types that can be evaluated locally
// without backend calls: block_tool_use, command_blocklist,
// restrict_file_access, block_mcp_server, sensitive_data_in_prompt.
type Evaluator struct {
	logger *zap.Logger
	cache  *PolicyCache
}

// NewEvaluator creates a new policy evaluator.
func NewEvaluator(cache *PolicyCache, logger *zap.Logger) *Evaluator {
	return &Evaluator{
		logger: logger.Named("evaluator"),
		cache:  cache,
	}
}

// EvalResult holds the outcome of a policy evaluation.
type EvalResult struct {
	Blocked    bool
	Reason     string
	PolicyName string
	PolicyID   string
}

// Evaluate checks a hook request against all cached enforcement policies.
// Returns the first matching block, or an allow result.
func (e *Evaluator) Evaluate(req *hookipc.HookRequest) EvalResult {
	// Get relevant rule types for this hook
	var ruleTypes []string
	switch req.Hook {
	case "pre-tool-use":
		ruleTypes = []string{
			"block_tool_use",
			"command_blocklist",
			"restrict_file_access",
			"block_mcp_server",
			"sensitive_data_in_prompt",
		}
	case "user-prompt-submit":
		ruleTypes = []string{"sensitive_data_in_prompt"}
	default:
		// post-tool-use: no blocking
		return EvalResult{Blocked: false}
	}

	policies := e.cache.GetEnforcementPolicies(ruleTypes...)

	for _, policy := range policies {
		if blocked, reason := e.evaluatePolicy(policy, req); blocked {
			e.logger.Info("policy violation",
				zap.String("policy", policy.Name),
				zap.String("rule_type", policy.RuleType),
				zap.String("tool", req.ToolName),
			)
			return EvalResult{
				Blocked:    true,
				Reason:     reason,
				PolicyName: policy.Name,
				PolicyID:   policy.PolicyID,
			}
		}
	}

	return EvalResult{Blocked: false}
}

// evaluatePolicy checks a single policy against a request.
func (e *Evaluator) evaluatePolicy(policy *PolicyRule, req *hookipc.HookRequest) (bool, string) {
	var config map[string]interface{}
	if err := json.Unmarshal(policy.RuleConfig, &config); err != nil {
		e.logger.Debug("invalid policy config", zap.String("policy", policy.PolicyID), zap.Error(err))
		return false, ""
	}

	switch policy.RuleType {
	case "block_tool_use":
		return e.evalBlockToolUse(config, req)
	case "command_blocklist":
		return e.evalCommandBlocklist(config, req)
	case "restrict_file_access":
		return e.evalRestrictFileAccess(config, req)
	case "block_mcp_server":
		return e.evalBlockMCPServer(config, req)
	case "sensitive_data_in_prompt":
		return e.evalSensitiveData(config, req)
	}

	return false, ""
}

func (e *Evaluator) evalBlockToolUse(config map[string]interface{}, req *hookipc.HookRequest) (bool, string) {
	blocked := toStringSlice(config["blocked_tools"])
	allowed := toStringSlice(config["allowed_tools"])

	if len(blocked) > 0 {
		for _, t := range blocked {
			if t == req.ToolName {
				return true, "Tool " + req.ToolName + " is blocked by policy"
			}
		}
	}

	if len(allowed) > 0 {
		found := false
		for _, t := range allowed {
			if t == req.ToolName {
				found = true
				break
			}
		}
		if !found {
			return true, "Tool " + req.ToolName + " is not in the allowed list"
		}
	}

	return false, ""
}

func (e *Evaluator) evalCommandBlocklist(config map[string]interface{}, req *hookipc.HookRequest) (bool, string) {
	appliesTo := toStringSlice(config["applies_to"])
	if len(appliesTo) == 0 {
		appliesTo = []string{"Bash"}
	}

	found := false
	for _, t := range appliesTo {
		if t == req.ToolName {
			found = true
			break
		}
	}
	if !found {
		return false, ""
	}

	// Extract command from tool input
	var input map[string]interface{}
	if req.ToolInput != nil {
		json.Unmarshal(req.ToolInput, &input)
	}
	command, _ := input["command"].(string)
	if command == "" {
		return false, ""
	}

	patterns := toStringSlice(config["patterns"])
	for _, pattern := range patterns {
		re, err := regexp.Compile("(?i)" + pattern)
		if err != nil {
			continue
		}
		if re.MatchString(command) {
			return true, "Command blocked by policy: matches pattern '" + pattern + "'"
		}
	}

	return false, ""
}

func (e *Evaluator) evalRestrictFileAccess(config map[string]interface{}, req *hookipc.HookRequest) (bool, string) {
	appliesTo := toStringSlice(config["applies_to"])
	if len(appliesTo) == 0 {
		appliesTo = []string{"Read", "Edit", "Write"}
	}

	found := false
	for _, t := range appliesTo {
		if t == req.ToolName {
			found = true
			break
		}
	}
	if !found {
		return false, ""
	}

	// Extract file path from tool input
	var input map[string]interface{}
	if req.ToolInput != nil {
		json.Unmarshal(req.ToolInput, &input)
	}
	filePath, _ := input["file_path"].(string)
	if filePath == "" {
		filePath, _ = input["path"].(string)
	}
	if filePath == "" {
		return false, ""
	}

	blockedPaths := toStringSlice(config["blocked_paths"])
	for _, pattern := range blockedPaths {
		matched, _ := filepath.Match(pattern, filePath)
		if matched || strings.Contains(filePath, pattern) {
			return true, "File access blocked: " + filePath + " matches restricted pattern '" + pattern + "'"
		}
	}

	return false, ""
}

func (e *Evaluator) evalBlockMCPServer(config map[string]interface{}, req *hookipc.HookRequest) (bool, string) {
	// MCP tool calls come through as tool_name="mcp__<server>__<tool>"
	if !strings.HasPrefix(req.ToolName, "mcp__") {
		return false, ""
	}

	parts := strings.SplitN(req.ToolName, "__", 3)
	if len(parts) < 2 {
		return false, ""
	}
	serverName := parts[1]

	blocked := toStringSlice(config["blocked_servers"])
	for _, b := range blocked {
		if strings.EqualFold(b, serverName) {
			reason, _ := config["block_reason"].(string)
			if reason == "" {
				reason = "MCP server " + serverName + " is blocked"
			}
			return true, reason
		}
	}

	return false, ""
}

func (e *Evaluator) evalSensitiveData(config map[string]interface{}, req *hookipc.HookRequest) (bool, string) {
	// Check prompt text or tool input for sensitive patterns
	text := req.Prompt
	if text == "" && req.ToolInput != nil {
		text = string(req.ToolInput)
	}
	if text == "" {
		return false, ""
	}

	patterns := toStringSlice(config["patterns"])
	for _, pattern := range patterns {
		re, err := regexp.Compile("(?i)" + pattern)
		if err != nil {
			continue
		}
		if re.MatchString(text) {
			return true, "Content contains sensitive data matching pattern '" + pattern + "'"
		}
	}

	return false, ""
}

// toStringSlice converts an interface{} (expected []interface{}) to []string.
func toStringSlice(v interface{}) []string {
	arr, ok := v.([]interface{})
	if !ok {
		return nil
	}
	result := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			result = append(result, s)
		}
	}
	return result
}
