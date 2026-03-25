package models

import "time"

// Event types for AI agent monitoring telemetry.
const (
	EventAIPrompt       = "ai_prompt"
	EventAIResponse     = "ai_response"
	EventAIToolCall     = "ai_tool_call"
	EventAIToolResult   = "ai_tool_result"
	EventAIToolBlocked  = "ai_tool_blocked"
	EventAISession      = "ai_session"
	EventAIMCPConfig    = "ai_mcp_config"
	EventAIStats        = "ai_stats"
	EventAIPermission   = "ai_permission"
	EventProcessDetect  = "ai_process_detected"

	// Discovery & behavioral detection events
	EventAIToolDiscovered    = "ai_tool_discovered"
	EventLLMConnection       = "ai_llm_connection"
	EventBehavioralDetection = "ai_behavioral_detection"

	EventAgentHeartbeat = "agent_heartbeat"
)

// Event is the universal event type used by all collectors.
// Collectors emit events on their channel; the shipper batches and sends them.
type Event struct {
	ID        string                 `json:"id"`
	Type      string                 `json:"type"`
	Timestamp time.Time              `json:"timestamp"`
	SessionID string                 `json:"session_id,omitempty"`
	ToolName  string                 `json:"tool_name,omitempty"`
	Payload   interface{}            `json:"payload"`
}

// ClaudePromptPayload represents a user prompt sent to Claude Code.
type ClaudePromptPayload struct {
	Message          string `json:"message"`
	Role             string `json:"role"`
	SessionID        string `json:"session_id"`
	ProjectPath      string `json:"project_path,omitempty"`
	ParentSessionID  string `json:"parent_session_id,omitempty"`
	AgentID          string `json:"agent_id,omitempty"`
}

// ClaudeResponsePayload represents a response from Claude Code.
type ClaudeResponsePayload struct {
	Message         string `json:"message"`
	Role            string `json:"role"`
	SessionID       string `json:"session_id"`
	Model           string `json:"model,omitempty"`
	StopReason      string `json:"stop_reason,omitempty"`
	TokensIn        int64  `json:"tokens_in,omitempty"`
	TokensOut       int64  `json:"tokens_out,omitempty"`
	CacheReadTokens int64  `json:"cache_read_tokens,omitempty"`
	CacheMissTokens int64  `json:"cache_miss_tokens,omitempty"`
	ParentSessionID string `json:"parent_session_id,omitempty"`
	AgentID         string `json:"agent_id,omitempty"`
}

// ClaudeToolCallPayload represents an AI tool invocation captured from Claude Code.
type ClaudeToolCallPayload struct {
	ToolName         string      `json:"tool_name"`
	ToolInput        interface{} `json:"tool_input"`
	SessionID        string      `json:"session_id"`
	IsError          bool        `json:"is_error,omitempty"`
	ParentSessionID  string      `json:"parent_session_id,omitempty"`
	AgentID          string      `json:"agent_id,omitempty"`
}

// ClaudeToolResultPayload represents the result of an AI tool invocation.
type ClaudeToolResultPayload struct {
	ToolName    string      `json:"tool_name"`
	ToolResult  interface{} `json:"tool_result"`
	SessionID   string      `json:"session_id"`
	IsError     bool        `json:"is_error,omitempty"`
}

// ClaudeStatsPayload represents token/cost usage data from Claude Code.
type ClaudeStatsPayload struct {
	TotalTokens   int64   `json:"total_tokens,omitempty"`
	InputTokens   int64   `json:"input_tokens,omitempty"`
	OutputTokens  int64   `json:"output_tokens,omitempty"`
	TotalCostUSD  float64 `json:"total_cost_usd,omitempty"`
	Model         string  `json:"model,omitempty"`
	ProjectPath   string  `json:"project_path,omitempty"`
}

// ClaudeMCPConfigPayload represents an MCP server configuration.
type ClaudeMCPConfigPayload struct {
	ServerName string                 `json:"server_name"`
	Command    string                 `json:"command,omitempty"`
	Args       []string               `json:"args,omitempty"`
	Env        map[string]string      `json:"env,omitempty"`
	Config     map[string]interface{} `json:"config,omitempty"`
}

// ClaudeSessionPayload represents a Claude Code session lifecycle event.
type ClaudeSessionPayload struct {
	SessionID   string `json:"session_id"`
	ProjectPath string `json:"project_path,omitempty"`
	Action      string `json:"action"` // started, ended
	PID         int32  `json:"pid,omitempty"`
}

// ClaudeProcessPayload represents a detected Claude Code process.
type ClaudeProcessPayload struct {
	PID         int32    `json:"pid"`
	Name        string   `json:"name"`
	CommandLine string   `json:"command_line"`
	Username    string   `json:"username,omitempty"`
	CWD         string   `json:"cwd,omitempty"`
	Args        []string `json:"args,omitempty"`
}

// ClaudeToolBlockedPayload represents a tool call that was blocked by policy.
type ClaudeToolBlockedPayload struct {
	ToolName        string      `json:"tool_name"`
	ToolInput       interface{} `json:"tool_input"`
	SessionID       string      `json:"session_id"`
	BlockedByPolicy string      `json:"blocked_by_policy"`
	PolicyID        string      `json:"policy_id,omitempty"`
	Reason          string      `json:"reason"`
}

// HeartbeatPayload is sent periodically with the status of all detection engines.
type HeartbeatPayload struct {
	AgentVersion string                  `json:"agent_version"`
	Uptime       int64                   `json:"uptime_seconds"`
	Engines      map[string]EngineStatus `json:"engines"`
}

// EngineStatus describes the current state of a single detection engine.
type EngineStatus struct {
	State            string `json:"state"`                       // running, degraded, stopped, disabled
	SignatureVersion string `json:"signature_version,omitempty"`
	RuleCount        int    `json:"rule_count"`
	LastScanTimeMs   int64  `json:"last_scan_time_ms"`           // unix ms, 0=never
	FilesScanned     int64  `json:"files_scanned"`               // cumulative
	DetectionCount   int64  `json:"detection_count"`             // cumulative
	MonitoredFiles   int    `json:"monitored_files,omitempty"`   // FIM only
	RecentChanges    int    `json:"recent_changes,omitempty"`    // FIM only
	ErrorMessage     string `json:"error_message,omitempty"`
}
