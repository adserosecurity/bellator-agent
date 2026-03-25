// Package hookipc defines the IPC protocol between the bellator-hook binary
// and the hook daemon running inside the bellator-agent process.
// Communication happens over a Unix domain socket at ~/.bellator/hook.sock.
package hookipc

import "encoding/json"

// DefaultSocketPath is the default Unix socket path for hook daemon IPC.
const DefaultSocketPath = "~/.bellator/hook.sock"

// HookRequest is sent from the bellator-hook binary to the daemon.
type HookRequest struct {
	// Hook is the hook type: "pre-tool-use", "post-tool-use", "user-prompt-submit"
	Hook string `json:"hook"`

	// SessionID is the Claude Code session identifier
	SessionID string `json:"session_id"`

	// ToolName is the name of the tool being invoked (e.g. "Bash", "Read", "Write")
	ToolName string `json:"tool_name,omitempty"`

	// ToolInput contains the tool's input parameters
	ToolInput json.RawMessage `json:"tool_input,omitempty"`

	// CWD is the current working directory
	CWD string `json:"cwd,omitempty"`

	// Prompt is the user's prompt text (for user-prompt-submit hook)
	Prompt string `json:"prompt,omitempty"`
}

// HookResponse is returned from the daemon to the bellator-hook binary.
type HookResponse struct {
	// Decision is "allow" or "block"
	Decision string `json:"decision"`

	// Reason explains why the action was blocked (empty for allow)
	Reason string `json:"reason,omitempty"`

	// PolicyName is the name of the policy that caused a block
	PolicyName string `json:"policy_name,omitempty"`

	// PolicyID is the ID of the policy that caused a block
	PolicyID string `json:"policy_id,omitempty"`
}

// ClaudeHookInput is the JSON structure that Claude Code passes to hooks via stdin.
type ClaudeHookInput struct {
	SessionID      string          `json:"session_id"`
	HookEventName  string          `json:"hook_event_name"`
	ToolName       string          `json:"tool_name,omitempty"`
	ToolInput      json.RawMessage `json:"tool_input,omitempty"`
	CWD            string          `json:"cwd,omitempty"`
	Prompt         string          `json:"prompt,omitempty"`
	PermissionMode string          `json:"permission_mode,omitempty"`
	TranscriptPath string          `json:"transcript_path,omitempty"`
	AgentID        string          `json:"agent_id,omitempty"`
}

// ClaudeHookOutput is the top-level JSON that bellator-hook writes to stdout.
type ClaudeHookOutput struct {
	Continue           bool                    `json:"continue"`
	HookSpecificOutput *HookSpecificOutput     `json:"hookSpecificOutput,omitempty"`
}

// HookSpecificOutput holds event-specific response data for Claude Code hooks.
type HookSpecificOutput struct {
	HookEventName            string          `json:"hookEventName"`
	PermissionDecision       string          `json:"permissionDecision,omitempty"`       // "allow", "deny", "ask"
	PermissionDecisionReason string          `json:"permissionDecisionReason,omitempty"`
	Decision                 string          `json:"decision,omitempty"`                 // "block" for UserPromptSubmit
	Reason                   string          `json:"reason,omitempty"`
}
