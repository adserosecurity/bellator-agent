package claude

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/adserosecurity/bellator-agent/pkg/models"
)

// parser handles reading and interpreting Claude Code data files.
// Claude Code stores data in several locations under ~/.claude/:
//
//	~/.claude/
//	  projects/
//	    <project-hash>/
//	      <session-id>.jsonl          # Conversation JSONL (prompts, responses, tool calls)
//	  statsCache.json                  # Token/cost statistics
//	  settings.json                    # User settings
//	  claude.json                      # MCP server configurations
type parser struct {
	logger *zap.Logger
}

func newParser(logger *zap.Logger) *parser {
	return &parser{
		logger: logger.Named("parser"),
	}
}

// ParseJSONL reads a JSONL file starting from the given byte offset.
// Each line is expected to be a self-contained JSON object.
// Returns parsed events and the new file offset (for incremental reads).
func (p *parser) ParseJSONL(path string, offset int64) ([]*models.Event, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, offset, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	// Seek to last-read position
	if offset > 0 {
		if _, err := f.Seek(offset, 0); err != nil {
			return nil, offset, fmt.Errorf("seek %s to %d: %w", path, offset, err)
		}
	}

	var events []*models.Event
	scanner := bufio.NewScanner(f)
	// Allow large lines (Claude Code conversations can be verbose)
	scanner.Buffer(make([]byte, 0, 1024*1024), 10*1024*1024)

	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}

		var raw map[string]interface{}
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			p.logger.Debug("skip non-JSON line", zap.String("path", path), zap.Error(err))
			continue
		}

		evts := p.classifyRawEntry(raw, path)
		events = append(events, evts...)
	}

	if err := scanner.Err(); err != nil {
		return events, offset, fmt.Errorf("scan %s: %w", path, err)
	}

	// Compute new offset
	newOffset, err := f.Seek(0, 1) // current position after scanner consumed everything
	if err != nil {
		// Fallback: get file size
		info, _ := f.Stat()
		if info != nil {
			newOffset = info.Size()
		}
	}

	return events, newOffset, nil
}

// ParseConversation reads a Claude Code conversation JSONL file, which contains
// structured prompt/response/tool_call entries.
//
// Real Claude Code JSONL format (each line):
//
//	{
//	  "type": "user" | "assistant" | "system" | "progress" | "file-history-snapshot" | ...,
//	  "message": {"role": "user|assistant", "content": ..., "model": "...", ...},
//	  "sessionId": "uuid",
//	  "timestamp": "2024-01-01T00:00:00.000Z",
//	  "cwd": "/path/to/project",
//	  ...
//	}
func (p *parser) ParseConversation(path string, offset int64) ([]*models.Event, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, offset, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	if offset > 0 {
		if _, err := f.Seek(offset, 0); err != nil {
			return nil, offset, fmt.Errorf("seek %s to %d: %w", path, offset, err)
		}
	}

	sessionID := extractSessionID(path)
	var events []*models.Event
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 1024*1024), 10*1024*1024)

	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}

		var entry claudeJSONLEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			p.logger.Debug("skip malformed conversation line",
				zap.String("path", path), zap.Error(err))
			continue
		}

		evts := p.processClaudeEntry(&entry, sessionID, path)
		events = append(events, evts...)
	}

	if err := scanner.Err(); err != nil {
		return events, offset, fmt.Errorf("scan %s: %w", path, err)
	}

	newOffset, err := f.Seek(0, 1)
	if err != nil {
		info, _ := f.Stat()
		if info != nil {
			newOffset = info.Size()
		}
	}

	return events, newOffset, nil
}

// ParseStats reads the Claude Code stats cache file (statsCache.json) and
// returns events representing token usage and cost data.
func (p *parser) ParseStats(path string) ([]*models.Event, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read stats %s: %w", path, err)
	}

	// statsCache.json can be a single object or a map of project paths to stats
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse stats %s: %w", path, err)
	}

	var events []*models.Event

	for key, val := range raw {
		statsMap, ok := val.(map[string]interface{})
		if !ok {
			continue
		}

		payload := models.ClaudeStatsPayload{
			ProjectPath: key,
		}

		if v, ok := statsMap["totalTokens"].(float64); ok {
			payload.TotalTokens = int64(v)
		}
		if v, ok := statsMap["inputTokens"].(float64); ok {
			payload.InputTokens = int64(v)
		}
		if v, ok := statsMap["outputTokens"].(float64); ok {
			payload.OutputTokens = int64(v)
		}
		if v, ok := statsMap["totalCost"].(float64); ok {
			payload.TotalCostUSD = v
		}
		if v, ok := statsMap["model"].(string); ok {
			payload.Model = v
		}

		evt := &models.Event{
			ID:        generateEventID(),
			Type:      models.EventAIStats,
			Timestamp: time.Now(),
			ToolName:  "claude_code",
			Payload:   payload,
		}
		events = append(events, evt)
	}

	return events, nil
}

// ParseMCPConfig reads a Claude Code MCP configuration file (claude.json or
// similar) and returns events for each configured MCP server.
func (p *parser) ParseMCPConfig(path string) ([]*models.Event, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read MCP config %s: %w", path, err)
	}

	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse MCP config %s: %w", path, err)
	}

	var events []*models.Event

	// Claude Code stores MCP servers under "mcpServers" key
	mcpServers, ok := raw["mcpServers"]
	if !ok {
		return events, nil
	}

	serversMap, ok := mcpServers.(map[string]interface{})
	if !ok {
		return events, nil
	}

	for name, serverVal := range serversMap {
		serverMap, ok := serverVal.(map[string]interface{})
		if !ok {
			continue
		}

		payload := models.ClaudeMCPConfigPayload{
			ServerName: name,
			Config:     serverMap,
		}

		if cmd, ok := serverMap["command"].(string); ok {
			payload.Command = cmd
		}

		if args, ok := serverMap["args"].([]interface{}); ok {
			for _, a := range args {
				if s, ok := a.(string); ok {
					payload.Args = append(payload.Args, s)
				}
			}
		}

		if envMap, ok := serverMap["env"].(map[string]interface{}); ok {
			payload.Env = make(map[string]string)
			for k, v := range envMap {
				if s, ok := v.(string); ok {
					payload.Env[k] = s
				}
			}
		}

		evt := &models.Event{
			ID:        generateEventID(),
			Type:      models.EventAIMCPConfig,
			Timestamp: time.Now(),
			ToolName:  "claude_code",
			Payload:   payload,
		}
		events = append(events, evt)
	}

	return events, nil
}

// claudeJSONLEntry represents a single line in a real Claude Code JSONL file.
// The actual format has top-level type/sessionId/timestamp with message as a
// nested object containing role, content, model, etc.
type claudeJSONLEntry struct {
	Type      string          `json:"type"`
	Message   json.RawMessage `json:"message"`
	SessionID string          `json:"sessionId"`
	Timestamp string          `json:"timestamp"`
	CWD       string          `json:"cwd"`
	UUID      string          `json:"parentUuid"`
	AgentID   string          `json:"agentId"`
	IsSidechain bool          `json:"isSidechain"`

	// isSnapshotUpdate indicates an incremental update to a previous message
	IsSnapshotUpdate bool `json:"isSnapshotUpdate"`
}

// claudeMessage represents the nested message object in a Claude JSONL entry.
type claudeMessage struct {
	Role       string      `json:"role"`
	Content    interface{} `json:"content"`
	Model      string      `json:"model"`
	StopReason interface{} `json:"stop_reason"`
	Usage      *claudeUsage `json:"usage"`
}

// claudeUsage represents token usage from a Claude API response.
type claudeUsage struct {
	InputTokens              int64 `json:"input_tokens"`
	OutputTokens             int64 `json:"output_tokens"`
	CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
	CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
}

// processClaudeEntry converts a real Claude Code JSONL entry into events.
func (p *parser) processClaudeEntry(entry *claudeJSONLEntry, sessionID, path string) []*models.Event {
	// Skip non-conversation entry types
	switch entry.Type {
	case "user", "assistant":
		// These are the entries we want to process
	default:
		// Skip progress, file-history-snapshot, queue-operation, last-prompt, system, etc.
		return nil
	}

	// Skip incremental snapshot updates — we only process the final version
	if entry.IsSnapshotUpdate {
		return nil
	}

	// Use sessionId from the entry if available, otherwise fall back to filename
	sid := entry.SessionID
	if sid == "" {
		sid = sessionID
	}

	// Determine parent session ID for subagent sessions.
	// Subagent files live at: <project>/<parent-session-uuid>/subagents/agent-<hash>.jsonl
	parentSessionID := extractParentSessionID(path)
	agentID := entry.AgentID

	ts := parseTimestamp(entry.Timestamp)

	// Parse the nested message object
	var msg claudeMessage
	if entry.Message != nil {
		if err := json.Unmarshal(entry.Message, &msg); err != nil {
			// Message might be a simple string
			var msgStr string
			if json.Unmarshal(entry.Message, &msgStr) == nil {
				msg.Content = msgStr
				msg.Role = entry.Type
			} else {
				p.logger.Debug("skip entry with unparseable message",
					zap.String("type", entry.Type), zap.Error(err))
				return nil
			}
		}
	}

	// Extract token counts from usage
	var tokensIn, tokensOut, cacheRead, cacheMiss int64
	if msg.Usage != nil {
		tokensIn = msg.Usage.InputTokens + msg.Usage.CacheReadInputTokens + msg.Usage.CacheCreationInputTokens
		tokensOut = msg.Usage.OutputTokens
		cacheRead = msg.Usage.CacheReadInputTokens
		cacheMiss = msg.Usage.CacheCreationInputTokens
	}

	var events []*models.Event

	switch entry.Type {
	case "user":
		text := extractTextContent(msg.Content)
		if text == "" {
			return nil
		}
		events = append(events, &models.Event{
			ID:        generateEventID(),
			Type:      models.EventAIPrompt,
			Timestamp: ts,
			SessionID: sid,
			ToolName:  "claude_code",
			Payload: models.ClaudePromptPayload{
				Message:         text,
				Role:            "human",
				SessionID:       sid,
				ProjectPath:     extractProjectPath(path),
				ParentSessionID: parentSessionID,
				AgentID:         agentID,
			},
		})

	case "assistant":
		// Extract text content (skip thinking blocks)
		text := extractTextContent(msg.Content)

		if text != "" {
			stopReason, _ := msg.StopReason.(string)
			events = append(events, &models.Event{
				ID:        generateEventID(),
				Type:      models.EventAIResponse,
				Timestamp: ts,
				SessionID: sid,
				ToolName:  "claude_code",
				Payload: models.ClaudeResponsePayload{
					Message:         text,
					Role:            "assistant",
					SessionID:       sid,
					Model:           msg.Model,
					StopReason:      stopReason,
					TokensIn:        tokensIn,
					TokensOut:       tokensOut,
					CacheReadTokens: cacheRead,
					CacheMissTokens: cacheMiss,
					ParentSessionID: parentSessionID,
					AgentID:         agentID,
				},
			})
		}

		// Extract tool_use blocks from content array
		toolCalls := extractToolUseBlocks(msg.Content)
		for _, tc := range toolCalls {
			events = append(events, &models.Event{
				ID:        generateEventID(),
				Type:      models.EventAIToolCall,
				Timestamp: ts,
				SessionID: sid,
				ToolName:  "claude_code",
				Payload: models.ClaudeToolCallPayload{
					ToolName:        tc.name,
					ToolInput:       tc.input,
					SessionID:       sid,
					ParentSessionID: parentSessionID,
					AgentID:         agentID,
				},
			})
		}
	}

	return events
}

// classifyRawEntry inspects a generic JSON object and produces events based on
// recognized fields. This handles JSONL files whose structure varies.
func (p *parser) classifyRawEntry(raw map[string]interface{}, path string) []*models.Event {
	// Check for real Claude Code JSONL format (has "type" and "message" fields)
	if _, hasType := raw["type"]; hasType {
		data, _ := json.Marshal(raw)
		var entry claudeJSONLEntry
		if json.Unmarshal(data, &entry) == nil {
			sessionID := extractSessionID(path)
			return p.processClaudeEntry(&entry, sessionID, path)
		}
	}

	return nil
}

// toolUseBlock represents a tool_use content block from a Claude response.
type toolUseBlock struct {
	name  string
	input interface{}
}

// extractToolUseBlocks extracts tool_use blocks from a content array.
// Claude responses contain content arrays with objects like:
//
//	{"type": "tool_use", "name": "Bash", "input": {"command": "ls"}}
func extractToolUseBlocks(content interface{}) []toolUseBlock {
	arr, ok := content.([]interface{})
	if !ok {
		return nil
	}

	var blocks []toolUseBlock
	for _, item := range arr {
		block, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		blockType, _ := block["type"].(string)
		if blockType != "tool_use" {
			continue
		}
		name, _ := block["name"].(string)
		if name == "" {
			continue
		}
		blocks = append(blocks, toolUseBlock{
			name:  name,
			input: block["input"],
		})
	}
	return blocks
}

// extractTextContent pulls text from various content representations.
// Claude Code messages can be a plain string, or an array of content blocks.
// Skips "thinking" blocks — only extracts "text" type blocks.
func extractTextContent(content interface{}) string {
	if s, ok := content.(string); ok {
		return s
	}

	// Content can be an array of blocks: [{"type":"text","text":"..."}, {"type":"thinking",...}, ...]
	arr, ok := content.([]interface{})
	if !ok {
		return ""
	}

	var parts []string
	for _, item := range arr {
		block, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if blockType, _ := block["type"].(string); blockType == "text" {
			if text, ok := block["text"].(string); ok {
				parts = append(parts, text)
			}
		}
	}
	return strings.Join(parts, "\n")
}

// extractSessionID derives a session identifier from a conversation file path.
// Expected path format: ~/.claude/projects/<hash>/<session-id>.jsonl
// Or for subagents: ~/.claude/projects/<hash>/<session-uuid>/subagents/agent-<hash>.jsonl
func extractSessionID(path string) string {
	base := filepath.Base(path)
	ext := filepath.Ext(base)
	if ext != "" {
		return strings.TrimSuffix(base, ext)
	}
	return base
}

// extractParentSessionID returns the parent session UUID if this is a subagent file.
// Subagent path: .../<parent-session-uuid>/subagents/agent-<hash>.jsonl
// Returns "" for non-subagent files.
func extractParentSessionID(path string) string {
	dir := filepath.Dir(path) // .../subagents
	if filepath.Base(dir) != "subagents" {
		return ""
	}
	parentDir := filepath.Dir(dir) // .../<parent-session-uuid>
	return filepath.Base(parentDir)
}

// extractProjectPath derives a project path from a conversation file path.
func extractProjectPath(path string) string {
	// Walk up past subagents/<session-uuid> dirs to find the project hash dir
	dir := filepath.Dir(path)
	for {
		base := filepath.Base(dir)
		parent := filepath.Dir(dir)
		parentBase := filepath.Base(parent)
		if parentBase == "projects" {
			return base
		}
		if parent == dir {
			break // reached root
		}
		dir = parent
	}
	return filepath.Base(filepath.Dir(path))
}

// parseTimestamp parses a timestamp string. Returns time.Now() if parsing fails.
func parseTimestamp(s string) time.Time {
	if s == "" {
		return time.Now()
	}

	// Try common formats
	formats := []string{
		time.RFC3339,
		time.RFC3339Nano,
		"2006-01-02T15:04:05.000Z",
		"2006-01-02T15:04:05Z",
		"2006-01-02 15:04:05",
	}

	for _, format := range formats {
		if t, err := time.Parse(format, s); err == nil {
			return t
		}
	}

	return time.Now()
}

// generateEventID creates a unique event identifier.
func generateEventID() string {
	return fmt.Sprintf("evt_%d", time.Now().UnixNano())
}
