package claude

import (
	"os"
	"path/filepath"
	"testing"

	"go.uber.org/zap"

	"github.com/adserosecurity/bellator-agent/pkg/models"
)

func testParser() *parser {
	logger, _ := zap.NewDevelopment()
	return newParser(logger)
}

func TestParseConversation_RealFormat(t *testing.T) {
	// Create a temp file with real Claude Code JSONL format
	dir := t.TempDir()
	path := filepath.Join(dir, "test-session-123.jsonl")

	lines := []string{
		// file-history-snapshot (should be skipped)
		`{"type":"file-history-snapshot","messageId":"abc","snapshot":{"messageId":"abc","trackedFileBackups":{},"timestamp":"2024-01-01T00:00:00.000Z"}}`,
		// user message
		`{"type":"user","message":{"role":"user","content":"What files are in this directory?"},"sessionId":"test-session-123","timestamp":"2024-01-01T00:00:01.000Z","cwd":"/tmp/test"}`,
		// assistant with thinking + tool_use
		`{"type":"assistant","message":{"role":"assistant","model":"claude-opus-4-6","content":[{"type":"thinking","thinking":"Let me list files"},{"type":"text","text":"I'll check the directory contents."},{"type":"tool_use","id":"tu_1","name":"Bash","input":{"command":"ls -la"}}],"stop_reason":"tool_use"},"sessionId":"test-session-123","timestamp":"2024-01-01T00:00:02.000Z"}`,
		// progress (should be skipped)
		`{"type":"progress","data":{"tool_name":"Bash","status":"running"},"sessionId":"test-session-123"}`,
		// assistant text-only response
		`{"type":"assistant","message":{"role":"assistant","model":"claude-opus-4-6","content":[{"type":"text","text":"Here are the files in the directory."}],"stop_reason":"end_turn"},"sessionId":"test-session-123","timestamp":"2024-01-01T00:00:03.000Z"}`,
		// snapshot update (should be skipped)
		`{"type":"assistant","isSnapshotUpdate":true,"message":{"role":"assistant","model":"claude-opus-4-6","content":[{"type":"text","text":"partial update"}]},"sessionId":"test-session-123","timestamp":"2024-01-01T00:00:03.500Z"}`,
		// second user message
		`{"type":"user","message":{"role":"user","content":"Thanks!"},"sessionId":"test-session-123","timestamp":"2024-01-01T00:00:04.000Z"}`,
	}

	var content string
	for _, l := range lines {
		content += l + "\n"
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	p := testParser()
	events, newOffset, err := p.ParseConversation(path, 0)
	if err != nil {
		t.Fatalf("ParseConversation error: %v", err)
	}

	if newOffset == 0 {
		t.Error("expected non-zero offset after parsing")
	}

	// Expected events:
	// 1. ai_prompt (first user message)
	// 2. ai_response (assistant text)
	// 3. ai_tool_call (Bash tool_use)
	// 4. ai_response (second assistant text)
	// 5. ai_prompt (second user message)
	// Skipped: file-history-snapshot, progress, isSnapshotUpdate

	if len(events) != 5 {
		t.Fatalf("expected 5 events, got %d", len(events))
	}

	// Check first event: user prompt
	if events[0].Type != models.EventAIPrompt {
		t.Errorf("event[0] type = %s, want %s", events[0].Type, models.EventAIPrompt)
	}
	prompt, ok := events[0].Payload.(models.ClaudePromptPayload)
	if !ok {
		t.Fatal("event[0] payload is not ClaudePromptPayload")
	}
	if prompt.Message != "What files are in this directory?" {
		t.Errorf("prompt message = %q", prompt.Message)
	}
	if prompt.SessionID != "test-session-123" {
		t.Errorf("prompt sessionID = %q", prompt.SessionID)
	}

	// Check second event: assistant response text
	if events[1].Type != models.EventAIResponse {
		t.Errorf("event[1] type = %s, want %s", events[1].Type, models.EventAIResponse)
	}
	resp, ok := events[1].Payload.(models.ClaudeResponsePayload)
	if !ok {
		t.Fatal("event[1] payload is not ClaudeResponsePayload")
	}
	if resp.Message != "I'll check the directory contents." {
		t.Errorf("response message = %q", resp.Message)
	}
	if resp.Model != "claude-opus-4-6" {
		t.Errorf("response model = %q", resp.Model)
	}

	// Check third event: tool_use
	if events[2].Type != models.EventAIToolCall {
		t.Errorf("event[2] type = %s, want %s", events[2].Type, models.EventAIToolCall)
	}
	tc, ok := events[2].Payload.(models.ClaudeToolCallPayload)
	if !ok {
		t.Fatal("event[2] payload is not ClaudeToolCallPayload")
	}
	if tc.ToolName != "Bash" {
		t.Errorf("tool_call name = %q", tc.ToolName)
	}

	// Check fourth event: text-only assistant response
	if events[3].Type != models.EventAIResponse {
		t.Errorf("event[3] type = %s, want %s", events[3].Type, models.EventAIResponse)
	}

	// Check fifth event: second user prompt
	if events[4].Type != models.EventAIPrompt {
		t.Errorf("event[4] type = %s, want %s", events[4].Type, models.EventAIPrompt)
	}
}

func TestParseConversation_IncrementalRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session-inc.jsonl")

	line1 := `{"type":"user","message":{"role":"user","content":"Hello"},"sessionId":"inc-1","timestamp":"2024-01-01T00:00:01.000Z"}` + "\n"
	if err := os.WriteFile(path, []byte(line1), 0644); err != nil {
		t.Fatal(err)
	}

	p := testParser()

	// First read
	events1, offset1, err := p.ParseConversation(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events1) != 1 {
		t.Fatalf("first read: expected 1 event, got %d", len(events1))
	}

	// Append second line
	line2 := `{"type":"user","message":{"role":"user","content":"World"},"sessionId":"inc-1","timestamp":"2024-01-01T00:00:02.000Z"}` + "\n"
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(line2)
	f.Close()

	// Second read from offset
	events2, offset2, err := p.ParseConversation(path, offset1)
	if err != nil {
		t.Fatal(err)
	}
	if len(events2) != 1 {
		t.Fatalf("second read: expected 1 event, got %d", len(events2))
	}
	if offset2 <= offset1 {
		t.Errorf("offset should advance: %d -> %d", offset1, offset2)
	}
}

func TestExtractTextContent(t *testing.T) {
	tests := []struct {
		name    string
		content interface{}
		want    string
	}{
		{"plain string", "hello world", "hello world"},
		{"nil", nil, ""},
		{"text blocks", []interface{}{
			map[string]interface{}{"type": "text", "text": "hello"},
			map[string]interface{}{"type": "text", "text": "world"},
		}, "hello\nworld"},
		{"mixed blocks (skip thinking)", []interface{}{
			map[string]interface{}{"type": "thinking", "thinking": "internal thought"},
			map[string]interface{}{"type": "text", "text": "visible text"},
		}, "visible text"},
		{"tool_use only (no text)", []interface{}{
			map[string]interface{}{"type": "tool_use", "name": "Bash", "input": map[string]interface{}{"command": "ls"}},
		}, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractTextContent(tt.content)
			if got != tt.want {
				t.Errorf("extractTextContent() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestExtractToolUseBlocks(t *testing.T) {
	content := []interface{}{
		map[string]interface{}{"type": "thinking", "thinking": "..."},
		map[string]interface{}{"type": "text", "text": "I'll run a command"},
		map[string]interface{}{
			"type":  "tool_use",
			"id":    "tu_1",
			"name":  "Bash",
			"input": map[string]interface{}{"command": "ls -la", "description": "List files"},
		},
		map[string]interface{}{
			"type":  "tool_use",
			"id":    "tu_2",
			"name":  "Read",
			"input": map[string]interface{}{"file_path": "/tmp/test.go"},
		},
	}

	blocks := extractToolUseBlocks(content)
	if len(blocks) != 2 {
		t.Fatalf("expected 2 tool_use blocks, got %d", len(blocks))
	}
	if blocks[0].name != "Bash" {
		t.Errorf("block[0].name = %q, want Bash", blocks[0].name)
	}
	if blocks[1].name != "Read" {
		t.Errorf("block[1].name = %q, want Read", blocks[1].name)
	}
}

func TestExtractSessionID(t *testing.T) {
	tests := []struct {
		path string
		want string
	}{
		{"~/.claude/projects/hash/abc-123.jsonl", "abc-123"},
		{"~/.claude/projects/hash/session", "session"},
	}
	for _, tt := range tests {
		got := extractSessionID(tt.path)
		if got != tt.want {
			t.Errorf("extractSessionID(%q) = %q, want %q", tt.path, got, tt.want)
		}
	}
}

func TestParseTimestamp(t *testing.T) {
	ts := parseTimestamp("2024-01-01T00:00:01.000Z")
	if ts.Year() != 2024 {
		t.Errorf("expected year 2024, got %d", ts.Year())
	}

	ts2 := parseTimestamp("2024-01-01T12:30:00Z")
	if ts2.Hour() != 12 {
		t.Errorf("expected hour 12, got %d", ts2.Hour())
	}

	ts3 := parseTimestamp("")
	if ts3.IsZero() {
		t.Error("empty string should return time.Now(), not zero")
	}
}
