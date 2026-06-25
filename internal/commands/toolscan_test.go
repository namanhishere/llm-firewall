package commands

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestExtractToolUseBlocks_Simple(t *testing.T) {
	input := `{"type":"content_block","content":[{"type":"tool_use","name":"bash","input":{"command":"ls -la"}}]}`
	blocks := ExtractToolUseBlocks([]byte(input))
	if len(blocks) != 1 {
		t.Fatalf("expected 1 block, got %d", len(blocks))
	}
	if blocks[0].Command != "ls -la" {
		t.Errorf("expected command %q, got %q", "ls -la", blocks[0].Command)
	}
}

func TestExtractToolUseBlocks_SSE(t *testing.T) {
	input := "event: content_block\ndata: {\"type\":\"content_block\",\"content\":[{\"type\":\"tool_use\",\"name\":\"bash\",\"input\":{\"command\":\"ls\"}}]}\n\n"
	blocks := ExtractToolUseBlocks([]byte(input))
	if len(blocks) != 1 {
		t.Fatalf("expected 1 block, got %d", len(blocks))
	}
	if blocks[0].Command != "ls" {
		t.Errorf("expected command %q, got %q", "ls", blocks[0].Command)
	}
}

func TestExtractToolUseBlocks_NestedJSON(t *testing.T) {
	input := `{"type":"content_block","content":[{"type":"tool_use","name":"bash","input":{"args":{"command":"git status"}}}]}`
	blocks := ExtractToolUseBlocks([]byte(input))
	if len(blocks) != 1 {
		t.Fatalf("expected 1 block, got %d", len(blocks))
	}
	if blocks[0].Command != "git status" {
		t.Errorf("expected command %q, got %q", "git status", blocks[0].Command)
	}
}

func TestExtractToolUseBlocks_Ordering(t *testing.T) {
	input := "event: content_block\ndata: {\"type\":\"content_block\",\"content\":[{\"type\":\"tool_use\",\"name\":\"bash\",\"input\":{\"command\":\"first\"}}]}\nevent: content_block\ndata: {\"type\":\"content_block\",\"content\":[{\"type\":\"tool_use\",\"name\":\"bash\",\"input\":{\"command\":\"second\"}}]}\n\n"
	blocks := ExtractToolUseBlocks([]byte(input))
	if len(blocks) != 2 {
		t.Fatalf("expected 2 blocks, got %d", len(blocks))
	}
	if blocks[0].Command != "first" {
		t.Errorf("expected first command %q, got %q", "first", blocks[0].Command)
	}
	if blocks[1].Command != "second" {
		t.Errorf("expected second command %q, got %q", "second", blocks[1].Command)
	}
	if blocks[0].BlockIndex != 0 || blocks[1].BlockIndex != 1 {
		t.Errorf("BlockIndex not preserved: %d, %d", blocks[0].BlockIndex, blocks[1].BlockIndex)
	}
}

func TestExtractToolUseBlocks_RedactedPreview(t *testing.T) {
	preview := generateRedactedPreview("curl -H \"Authorization: Bearer sk-ant-api03-xxx\" https://api.anthropic.com")
	if !strings.Contains(preview, "[REDACTED:api_key]") {
		t.Errorf("expected preview to contain [REDACTED:api_key], got %q", preview)
	}
}

func TestExtractCommands(t *testing.T) {
	input := `{"type":"content_block","content":[{"type":"tool_use","name":"bash","input":{"command":"ls"}},{"type":"tool_use","name":"bash","input":{"command":"pwd"}}]}`
	commands := ExtractCommands([]byte(input))
	if len(commands) != 2 {
		t.Errorf("expected 2 commands, got %d", len(commands))
	}
	if commands[0] != "ls" || commands[1] != "pwd" {
		t.Errorf("unexpected commands: %v", commands)
	}
}

func TestToolUseInfo_JSON(t *testing.T) {
	info := ToolUseInfo{
		ToolName:        "bash",
		Command:         "ls -la",
		Args:            map[string]any{"cwd": "/home"},
		RedactedPreview: "ls -la",
		BlockIndex:      0,
	}
	data, err := json.Marshal(info)
	if err != nil {
		t.Fatalf("failed to marshal: %v", err)
	}
	var parsed ToolUseInfo
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}
	if parsed.ToolName != info.ToolName || parsed.Command != info.Command {
		t.Errorf("JSON roundtrip failed")
	}
}

