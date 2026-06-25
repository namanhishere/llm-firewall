// Package commands provides shell command safety classification and tool use
// extraction from LLM response payloads.
package commands

import (
	"encoding/json"
	"strings"
)

// ToolUseInfo represents extracted command information from a tool_use block.
type ToolUseInfo struct {
	ToolName        string            // Name of the tool (e.g., "bash", "shell")
	Command         string            // The extracted shell command
	Args            map[string]any    // Full argument map from the tool input
	RedactedPreview string            // Command preview with sensitive data redacted
	BlockIndex      int               // Index of this block in the response (for ordering)
}

// ExtractToolUseBlocks parses a response payload (SSE event data or JSON) and
// extracts all tool_use content blocks. Returns them in the order they appear.
//
// For SSE responses, each data line is parsed independently. For JSON responses,
// the entire body is parsed as a single document.
//
// This function does not buffer or reorder events - it processes them in order.
func ExtractToolUseBlocks(response []byte) []ToolUseInfo {
	// Try parsing as SSE format first (lines starting with "data: ")
	if strings.Contains(string(response), "data: ") {
		return extractFromSSE(response)
	}

	// Try parsing as a single JSON document
	return extractFromJSON(response)
}

// extractFromSSE parses SSE-formatted response data.
// Each "data: " line is treated as a separate JSON event.
func extractFromSSE(response []byte) []ToolUseInfo {
	var results []ToolUseInfo
	blockIndex := 0

	lines := strings.Split(string(response), "\n")
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(line, "data: ") {
			data := strings.TrimPrefix(line, "data: ")
			if data != "" {
				blocks := extractFromJSON([]byte(data))
				for i := range blocks {
					blocks[i].BlockIndex = blockIndex
					blockIndex++
				}
				results = append(results, blocks...)
			}
		}
	}
	return results
}

// extractFromJSON parses a JSON document and extracts tool_use blocks.
// Handles both streaming format (array of events) and message format.
func extractFromJSON(data []byte) []ToolUseInfo {
	var results []ToolUseInfo

	// Try to parse as a streaming event first
	var event struct {
		Type    string `json:"type"`
		Content []struct {
			Type  string          `json:"type"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		} `json:"content"`
		Message struct {
			Content []struct {
				Type  string          `json:"type"`
				Name  string          `json:"name"`
				Input json.RawMessage `json:"input"`
			} `json:"content"`
		} `json:"message"`
	}

	if err := json.Unmarshal(data, &event); err == nil {
		// Check streaming event format
		for _, block := range event.Content {
			if block.Type == "tool_use" {
				info := extractToolInfo(block.Name, block.Input)
				if info.Command != "" {
					results = append(results, info)
				}
			}
		}
		// Also check message.content for content_block format
		for _, block := range event.Message.Content {
			if block.Type == "tool_use" {
				info := extractToolInfo(block.Name, block.Input)
				if info.Command != "" {
					results = append(results, info)
				}
			}
		}
		if len(results) > 0 {
			return results
		}
	}

	// Try parsing as an array of events (streaming format)
	var events []struct {
		Type    string `json:"type"`
		Content []struct {
			Type  string          `json:"type"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		} `json:"content"`
		Message struct {
			Content []struct {
				Type  string          `json:"type"`
				Name  string          `json:"name"`
				Input json.RawMessage `json:"input"`
			} `json:"content"`
		} `json:"message"`
	}

	if err := json.Unmarshal(data, &events); err == nil {
		for _, evt := range events {
			for _, block := range evt.Content {
				if block.Type == "tool_use" {
					info := extractToolInfo(block.Name, block.Input)
					if info.Command != "" {
						results = append(results, info)
					}
				}
			}
			for _, block := range evt.Message.Content {
				if block.Type == "tool_use" {
					info := extractToolInfo(block.Name, block.Input)
					if info.Command != "" {
						results = append(results, info)
					}
				}
			}
		}
		return results
	}

	// Try parsing as a simple array of content blocks
	var blocks []struct {
		Type  string          `json:"type"`
		Name  string          `json:"name"`
		Input json.RawMessage `json:"input"`
	}

	if err := json.Unmarshal(data, &blocks); err == nil {
		for _, block := range blocks {
			if block.Type == "tool_use" {
				info := extractToolInfo(block.Name, block.Input)
				if info.Command != "" {
					results = append(results, info)
				}
			}
		}
		return results
	}

	return results
}

// extractToolInfo extracts command information from a single tool_use block's input.
func extractToolInfo(toolName string, input json.RawMessage) ToolUseInfo {
	info := ToolUseInfo{
		ToolName: toolName,
		Args:     make(map[string]any),
	}

	if len(input) == 0 {
		return info
	}

	// Parse the input as a map
	var inputMap map[string]any
	if err := json.Unmarshal(input, &inputMap); err != nil {
		return info
	}
	info.Args = inputMap

	// Extract the command from various possible locations
	info.Command = extractCommandFromArgs(inputMap)

	// Generate redacted preview
	info.RedactedPreview = generateRedactedPreview(info.Command)

	return info
}

// extractCommandFromArgs extracts the shell command from tool argument map.
// Handles nested structures like:
// - input.command
// - input.cmd
// - input.args.command
// - input.args.cmd
// - input.args[0].command (array of commands)
func extractCommandFromArgs(args map[string]any) string {
	// Direct command field
	if cmd, ok := args["command"].(string); ok && cmd != "" {
		return cmd
	}
	if cmd, ok := args["cmd"].(string); ok && cmd != "" {
		return cmd
	}

	// Check nested args object
	if argsObj, ok := args["args"].(map[string]any); ok {
		if cmd, ok := argsObj["command"].(string); ok && cmd != "" {
			return cmd
		}
		if cmd, ok := argsObj["cmd"].(string); ok && cmd != "" {
			return cmd
		}
		// Check for args being a JSON string (encoded command)
		if argsStr, ok := argsObj["args"].(string); ok && argsStr != "" {
			// Try to parse as JSON
			var parsed map[string]any
			if err := json.Unmarshal([]byte(argsStr), &parsed); err == nil {
				if cmd, ok := parsed["command"].(string); ok && cmd != "" {
					return cmd
				}
				if cmd, ok := parsed["cmd"].(string); ok && cmd != "" {
					return cmd
				}
			}
			// If not JSON, the args string itself might be the command
			return argsStr
		}
	}

	// Check for array of commands (e.g., bash tool with array of statements)
	if argsArr, ok := args["args"].([]any); ok && len(argsArr) > 0 {
		if first, ok := argsArr[0].(map[string]any); ok {
			if cmd, ok := first["command"].(string); ok && cmd != "" {
				return cmd
			}
			if cmd, ok := first["cmd"].(string); ok && cmd != "" {
				return cmd
			}
		}
		// If first element is a string, it might be the command
		if firstStr, ok := argsArr[0].(string); ok && firstStr != "" {
			return firstStr
		}
	}

	// Check if args itself is a JSON string
	if argsStr, ok := args["args"].(string); ok && argsStr != "" {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(argsStr), &parsed); err == nil {
			if cmd, ok := parsed["command"].(string); ok && cmd != "" {
				return cmd
			}
			if cmd, ok := parsed["cmd"].(string); ok && cmd != "" {
				return cmd
			}
		}
		// If not JSON, return as-is
		return argsStr
	}

	return ""
}

// generateRedactedPreview creates a preview of the command with sensitive data masked.
// Replaces potential secrets with [REDACTED].
func generateRedactedPreview(cmd string) string {
	if cmd == "" {
		return ""
	}

	preview := cmd
	// Common patterns to redact
	patterns := []string{
		`sk-ant-[^"'\s]*`,       // Anthropic keys
		`sk-[^"'\s]*`,           // Generic secret keys
		`ghp_[^"'\s]*`,          // GitHub tokens
		`xox[baprs]-[^"'\s]*`,   // Slack tokens
		`AKIA[^"'\s]*`,          // AWS keys
		`password=[^"'\s&]*`,    // Password args
		`token=[^"'\s&]*`,       // Token args
		`api[_-]?key=[^"'\s&]*`, // API key args
	}

	for _, pattern := range patterns {
		// Simple string-based redaction (no regex library needed for basic patterns)
		preview = redactPattern(preview, pattern)
	}

	// Truncate long commands for preview
	if len(preview) > 100 {
		preview = preview[:97] + "..."
	}

	return preview
}

// redactPattern performs simple pattern-based redaction.
func redactPattern(s, pattern string) string {
	// Handle specific known patterns
	switch {
	case strings.HasPrefix(pattern, `sk-ant-`):
		idx := strings.Index(s, `sk-ant-`)
		if idx >= 0 {
			end := idx + 20
			for end < len(s) && s[end] != ' ' && s[end] != '"' && s[end] != '\'' && s[end] != '&' {
				end++
			}
			return s[:idx] + "[REDACTED:api_key]" + s[end:]
		}
	case strings.HasPrefix(pattern, `sk-`):
		idx := strings.Index(s, `sk-`)
		if idx >= 0 {
			end := idx + 15
			for end < len(s) && s[end] != ' ' && s[end] != '"' && s[end] != '\'' && s[end] != '&' {
				end++
			}
			return s[:idx] + "[REDACTED:secret]" + s[end:]
		}
	case strings.HasPrefix(pattern, `ghp_`):
		idx := strings.Index(s, `ghp_`)
		if idx >= 0 {
			end := idx + 20
			for end < len(s) && s[end] != ' ' && s[end] != '"' && s[end] != '\'' && s[end] != '&' {
				end++
			}
			return s[:idx] + "[REDACTED:github_token]" + s[end:]
		}
	case strings.HasPrefix(pattern, `xox`):
		idx := strings.Index(s, `xox`)
		if idx >= 0 {
			end := idx + 25
			for end < len(s) && s[end] != ' ' && s[end] != '"' && s[end] != '\'' && s[end] != '&' {
				end++
			}
			return s[:idx] + "[REDACTED:slack_token]" + s[end:]
		}
	case strings.HasPrefix(pattern, `AKIA`):
		idx := strings.Index(s, `AKIA`)
		if idx >= 0 {
			end := idx + 20
			for end < len(s) && s[end] != ' ' && s[end] != '"' && s[end] != '\'' && s[end] != '&' {
				end++
			}
			return s[:idx] + "[REDACTED:aws_key]" + s[end:]
		}
	case strings.HasPrefix(pattern, `password=`):
		idx := strings.Index(s, `password=`)
		if idx >= 0 {
			end := idx + 10
			for end < len(s) && s[end] != ' ' && s[end] != '"' && s[end] != '\'' && s[end] != '&' {
				end++
			}
			return s[:idx] + "password=[REDACTED]" + s[end:]
		}
	case strings.HasPrefix(pattern, `token=`):
		idx := strings.Index(s, `token=`)
		if idx >= 0 {
			end := idx + 6
			for end < len(s) && s[end] != ' ' && s[end] != '"' && s[end] != '\'' && s[end] != '&' {
				end++
			}
			return s[:idx] + "token=[REDACTED]" + s[end:]
		}
	case strings.HasPrefix(pattern, `api`):
		// Check for api_key= or api-key=
		for _, prefix := range []string{"api_key=", "api-key="} {
			idx := strings.Index(s, prefix)
			if idx >= 0 {
				end := idx + len(prefix) + 15
				for end < len(s) && s[end] != ' ' && s[end] != '"' && s[end] != '\'' && s[end] != '&' {
					end++
				}
				return s[:idx] + prefix + "[REDACTED]" + s[end:]
			}
		}
	}
	return s
}

// ExtractCommands is a convenience function that extracts just the command strings
// from a response payload. Returns commands in order of appearance.
func ExtractCommands(response []byte) []string {
	blocks := ExtractToolUseBlocks(response)
	commands := make([]string, 0, len(blocks))
	for _, block := range blocks {
		if block.Command != "" {
			commands = append(commands, block.Command)
		}
	}
	return commands
}
