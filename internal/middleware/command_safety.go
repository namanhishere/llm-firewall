package middleware

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"

	"github.com/example/local-ai-gateway/internal/api"
	"github.com/example/local-ai-gateway/internal/commands"
	api_error "github.com/example/local-ai-gateway/internal/errors"
	"github.com/example/local-ai-gateway/internal/types"
)

// CommandSafetyMiddleware inspects Anthropic-compatible request bodies for
// tool_use blocks containing shell commands and blocks dangerous ones.
type CommandSafetyMiddleware struct{}

// NewCommandSafetyMiddleware creates a new CommandSafetyMiddleware.
func NewCommandSafetyMiddleware() *CommandSafetyMiddleware {
	return &CommandSafetyMiddleware{}
}

// InspectCommands returns an http.Handler that inspects Anthropic requests
// for shell commands in tool_use blocks and blocks dangerous ones based on
// the authenticated user's command permission level.
func (c *CommandSafetyMiddleware) InspectCommands(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Get user from context.
		userVal, ok := GetUserFromContext(r.Context())
		if !ok {
			// No authenticated user — pass through (other middleware will handle auth).
			next.ServeHTTP(w, r)
			return
		}

		// Extract user permission level.
		userLevel := getPermissionLevel(userVal)

		// Read the request body.
		bodyBytes, err := io.ReadAll(r.Body)
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		// Restore the body for downstream handlers.
		r.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))

		// Parse as JSON to extract tool_use blocks.
		commands_ := extractCommands(bodyBytes)
		if len(commands_) == 0 {
			next.ServeHTTP(w, r)
			return
		}

		// Classify each command.
		for _, cmd := range commands_ {
			classification := commands.Classify(cmd, userLevel)
			if classification.RiskLevel != types.RiskLow {
				api.WriteError(w, api_error.ErrCommandBlocked(
					"command blocked",
					classification.RiskLevel,
					classification.Reason,
				))
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

// getPermissionLevel extracts the CommandPermissionLevel from the user value.
// The user can be *types.User or *types.AdminUser (admins get PermFull).
func getPermissionLevel(userVal interface{}) int {
	if u, ok := userVal.(*types.User); ok {
		return u.CommandPermissionLevel
	}
	// Admin users get full permission.
	return types.PermFull
}

// anthropicMessage represents a single message in an Anthropic-compatible request.
type anthropicMessage struct {
	Role    string        `json:"role"`
	Content []contentPart `json:"content"`
}

// contentPart represents a content block within an Anthropic message.
// Only the fields needed for tool_use extraction are defined.
type contentPart struct {
	Type  string          `json:"type"`
	Name  string          `json:"name"`
	Input json.RawMessage `json:"input"`
}

// anthropicRequest is the top-level Anthropic-compatible request structure.
type anthropicRequest struct {
	Messages []anthropicMessage `json:"messages"`
}

// extractCommands extracts shell command strings from tool_use blocks
// in an Anthropic-compatible request body.
func extractCommands(body []byte) []string {
	var req anthropicRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil
	}

	var commands_ []string
	for _, msg := range req.Messages {
		for _, part := range msg.Content {
			if part.Type != "tool_use" {
				continue
			}
			// Parse the tool_use input to find the command.
			cmd := extractCommandFromInput(part.Input)
			if cmd != "" {
				commands_ = append(commands_, cmd)
			}
		}
	}
	return commands_
}

// extractCommandFromInput looks for "command" or "cmd" fields in the tool_use input.
func extractCommandFromInput(input json.RawMessage) string {
	var inputMap map[string]interface{}
	if err := json.Unmarshal(input, &inputMap); err != nil {
		return ""
	}

	// Check for "command" field.
	if cmd, ok := inputMap["command"].(string); ok && cmd != "" {
		return cmd
	}

	// Check for "cmd" field.
	if cmd, ok := inputMap["cmd"].(string); ok && cmd != "" {
		return cmd
	}

	return ""
}
