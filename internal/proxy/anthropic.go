// Package proxy provides the central Anthropic-compatible proxy handler that
// orchestrates the full middleware chain: auth, alias resolution, command safety,
// provider routing, upstream forwarding, and SSE streaming with ping suppression
// and token usage extraction.
package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/example/local-ai-gateway/internal/api"
	"github.com/example/local-ai-gateway/internal/contextkeys"
	api_error "github.com/example/local-ai-gateway/internal/errors"
	"github.com/example/local-ai-gateway/internal/types"
)

// AliasResolver resolves an alias name to the real (decrypted) API key bytes.
// Implementations must not log or expose real keys in error messages.
type AliasResolver interface {
	Resolve(alias string) ([]byte, error)
}

// CommandClassifier evaluates a shell command for safety.
// Returns the risk level ("LOW", "MEDIUM", "HIGH", "BLOCK") and a human-readable reason.
type CommandClassifier interface {
	Classify(cmd string, userLevel int) (riskLevel string, reason string)
}

// ProviderRouter resolves a model name to an upstream provider configuration.
type ProviderRouter interface {
	Route(model string) (*types.Provider, error)
}

// ProxyHandler is the central handler for POST /v1/messages.
// It chains auth extraction, command safety scanning, provider routing, alias
// resolution, upstream forwarding, and SSE streaming with ping suppression.
// All external dependencies are injected via interfaces.
type ProxyHandler struct {
	aliasResolver  AliasResolver
	commandChecker CommandClassifier
	providerRouter ProviderRouter
}

// NewProxyHandler creates a ProxyHandler with the given dependencies.
func NewProxyHandler(
	aliasResolver AliasResolver,
	commandChecker CommandClassifier,
	providerRouter ProviderRouter,
) *ProxyHandler {
	return &ProxyHandler{
		aliasResolver:  aliasResolver,
		commandChecker: commandChecker,
		providerRouter: providerRouter,
	}
}

// ServeHTTP handles POST /v1/messages requests. It performs the full chain:
// auth → command safety → provider routing → alias resolution → upstream forward → SSE relay.
func (h *ProxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 1. Extract authenticated user from context.
	userVal, ok := contextkeys.GetUser(r.Context())
	if !ok {
		api.WriteError(w, api_error.ErrUnauthorized("Authentication required"))
		return
	}

	userLevel := getPermissionLevel(userVal)

	// 2. Read the full request body.
	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		api.WriteError(w, api_error.ErrValidation("Failed to read request body"))
		return
	}
	r.Body.Close()

	// 3. Extract model for routing.
	model := extractModel(bodyBytes)
	if model == "" {
		api.WriteError(w, api_error.ErrValidation("Missing model field"))
		return
	}

	// 4. Scan tool_use blocks for unsafe commands.
	commands := extractToolUseCommands(bodyBytes)
	for _, cmd := range commands {
		riskLevel, reason := h.commandChecker.Classify(cmd, userLevel)
		if riskLevel != types.RiskLow {
			api.WriteError(w, api_error.ErrCommandBlocked(
				"command blocked",
				riskLevel,
				reason,
			))
			return
		}
	}

	// 5. Route model to upstream provider.
	provider, err := h.providerRouter.Route(model)
	if err != nil {
		api.WriteError(w, err)
		return
	}

	// 6. Resolve alias to real API key.
	realKey, err := h.aliasResolver.Resolve(provider.SecretAlias)
	if err != nil {
		api.WriteError(w, api_error.ErrProviderUnavailable(
			fmt.Sprintf("failed to resolve credentials for model %q", model),
		))
		return
	}

	// 7. Build upstream request.
	upstreamURL := strings.TrimRight(provider.BaseURL, "/") + "/v1/messages"

	upstreamReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upstreamURL, bytes.NewReader(bodyBytes))
	if err != nil {
		api.WriteError(w, api_error.ErrProviderUnavailable("Failed to build upstream request"))
		return
	}

	// Copy relevant headers (preserving original plus injecting the real API key).
	upstreamReq.Header.Set("Content-Type", "application/json")
	upstreamReq.Header.Set("x-api-key", string(realKey))
	upstreamReq.Header.Set("anthropic-version", r.Header.Get("anthropic-version"))

	// Forward Anthropic-specific headers.
	for _, hdr := range []string{"anthropic-beta", "anthropic-dangerous-direct-browser-access"} {
		if v := r.Header.Get(hdr); v != "" {
			upstreamReq.Header.Set(hdr, v)
		}
	}

	// 8. Send upstream request.
	client := &http.Client{}
	resp, err := client.Do(upstreamReq)
	if err != nil {
		api.WriteError(w, api_error.ErrProviderUnavailable(
			fmt.Sprintf("upstream request failed: %v", err),
		))
		return
	}
	defer resp.Body.Close()

	// 9. Handle non-success upstream responses.
	if resp.StatusCode >= 400 {
		// Read the upstream error body and return a clean 502.
		respBody, _ := io.ReadAll(resp.Body)
		_ = respBody
		api.WriteError(w, api_error.ErrProviderUnavailable(
			fmt.Sprintf("upstream returned status %d", resp.StatusCode),
		))
		return
	}

	// 10. Check if this is a streaming (SSE) response.
	contentType := resp.Header.Get("Content-Type")
	if strings.HasPrefix(contentType, "text/event-stream") {
		h.handleSSEStream(w, r, resp.Body)
		return
	}

	// 11. Non-streaming response — relay directly.
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

// handleSSEStream reads the upstream SSE stream, suppresses ping events,
// extracts token usage from message_delta events, and relays all other
// events to the client. Respects client disconnection via context.Done().
func (h *ProxyHandler) handleSSEStream(w http.ResponseWriter, r *http.Request, body io.ReadCloser) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	flusher, ok := w.(http.Flusher)
	if !ok {
		// If flushing is not available, just copy the body as-is.
		io.Copy(w, body)
		return
	}

	reader := bufio.NewReader(body)
	var (
		eventType string
		dataLines []string
		tokensIn  int
		tokensOut int
	)

	done := r.Context().Done()

	for {
		// Check for client disconnect.
		select {
		case <-done:
			return
		default:
		}

		line, err := reader.ReadString('\n')
		if err != nil {
			// Flush any remaining event before returning.
			if eventType != "" || len(dataLines) > 0 {
				h.writeSSEEvent(w, flusher, eventType, dataLines, &tokensIn, &tokensOut)
			}
			return
		}

		line = strings.TrimRight(line, "\r\n")

		if strings.HasPrefix(line, "event: ") {
			eventType = strings.TrimPrefix(line, "event: ")
			continue
		}

		if strings.HasPrefix(line, "data: ") {
			dataLines = append(dataLines, strings.TrimPrefix(line, "data: "))
			continue
		}

		// Empty line → end of event.
		if line == "" && (eventType != "" || len(dataLines) > 0) {
			if eventType == "ping" {
				// Suppress ping events.
				eventType = ""
				dataLines = nil
				continue
			}

			h.writeSSEEvent(w, flusher, eventType, dataLines, &tokensIn, &tokensOut)

			eventType = ""
			dataLines = nil
		}
	}
}

// writeSSEEvent writes a single SSE event to the client, extracting token
// usage from message_delta events.
func (h *ProxyHandler) writeSSEEvent(w http.ResponseWriter, flusher http.Flusher, eventType string, dataLines []string, tokensIn, tokensOut *int) {
	if eventType == "message_delta" {
		h.extractUsageFromDelta(dataLines, tokensIn, tokensOut)
	}

	if eventType != "" {
		fmt.Fprintf(w, "event: %s\n", eventType)
	}
	for _, data := range dataLines {
		fmt.Fprintf(w, "data: %s\n", data)
	}
	fmt.Fprint(w, "\n")
	flusher.Flush()
}

// extractUsageFromDelta parses a message_delta event's data to extract
// usage.input_tokens and usage.output_tokens.
func (h *ProxyHandler) extractUsageFromDelta(dataLines []string, tokensIn, tokensOut *int) {
	// The message_delta event has a single data line with JSON like:
	// {"type":"message_delta","usage":{"input_tokens":10,"output_tokens":5}}
	for _, data := range dataLines {
		var delta struct {
			Type  string `json:"type"`
			Usage struct {
				InputTokens  int `json:"input_tokens"`
				OutputTokens int `json:"output_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal([]byte(data), &delta); err != nil {
			continue
		}
		if delta.Usage.InputTokens > 0 {
			*tokensIn = delta.Usage.InputTokens
		}
		if delta.Usage.OutputTokens > 0 {
			*tokensOut = delta.Usage.OutputTokens
		}
	}
}

// getPermissionLevel extracts the CommandPermissionLevel from the context user.
// Admin users get PermFull.
func getPermissionLevel(userVal interface{}) int {
	if u, ok := userVal.(*types.User); ok {
		return u.CommandPermissionLevel
	}
	// Admin users or unrecognized types get full permission.
	return types.PermFull
}

// --- Request body parsing helpers ---

// modelRequest extracts just the "model" field from JSON.
type modelRequest struct {
	Model string `json:"model"`
}

// extractModel reads the "model" field from an Anthropic request body.
func extractModel(body []byte) string {
	var mr modelRequest
	if err := json.Unmarshal(body, &mr); err != nil {
		return ""
	}
	return mr.Model
}

// anthropicMessage represents a single message in an Anthropic request.
type anthropicMessage struct {
	Role    string         `json:"role"`
	Content []contentBlock `json:"content"`
}

// contentBlock represents a content block within an Anthropic message.
type contentBlock struct {
	Type  string          `json:"type"`
	Name  string          `json:"name"`
	Input json.RawMessage `json:"input"`
}

// anthropicMessagesRequest is the top-level Anthropic request for messages.
type anthropicMessagesRequest struct {
	Model    string             `json:"model"`
	Messages []anthropicMessage `json:"messages"`
}

// extractToolUseCommands walks all messages in the request body and extracts
// shell commands from tool_use blocks by looking for "command" or "cmd" fields
// in the tool_use input.
func extractToolUseCommands(body []byte) []string {
	var req anthropicMessagesRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil
	}

	var commands []string
	for _, msg := range req.Messages {
		for _, part := range msg.Content {
			if part.Type != "tool_use" {
				continue
			}
			cmd := extractCommandFromInput(part.Input)
			if cmd != "" {
				commands = append(commands, cmd)
			}
		}
	}
	return commands
}

// extractCommandFromInput looks for "command" or "cmd" fields in a tool_use input object.
func extractCommandFromInput(input json.RawMessage) string {
	var inputMap map[string]interface{}
	if err := json.Unmarshal(input, &inputMap); err != nil {
		return ""
	}

	if cmd, ok := inputMap["command"].(string); ok && cmd != "" {
		return cmd
	}
	if cmd, ok := inputMap["cmd"].(string); ok && cmd != "" {
		return cmd
	}
	return ""
}
