// Package proxy provides the central Anthropic-compatible proxy handler that
// orchestrates the full middleware chain: auth, alias resolution, command safety,
// provider routing, upstream forwarding, and SSE streaming with ping suppression
// and token usage extraction.
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/example/local-ai-gateway/internal/api"
	"github.com/example/local-ai-gateway/internal/contextkeys"
	"github.com/example/local-ai-gateway/internal/dlp"
	api_error "github.com/example/local-ai-gateway/internal/errors"
	"github.com/example/local-ai-gateway/internal/egress"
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

// SafetyEventLogger records safety events asynchronously with only redacted content.
type SafetyEventLogger interface {
	LogSafetyEvent(ctx context.Context, eventType, description string, userID int64, stage, action string, matchedPatterns []string, redactedPreview string)
}

// DLPEnforcer scans request bodies and returns scan results.
type DLPEnforcer interface {
	EnforceDLP(payload []byte) dlp.Result
}

// ApprovalService handles pending command approvals in the response stream.
type ApprovalService interface {
	CreatePendingApproval(ctx context.Context, toolUseInfo ToolUseInfo, userID int64, requestID string) (*types.CommandApproval, error)
	Approve(ctx context.Context, approvalID int64, adminUsername, reason string) error
	Reject(ctx context.Context, approvalID int64, adminUsername, reason string) error
	GetPending(ctx context.Context) ([]types.CommandApproval, error)
	GetByID(ctx context.Context, id int64) (*types.CommandApproval, error)
	IsApproved(ctx context.Context, approvalID int64) bool
	IsExpired(ctx context.Context, approvalID int64) bool
	CanApprove(ctx context.Context, approvalID int64) bool
}

// ToolUseInfo represents extracted command information from a tool_use block.
type ToolUseInfo struct {
	ID              string
	ToolName        string
	Command         string
	Args            map[string]any
	RedactedPreview string
	BlockIndex      int
}

// ResponseGatingMode defines how the proxy handles tool_use blocks in responses.
type ResponseGatingMode string

const (
	GatingModeBlock   ResponseGatingMode = "block"
	GatingModePending ResponseGatingMode = "pending"
	GatingModeApprove ResponseGatingMode = "approve"
)

// ProxyHandler is the central handler for POST /v1/messages.
// It chains auth extraction, command safety scanning, provider routing, alias
// resolution, upstream forwarding, and SSE streaming with ping suppression.
type ProxyHandler struct {
	aliasResolver    AliasResolver
	commandChecker   CommandClassifier
	providerRouter   ProviderRouter
	safetyLogger     SafetyEventLogger
	dlpEnforcer      DLPEnforcer
	approvalService  ApprovalService
	gatingMode       ResponseGatingMode
	egressTP         *egress.EgressTransport
	egressDisabled   bool
}

// NewProxyHandler creates a ProxyHandler with the given dependencies.
func NewProxyHandler(
	aliasResolver AliasResolver,
	commandChecker CommandClassifier,
	providerRouter ProviderRouter,
	safetyLogger SafetyEventLogger,
	dlpEnforcer DLPEnforcer,
	disableEgress bool,
) *ProxyHandler {
	return &ProxyHandler{
		aliasResolver:   aliasResolver,
		commandChecker: commandChecker,
		providerRouter: providerRouter,
		safetyLogger:   safetyLogger,
		dlpEnforcer:    dlpEnforcer,
		egressDisabled: disableEgress,
		egressTP:       egress.NewEgressTransport(http.DefaultTransport),
		gatingMode:     GatingModeApprove,
	}
}

// NewProxyHandlerWithApproval creates a ProxyHandler with approval service and gating mode.
func NewProxyHandlerWithApproval(
	aliasResolver AliasResolver,
	commandChecker CommandClassifier,
	providerRouter ProviderRouter,
	safetyLogger SafetyEventLogger,
	dlpEnforcer DLPEnforcer,
	approvalService ApprovalService,
	gatingMode ResponseGatingMode,
	disableEgress bool,
) *ProxyHandler {
	return &ProxyHandler{
		aliasResolver:    aliasResolver,
		commandChecker:   commandChecker,
		providerRouter:   providerRouter,
		safetyLogger:     safetyLogger,
		dlpEnforcer:      dlpEnforcer,
		approvalService:  approvalService,
		gatingMode:       gatingMode,
		egressDisabled:   disableEgress,
		egressTP:         egress.NewEgressTransport(http.DefaultTransport),
	}
}

// ServeHTTP handles POST /v1/messages requests. It performs the full chain:
// auth → command safety → provider routing → alias resolution → upstream forward → SSE relay.
func (h *ProxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	userVal, ok := contextkeys.GetUser(r.Context())
	if !ok {
		api.WriteError(w, api_error.ErrUnauthorized("Authentication required"))
		return
	}

	userLevel := getPermissionLevel(userVal)
	userID := getUserID(userVal)
	requestID := fmt.Sprintf("req-%d-%d", userID, time.Now().UnixNano())

	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		api.WriteError(w, api_error.ErrValidation("Failed to read request body"))
		return
	}
	r.Body.Close()

	model := extractModel(bodyBytes)
	if model == "" {
		api.WriteError(w, api_error.ErrValidation("Missing model field"))
		return
	}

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

	if h.dlpEnforcer != nil {
		result := h.dlpEnforcer.EnforceDLP(bodyBytes)
		if result.Action.Blocked {
			patternIDs := make([]string, len(result.Findings))
			for i, f := range result.Findings {
				patternIDs[i] = f.PatternID
			}
			if h.safetyLogger != nil {
				record := dlp.NewAuditRecord(result.Findings)
				preview, _ := record.JSON()
				h.safetyLogger.LogSafetyEvent(
					r.Context(),
					"dlp_violation",
					"blocked by DLP policy",
					userID,
					"request",
					"block",
					patternIDs,
					string(preview),
				)
			}
			api.WriteError(w, api_error.ErrDLPViolation(patternIDs))
			return
		}
		if len(result.Findings) > 0 && result.Action.Mode != dlp.LogOnly {
			record := dlp.NewAuditRecord(result.Findings)
			preview, _ := record.JSON()
			patternIDs := make([]string, len(result.Findings))
			for i, f := range result.Findings {
				patternIDs[i] = f.PatternID
			}
			if h.safetyLogger != nil {
				h.safetyLogger.LogSafetyEvent(
					r.Context(),
					"dlp_redact",
					"redacted by DLP policy",
					userID,
					"request",
					"redact",
					patternIDs,
					string(preview),
				)
			}
			bodyBytes = result.Payload
		} else if len(result.Findings) > 0 && result.Action.Mode == dlp.LogOnly {
			record := dlp.NewAuditRecord(result.Findings)
			preview, _ := record.JSON()
			patternIDs := make([]string, len(result.Findings))
			for i, f := range result.Findings {
				patternIDs[i] = f.PatternID
			}
			if h.safetyLogger != nil {
				h.safetyLogger.LogSafetyEvent(
					r.Context(),
					"dlp_log",
					"DLP findings logged",
					userID,
					"request",
					"log",
					patternIDs,
					string(preview),
				)
			}
		}
	}

	provider, err := h.providerRouter.Route(model)
	if err != nil {
		api.WriteError(w, err)
		return
	}

	realKey, err := h.aliasResolver.Resolve(provider.SecretAlias)
	if err != nil {
		api.WriteError(w, api_error.ErrProviderUnavailable(
			fmt.Sprintf("failed to resolve credentials for model %q", model),
		))
		return
	}

	upstreamURL := strings.TrimRight(provider.BaseURL, "/") + "/v1/messages"

	upstreamReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upstreamURL, bytes.NewReader(bodyBytes))
	if err != nil {
		api.WriteError(w, api_error.ErrProviderUnavailable("Failed to build upstream request"))
		return
	}

	upstreamReq.Header.Set("Content-Type", "application/json")
	upstreamReq.Header.Set("x-api-key", string(realKey))
	upstreamReq.Header.Set("anthropic-version", r.Header.Get("anthropic-version"))

	for _, hdr := range []string{"anthropic-beta", "anthropic-dangerous-direct-browser-access"} {
		if v := r.Header.Get(hdr); v != "" {
			upstreamReq.Header.Set(hdr, v)
		}
	}

	client := &http.Client{}
	if !h.egressDisabled && h.egressTP != nil {
		client.Transport = h.egressTP
	}
	resp, err := client.Do(upstreamReq)
	if err != nil {
		api.WriteError(w, api_error.ErrProviderUnavailable(
			fmt.Sprintf("upstream request failed: %v", err),
		))
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		respBody, _ := io.ReadAll(resp.Body)
		_ = respBody
		api.WriteError(w, api_error.ErrProviderUnavailable(
			fmt.Sprintf("upstream returned status %d", resp.StatusCode),
		))
		return
	}

	contentType := resp.Header.Get("Content-Type")
	if strings.HasPrefix(contentType, "text/event-stream") {
		h.handleSSEStream(w, r, resp.Body, userLevel, userID, requestID)
		return
	}

	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

// handleSSEStream reads the upstream SSE stream, suppresses ping events,
// extracts token usage from message_delta events, and relays all other
// events to the client. Respects client disconnection via context.Done().
func (h *ProxyHandler) handleSSEStream(w http.ResponseWriter, r *http.Request, body io.ReadCloser, userLevel int, userID int64, requestID string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	flusher, ok := w.(http.Flusher)
	if !ok {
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
	blockIndex := 0
	seenToolUseIDs := make(map[string]bool)
	pendingApprovals := make(map[int64]bool)

	for {
		select {
		case <-done:
			return
		default:
		}

		line, err := reader.ReadString('\n')
		if err != nil {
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

		if line == "" && (eventType != "" || len(dataLines) > 0) {
			if eventType == "ping" {
				eventType = ""
				dataLines = nil
				continue
			}

			if h.approvalService != nil && h.gatingMode != "" {
				h.processToolUseApproval(w, r, flusher, eventType, dataLines, &tokensIn, &tokensOut, userLevel, userID, requestID, &blockIndex, seenToolUseIDs, pendingApprovals)
			} else {
				h.writeSSEEvent(w, flusher, eventType, dataLines, &tokensIn, &tokensOut)
			}

			eventType = ""
			dataLines = nil
		}
	}
}

// processToolUseApproval handles tool_use blocks in SSE events for approval gating.
func (h *ProxyHandler) processToolUseApproval(w http.ResponseWriter, r *http.Request, flusher http.Flusher, eventType string, dataLines []string, tokensIn, tokensOut *int, userLevel int, userID int64, requestID string, blockIndex *int, seenToolUseIDs map[string]bool, pendingApprovals map[int64]bool) {
	if eventType != "content_block_delta" && eventType != "content_block_start" && eventType != "message_stop" {
		h.writeSSEEvent(w, flusher, eventType, dataLines, tokensIn, tokensOut)
		return
	}

	for _, data := range dataLines {
		toolUseInfo := h.extractToolUseFromEventData(data)
		if toolUseInfo == nil || toolUseInfo.Command == "" {
			continue
		}

		if _, seen := seenToolUseIDs[toolUseInfo.ID]; seen {
			continue
		}
		seenToolUseIDs[toolUseInfo.ID] = true

		riskLevel, _ := h.commandChecker.Classify(toolUseInfo.Command, userLevel)
		toolUseInfo.BlockIndex = *blockIndex
		*blockIndex++

		switch riskLevel {
		case types.RiskLow, types.RiskMedium:
			if h.gatingMode == GatingModeApprove {
				continue
			}
		case types.RiskHigh, types.RiskBlock:
			switch h.gatingMode {
			case GatingModeBlock:
				return
			case GatingModePending:
				approval, err := h.approvalService.CreatePendingApproval(r.Context(), *toolUseInfo, userID, requestID)
				if err == nil && approval != nil {
					pendingApprovals[approval.ID] = true
					h.streamPendingIndicator(w, flusher, approval.ID, toolUseInfo.ToolName)
				}
				return
			case GatingModeApprove:
				approval, err := h.approvalService.CreatePendingApproval(r.Context(), *toolUseInfo, userID, requestID)
				if err == nil && approval != nil {
					pendingApprovals[approval.ID] = true
					h.streamPendingIndicator(w, flusher, approval.ID, toolUseInfo.ToolName)
				}
				return
			}
		}
	}

	h.writeSSEEvent(w, flusher, eventType, dataLines, tokensIn, tokensOut)
}

// extractToolUseFromEventData extracts tool_use info from a single SSE data line.
func (h *ProxyHandler) extractToolUseFromEventData(data string) *ToolUseInfo {
	var event struct {
		Type         string `json:"type"`
		Index        int    `json:"index"`
		ContentBlock *struct {
			Type  string          `json:"type"`
			ID    string          `json:"id"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		} `json:"content_block"`
		Delta struct {
			Type  string          `json:"type"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		} `json:"delta"`
	}

	if err := json.Unmarshal([]byte(data), &event); err != nil {
		return nil
	}

	if event.Type == "content_block_start" && event.ContentBlock != nil {
		if event.ContentBlock.Type == "tool_use" {
			return extractToolInfoFromBlock(event.ContentBlock.ID, event.ContentBlock.Name, event.ContentBlock.Input)
		}
	}

	if event.Type == "content_block_delta" && event.Delta.Type == "input_json_delta" {
		return extractToolInfoFromBlock("", "", event.Delta.Input)
	}

	return nil
}

// extractToolInfoFromBlock extracts ToolUseInfo from a tool_use block.
func extractToolInfoFromBlock(id, name string, input json.RawMessage) *ToolUseInfo {
	if input == nil {
		return nil
	}

	var inputMap map[string]any
	if err := json.Unmarshal(input, &inputMap); err != nil {
		return nil
	}

	info := &ToolUseInfo{
		ID:   id,
		Args: inputMap,
	}

	if cmd, ok := inputMap["command"].(string); ok {
		info.Command = cmd
	} else if cmd, ok := inputMap["cmd"].(string); ok {
		info.Command = cmd
	}

	info.ToolName = name

	return info
}

// streamPendingIndicator sends a pending approval indicator event.
func (h *ProxyHandler) streamPendingIndicator(w http.ResponseWriter, flusher http.Flusher, approvalID int64, toolName string) {
	pendingEvent := fmt.Sprintf(`{"type":"pending_approval","approval_id":%d,"tool_name":"%s","status":"awaiting_approval"}`, approvalID, toolName)
	fmt.Fprintf(w, "event: pending_approval\ndata: %s\n\n", pendingEvent)
	flusher.Flush()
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
func getPermissionLevel(userVal interface{}) int {
	if u, ok := userVal.(*types.User); ok {
		return u.CommandPermissionLevel
	}
	return types.PermFull
}

// getUserID extracts the numeric user ID from the context user value.
func getUserID(userVal interface{}) int64 {
	if u, ok := userVal.(*types.User); ok {
		return u.ID
	}
	return 0
}

// --- Request body parsing helpers ---

type modelRequest struct {
	Model string `json:"model"`
}

func extractModel(body []byte) string {
	var mr modelRequest
	if err := json.Unmarshal(body, &mr); err != nil {
		return ""
	}
	return mr.Model
}

type anthropicMessage struct {
	Role    string         `json:"role"`
	Content []contentBlock `json:"content"`
}

type contentBlock struct {
	Type  string          `json:"type"`
	Name  string          `json:"name"`
	Input json.RawMessage `json:"input"`
}

type anthropicMessagesRequest struct {
	Model    string             `json:"model"`
	Messages []anthropicMessage `json:"messages"`
}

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
