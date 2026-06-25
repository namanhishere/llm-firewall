// Package api provides HTTP handlers for the gateway API.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/example/local-ai-gateway/internal/commands"
	api_error "github.com/example/local-ai-gateway/internal/errors"
	"github.com/example/local-ai-gateway/internal/types"
)

// ExecDecisionRequest is the request body for /api/local/exec/decision.
type ExecDecisionRequest struct {
	Command   string   `json:"command"`
	Args      []string `json:"args,omitempty"`
	UserID    string   `json:"user_id"`
	RequestID string   `json:"request_id"`
}

// ExecDecisionResponse is the response body for /api/local/exec/decision.
type ExecDecisionResponse struct {
	Decision   string `json:"decision"`   // "allow", "block", or "require_approval"
	ApprovalID *int64 `json:"approval_id,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// ExecReportRequest is the request body for /api/local/exec/report.
type ExecReportRequest struct {
	ApprovalID int64  `json:"approval_id"`
	Result     string `json:"result"` // "executed", "blocked", "error"
	Output     string `json:"output,omitempty"`
}

// ExecReportResponse is the response body for /api/local/exec/report.
type ExecReportResponse struct {
	Message string `json:"message"`
}

// localWindowCounters holds per-IP counters for one rate-limiting window.
type localWindowCounters struct {
	mu       sync.Mutex
	counters map[string]int
	resetAt  time.Time
}

// LocalRateLimiter provides simple per-IP rate limiting for local endpoints.
type LocalRateLimiter struct {
	mu          sync.RWMutex
	window      *localWindowCounters
	maxRequests int
	windowSize  time.Duration
}

// NewLocalRateLimiter creates a rate limiter with the given limits.
func NewLocalRateLimiter(maxRequests int, windowSize time.Duration) *LocalRateLimiter {
	return &LocalRateLimiter{
		window: &localWindowCounters{
			counters: make(map[string]int),
			resetAt:  time.Now().Add(windowSize),
		},
		maxRequests: maxRequests,
		windowSize:  windowSize,
	}
}

// Allow checks if the given IP is within rate limits and increments the counter.
// Returns false if rate limited.
func (rl *LocalRateLimiter) Allow(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	if now.After(rl.window.resetAt) {
		rl.window.counters = make(map[string]int)
		rl.window.resetAt = now.Add(rl.windowSize)
	}

	count := rl.window.counters[ip]
	if count >= rl.maxRequests {
		return false
	}
	rl.window.counters[ip] = count + 1
	return true
}

// Remaining returns the remaining requests for the given IP in the current window.
func (rl *LocalRateLimiter) Remaining(ip string) int {
	rl.mu.RLock()
	defer rl.mu.RUnlock()

	count := rl.window.counters[ip]
	remaining := rl.maxRequests - count
	if remaining < 0 {
		return 0
	}
	return remaining
}

// ResetAt returns when the current window resets.
func (rl *LocalRateLimiter) ResetAt() time.Time {
	rl.mu.RLock()
	defer rl.mu.RUnlock()
	return rl.window.resetAt
}

// ApprovalServiceInterface defines the interface for command approval operations.
type ApprovalServiceInterface interface {
	CreatePendingApproval(ctx context.Context, toolUseInfo commands.ToolUseInfo, userID int64, requestID string) (*types.CommandApproval, error)
	Approve(ctx context.Context, approvalID int64, adminUsername, reason string) error
	Reject(ctx context.Context, approvalID int64, adminUsername, reason string) error
	GetPending(ctx context.Context) ([]types.CommandApproval, error)
	GetByID(ctx context.Context, id int64) (*types.CommandApproval, error)
	IsApproved(ctx context.Context, approvalID int64) bool
	IsExpired(ctx context.Context, approvalID int64) bool
	CanApprove(ctx context.Context, approvalID int64) bool
}

// AuditLoggerInterface defines the interface for audit logging.
type AuditLoggerInterface interface {
	Log(ctx context.Context, action string, target string, details map[string]interface{})
}

// ExecDecisionHandler handles local-only exec decision endpoints.
type ExecDecisionHandler struct {
	approvalService ApprovalServiceInterface
	auditLogger     AuditLoggerInterface
	rateLimiter     *LocalRateLimiter
}

// NewExecDecisionHandler creates a new ExecDecisionHandler.
func NewExecDecisionHandler(approvalService ApprovalServiceInterface, auditLogger AuditLoggerInterface) *ExecDecisionHandler {
	return &ExecDecisionHandler{
		approvalService: approvalService,
		auditLogger:     auditLogger,
		rateLimiter:     NewLocalRateLimiter(100, 1*time.Minute),
	}
}

// isLocalIP checks if the given IP is from the local machine.
// Accepts 127.0.0.0/8 (IPv4 loopback) and ::1 (IPv6 loopback).
func isLocalIP(ip string) bool {
	ip = strings.TrimSpace(ip)

	if ip == "" {
		return false
	}

	parsed := net.ParseIP(ip)
	if parsed != nil {
		return parsed.IsLoopback()
	}

	// Also check string prefix for 127.x.x.x
	if strings.HasPrefix(ip, "127.") {
		return true
	}

	return false
}

// getClientIP extracts the client IP from the request.
// Checks X-Forwarded-For header first, then X-Real-IP, then RemoteAddr.
func getClientIP(r *http.Request) string {
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		parts := strings.SplitN(fwd, ",", 2)
		return strings.TrimSpace(parts[0])
	}

	if real := r.Header.Get("X-Real-IP"); real != "" {
		return strings.TrimSpace(real)
	}

	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// HandleDecision processes POST /api/local/exec/decision.
// Validates local-only access, checks rate limits, and returns an allow/block/require_approval decision.
func (h *ExecDecisionHandler) HandleDecision(w http.ResponseWriter, r *http.Request) {
	clientIP := getClientIP(r)
	if !isLocalIP(clientIP) {
		WriteError(w, api_error.ErrForbidden("endpoint only accessible from local machine"))
		return
	}

	if !h.rateLimiter.Allow(clientIP) {
		retryAfter := int(time.Until(h.rateLimiter.ResetAt()).Seconds())
		if retryAfter < 1 {
			retryAfter = 1
		}
		WriteError(w, &api_error.APIError{
			StatusCode: http.StatusTooManyRequests,
			Code:       "rate_limited",
			Message:    "rate limit exceeded",
			Details:    map[string]interface{}{"retry_after_seconds": strconv.Itoa(retryAfter)},
		})
		return
	}

	var req ExecDecisionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, api_error.ErrValidation("invalid request body"))
		return
	}

	if req.Command == "" {
		WriteError(w, api_error.ErrValidation("command is required"))
		return
	}
	if req.UserID == "" {
		WriteError(w, api_error.ErrValidation("user_id is required"))
		return
	}
	if req.RequestID == "" {
		WriteError(w, api_error.ErrValidation("request_id is required"))
		return
	}

	fullCommand := req.Command
	if len(req.Args) > 0 {
		fullCommand = fullCommand + " " + strings.Join(req.Args, " ")
	}

	classification := commands.Classify(fullCommand, types.PermLow)

	ctx := r.Context()
	h.logDecision(ctx, req, classification, clientIP)

	switch classification.RiskLevel {
	case types.RiskBlock:
		WriteJSON(w, http.StatusOK, ExecDecisionResponse{
			Decision: "block",
			Reason:   classification.Reason,
		})
		return

	case types.RiskHigh, types.RiskMedium:
		approvalID, err := h.createPendingApproval(ctx, req, classification)
		if err != nil {
			WriteError(w, api_error.ErrInternalServer("failed to create approval request"))
			return
		}
		WriteJSON(w, http.StatusOK, ExecDecisionResponse{
			Decision:   "require_approval",
			ApprovalID: &approvalID,
			Reason:     classification.Reason,
		})
		return

	case types.RiskLow:
		WriteJSON(w, http.StatusOK, ExecDecisionResponse{
			Decision: "allow",
			Reason:   classification.Reason,
		})
		return

	default:
		// Unknown risk level - require approval as safe default
		approvalID, err := h.createPendingApproval(ctx, req, classification)
		if err != nil {
			WriteError(w, api_error.ErrInternalServer("failed to create approval request"))
			return
		}
		WriteJSON(w, http.StatusOK, ExecDecisionResponse{
			Decision:   "require_approval",
			ApprovalID: &approvalID,
			Reason:     classification.Reason,
		})
		return
	}
}

// HandleReport processes POST /api/local/exec/report.
// Reports the execution result for a pending approval.
func (h *ExecDecisionHandler) HandleReport(w http.ResponseWriter, r *http.Request) {
	clientIP := getClientIP(r)
	if !isLocalIP(clientIP) {
		WriteError(w, api_error.ErrForbidden("endpoint only accessible from local machine"))
		return
	}

	if !h.rateLimiter.Allow(clientIP) {
		retryAfter := int(time.Until(h.rateLimiter.ResetAt()).Seconds())
		if retryAfter < 1 {
			retryAfter = 1
		}
		WriteError(w, &api_error.APIError{
			StatusCode: http.StatusTooManyRequests,
			Code:       "rate_limited",
			Message:    "rate limit exceeded",
			Details:    map[string]interface{}{"retry_after_seconds": strconv.Itoa(retryAfter)},
		})
		return
	}

	var req ExecReportRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, api_error.ErrValidation("invalid request body"))
		return
	}

	if req.ApprovalID == 0 {
		WriteError(w, api_error.ErrValidation("approval_id is required"))
		return
	}
	if req.Result == "" {
		WriteError(w, api_error.ErrValidation("result is required"))
		return
	}
	if req.Result != "executed" && req.Result != "blocked" && req.Result != "error" {
		WriteError(w, api_error.ErrValidation("result must be 'executed', 'blocked', or 'error'"))
		return
	}

	ctx := r.Context()
	h.logReport(ctx, req, clientIP)

	WriteJSON(w, http.StatusOK, ExecReportResponse{
		Message: "report recorded",
	})
}

// createPendingApproval creates a pending approval request for HIGH/MEDIUM risk commands.
func (h *ExecDecisionHandler) createPendingApproval(ctx context.Context, req ExecDecisionRequest, classification commands.Classification) (int64, error) {
	if h.approvalService == nil {
		return 0, fmt.Errorf("approval service not available")
	}

	fullCommand := req.Command
	if len(req.Args) > 0 {
		fullCommand = fullCommand + " " + strings.Join(req.Args, " ")
	}

	toolUseInfo := commands.ToolUseInfo{
		ToolName:        req.Command,
		Command:         fullCommand,
		RedactedPreview: fullCommand,
	}

	// Parse userID to int64
	userID, err := strconv.ParseInt(req.UserID, 10, 64)
	if err != nil {
		userID = 0
	}

	approval, err := h.approvalService.CreatePendingApproval(ctx, toolUseInfo, userID, req.RequestID)
	if err != nil {
		return 0, err
	}

	return approval.ID, nil
}

// logDecision logs an exec decision for audit purposes.
func (h *ExecDecisionHandler) logDecision(ctx context.Context, req ExecDecisionRequest, classification commands.Classification, clientIP string) {
	if h.auditLogger == nil {
		return
	}

	fullCommand := req.Command
	if len(req.Args) > 0 {
		fullCommand = fullCommand + " " + strings.Join(req.Args, " ")
	}

	h.auditLogger.Log(ctx, "exec_decision", req.RequestID, map[string]interface{}{
		"user_id":    req.UserID,
		"command":    fullCommand,
		"risk_level": classification.RiskLevel,
		"decision":   classification.RiskLevel,
		"reason":     classification.Reason,
		"client_ip":  clientIP,
		"source":     "gateway-exec",
	})
}

// logReport logs an exec report for audit purposes.
func (h *ExecDecisionHandler) logReport(ctx context.Context, req ExecReportRequest, clientIP string) {
	if h.auditLogger == nil {
		return
	}

	h.auditLogger.Log(ctx, "exec_report", fmt.Sprintf("%d", req.ApprovalID), map[string]interface{}{
		"approval_id": req.ApprovalID,
		"result":      req.Result,
		"output":      req.Output,
		"client_ip":   clientIP,
		"source":      "gateway-exec",
	})
}
