// Package api provides HTTP handlers for the gateway API.
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/example/local-ai-gateway/internal/audit"
	"github.com/example/local-ai-gateway/internal/contextkeys"
	api_error "github.com/example/local-ai-gateway/internal/errors"
	"github.com/example/local-ai-gateway/internal/types"
)

// ApprovalRepository defines the interface for command approval persistence.
type ApprovalRepository interface {
	GetCommandApprovalByID(id int64) (*types.CommandApproval, error)
	ListAllCommandApprovals() ([]types.CommandApproval, error)
	ApproveCommandApproval(id int64, approvedBy, reason string) error
	RejectCommandApproval(id int64, approvedBy, reason string) error
	ExpireCommandApproval(id int64) error
	ExpirePendingCommandApprovals() error
}

// AuditLogForApproval is a minimal interface for audit logging approval actions.
type AuditLogForApproval interface {
	LogApprovalAction(action, target string)
}

// ApprovalResponse is the DTO returned by the approvals API.
type ApprovalResponse struct {
	ID              int64      `json:"id"`
	CommandCheckID  int64      `json:"command_check_id"`
	Status          string     `json:"status"`
	Source          string     `json:"source"`
	ToolName        string     `json:"tool_name"`
	RedactedPayload string     `json:"redacted_payload"`
	PolicyDecision  string     `json:"policy_decision"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	ResolvedAt      *time.Time `json:"resolved_at,omitempty"`
	DecisionReason  string     `json:"decision_reason,omitempty"`
	ApprovedBy      string     `json:"approved_by,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
}

// ApprovalDecisionRequest is the request body for approve/reject actions.
type ApprovalDecisionRequest struct {
	Reason string `json:"reason"`
}

// ApprovalsHandler handles admin API endpoints for command approval management.
type ApprovalsHandler struct {
	repo        ApprovalRepository
	auditLogger AuditLogForApproval
}

// NewApprovalsHandler creates a new ApprovalsHandler.
func NewApprovalsHandler(repo ApprovalRepository, auditLogger AuditLogForApproval) *ApprovalsHandler {
	return &ApprovalsHandler{
		repo:        repo,
		auditLogger: auditLogger,
	}
}

// HandleList processes GET /api/admin/approvals.
// Lists all approvals, optionally filtered by status query param.
func (h *ApprovalsHandler) HandleList(w http.ResponseWriter, r *http.Request) {
	status := strings.ToLower(r.URL.Query().Get("status"))

	if status != "" && status != "pending" && status != "approved" && status != "rejected" && status != "expired" && status != "all" {
		WriteError(w, api_error.ErrValidation("invalid status filter"))
		return
	}

	approvals, err := h.repo.ListAllCommandApprovals()
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("failed to list approvals"))
		return
	}

	if status != "" && status != "all" {
		var filtered []types.CommandApproval
		for _, a := range approvals {
			if matchesStatus(a.Status, status) {
				filtered = append(filtered, a)
			}
		}
		approvals = filtered
	}

	result := make([]ApprovalResponse, 0, len(approvals))
	for _, a := range approvals {
		result = append(result, toApprovalResponse(&a))
	}

	WriteJSON(w, http.StatusOK, result)
}

func matchesStatus(approvalStatus, filter string) bool {
	normalizedStatus := approvalStatus
	if approvalStatus == "pending_approval" {
		normalizedStatus = "pending"
	}
	return strings.ToLower(normalizedStatus) == strings.ToLower(filter)
}

// HandleGet processes GET /api/admin/approvals/{id}.
// Returns details for a specific approval.
func (h *ApprovalsHandler) HandleGet(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		WriteError(w, api_error.ErrValidation("invalid approval ID"))
		return
	}

	approval, err := h.repo.GetCommandApprovalByID(id)
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("failed to get approval"))
		return
	}
	if approval == nil {
		WriteError(w, api_error.ErrNotFound("approval not found"))
		return
	}

	WriteJSON(w, http.StatusOK, toApprovalResponse(approval))
}

// HandleApprove processes POST /api/admin/approvals/{id}/approve.
// Approves a pending command approval.
func (h *ApprovalsHandler) HandleApprove(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		WriteError(w, api_error.ErrValidation("invalid approval ID"))
		return
	}

	var req ApprovalDecisionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, api_error.ErrValidation("invalid request body"))
		return
	}

	if req.Reason == "" {
		WriteError(w, api_error.ErrValidation("reason is required"))
		return
	}

	// Get the approval to verify it exists and is in pending state
	approval, err := h.repo.GetCommandApprovalByID(id)
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("failed to get approval"))
		return
	}
	if approval == nil {
		WriteError(w, api_error.ErrNotFound("approval not found"))
		return
	}
	if approval.Status != "pending_approval" {
		WriteError(w, api_error.ErrValidation("approval is not pending"))
		return
	}

	adminUsername := GetAdminUsername(r.Context())

	if err := h.repo.ApproveCommandApproval(id, adminUsername, req.Reason); err != nil {
		WriteError(w, api_error.ErrInternalServer("failed to approve approval"))
		return
	}

	h.auditLogger.LogApprovalAction("approve_approval", strconv.FormatInt(id, 10))

	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"message": "approval approved",
		"id":      id,
	})
}

// HandleReject processes POST /api/admin/approvals/{id}/reject.
// Rejects a pending command approval.
func (h *ApprovalsHandler) HandleReject(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		WriteError(w, api_error.ErrValidation("invalid approval ID"))
		return
	}

	var req ApprovalDecisionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, api_error.ErrValidation("invalid request body"))
		return
	}

	if req.Reason == "" {
		WriteError(w, api_error.ErrValidation("reason is required"))
		return
	}

	// Get the approval to verify it exists and is in pending state
	approval, err := h.repo.GetCommandApprovalByID(id)
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("failed to get approval"))
		return
	}
	if approval == nil {
		WriteError(w, api_error.ErrNotFound("approval not found"))
		return
	}
	if approval.Status != "pending_approval" {
		WriteError(w, api_error.ErrValidation("approval is not pending"))
		return
	}

	adminUsername := GetAdminUsername(r.Context())

	if err := h.repo.RejectCommandApproval(id, adminUsername, req.Reason); err != nil {
		WriteError(w, api_error.ErrInternalServer("failed to reject approval"))
		return
	}

	h.auditLogger.LogApprovalAction("reject_approval", strconv.FormatInt(id, 10))

	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"message": "approval rejected",
		"id":      id,
	})
}

// HandleExpire processes POST /api/admin/approvals/{id}/expire.
// Admin override to mark an approval as expired.
func (h *ApprovalsHandler) HandleExpire(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		WriteError(w, api_error.ErrValidation("invalid approval ID"))
		return
	}

	// Get the approval to verify it exists
	approval, err := h.repo.GetCommandApprovalByID(id)
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("failed to get approval"))
		return
	}
	if approval == nil {
		WriteError(w, api_error.ErrNotFound("approval not found"))
		return
	}
	if approval.Status == "expired" {
		WriteError(w, api_error.ErrValidation("approval is already expired"))
		return
	}

	if err := h.repo.ExpireCommandApproval(id); err != nil {
		WriteError(w, api_error.ErrInternalServer("failed to expire approval"))
		return
	}

	h.auditLogger.LogApprovalAction("expire_approval", strconv.FormatInt(id, 10))

	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"message": "approval expired",
		"id":      id,
	})
}

// toApprovalResponse converts a CommandApproval to an ApprovalResponse DTO.
func toApprovalResponse(a *types.CommandApproval) ApprovalResponse {
	return ApprovalResponse{
		ID:              a.ID,
		CommandCheckID:  a.CommandCheckID,
		Status:          a.Status,
		Source:          a.Source,
		ToolName:        a.ToolName,
		RedactedPayload: a.RedactedPayload,
		PolicyDecision:  a.PolicyDecision,
		ExpiresAt:       a.ExpiresAt,
		ResolvedAt:      a.ResolvedAt,
		DecisionReason:  a.DecisionReason,
		ApprovedBy:      a.ApprovedBy,
		CreatedAt:       a.CreatedAt,
	}
}

// GetAdminUsername extracts the admin username from the request context.
func GetAdminUsername(ctx context.Context) string {
	if adminUser, ok := ctx.Value(contextkeys.UserKey).(*types.AdminUser); ok {
		return adminUser.Username
	}
	return "unknown"
}

// ApprovalAuditLoggerAdapter adapts *audit.Logger to AuditLogForApproval interface.
type ApprovalAuditLoggerAdapter struct {
	logger *audit.AuditLogger
}

// NewApprovalAuditLoggerAdapter creates an adapter for the audit logger.
func NewApprovalAuditLoggerAdapter(logger *audit.AuditLogger) *ApprovalAuditLoggerAdapter {
	return &ApprovalAuditLoggerAdapter{logger: logger}
}

// LogApprovalAction logs an approval action using the audit logger.
func (a *ApprovalAuditLoggerAdapter) LogApprovalAction(action, target string) {
	if a.logger != nil {
		a.logger.Log(context.Background(), action, target, nil)
	}
}
