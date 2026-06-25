// Package commands provides AST-based shell command parsing, safety classification,
// and an approval queue system for HIGH-risk commands.
package commands

import (
	"context"
	"fmt"
	"time"

	"github.com/example/local-ai-gateway/internal/types"
)

// DefaultApprovalTTL is the default time-to-live for pending approvals.
const DefaultApprovalTTL = 15 * time.Minute

// ApprovalConfig holds configuration for the ApprovalService.
type ApprovalConfig struct {
	TTL time.Duration // Time-to-live for pending approvals. Defaults to DefaultApprovalTTL.
}

// ApprovalRepository defines the persistence operations for command approvals.
type ApprovalRepository interface {
	InsertCommandApproval(approval *types.CommandApproval) error
	GetCommandApprovalByCheckID(commandCheckID int64) (*types.CommandApproval, error)
	GetCommandApprovalByID(id int64) (*types.CommandApproval, error)
	ListPendingCommandApprovals() ([]types.CommandApproval, error)
	ApproveCommandApproval(id int64, approvedBy, reason string) error
	RejectCommandApproval(id int64, approvedBy, reason string) error
	ExpireCommandApproval(id int64) error
	ExpirePendingCommandApprovals() error
}

// ApprovalService manages the lifecycle of command approval requests.
// It handles creating pending approvals with TTL, approving/rejecting decisions,
// and enforcing that expired approvals cannot be approved.
type ApprovalService struct {
	repo   ApprovalRepository
	config ApprovalConfig
}

// NewApprovalService creates a new ApprovalService with the given repository and config.
// If config.TTL is zero, DefaultApprovalTTL is used.
func NewApprovalService(repo ApprovalRepository, config ApprovalConfig) *ApprovalService {
	if config.TTL <= 0 {
		config.TTL = DefaultApprovalTTL
	}
	return &ApprovalService{
		repo:   repo,
		config: config,
	}
}

// CreatePendingApproval creates a new pending approval record for a tool use command.
// It stores the redacted command preview, tool name, source, and policy decision,
// along with an expires_at timestamp based on the configured TTL.
func (s *ApprovalService) CreatePendingApproval(ctx context.Context, toolUseInfo ToolUseInfo, userID int64, requestID string) (*types.CommandApproval, error) {
	now := time.Now()
	expiresAt := now.Add(s.config.TTL)

	approval := &types.CommandApproval{
		CommandCheckID:  0, // Will be set if linked to a command check
		Status:          "pending",
		Source:          requestID,
		ToolName:        toolUseInfo.ToolName,
		RedactedPayload:  toolUseInfo.RedactedPreview,
		PolicyDecision:  "pending_approval",
		ExpiresAt:       &expiresAt,
		DecisionReason:  fmt.Sprintf("Command requires admin approval: %s", toolUseInfo.Command),
		CreatedAt:       now,
	}

	if err := s.repo.InsertCommandApproval(approval); err != nil {
		return nil, fmt.Errorf("approval: insert pending approval: %w", err)
	}

	return approval, nil
}

// Approve transitions a pending approval to "approved" status.
// Returns an error if the approval is not found, already resolved, or has expired.
func (s *ApprovalService) Approve(ctx context.Context, approvalID int64, adminUsername, reason string) error {
	// Check if approval exists and is not expired
	approval, err := s.repo.GetCommandApprovalByID(approvalID)
	if err != nil {
		return fmt.Errorf("approval: lookup: %w", err)
	}
	if approval == nil {
		return fmt.Errorf("approval %d not found", approvalID)
	}

	// Enforce: expired approvals cannot be approved
	if approval.Status == "expired" {
		return fmt.Errorf("approval %d has expired and cannot be approved", approvalID)
	}
	if approval.Status != "pending" {
		return fmt.Errorf("approval %d is already %s", approvalID, approval.Status)
	}

	if err := s.repo.ApproveCommandApproval(approvalID, adminUsername, reason); err != nil {
		return fmt.Errorf("approval: approve: %w", err)
	}

	return nil
}

// Reject transitions a pending approval to "rejected" status.
// Returns an error if the approval is not found, already resolved, or has expired.
func (s *ApprovalService) Reject(ctx context.Context, approvalID int64, adminUsername, reason string) error {
	// Check if approval exists and is not expired
	approval, err := s.repo.GetCommandApprovalByID(approvalID)
	if err != nil {
		return fmt.Errorf("approval: lookup: %w", err)
	}
	if approval == nil {
		return fmt.Errorf("approval %d not found", approvalID)
	}

	// Enforce: expired approvals cannot be rejected (they're already expired)
	if approval.Status == "expired" {
		return fmt.Errorf("approval %d has already expired", approvalID)
	}
	if approval.Status != "pending" {
		return fmt.Errorf("approval %d is already %s", approvalID, approval.Status)
	}

	if err := s.repo.RejectCommandApproval(approvalID, adminUsername, reason); err != nil {
		return fmt.Errorf("approval: reject: %w", err)
	}

	return nil
}

// GetPending returns all approvals that are currently pending.
func (s *ApprovalService) GetPending(ctx context.Context) ([]types.CommandApproval, error) {
	approvals, err := s.repo.ListPendingCommandApprovals()
	if err != nil {
		return nil, fmt.Errorf("approval: list pending: %w", err)
	}
	return approvals, nil
}

// GetByID retrieves a specific approval by its ID.
// Returns nil if not found.
func (s *ApprovalService) GetByID(ctx context.Context, id int64) (*types.CommandApproval, error) {
	approval, err := s.repo.GetCommandApprovalByID(id)
	if err != nil {
		return nil, fmt.Errorf("approval: get by id: %w", err)
	}
	return approval, nil
}

// GetByCheckID retrieves an approval by its associated command check ID.
// Returns nil if not found.
func (s *ApprovalService) GetByCheckID(ctx context.Context, commandCheckID int64) (*types.CommandApproval, error) {
	approval, err := s.repo.GetCommandApprovalByCheckID(commandCheckID)
	if err != nil {
		return nil, fmt.Errorf("approval: get by check id: %w", err)
	}
	return approval, nil
}

// IsApproved checks if a specific approval is in "approved" status.
// Returns false if not found or not approved.
func (s *ApprovalService) IsApproved(ctx context.Context, approvalID int64) bool {
	approval, err := s.repo.GetCommandApprovalByID(approvalID)
	if err != nil || approval == nil {
		return false
	}
	return approval.Status == "approved"
}

// IsExpired checks if a specific approval has expired.
// An approval is considered expired if its status is "expired" OR
// if it's pending and past its expires_at timestamp.
func (s *ApprovalService) IsExpired(ctx context.Context, approvalID int64) bool {
	approval, err := s.repo.GetCommandApprovalByID(approvalID)
	if err != nil || approval == nil {
		return true // Not found = treat as expired
	}

	if approval.Status == "expired" {
		return true
	}

	if approval.Status == "pending" && approval.ExpiresAt != nil {
		return time.Now().After(*approval.ExpiresAt)
	}

	return false
}

// CanApprove checks if an approval can still be approved.
// Returns false if the approval is expired, already resolved, or not found.
func (s *ApprovalService) CanApprove(ctx context.Context, approvalID int64) bool {
	approval, err := s.repo.GetCommandApprovalByID(approvalID)
	if err != nil || approval == nil {
		return false
	}

	// Already resolved states cannot be approved
	if approval.Status != "pending" {
		return false
	}

	// Check TTL expiry
	if approval.ExpiresAt != nil && time.Now().After(*approval.ExpiresAt) {
		return false
	}

	return true
}
