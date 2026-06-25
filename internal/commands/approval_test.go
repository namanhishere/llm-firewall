package commands

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/example/local-ai-gateway/internal/types"
)

// --- Mock Implementations ---

// mockApprovalRepo is an in-memory implementation of ApprovalRepository for testing.
type mockApprovalRepo struct {
	mu          sync.RWMutex
	approvals   map[int64]*types.CommandApproval
	nextID      int64
	nextCheckID int64

	// Configurable failure flags
	failInsert       bool
	failGetByID      bool
	failGetByCheckID bool
	failListPending  bool
	failApprove      bool
	failReject       bool
	failExpire       bool
	failExpireBulk   bool
}

func newMockApprovalRepo() *mockApprovalRepo {
	return &mockApprovalRepo{
		approvals:   make(map[int64]*types.CommandApproval),
		nextID:      1,
		nextCheckID: 1,
	}
}

func (m *mockApprovalRepo) InsertCommandApproval(approval *types.CommandApproval) error {
	if m.failInsert {
		return fmt.Errorf("insert error")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	approval.ID = m.nextID
	m.nextID++
	m.approvals[approval.ID] = approval
	return nil
}

func (m *mockApprovalRepo) GetCommandApprovalByID(id int64) (*types.CommandApproval, error) {
	if m.failGetByID {
		return nil, fmt.Errorf("get by id error")
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if a, ok := m.approvals[id]; ok {
		return a, nil
	}
	return nil, nil
}

func (m *mockApprovalRepo) GetCommandApprovalByCheckID(checkID int64) (*types.CommandApproval, error) {
	if m.failGetByCheckID {
		return nil, fmt.Errorf("get by check id error")
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, a := range m.approvals {
		if a.CommandCheckID == checkID {
			return a, nil
		}
	}
	return nil, nil
}

func (m *mockApprovalRepo) ListPendingCommandApprovals() ([]types.CommandApproval, error) {
	if m.failListPending {
		return nil, fmt.Errorf("list pending error")
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var result []types.CommandApproval
	for _, a := range m.approvals {
		if a.Status == "pending" {
			result = append(result, *a)
		}
	}
	return result, nil
}

func (m *mockApprovalRepo) ApproveCommandApproval(id int64, approvedBy, reason string) error {
	if m.failApprove {
		return fmt.Errorf("approve error")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if a, ok := m.approvals[id]; ok {
		a.Status = "approved"
		a.ApprovedBy = approvedBy
		a.DecisionReason = reason
		now := time.Now()
		a.ResolvedAt = &now
	}
	return nil
}

func (m *mockApprovalRepo) RejectCommandApproval(id int64, approvedBy, reason string) error {
	if m.failReject {
		return fmt.Errorf("reject error")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if a, ok := m.approvals[id]; ok {
		a.Status = "rejected"
		a.ApprovedBy = approvedBy
		a.DecisionReason = reason
		now := time.Now()
		a.ResolvedAt = &now
	}
	return nil
}

func (m *mockApprovalRepo) ExpireCommandApproval(id int64) error {
	if m.failExpire {
		return fmt.Errorf("expire error")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if a, ok := m.approvals[id]; ok {
		a.Status = "expired"
		now := time.Now()
		a.ResolvedAt = &now
	}
	return nil
}

func (m *mockApprovalRepo) ExpirePendingCommandApprovals() error {
	if m.failExpireBulk {
		return fmt.Errorf("bulk expire error")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for _, a := range m.approvals {
		if a.Status == "pending" && a.ExpiresAt != nil && a.ExpiresAt.Before(now) {
			a.Status = "expired"
			a.ResolvedAt = &now
		}
	}
	return nil
}

// --- Helpers ---

func newTestApprovalService() (*ApprovalService, *mockApprovalRepo) {
	repo := newMockApprovalRepo()
	config := ApprovalConfig{TTL: 15 * time.Minute}
	svc := NewApprovalService(repo, config)
	return svc, repo
}

// --- Tests ---

func TestCreatePendingApproval(t *testing.T) {
	svc, repo := newTestApprovalService()
	ctx := context.Background()

	info := ToolUseInfo{
		ToolName:        "bash",
		Command:         "docker run nginx",
		RedactedPreview: "docker run nginx",
	}

	approval, err := svc.CreatePendingApproval(ctx, info, 42, "req-123")
	if err != nil {
		t.Fatalf("CreatePendingApproval failed: %v", err)
	}

	if approval == nil {
		t.Fatal("expected approval to be returned")
	}
	if approval.ID == 0 {
		t.Error("expected approval ID to be assigned")
	}
	if approval.Status != "pending" {
		t.Errorf("expected status=pending, got %q", approval.Status)
	}
	if approval.ToolName != "bash" {
		t.Errorf("expected tool_name=bash, got %q", approval.ToolName)
	}
	if approval.RedactedPayload != "docker run nginx" {
		t.Errorf("expected redacted_payload preserved, got %q", approval.RedactedPayload)
	}
	if approval.Source != "req-123" {
		t.Errorf("expected source=req-123, got %q", approval.Source)
	}
	if approval.ExpiresAt == nil {
		t.Error("expected expires_at to be set")
	}
	if approval.ExpiresAt != nil {
		// Should be approximately 15 minutes from now
		expectedExpiry := time.Now().Add(15 * time.Minute)
		diff := approval.ExpiresAt.Sub(expectedExpiry)
		if diff < -time.Minute || diff > time.Minute {
			t.Errorf("expires_at should be ~15 min from now, got %v", approval.ExpiresAt)
		}
	}

	// Verify stored in repo
	if len(repo.approvals) != 1 {
		t.Errorf("expected 1 approval in repo, got %d", len(repo.approvals))
	}
}

func TestCreatePendingApproval_WithTTL(t *testing.T) {
	repo := newMockApprovalRepo()
	customTTL := 5 * time.Minute
	svc := NewApprovalService(repo, ApprovalConfig{TTL: customTTL})
	ctx := context.Background()

	info := ToolUseInfo{
		ToolName:        "shell",
		Command:         "git push origin main",
		RedactedPreview: "git push origin main",
	}

	approval, err := svc.CreatePendingApproval(ctx, info, 1, "req-456")
	if err != nil {
		t.Fatalf("CreatePendingApproval failed: %v", err)
	}

	if approval.ExpiresAt == nil {
		t.Fatal("expected expires_at to be set")
	}

	expectedExpiry := time.Now().Add(customTTL)
	diff := approval.ExpiresAt.Sub(expectedExpiry)
	if diff < -time.Minute || diff > time.Minute {
		t.Errorf("expires_at should be ~5 min from now, got %v", approval.ExpiresAt)
	}
}

func TestCreatePendingApproval_DefaultTTL(t *testing.T) {
	repo := newMockApprovalRepo()
	// Use zero TTL to test default
	svc := NewApprovalService(repo, ApprovalConfig{TTL: 0})
	ctx := context.Background()

	info := ToolUseInfo{
		ToolName:        "bash",
		Command:         "test",
		RedactedPreview: "test",
	}

	approval, err := svc.CreatePendingApproval(ctx, info, 1, "req-789")
	if err != nil {
		t.Fatalf("CreatePendingApproval failed: %v", err)
	}

	if approval.ExpiresAt == nil {
		t.Fatal("expected expires_at to be set with default TTL")
	}

	expectedExpiry := time.Now().Add(DefaultApprovalTTL)
	diff := approval.ExpiresAt.Sub(expectedExpiry)
	if diff < -time.Minute || diff > time.Minute {
		t.Errorf("expires_at should be ~15 min from now (default), got %v", approval.ExpiresAt)
	}
}

func TestCreatePendingApproval_InsertError(t *testing.T) {
	repo := newMockApprovalRepo()
	repo.failInsert = true
	svc := NewApprovalService(repo, ApprovalConfig{TTL: 15 * time.Minute})
	ctx := context.Background()

	info := ToolUseInfo{ToolName: "bash", Command: "test"}
	_, err := svc.CreatePendingApproval(ctx, info, 1, "req")
	if err == nil {
		t.Error("expected error on insert failure")
	}
}

func TestApprove_Success(t *testing.T) {
	svc, _ := newTestApprovalService()
	ctx := context.Background()

	// Create a pending approval
	info := ToolUseInfo{ToolName: "bash", Command: "docker run nginx", RedactedPreview: "docker run nginx"}
	approval, _ := svc.CreatePendingApproval(ctx, info, 1, "req")

	err := svc.Approve(ctx, approval.ID, "admin", "looks safe")
	if err != nil {
		t.Fatalf("Approve failed: %v", err)
	}

	// Verify status changed
	updated, _ := svc.GetByID(ctx, approval.ID)
	if updated.Status != "approved" {
		t.Errorf("expected status=approved, got %q", updated.Status)
	}
	if updated.ApprovedBy != "admin" {
		t.Errorf("expected approved_by=admin, got %q", updated.ApprovedBy)
	}
	if updated.DecisionReason != "looks safe" {
		t.Errorf("expected decision_reason preserved, got %q", updated.DecisionReason)
	}
}

func TestApprove_NotFound(t *testing.T) {
	svc, _ := newTestApprovalService()
	ctx := context.Background()

	err := svc.Approve(ctx, 999, "admin", "reason")
	if err == nil {
		t.Error("expected error for non-existent approval")
	}
}

func TestApprove_AlreadyApproved(t *testing.T) {
	svc, _ := newTestApprovalService()
	ctx := context.Background()

	info := ToolUseInfo{ToolName: "bash", Command: "test"}
	approval, _ := svc.CreatePendingApproval(ctx, info, 1, "req")

	// First approval
	svc.Approve(ctx, approval.ID, "admin", "first")

	// Second approval should fail
	err := svc.Approve(ctx, approval.ID, "admin2", "second")
	if err == nil {
		t.Error("expected error on duplicate approval")
	}
}

func TestApprove_AlreadyRejected(t *testing.T) {
	svc, _ := newTestApprovalService()
	ctx := context.Background()

	info := ToolUseInfo{ToolName: "bash", Command: "test"}
	approval, _ := svc.CreatePendingApproval(ctx, info, 1, "req")

	// Reject first
	svc.Reject(ctx, approval.ID, "admin", "reason")

	// Approve should fail
	err := svc.Approve(ctx, approval.ID, "admin2", "approve after reject")
	if err == nil {
		t.Error("expected error approving after rejection")
	}
}

func TestApprove_Expired(t *testing.T) {
	svc, repo := newTestApprovalService()
	ctx := context.Background()

	info := ToolUseInfo{ToolName: "bash", Command: "test"}
	approval, _ := svc.CreatePendingApproval(ctx, info, 1, "req")

	// Manually set to expired
	repo.mu.Lock()
	approval.Status = "expired"
	repo.mu.Unlock()

	err := svc.Approve(ctx, approval.ID, "admin", "approve expired")
	if err == nil {
		t.Error("expected error approving expired approval")
	}
}

func TestReject_Success(t *testing.T) {
	svc, _ := newTestApprovalService()
	ctx := context.Background()

	info := ToolUseInfo{ToolName: "bash", Command: "rm -rf /"}
	approval, _ := svc.CreatePendingApproval(ctx, info, 1, "req")

	err := svc.Reject(ctx, approval.ID, "admin", "too dangerous")
	if err != nil {
		t.Fatalf("Reject failed: %v", err)
	}

	updated, _ := svc.GetByID(ctx, approval.ID)
	if updated.Status != "rejected" {
		t.Errorf("expected status=rejected, got %q", updated.Status)
	}
}

func TestReject_NotFound(t *testing.T) {
	svc, _ := newTestApprovalService()
	ctx := context.Background()

	err := svc.Reject(ctx, 999, "admin", "reason")
	if err == nil {
		t.Error("expected error for non-existent approval")
	}
}

func TestReject_AlreadyApproved(t *testing.T) {
	svc, _ := newTestApprovalService()
	ctx := context.Background()

	info := ToolUseInfo{ToolName: "bash", Command: "test"}
	approval, _ := svc.CreatePendingApproval(ctx, info, 1, "req")

	svc.Approve(ctx, approval.ID, "admin", "ok")

	err := svc.Reject(ctx, approval.ID, "admin2", "reject after approve")
	if err == nil {
		t.Error("expected error rejecting after approval")
	}
}

func TestReject_AlreadyExpired(t *testing.T) {
	svc, repo := newTestApprovalService()
	ctx := context.Background()

	info := ToolUseInfo{ToolName: "bash", Command: "test"}
	approval, _ := svc.CreatePendingApproval(ctx, info, 1, "req")

	// Manually set to expired
	repo.mu.Lock()
	approval.Status = "expired"
	repo.mu.Unlock()

	err := svc.Reject(ctx, approval.ID, "admin", "reject expired")
	if err == nil {
		t.Error("expected error rejecting already expired approval")
	}
}

func TestGetPending(t *testing.T) {
	svc, _ := newTestApprovalService()
	ctx := context.Background()

	// Create multiple approvals
	for i := 0; i < 3; i++ {
		info := ToolUseInfo{ToolName: "bash", Command: fmt.Sprintf("cmd%d", i)}
		svc.CreatePendingApproval(ctx, info, 1, fmt.Sprintf("req%d", i))
	}

	pending, err := svc.GetPending(ctx)
	if err != nil {
		t.Fatalf("GetPending failed: %v", err)
	}
	if len(pending) != 3 {
		t.Errorf("expected 3 pending, got %d", len(pending))
	}
}

func TestGetPending_AfterApprove(t *testing.T) {
	svc, _ := newTestApprovalService()
	ctx := context.Background()

	// Create 3 approvals
	var ids []int64
	for i := 0; i < 3; i++ {
		info := ToolUseInfo{ToolName: "bash", Command: fmt.Sprintf("cmd%d", i)}
		approval, _ := svc.CreatePendingApproval(ctx, info, 1, fmt.Sprintf("req%d", i))
		ids = append(ids, approval.ID)
	}

	// Approve one
	svc.Approve(ctx, ids[1], "admin", "ok")

	pending, _ := svc.GetPending(ctx)
	if len(pending) != 2 {
		t.Errorf("expected 2 pending after approving one, got %d", len(pending))
	}
}

func TestGetPending_Empty(t *testing.T) {
	svc, _ := newTestApprovalService()
	ctx := context.Background()

	pending, err := svc.GetPending(ctx)
	if err != nil {
		t.Fatalf("GetPending failed: %v", err)
	}
	if len(pending) != 0 {
		t.Errorf("expected 0 pending, got %d", len(pending))
	}
}

func TestGetByID(t *testing.T) {
	svc, _ := newTestApprovalService()
	ctx := context.Background()

	info := ToolUseInfo{ToolName: "bash", Command: "test command"}
	created, _ := svc.CreatePendingApproval(ctx, info, 42, "req-abc")

	found, err := svc.GetByID(ctx, created.ID)
	if err != nil {
		t.Fatalf("GetByID failed: %v", err)
	}
	if found == nil {
		t.Fatal("expected to find created approval")
	}
	if found.ID != created.ID {
		t.Errorf("expected ID=%d, got %d", created.ID, found.ID)
	}
}

func TestGetByID_NotFound(t *testing.T) {
	svc, _ := newTestApprovalService()
	ctx := context.Background()

	found, err := svc.GetByID(ctx, 999)
	if err != nil {
		t.Fatalf("GetByID should not error for not found: %v", err)
	}
	if found != nil {
		t.Error("expected nil for non-existent ID")
	}
}

func TestIsApproved(t *testing.T) {
	svc, _ := newTestApprovalService()
	ctx := context.Background()

	info := ToolUseInfo{ToolName: "bash", Command: "test"}
	approval, _ := svc.CreatePendingApproval(ctx, info, 1, "req")

	if svc.IsApproved(ctx, approval.ID) {
		t.Error("expected IsApproved=false for pending")
	}

	svc.Approve(ctx, approval.ID, "admin", "ok")

	if !svc.IsApproved(ctx, approval.ID) {
		t.Error("expected IsApproved=true after approval")
	}
}

func TestIsApproved_NotFound(t *testing.T) {
	svc, _ := newTestApprovalService()
	ctx := context.Background()

	if svc.IsApproved(ctx, 999) {
		t.Error("expected IsApproved=false for non-existent")
	}
}

func TestIsExpired(t *testing.T) {
	svc, repo := newTestApprovalService()
	ctx := context.Background()

	info := ToolUseInfo{ToolName: "bash", Command: "test"}
	approval, _ := svc.CreatePendingApproval(ctx, info, 1, "req")

	// Pending but not expired yet
	if svc.IsExpired(ctx, approval.ID) {
		t.Error("expected IsExpired=false for pending non-expired")
	}

	// Manually set to expired
	repo.mu.Lock()
	approval.Status = "expired"
	repo.mu.Unlock()

	if !svc.IsExpired(ctx, approval.ID) {
		t.Error("expected IsExpired=true for expired status")
	}
}

func TestIsExpired_NotFound(t *testing.T) {
	svc, _ := newTestApprovalService()
	ctx := context.Background()

	if !svc.IsExpired(ctx, 999) {
		t.Error("expected IsExpired=true for non-existent")
	}
}

func TestCanApprove(t *testing.T) {
	svc, _ := newTestApprovalService()
	ctx := context.Background()

	info := ToolUseInfo{ToolName: "bash", Command: "test"}
	approval, _ := svc.CreatePendingApproval(ctx, info, 1, "req")

	if !svc.CanApprove(ctx, approval.ID) {
		t.Error("expected CanApprove=true for pending")
	}

	svc.Approve(ctx, approval.ID, "admin", "ok")

	if svc.CanApprove(ctx, approval.ID) {
		t.Error("expected CanApprove=false after approval")
	}
}

func TestCanApprove_Expired(t *testing.T) {
	svc, repo := newTestApprovalService()
	ctx := context.Background()

	info := ToolUseInfo{ToolName: "bash", Command: "test"}
	approval, _ := svc.CreatePendingApproval(ctx, info, 1, "req")

	// Manually set to expired
	repo.mu.Lock()
	approval.Status = "expired"
	repo.mu.Unlock()

	if svc.CanApprove(ctx, approval.ID) {
		t.Error("expected CanApprove=false for expired")
	}
}

func TestCanApprove_NotFound(t *testing.T) {
	svc, _ := newTestApprovalService()
	ctx := context.Background()

	if svc.CanApprove(ctx, 999) {
		t.Error("expected CanApprove=false for non-existent")
	}
}

// --- ExpiryService Tests ---

func TestExpiryService_SweepExpired(t *testing.T) {
	repo := newMockApprovalRepo()
	svc := NewExpiryService(repo, &testLogger{})

	// Create some approvals with past expiry
	now := time.Now()
	past := now.Add(-1 * time.Hour)

	// Create 3 approvals
	for i := 0; i < 3; i++ {
		approval := &types.CommandApproval{
			Status:   "pending",
			ExpiresAt: &past,
		}
		repo.InsertCommandApproval(approval)
	}

	// Create 1 approval with future expiry
	future := now.Add(1 * time.Hour)
	approval := &types.CommandApproval{
		Status:   "pending",
		ExpiresAt: &future,
	}
	repo.InsertCommandApproval(approval)

	ctx := context.Background()
	count, err := svc.SweepExpired(ctx)
	if err != nil {
		t.Fatalf("SweepExpired failed: %v", err)
	}
	if count != 3 {
		t.Errorf("expected 3 expired, got %d", count)
	}

	// Verify only the future one remains pending
	pending, _ := svc.repo.ListPendingCommandApprovals()
	if len(pending) != 1 {
		t.Errorf("expected 1 pending (future expiry), got %d", len(pending))
	}
}

func TestExpiryService_SweepExpired_NoExpired(t *testing.T) {
	repo := newMockApprovalRepo()
	svc := NewExpiryService(repo, &testLogger{})

	// Create approvals with future expiry only
	future := time.Now().Add(1 * time.Hour)
	for i := 0; i < 3; i++ {
		approval := &types.CommandApproval{
			Status:   "pending",
			ExpiresAt: &future,
		}
		repo.InsertCommandApproval(approval)
	}

	ctx := context.Background()
	count, err := svc.SweepExpired(ctx)
	if err != nil {
		t.Fatalf("SweepExpired failed: %v", err)
	}
	if count != 0 {
		t.Errorf("expected 0 expired, got %d", count)
	}
}

func TestExpiryService_SweepExpired_AlreadyResolved(t *testing.T) {
	repo := newMockApprovalRepo()
	svc := NewExpiryService(repo, &testLogger{})

	// Create an already approved approval
	approval := &types.CommandApproval{
		Status:    "approved",
		ExpiresAt: nil,
	}
	repo.InsertCommandApproval(approval)

	ctx := context.Background()
	count, err := svc.SweepExpired(ctx)
	if err != nil {
		t.Fatalf("SweepExpired failed: %v", err)
	}
	if count != 0 {
		t.Errorf("expected 0 expired (already approved), got %d", count)
	}
}

func TestExpiryService_SweepExpired_Error(t *testing.T) {
	repo := newMockApprovalRepo()
	repo.failExpireBulk = true
	svc := NewExpiryService(repo, &testLogger{})

	ctx := context.Background()
	_, err := svc.SweepExpired(ctx)
	if err == nil {
		t.Error("expected error on bulk expire failure")
	}
}

// testLogger implements ExpiryLogger for testing.
type testLogger struct{}

func (l *testLogger) Debug(msg string, args ...any) {}
func (l *testLogger) Info(msg string, args ...any) {}
func (l *testLogger) Warn(msg string, args ...any) {}
func (l *testLogger) Error(msg string, args ...any) {}
