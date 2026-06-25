package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/example/local-ai-gateway/internal/contextkeys"
	"github.com/example/local-ai-gateway/internal/types"
)

type mockApprovalRepo struct {
	mu         sync.RWMutex
	approvals  map[int64]*types.CommandApproval
	nextID     int64
	approveErr error
	rejectErr  error
	expireErr  error
}

func newMockApprovalRepo() *mockApprovalRepo {
	return &mockApprovalRepo{
		approvals: make(map[int64]*types.CommandApproval),
		nextID:    1,
	}
}

func (m *mockApprovalRepo) GetCommandApprovalByID(id int64) (*types.CommandApproval, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if a, ok := m.approvals[id]; ok {
		return a, nil
	}
	return nil, nil
}

func (m *mockApprovalRepo) ListAllCommandApprovals() ([]types.CommandApproval, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var result []types.CommandApproval
	for _, a := range m.approvals {
		result = append(result, *a)
	}
	return result, nil
}

func (m *mockApprovalRepo) ApproveCommandApproval(id int64, approvedBy, reason string) error {
	if m.approveErr != nil {
		return m.approveErr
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
	if m.rejectErr != nil {
		return m.rejectErr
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
	if m.expireErr != nil {
		return m.expireErr
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if a, ok := m.approvals[id]; ok {
		a.Status = "expired"
	}
	return nil
}

func (m *mockApprovalRepo) ExpirePendingCommandApprovals() error {
	return nil
}

func (m *mockApprovalRepo) addApproval(status string) *types.CommandApproval {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	a := &types.CommandApproval{
		ID:             m.nextID,
		CommandCheckID: m.nextID,
		Status:         status,
		Source:         "test",
		ToolName:       "bash",
		RedactedPayload: "redacted",
		PolicyDecision: "pending",
		CreatedAt:      now,
	}
	m.approvals[m.nextID] = a
	m.nextID++
	return a
}

type mockAuditLogger struct {
	mu      sync.Mutex
	actions []string
}

func (m *mockAuditLogger) LogApprovalAction(action, target string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.actions = append(m.actions, action+":"+target)
}

func adminContext() context.Context {
	ctx := context.Background()
	ctx = context.WithValue(ctx, contextkeys.IsAdminKey, true)
	ctx = context.WithValue(ctx, contextkeys.UserKey, &types.AdminUser{ID: 1, Username: "testadmin"})
	return ctx
}

func nonAdminContext() context.Context {
	return context.Background()
}

func newApprovalRequest(method, path, body string, ctx context.Context) *http.Request {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	if ctx != nil {
		req = req.WithContext(ctx)
	}
	return req
}

func newApprovalRequestWithID(method, path string, id int64, body string, ctx context.Context) *http.Request {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	if ctx != nil {
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("id", strconv.FormatInt(id, 10))
		ctx = context.WithValue(ctx, chi.RouteCtxKey, rctx)
		req = req.WithContext(ctx)
	}
	return req
}

func decodeApprovalBody(t *testing.T, body []byte) map[string]interface{} {
	t.Helper()
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("failed to decode response body: %v", err)
	}
	return result
}

func TestApprovalsList_ReturnsApprovals(t *testing.T) {
	repo := newMockApprovalRepo()
	repo.addApproval("pending_approval")
	repo.addApproval("pending_approval")
	logger := &mockAuditLogger{}
	handler := NewApprovalsHandler(repo, logger)

	w := httptest.NewRecorder()
	r := newApprovalRequest(http.MethodGet, "/api/admin/approvals", "", adminContext())
	handler.HandleList(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var approvals []ApprovalResponse
	if err := json.Unmarshal(w.Body.Bytes(), &approvals); err != nil {
		t.Fatalf("failed to decode list: %v", err)
	}
	if len(approvals) != 2 {
		t.Errorf("list length = %d, want 2", len(approvals))
	}
}

func TestApprovalsList_FiltersByStatus(t *testing.T) {
	repo := newMockApprovalRepo()
	repo.addApproval("pending_approval")
	repo.addApproval("approved")
	logger := &mockAuditLogger{}
	handler := NewApprovalsHandler(repo, logger)

	w := httptest.NewRecorder()
	r := newApprovalRequest(http.MethodGet, "/api/admin/approvals?status=pending", "", adminContext())
	handler.HandleList(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var approvals []ApprovalResponse
	if err := json.Unmarshal(w.Body.Bytes(), &approvals); err != nil {
		t.Fatalf("failed to decode list: %v", err)
	}
	if len(approvals) != 1 {
		t.Errorf("list length = %d, want 1", len(approvals))
	}
}

func TestApprovalsList_InvalidStatusFilter(t *testing.T) {
	repo := newMockApprovalRepo()
	logger := &mockAuditLogger{}
	handler := NewApprovalsHandler(repo, logger)

	w := httptest.NewRecorder()
	r := newApprovalRequest(http.MethodGet, "/api/admin/approvals?status=invalid", "", adminContext())
	handler.HandleList(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestApprovalsGet_ReturnsApproval(t *testing.T) {
	repo := newMockApprovalRepo()
	a := repo.addApproval("pending_approval")
	logger := &mockAuditLogger{}
	handler := NewApprovalsHandler(repo, logger)

	w := httptest.NewRecorder()
	r := newApprovalRequestWithID(http.MethodGet, "/api/admin/approvals/1", a.ID, "", adminContext())
	handler.HandleGet(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var resp ApprovalResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode: %v", err)
	}
	if resp.ID != a.ID {
		t.Errorf("id = %d, want %d", resp.ID, a.ID)
	}
}

func TestApprovalsGet_NotFound(t *testing.T) {
	repo := newMockApprovalRepo()
	logger := &mockAuditLogger{}
	handler := NewApprovalsHandler(repo, logger)

	w := httptest.NewRecorder()
	r := newApprovalRequestWithID(http.MethodGet, "/api/admin/approvals/999", 999, "", adminContext())
	handler.HandleGet(w, r)

	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestApprovalsApprove_ApprovesPending(t *testing.T) {
	repo := newMockApprovalRepo()
	repo.addApproval("pending_approval")
	logger := &mockAuditLogger{}
	handler := NewApprovalsHandler(repo, logger)

	body := `{"reason": "Approved by admin"}`
	w := httptest.NewRecorder()
	r := newApprovalRequestWithID(http.MethodPost, "/api/admin/approvals/1/approve", 1, body, adminContext())
	handler.HandleApprove(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	a, _ := repo.GetCommandApprovalByID(1)
	if a.Status != "approved" {
		t.Errorf("status = %s, want approved", a.Status)
	}
	if a.ApprovedBy != "testadmin" {
		t.Errorf("approved_by = %s, want testadmin", a.ApprovedBy)
	}
	if a.DecisionReason != "Approved by admin" {
		t.Errorf("reason = %s, want 'Approved by admin'", a.DecisionReason)
	}

	if len(logger.actions) != 1 {
		t.Errorf("audit actions = %d, want 1", len(logger.actions))
	}
}

func TestApprovalsApprove_RequiresReason(t *testing.T) {
	repo := newMockApprovalRepo()
	repo.addApproval("pending_approval")
	logger := &mockAuditLogger{}
	handler := NewApprovalsHandler(repo, logger)

	body := `{"reason": ""}`
	w := httptest.NewRecorder()
	r := newApprovalRequestWithID(http.MethodPost, "/api/admin/approvals/1/approve", 1, body, adminContext())
	handler.HandleApprove(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestApprovalsApprove_RejectsNonPending(t *testing.T) {
	repo := newMockApprovalRepo()
	repo.addApproval("approved")
	logger := &mockAuditLogger{}
	handler := NewApprovalsHandler(repo, logger)

	body := `{"reason": "test"}`
	w := httptest.NewRecorder()
	r := newApprovalRequestWithID(http.MethodPost, "/api/admin/approvals/1/approve", 1, body, adminContext())
	handler.HandleApprove(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestApprovalsReject_RejectsPending(t *testing.T) {
	repo := newMockApprovalRepo()
	repo.addApproval("pending_approval")
	logger := &mockAuditLogger{}
	handler := NewApprovalsHandler(repo, logger)

	body := `{"reason": "Rejected by admin"}`
	w := httptest.NewRecorder()
	r := newApprovalRequestWithID(http.MethodPost, "/api/admin/approvals/1/reject", 1, body, adminContext())
	handler.HandleReject(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	a, _ := repo.GetCommandApprovalByID(1)
	if a.Status != "rejected" {
		t.Errorf("status = %s, want rejected", a.Status)
	}
}

func TestApprovalsReject_RequiresReason(t *testing.T) {
	repo := newMockApprovalRepo()
	repo.addApproval("pending_approval")
	logger := &mockAuditLogger{}
	handler := NewApprovalsHandler(repo, logger)

	body := `{"reason": ""}`
	w := httptest.NewRecorder()
	r := newApprovalRequestWithID(http.MethodPost, "/api/admin/approvals/1/reject", 1, body, adminContext())
	handler.HandleReject(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestApprovalsExpire_ExpiresApproval(t *testing.T) {
	repo := newMockApprovalRepo()
	repo.addApproval("pending_approval")
	logger := &mockAuditLogger{}
	handler := NewApprovalsHandler(repo, logger)

	w := httptest.NewRecorder()
	r := newApprovalRequestWithID(http.MethodPost, "/api/admin/approvals/1/expire", 1, "", adminContext())
	handler.HandleExpire(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	a, _ := repo.GetCommandApprovalByID(1)
	if a.Status != "expired" {
		t.Errorf("status = %s, want expired", a.Status)
	}
}

func TestApprovalsExpire_AlreadyExpired(t *testing.T) {
	repo := newMockApprovalRepo()
	repo.addApproval("expired")
	logger := &mockAuditLogger{}
	handler := NewApprovalsHandler(repo, logger)

	w := httptest.NewRecorder()
	r := newApprovalRequest(http.MethodPost, "/api/admin/approvals/1/expire", "", adminContext())
	handler.HandleExpire(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestApprovalsGetAdminUsername(t *testing.T) {
	ctx := context.WithValue(context.Background(), contextkeys.UserKey, &types.AdminUser{Username: "admin1"})
	if got := GetAdminUsername(ctx); got != "admin1" {
		t.Errorf("GetAdminUsername() = %s, want admin1", got)
	}

	ctx2 := context.Background()
	if got := GetAdminUsername(ctx2); got != "unknown" {
		t.Errorf("GetAdminUsername() = %s, want unknown", got)
	}
}