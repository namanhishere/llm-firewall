package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
	"time"

	"github.com/example/local-ai-gateway/internal/types"
)

// ---- mock repository ----

// mockAuditRepo is an in-memory AuditRepository for testing.
type mockAuditRepo struct {
	logs []types.AuditLog
}

func (m *mockAuditRepo) ListAuditLogs(query AuditQuery) ([]types.AuditLog, int64, error) {
	var filtered []types.AuditLog
	for _, l := range m.logs {
		if query.Actor != "" && l.Actor != query.Actor {
			continue
		}
		if query.Action != "" && l.Action != query.Action {
			continue
		}
		if query.Target != "" && l.Target != query.Target {
			continue
		}
		if query.Since != nil && !l.CreatedAt.After(*query.Since) && !l.CreatedAt.Equal(*query.Since) {
			continue
		}
		if query.Until != nil && !l.CreatedAt.Before(*query.Until) && !l.CreatedAt.Equal(*query.Until) {
			continue
		}
		filtered = append(filtered, l)
	}

	// Sort newest-first.
	sort.Slice(filtered, func(i, j int) bool {
		return filtered[i].CreatedAt.After(filtered[j].CreatedAt)
	})

	total := int64(len(filtered))

	// Apply pagination.
	if query.Offset >= len(filtered) {
		return nil, total, nil
	}
	if query.Offset > 0 {
		filtered = filtered[query.Offset:]
	}
	if query.Limit == 0 {
		filtered = filtered[:0]
	} else if query.Limit < len(filtered) {
		filtered = filtered[:query.Limit]
	}

	return filtered, total, nil
}

// ---- admin check helpers ----

// setAdminCheck temporarily sets IsAdminFunc for a test and returns a restore func.
func setAdminCheck(fn func(context.Context) bool) func() {
	old := IsAdminFunc
	IsAdminFunc = fn
	return func() { IsAdminFunc = old }
}

// ---- fixtures ----

// testNow is a fixed reference time for predictable test data.
var testNow = time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)

func testLogs(n int) []types.AuditLog {
	logs := make([]types.AuditLog, n)
	for i := 0; i < n; i++ {
		logs[i] = types.AuditLog{
			ID:        int64(i + 1),
			Actor:     "admin",
			Action:    "user_created",
			Target:    "user_" + string(rune('a'+i%26)),
			Details:   json.RawMessage(`{"username":"user_` + string(rune('a'+i%26)) + `"}`),
			CreatedAt: testNow.Add(-time.Duration(i) * time.Minute),
		}
	}
	return logs
}

// ---- Test: No filters → returns all, newest first ----

func TestAuditHandler_HandleList_NoFilters(t *testing.T) {
	cleanup := setAdminCheck(func(_ context.Context) bool { return true })
	defer cleanup()

	repo := &mockAuditRepo{logs: testLogs(5)}
	h := NewAuditHandler(repo)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/admin/logs", nil)

	h.HandleList(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var resp types.PaginatedResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Total != 5 {
		t.Errorf("total = %d, want 5", resp.Total)
	}
	if resp.Limit != 100 {
		t.Errorf("limit = %d, want 100 (default)", resp.Limit)
	}
	if resp.Offset != 0 {
		t.Errorf("offset = %d, want 0 (default)", resp.Offset)
	}
	if len(resp.Data) != 5 {
		t.Fatalf("data len = %d, want 5", len(resp.Data))
	}
	// Verify newest-first: first entry should be most recent (ID=1, latest CreatedAt).
	first := resp.Data[0].(map[string]interface{})
	if first["id"] != float64(1) {
		t.Errorf("first id = %v, want 1 (newest first)", first["id"])
	}
	last := resp.Data[4].(map[string]interface{})
	if last["id"] != float64(5) {
		t.Errorf("last id = %v, want 5 (oldest last)", last["id"])
	}
}

// ---- Test: Filter by action ----

func TestAuditHandler_HandleList_FilterByAction(t *testing.T) {
	cleanup := setAdminCheck(func(_ context.Context) bool { return true })
	defer cleanup()

	logs := testLogs(3)
	// Add a log with a different action.
	logs = append(logs, types.AuditLog{
		ID:        99,
		Actor:     "admin",
		Action:    "user_deleted",
		Target:    "user_z",
		Details:   json.RawMessage(`{}`),
		CreatedAt: testNow.Add(-10 * time.Minute),
	})
	repo := &mockAuditRepo{logs: logs}
	h := NewAuditHandler(repo)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/admin/logs?action=user_deleted", nil)

	h.HandleList(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}
	var resp types.PaginatedResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Total != 1 {
		t.Errorf("total = %d, want 1", resp.Total)
	}
	if len(resp.Data) != 1 {
		t.Fatalf("data len = %d, want 1", len(resp.Data))
	}
	entry := resp.Data[0].(map[string]interface{})
	if entry["action"] != "user_deleted" {
		t.Errorf("action = %v, want user_deleted", entry["action"])
	}
}

// ---- Test: Filter by actor ----

func TestAuditHandler_HandleList_FilterByActor(t *testing.T) {
	cleanup := setAdminCheck(func(_ context.Context) bool { return true })
	defer cleanup()

	logs := testLogs(3)
	logs[0].Actor = "bob"
	logs[1].Actor = "alice"
	logs[2].Actor = "bob"
	repo := &mockAuditRepo{logs: logs}
	h := NewAuditHandler(repo)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/admin/logs?actor=bob", nil)

	h.HandleList(w, r)

	var resp types.PaginatedResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Total != 2 {
		t.Errorf("total = %d, want 2", resp.Total)
	}
	for _, d := range resp.Data {
		entry := d.(map[string]interface{})
		if entry["actor"] != "bob" {
			t.Errorf("actor = %v, want bob", entry["actor"])
		}
	}
}

// ---- Test: Filter by since date ----

func TestAuditHandler_HandleList_FilterBySince(t *testing.T) {
	cleanup := setAdminCheck(func(_ context.Context) bool { return true })
	defer cleanup()

	logs := []types.AuditLog{
		{ID: 1, Actor: "admin", Action: "login", Target: "", Details: nil, CreatedAt: testNow},
		{ID: 2, Actor: "admin", Action: "login", Target: "", Details: nil, CreatedAt: testNow.Add(-1 * time.Hour)},
		{ID: 3, Actor: "admin", Action: "login", Target: "", Details: nil, CreatedAt: testNow.Add(-2 * time.Hour)},
	}
	repo := &mockAuditRepo{logs: logs}
	h := NewAuditHandler(repo)
	since := testNow.Add(-30 * time.Minute).Format(time.RFC3339)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/admin/logs?since="+since, nil)

	h.HandleList(w, r)

	var resp types.PaginatedResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Total != 1 {
		t.Errorf("total = %d, want 1", resp.Total)
	}
	if len(resp.Data) != 1 {
		t.Fatalf("data len = %d, want 1", len(resp.Data))
	}
	entry := resp.Data[0].(map[string]interface{})
	if entry["id"] != float64(1) {
		t.Errorf("id = %v, want 1", entry["id"])
	}
}

// ---- Test: Filter by until date ----

func TestAuditHandler_HandleList_FilterByUntil(t *testing.T) {
	cleanup := setAdminCheck(func(_ context.Context) bool { return true })
	defer cleanup()

	logs := []types.AuditLog{
		{ID: 1, Actor: "admin", Action: "login", Target: "", Details: nil, CreatedAt: testNow},
		{ID: 2, Actor: "admin", Action: "login", Target: "", Details: nil, CreatedAt: testNow.Add(-1 * time.Hour)},
		{ID: 3, Actor: "admin", Action: "login", Target: "", Details: nil, CreatedAt: testNow.Add(-2 * time.Hour)},
	}
	repo := &mockAuditRepo{logs: logs}
	h := NewAuditHandler(repo)
	until := testNow.Add(-30 * time.Minute).Format(time.RFC3339)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/admin/logs?until="+until, nil)

	h.HandleList(w, r)

	var resp types.PaginatedResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Total != 2 {
		t.Errorf("total = %d, want 2", resp.Total)
	}
}

// ---- Test: Combined filters ----

func TestAuditHandler_HandleList_CombinedFilters(t *testing.T) {
	cleanup := setAdminCheck(func(_ context.Context) bool { return true })
	defer cleanup()

	logs := []types.AuditLog{
		{ID: 1, Actor: "alice", Action: "user_created", Target: "foo", Details: nil, CreatedAt: testNow},
		{ID: 2, Actor: "bob", Action: "user_created", Target: "foo", Details: nil, CreatedAt: testNow.Add(-10 * time.Minute)},
		{ID: 3, Actor: "alice", Action: "user_deleted", Target: "foo", Details: nil, CreatedAt: testNow.Add(-20 * time.Minute)},
		{ID: 4, Actor: "alice", Action: "user_created", Target: "bar", Details: nil, CreatedAt: testNow.Add(-30 * time.Minute)},
	}
	repo := &mockAuditRepo{logs: logs}
	h := NewAuditHandler(repo)
	since := testNow.Add(-25 * time.Minute).Format(time.RFC3339)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/admin/logs?actor=alice&action=user_created&since="+since, nil)

	h.HandleList(w, r)

	var resp types.PaginatedResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Total != 1 {
		t.Errorf("total = %d, want 1", resp.Total)
	}
	if len(resp.Data) != 1 {
		t.Fatalf("data len = %d, want 1", len(resp.Data))
	}
}

// ---- Test: Pagination limit=5 offset=0 ----

func TestAuditHandler_HandleList_Pagination_Limit5Offset0(t *testing.T) {
	cleanup := setAdminCheck(func(_ context.Context) bool { return true })
	defer cleanup()

	repo := &mockAuditRepo{logs: testLogs(20)}
	h := NewAuditHandler(repo)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/admin/logs?limit=5&offset=0", nil)

	h.HandleList(w, r)

	var resp types.PaginatedResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Total != 20 {
		t.Errorf("total = %d, want 20", resp.Total)
	}
	if resp.Limit != 5 {
		t.Errorf("limit = %d, want 5", resp.Limit)
	}
	if resp.Offset != 0 {
		t.Errorf("offset = %d, want 0", resp.Offset)
	}
	if len(resp.Data) != 5 {
		t.Errorf("data len = %d, want 5", len(resp.Data))
	}
}

// ---- Test: Pagination limit=5 offset=5 (page 2) ----

func TestAuditHandler_HandleList_Pagination_Limit5Offset5(t *testing.T) {
	cleanup := setAdminCheck(func(_ context.Context) bool { return true })
	defer cleanup()

	repo := &mockAuditRepo{logs: testLogs(20)}
	h := NewAuditHandler(repo)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/admin/logs?limit=5&offset=5", nil)

	h.HandleList(w, r)

	var resp types.PaginatedResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Total != 20 {
		t.Errorf("total = %d, want 20", resp.Total)
	}
	if resp.Limit != 5 {
		t.Errorf("limit = %d, want 5", resp.Limit)
	}
	if resp.Offset != 5 {
		t.Errorf("offset = %d, want 5", resp.Offset)
	}
	if len(resp.Data) != 5 {
		t.Errorf("data len = %d, want 5", len(resp.Data))
	}
	// First entry should be ID=6 (after skipping first 5).
	first := resp.Data[0].(map[string]interface{})
	if first["id"] != float64(6) {
		t.Errorf("first id = %v, want 6", first["id"])
	}
}

// ---- Test: Non-admin → 403 ----

func TestAuditHandler_HandleList_NonAdmin_403(t *testing.T) {
	// Default IsAdminFunc returns false (denies all).
	cleanup := setAdminCheck(func(_ context.Context) bool { return false })
	defer cleanup()

	repo := &mockAuditRepo{logs: testLogs(3)}
	h := NewAuditHandler(repo)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/admin/logs", nil)

	h.HandleList(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", w.Code, http.StatusForbidden)
	}

	var raw map[string]interface{}
	json.NewDecoder(w.Body).Decode(&raw)
	errObj, _ := raw["error"].(map[string]interface{})
	if errObj == nil || errObj["code"] != "forbidden" {
		t.Errorf("error code = %v, want forbidden", errObj)
	}
}

// ---- Test: Invalid since date format → 400 ----

func TestAuditHandler_HandleList_InvalidSince_400(t *testing.T) {
	cleanup := setAdminCheck(func(_ context.Context) bool { return true })
	defer cleanup()

	repo := &mockAuditRepo{logs: testLogs(3)}
	h := NewAuditHandler(repo)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/admin/logs?since=not-a-date", nil)

	h.HandleList(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

// ---- Test: Invalid until date format → 400 ----

func TestAuditHandler_HandleList_InvalidUntil_400(t *testing.T) {
	cleanup := setAdminCheck(func(_ context.Context) bool { return true })
	defer cleanup()

	repo := &mockAuditRepo{logs: testLogs(3)}
	h := NewAuditHandler(repo)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/admin/logs?until=2026-13-01", nil)

	h.HandleList(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

// ---- Test: Limit capped at 500 ----

func TestAuditHandler_HandleList_LimitCappedAt500(t *testing.T) {
	cleanup := setAdminCheck(func(_ context.Context) bool { return true })
	defer cleanup()

	repo := &mockAuditRepo{logs: testLogs(3)}
	h := NewAuditHandler(repo)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/admin/logs?limit=9999", nil)

	h.HandleList(w, r)

	var resp types.PaginatedResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Limit != 500 {
		t.Errorf("limit = %d, want 500 (capped)", resp.Limit)
	}
}

// ---- Test: Default limit (no param) = 100 ----

func TestAuditHandler_HandleList_DefaultLimit100(t *testing.T) {
	cleanup := setAdminCheck(func(_ context.Context) bool { return true })
	defer cleanup()

	repo := &mockAuditRepo{logs: testLogs(3)}
	h := NewAuditHandler(repo)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/admin/logs", nil)

	h.HandleList(w, r)

	var resp types.PaginatedResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Limit != 100 {
		t.Errorf("limit = %d, want 100 (default)", resp.Limit)
	}
}

// ---- Test: Empty results → empty array, total=0 ----

func TestAuditHandler_HandleList_EmptyResults(t *testing.T) {
	cleanup := setAdminCheck(func(_ context.Context) bool { return true })
	defer cleanup()

	repo := &mockAuditRepo{logs: nil}
	h := NewAuditHandler(repo)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/admin/logs?action=nonexistent", nil)

	h.HandleList(w, r)

	var resp types.PaginatedResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Total != 0 {
		t.Errorf("total = %d, want 0", resp.Total)
	}
	if resp.Data == nil {
		t.Error("data should be empty slice, not nil")
	} else if len(resp.Data) != 0 {
		t.Errorf("data len = %d, want 0", len(resp.Data))
	}
}

// ---- Test: Filter by target ----

func TestAuditHandler_HandleList_FilterByTarget(t *testing.T) {
	cleanup := setAdminCheck(func(_ context.Context) bool { return true })
	defer cleanup()

	logs := []types.AuditLog{
		{ID: 1, Actor: "admin", Action: "update", Target: "user_alpha", Details: nil, CreatedAt: testNow},
		{ID: 2, Actor: "admin", Action: "update", Target: "user_beta", Details: nil, CreatedAt: testNow.Add(-1 * time.Minute)},
		{ID: 3, Actor: "admin", Action: "update", Target: "user_alpha", Details: nil, CreatedAt: testNow.Add(-2 * time.Minute)},
	}
	repo := &mockAuditRepo{logs: logs}
	h := NewAuditHandler(repo)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/admin/logs?target=user_alpha", nil)

	h.HandleList(w, r)

	var resp types.PaginatedResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Total != 2 {
		t.Errorf("total = %d, want 2", resp.Total)
	}
	for _, d := range resp.Data {
		entry := d.(map[string]interface{})
		if entry["target"] != "user_alpha" {
			t.Errorf("target = %v, want user_alpha", entry["target"])
		}
	}
}

// ---- Test: Negative limit → 400 ----

func TestAuditHandler_HandleList_NegativeLimit_400(t *testing.T) {
	cleanup := setAdminCheck(func(_ context.Context) bool { return true })
	defer cleanup()

	repo := &mockAuditRepo{logs: testLogs(3)}
	h := NewAuditHandler(repo)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/admin/logs?limit=-1", nil)

	h.HandleList(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

// ---- Test: Negative offset → 400 ----

func TestAuditHandler_HandleList_NegativeOffset_400(t *testing.T) {
	cleanup := setAdminCheck(func(_ context.Context) bool { return true })
	defer cleanup()

	repo := &mockAuditRepo{logs: testLogs(3)}
	h := NewAuditHandler(repo)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/admin/logs?offset=-5", nil)

	h.HandleList(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

// ---- Test: Limit=0 returns empty data but correct total ----

func TestAuditHandler_HandleList_LimitZero(t *testing.T) {
	cleanup := setAdminCheck(func(_ context.Context) bool { return true })
	defer cleanup()

	repo := &mockAuditRepo{logs: testLogs(5)}
	h := NewAuditHandler(repo)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/admin/logs?limit=0", nil)

	h.HandleList(w, r)

	var resp types.PaginatedResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Total != 5 {
		t.Errorf("total = %d, want 5", resp.Total)
	}
	if resp.Limit != 0 {
		t.Errorf("limit = %d, want 0", resp.Limit)
	}
	if len(resp.Data) != 0 {
		t.Errorf("data len = %d, want 0", len(resp.Data))
	}
}
