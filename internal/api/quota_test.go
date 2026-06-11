package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/example/local-ai-gateway/internal/contextkeys"
	"github.com/example/local-ai-gateway/internal/types"
)

// ---- Mock QuotaRepository ----

type mockQuotaRepo struct {
	mu        sync.RWMutex
	quotas    map[int64][]types.QuotaUsage // keyed by userID
	resetErr  error
	quotaErr  error
	allErr    error
}

func newMockQuotaRepo() *mockQuotaRepo {
	return &mockQuotaRepo{
		quotas: make(map[int64][]types.QuotaUsage),
	}
}

func (m *mockQuotaRepo) addQuota(quota types.QuotaUsage) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.quotas[quota.UserID] = append(m.quotas[quota.UserID], quota)
}

func (m *mockQuotaRepo) GetUserQuota(userID int64) ([]types.QuotaUsage, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.quotaErr != nil {
		return nil, m.quotaErr
	}
	records := m.quotas[userID]
	result := make([]types.QuotaUsage, len(records))
	copy(result, records)
	return result, nil
}

func (m *mockQuotaRepo) GetAllQuotas() ([]types.QuotaUsage, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.allErr != nil {
		return nil, m.allErr
	}
	var result []types.QuotaUsage
	for _, records := range m.quotas {
		for _, r := range records {
			result = append(result, r)
		}
	}
	return result, nil
}

func (m *mockQuotaRepo) ResetQuota(userID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.resetErr != nil {
		return m.resetErr
	}
	if records, ok := m.quotas[userID]; ok {
		for i := range records {
			records[i].TokensUsed = 0
			records[i].RequestsCount = 0
		}
	}
	return nil
}

// ---- Test helpers ----

// resolveUserIDStub returns a fixed int64 ID for any internal user ID.
func resolveUserIDStub(internalUserID string) (int64, error) {
	// Simple hash-based mapping for tests.
	if internalUserID == "user_notfound" {
		return 0, fmt.Errorf("user not found")
	}
	var id int64
	for _, c := range internalUserID {
		id = id*31 + int64(c)
	}
	if id < 0 {
		id = -id
	}
	if id == 0 {
		id = 1
	}
	return id, nil
}

// userCtx returns a context with a *types.User set.
func userCtx(internalUserID string, dailyQuota, monthlyQuota int64) context.Context {
	u := &types.User{
		Username:          "testuser",
		InternalUserID:    internalUserID,
		DailyTokenQuota:   dailyQuota,
		MonthlyTokenQuota: monthlyQuota,
		Enabled:           true,
	}
	return context.WithValue(context.Background(), contextkeys.UserKey, u)
}

// getUserFromCtx extracts a *types.User from context (matching the UserFromContext pattern).
func getUserFromCtx(ctx context.Context) (interface{}, bool) {
	return contextkeys.GetUser(ctx)
}

// newQuotaRequest creates an httptest request with the given context.
func newQuotaRequest(method, path string, ctx context.Context) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	if ctx != nil {
		req = req.WithContext(ctx)
	}
	return req
}

// decodeQuotaBody decodes the response body as a generic map.
func decodeQuotaBody(t *testing.T, body []byte) map[string]interface{} {
	t.Helper()
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("failed to decode response body: %v", err)
	}
	return result
}

// decodeQuotaArray decodes the response body as a JSON array of maps.
func decodeQuotaArray(t *testing.T, body []byte) []map[string]interface{} {
	t.Helper()
	var result []map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("failed to decode response array: %v", err)
	}
	return result
}

// ---- Tests: HandleMyQuota ----

func TestHandleMyQuota_ReturnsDailyAndMonthlyWithPercentages(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	// Determine the resolved user ID for the test user.
	userID, _ := resolveUserIDStub("user_test123")

	// Add quota records.
	repo.addQuota(types.QuotaUsage{
		UserID:      userID,
		PeriodType:  "daily",
		PeriodStart: "2026-06-10T00:00:00Z",
		TokensUsed:  50000,
	})
	repo.addQuota(types.QuotaUsage{
		UserID:      userID,
		PeriodType:  "monthly",
		PeriodStart: "2026-06-01T00:00:00Z",
		TokensUsed:  200000,
	})

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodGet, "/api/me/quota", userCtx("user_test123", 100000, 3000000))
	handler.HandleMyQuota(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	resp := decodeQuotaBody(t, w.Body.Bytes())

	daily, ok := resp["daily"].(map[string]interface{})
	if !ok {
		t.Fatal("daily field missing")
	}
	if used, _ := daily["used"].(float64); used != 50000 {
		t.Errorf("daily.used = %v, want 50000", used)
	}
	if limit, _ := daily["limit"].(float64); limit != 100000 {
		t.Errorf("daily.limit = %v, want 100000", limit)
	}
	if pct, _ := daily["percent"].(float64); pct != 50.0 {
		t.Errorf("daily.percent = %v, want 50.0", pct)
	}

	monthly, ok := resp["monthly"].(map[string]interface{})
	if !ok {
		t.Fatal("monthly field missing")
	}
	if used, _ := monthly["used"].(float64); used != 200000 {
		t.Errorf("monthly.used = %v, want 200000", used)
	}
	if limit, _ := monthly["limit"].(float64); limit != 3000000 {
		t.Errorf("monthly.limit = %v, want 3000000", limit)
	}
	// 200000 / 3000000 * 100 = 6.666... → rounded to 6.7
	if pct, _ := monthly["percent"].(float64); pct != 6.7 {
		t.Errorf("monthly.percent = %v, want 6.7", pct)
	}

	period, ok := resp["period"].(map[string]interface{})
	if !ok {
		t.Fatal("period field missing")
	}
	if start, _ := period["start"].(string); start != "2026-06-10T00:00:00Z" {
		t.Errorf("period.start = %q, want 2026-06-10T00:00:00Z", start)
	}
	if end, _ := period["end"].(string); end != "2026-06-11T00:00:00Z" {
		t.Errorf("period.end = %q, want 2026-06-11T00:00:00Z", end)
	}
}

func TestHandleMyQuota_NoRecords_ReturnsZeroUsage(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodGet, "/api/me/quota", userCtx("user_empty", 5000, 50000))
	handler.HandleMyQuota(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	resp := decodeQuotaBody(t, w.Body.Bytes())

	daily := resp["daily"].(map[string]interface{})
	if used, _ := daily["used"].(float64); used != 0 {
		t.Errorf("daily.used = %v, want 0", used)
	}
	if limit, _ := daily["limit"].(float64); limit != 5000 {
		t.Errorf("daily.limit = %v, want 5000", limit)
	}
	if pct, _ := daily["percent"].(float64); pct != 0.0 {
		t.Errorf("daily.percent = %v, want 0.0", pct)
	}

	monthly := resp["monthly"].(map[string]interface{})
	if used, _ := monthly["used"].(float64); used != 0 {
		t.Errorf("monthly.used = %v, want 0", used)
	}
}

func TestHandleMyQuota_OnlyDailyRecord(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	userID, _ := resolveUserIDStub("user_dailyonly")
	repo.addQuota(types.QuotaUsage{
		UserID:      userID,
		PeriodType:  "daily",
		PeriodStart: "2026-06-10T00:00:00Z",
		TokensUsed:  75000,
	})

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodGet, "/api/me/quota", userCtx("user_dailyonly", 100000, 3000000))
	handler.HandleMyQuota(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	resp := decodeQuotaBody(t, w.Body.Bytes())

	daily := resp["daily"].(map[string]interface{})
	if used, _ := daily["used"].(float64); used != 75000 {
		t.Errorf("daily.used = %v, want 75000", used)
	}
	if pct, _ := daily["percent"].(float64); pct != 75.0 {
		t.Errorf("daily.percent = %v, want 75.0", pct)
	}

	// Monthly should default to 0.
	monthly := resp["monthly"].(map[string]interface{})
	if used, _ := monthly["used"].(float64); used != 0 {
		t.Errorf("monthly.used = %v, want 0", used)
	}

	// Period should be set from daily.
	period := resp["period"].(map[string]interface{})
	if start, _ := period["start"].(string); start != "2026-06-10T00:00:00Z" {
		t.Errorf("period.start = %q", start)
	}
}

func TestHandleMyQuota_NoUserInContext_Returns401(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodGet, "/api/me/quota", context.Background())
	handler.HandleMyQuota(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", w.Code, http.StatusUnauthorized)
	}

	resp := decodeQuotaBody(t, w.Body.Bytes())
	errObj := resp["error"].(map[string]interface{})
	if code, _ := errObj["code"].(string); code != "unauthorized" {
		t.Errorf("error code = %q, want unauthorized", code)
	}
}

func TestHandleMyQuota_AdminUserType_Returns401(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	// Put an AdminUser in context instead of User.
	adminCtx := context.WithValue(context.Background(), contextkeys.UserKey, &types.AdminUser{
		Username: "admin",
	})

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodGet, "/api/me/quota", adminCtx)
	handler.HandleMyQuota(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", w.Code, http.StatusUnauthorized)
	}

	resp := decodeQuotaBody(t, w.Body.Bytes())
	errObj := resp["error"].(map[string]interface{})
	if code, _ := errObj["code"].(string); code != "unauthorized" {
		t.Errorf("error code = %q, want unauthorized", code)
	}
}

func TestHandleMyQuota_ResolveIDError_Returns500(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodGet, "/api/me/quota", userCtx("user_notfound", 1000, 10000))
	handler.HandleMyQuota(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", w.Code, http.StatusInternalServerError)
	}
}

func TestHandleMyQuota_ZeroLimit_ReturnsZeroPercent(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	userID, _ := resolveUserIDStub("user_unlimited")
	repo.addQuota(types.QuotaUsage{
		UserID:      userID,
		PeriodType:  "daily",
		PeriodStart: "2026-06-10T00:00:00Z",
		TokensUsed:  999999,
	})

	// Both quotas set to 0 (unlimited).
	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodGet, "/api/me/quota", userCtx("user_unlimited", 0, 0))
	handler.HandleMyQuota(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	resp := decodeQuotaBody(t, w.Body.Bytes())
	daily := resp["daily"].(map[string]interface{})
	if used, _ := daily["used"].(float64); used != 999999 {
		t.Errorf("daily.used = %v, want 999999", used)
	}
	if pct, _ := daily["percent"].(float64); pct != 0.0 {
		t.Errorf("daily.percent = %v, want 0.0 (unlimited)", pct)
	}
}

// ---- Tests: HandleListQuotas ----

func TestHandleListQuotas_ReturnsAllQuotas(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	repo.addQuota(types.QuotaUsage{
		UserID: 1, PeriodType: "daily", PeriodStart: "2026-06-10T00:00:00Z", TokensUsed: 100,
	})
	repo.addQuota(types.QuotaUsage{
		UserID: 1, PeriodType: "monthly", PeriodStart: "2026-06-01T00:00:00Z", TokensUsed: 500,
	})
	repo.addQuota(types.QuotaUsage{
		UserID: 2, PeriodType: "daily", PeriodStart: "2026-06-10T00:00:00Z", TokensUsed: 200,
	})

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodGet, "/api/admin/quotas", adminCtx())
	handler.HandleListQuotas(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	items := decodeQuotaArray(t, w.Body.Bytes())
	if len(items) != 3 {
		t.Errorf("list length = %d, want 3", len(items))
	}

	// Verify fields are present.
	for _, item := range items {
		if _, ok := item["user_id"]; !ok {
			t.Error("user_id field missing from list item")
		}
		if _, ok := item["period_type"]; !ok {
			t.Error("period_type field missing from list item")
		}
	}
}

func TestHandleListQuotas_EmptyList(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodGet, "/api/admin/quotas", adminCtx())
	handler.HandleListQuotas(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	items := decodeQuotaArray(t, w.Body.Bytes())
	if len(items) != 0 {
		t.Errorf("empty list length = %d, want 0", len(items))
	}
}

func TestHandleListQuotas_NonAdmin_Returns403(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodGet, "/api/admin/quotas", nonAdminCtx())
	handler.HandleListQuotas(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", w.Code, http.StatusForbidden)
	}

	resp := decodeQuotaBody(t, w.Body.Bytes())
	errObj := resp["error"].(map[string]interface{})
	if code, _ := errObj["code"].(string); code != "forbidden" {
		t.Errorf("error code = %q, want forbidden", code)
	}
}

// ---- Tests: HandleGetUserQuota ----

func TestHandleGetUserQuota_ReturnsUserQuota(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	repo.addQuota(types.QuotaUsage{
		UserID: 42, PeriodType: "daily", PeriodStart: "2026-06-10T00:00:00Z", TokensUsed: 30000,
	})
	repo.addQuota(types.QuotaUsage{
		UserID: 42, PeriodType: "monthly", PeriodStart: "2026-06-01T00:00:00Z", TokensUsed: 90000,
	})

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodGet, "/api/admin/quotas/42", adminCtx())
	handler.HandleGetUserQuota(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	items := decodeQuotaArray(t, w.Body.Bytes())
	if len(items) != 2 {
		t.Errorf("items length = %d, want 2", len(items))
	}
	for _, item := range items {
		if uid, _ := item["user_id"].(float64); uid != 42 {
			t.Errorf("user_id = %v, want 42", uid)
		}
	}
}

func TestHandleGetUserQuota_NoRecords_Returns404(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodGet, "/api/admin/quotas/999", adminCtx())
	handler.HandleGetUserQuota(w, r)

	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", w.Code, http.StatusNotFound)
	}

	resp := decodeQuotaBody(t, w.Body.Bytes())
	errObj := resp["error"].(map[string]interface{})
	if code, _ := errObj["code"].(string); code != "not_found" {
		t.Errorf("error code = %q, want not_found", code)
	}
}

func TestHandleGetUserQuota_NonAdmin_Returns403(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodGet, "/api/admin/quotas/1", nonAdminCtx())
	handler.HandleGetUserQuota(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", w.Code, http.StatusForbidden)
	}
}

func TestHandleGetUserQuota_InvalidID_Returns400(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodGet, "/api/admin/quotas/", adminCtx())
	handler.HandleGetUserQuota(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

// ---- Tests: HandleResetQuota ----

func TestHandleResetQuota_ResetsCounters(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	repo.addQuota(types.QuotaUsage{
		UserID: 7, PeriodType: "daily", PeriodStart: "2026-06-10T00:00:00Z", TokensUsed: 50000,
	})

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodPost, "/api/admin/quotas/7/reset", adminCtx())
	handler.HandleResetQuota(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	resp := decodeQuotaBody(t, w.Body.Bytes())
	if status, _ := resp["status"].(string); status != "reset" {
		t.Errorf("status = %q, want reset", status)
	}

	// Verify counters were reset.
	records, _ := repo.GetUserQuota(7)
	if len(records) > 0 && records[0].TokensUsed != 0 {
		t.Errorf("tokens_used after reset = %d, want 0", records[0].TokensUsed)
	}
}

func TestHandleResetQuota_NoExistingRecords_Succeeds(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodPost, "/api/admin/quotas/99/reset", adminCtx())
	handler.HandleResetQuota(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}
}

func TestHandleResetQuota_NonAdmin_Returns403(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodPost, "/api/admin/quotas/1/reset", nonAdminCtx())
	handler.HandleResetQuota(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", w.Code, http.StatusForbidden)
	}
}

func TestHandleResetQuota_InvalidID_Returns400(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodPost, "/api/admin/quotas/abc/reset", adminCtx())
	handler.HandleResetQuota(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestHandleResetQuota_RepoError_Returns500(t *testing.T) {
	repo := newMockQuotaRepo()
	repo.resetErr = fmt.Errorf("database error")
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodPost, "/api/admin/quotas/1/reset", adminCtx())
	handler.HandleResetQuota(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", w.Code, http.StatusInternalServerError)
	}
}

// ---- Tests: Helpers ----

func TestCalcPercent(t *testing.T) {
	tests := []struct {
		name     string
		used     int64
		limit    int64
		expected float64
	}{
		{"exact 50%", 50, 100, 50.0},
		{"one third", 33, 100, 33.0},
		{"six point seven", 200000, 3000000, 6.7},
		{"zero used", 0, 100, 0.0},
		{"zero limit", 100, 0, 0.0},
		{"both zero", 0, 0, 0.0},
		{"negative limit", 100, -1, 0.0},
		{"over 100% clamp", 150, 100, 100.0},
		{"exact 100%", 100, 100, 100.0},
		{"99.9%", 999, 1000, 99.9},
		{"small fraction", 1, 1000, 0.1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := calcPercent(tt.used, tt.limit)
			if result != tt.expected {
				t.Errorf("calcPercent(%d, %d) = %v, want %v", tt.used, tt.limit, result, tt.expected)
			}
		})
	}
}

func TestExtractQuotaUserID(t *testing.T) {
	tests := []struct {
		path      string
		expected  int64
		shouldErr bool
	}{
		{"/api/admin/quotas/1", 1, false},
		{"/api/admin/quotas/42", 42, false},
		{"/api/admin/quotas/999", 999, false},
		{"/api/admin/quotas/1/reset", 1, false},
		{"/api/admin/quotas/42/reset", 42, false},
		{"/api/admin/quotas/", 0, true},
		{"/api/admin/quotas", 0, true},
		{"/api/admin/quotas/abc", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			id, err := extractQuotaUserID(tt.path)
			if tt.shouldErr {
				if err == nil {
					t.Errorf("expected error for path %q", tt.path)
				}
			} else {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
				if id != tt.expected {
					t.Errorf("id = %d, want %d", id, tt.expected)
				}
			}
		})
	}
}

func TestFindQuotaUsage(t *testing.T) {
	records := []types.QuotaUsage{
		{PeriodType: "daily", TokensUsed: 100},
		{PeriodType: "monthly", TokensUsed: 1000},
	}

	t.Run("finds daily", func(t *testing.T) {
		result := findQuotaUsage(records, "daily")
		if result == nil {
			t.Fatal("expected non-nil result")
		}
		if result.TokensUsed != 100 {
			t.Errorf("TokensUsed = %d, want 100", result.TokensUsed)
		}
	})

	t.Run("finds monthly", func(t *testing.T) {
		result := findQuotaUsage(records, "monthly")
		if result == nil {
			t.Fatal("expected non-nil result")
		}
		if result.TokensUsed != 1000 {
			t.Errorf("TokensUsed = %d, want 1000", result.TokensUsed)
		}
	})

	t.Run("returns nil for unknown type", func(t *testing.T) {
		result := findQuotaUsage(records, "yearly")
		if result != nil {
			t.Error("expected nil for unknown period type")
		}
	})

	t.Run("returns nil for empty slice", func(t *testing.T) {
		result := findQuotaUsage([]types.QuotaUsage{}, "daily")
		if result != nil {
			t.Error("expected nil for empty slice")
		}
	})
}

func TestNewQuotaHandler(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)
	if handler == nil {
		t.Fatal("NewQuotaHandler returned nil")
	}
	if handler.repo == nil {
		t.Fatal("handler.repo is nil")
	}
	if handler.getUserCtx == nil {
		t.Fatal("handler.getUserCtx is nil")
	}
	if handler.resolveID == nil {
		t.Fatal("handler.resolveID is nil")
	}
}

func TestHandleMyQuota_RepoError_Returns500(t *testing.T) {
	repo := newMockQuotaRepo()
	repo.quotaErr = fmt.Errorf("db connection lost")
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodGet, "/api/me/quota", userCtx("user_test123", 1000, 10000))
	handler.HandleMyQuota(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", w.Code, http.StatusInternalServerError)
	}
}

func TestHandleListQuotas_RepoError_Returns500(t *testing.T) {
	repo := newMockQuotaRepo()
	repo.allErr = fmt.Errorf("db connection lost")
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodGet, "/api/admin/quotas", adminCtx())
	handler.HandleListQuotas(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", w.Code, http.StatusInternalServerError)
	}
}

func TestHandleGetUserQuota_RepoError_Returns500(t *testing.T) {
	repo := newMockQuotaRepo()
	repo.quotaErr = fmt.Errorf("db connection lost")
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodGet, "/api/admin/quotas/1", adminCtx())
	handler.HandleGetUserQuota(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", w.Code, http.StatusInternalServerError)
	}
}

// ---- Concurrent safety ----

func TestQuotaRepoConcurrentAccess(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	// Populate some data.
	repo.addQuota(types.QuotaUsage{
		UserID: 1, PeriodType: "daily", PeriodStart: "2026-06-10T00:00:00Z", TokensUsed: 100,
	})
	userID, _ := resolveUserIDStub("user_concurrent")
	repo.addQuota(types.QuotaUsage{
		UserID: userID, PeriodType: "daily", PeriodStart: "2026-06-10T00:00:00Z", TokensUsed: 50,
	})

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			r := newQuotaRequest(http.MethodGet, "/api/me/quota", userCtx("user_concurrent", 1000, 10000))
			handler.HandleMyQuota(w, r)
			if w.Code != http.StatusOK {
				t.Errorf("concurrent status = %d", w.Code)
			}
		}()
	}

	// Also exercise admin endpoints concurrently.
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			r := newQuotaRequest(http.MethodGet, "/api/admin/quotas", adminCtx())
			handler.HandleListQuotas(w, r)
		}()
	}

	wg.Wait()
}

// TestHandleMyQuota_PercentageRounding ensures 1 decimal precision.
func TestHandleMyQuota_PercentageRounding(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	userID, _ := resolveUserIDStub("user_round")
	// 333 / 1000 = 33.3%
	repo.addQuota(types.QuotaUsage{
		UserID: userID, PeriodType: "daily", PeriodStart: "2026-06-10T00:00:00Z", TokensUsed: 333,
	})
	repo.addQuota(types.QuotaUsage{
		UserID: userID, PeriodType: "monthly", PeriodStart: "2026-06-01T00:00:00Z", TokensUsed: 1,
	})

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodGet, "/api/me/quota", userCtx("user_round", 1000, 10000))
	handler.HandleMyQuota(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}

	resp := decodeQuotaBody(t, w.Body.Bytes())
	daily := resp["daily"].(map[string]interface{})
	if pct, _ := daily["percent"].(float64); pct != 33.3 {
		t.Errorf("daily.percent = %v, want 33.3", pct)
	}

	monthly := resp["monthly"].(map[string]interface{})
	if pct, _ := monthly["percent"].(float64); pct != 0.0 {
		t.Errorf("monthly.percent = %v, want 0.0 (1/10000 = 0.01 → 0.0)", pct)
	}
}

// TestHandleMyQuota_ClampAt100 tests that percentage never exceeds 100.
func TestHandleMyQuota_ClampAt100(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	userID, _ := resolveUserIDStub("user_over")
	repo.addQuota(types.QuotaUsage{
		UserID: userID, PeriodType: "daily", PeriodStart: "2026-06-10T00:00:00Z", TokensUsed: 150000,
	})

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodGet, "/api/me/quota", userCtx("user_over", 100000, 3000000))
	handler.HandleMyQuota(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}

	resp := decodeQuotaBody(t, w.Body.Bytes())
	daily := resp["daily"].(map[string]interface{})
	if pct, _ := daily["percent"].(float64); pct != 100.0 {
		t.Errorf("daily.percent = %v, want 100.0 (clamped)", pct)
	}
}

// TestHandleMyQuota_InvalidPeriodStart_NoEndPanic ensures invalid period format
// doesn't cause a panic.
func TestHandleMyQuota_InvalidPeriodStart_NoEndPanic(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	userID, _ := resolveUserIDStub("user_baddate")
	repo.addQuota(types.QuotaUsage{
		UserID: userID, PeriodType: "daily", PeriodStart: "not-a-date", TokensUsed: 10,
	})

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodGet, "/api/me/quota", userCtx("user_baddate", 1000, 10000))
	handler.HandleMyQuota(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	// Period end should be empty or default.
	resp := decodeQuotaBody(t, w.Body.Bytes())
	period := resp["period"].(map[string]interface{})
	if _, hasEnd := period["end"]; !hasEnd {
		t.Error("period.end should exist (even if empty)")
	}
}

func TestHandleMyQuota_BothPeriodsSet_UsesDailyForPeriod(t *testing.T) {
	repo := newMockQuotaRepo()
	handler := NewQuotaHandler(repo, getUserFromCtx, resolveUserIDStub)

	userID, _ := resolveUserIDStub("user_both")
	repo.addQuota(types.QuotaUsage{
		UserID: userID, PeriodType: "daily", PeriodStart: "2026-06-10T00:00:00Z", TokensUsed: 10,
	})
	repo.addQuota(types.QuotaUsage{
		UserID: userID, PeriodType: "monthly", PeriodStart: "2026-06-01T00:00:00Z", TokensUsed: 100,
	})

	w := httptest.NewRecorder()
	r := newQuotaRequest(http.MethodGet, "/api/me/quota", userCtx("user_both", 1000, 10000))
	handler.HandleMyQuota(w, r)

	resp := decodeQuotaBody(t, w.Body.Bytes())
	period := resp["period"].(map[string]interface{})
	start, _ := period["start"].(string)
	// Daily should take precedence.
	if start != "2026-06-10T00:00:00Z" {
		t.Errorf("period.start = %q, want daily period start", start)
	}
}

func TestAdminQuotaItem_FieldsMatchQuotaUsage(t *testing.T) {
	records := []types.QuotaUsage{
		{UserID: 5, PeriodType: "daily", PeriodStart: "2026-06-10T00:00:00Z", TokensUsed: 500, RequestsCount: 10},
	}
	items := toAdminQuotaItems(records)
	if len(items) != 1 {
		t.Fatalf("items length = %d, want 1", len(items))
	}
	item := items[0]
	if item.UserID != 5 {
		t.Errorf("UserID = %d, want 5", item.UserID)
	}
	if item.PeriodType != "daily" {
		t.Errorf("PeriodType = %q, want daily", item.PeriodType)
	}
	if item.TokensUsed != 500 {
		t.Errorf("TokensUsed = %d, want 500", item.TokensUsed)
	}
	if item.RequestsCount != 10 {
		t.Errorf("RequestsCount = %d, want 10", item.RequestsCount)
	}
}
