package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/example/local-ai-gateway/internal/contextkeys"
	"github.com/example/local-ai-gateway/internal/types"
)

// mockStatsRepo is an in-memory implementation of StatsRepository for testing.
type mockStatsRepo struct {
	totalRequests     int64
	totalTokens       int64
	activeUsers       int64
	blockedCommands   int64
	errorRate         float64
	avgLatency        float64
	requestCounts     []types.TimeSeriesPoint
	tokenUsage        []types.TimeSeriesPoint
	providerStats     []types.ProviderStat
	errTotalRequests  error
	errTotalTokens    error
	errActiveUsers    error
	errBlockedCmds    error
	errErrorRate      error
	errAvgLatency     error
	errReqCounts      error
	errTokenUsage     error
	errProviderStats  error
}

func (m *mockStatsRepo) GetTotalRequests() (int64, error) {
	if m.errTotalRequests != nil {
		return 0, m.errTotalRequests
	}
	return m.totalRequests, nil
}

func (m *mockStatsRepo) GetTotalTokens() (int64, error) {
	if m.errTotalTokens != nil {
		return 0, m.errTotalTokens
	}
	return m.totalTokens, nil
}

func (m *mockStatsRepo) GetActiveUserCount(since time.Time) (int64, error) {
	if m.errActiveUsers != nil {
		return 0, m.errActiveUsers
	}
	return m.activeUsers, nil
}

func (m *mockStatsRepo) GetBlockedCommandCount(since time.Time) (int64, error) {
	if m.errBlockedCmds != nil {
		return 0, m.errBlockedCmds
	}
	return m.blockedCommands, nil
}

func (m *mockStatsRepo) GetErrorRate(since time.Time) (float64, error) {
	if m.errErrorRate != nil {
		return 0, m.errErrorRate
	}
	return m.errorRate, nil
}

func (m *mockStatsRepo) GetAvgLatency(since time.Time) (float64, error) {
	if m.errAvgLatency != nil {
		return 0, m.errAvgLatency
	}
	return m.avgLatency, nil
}

func (m *mockStatsRepo) GetRequestCountsByPeriod(period string) ([]types.TimeSeriesPoint, error) {
	if m.errReqCounts != nil {
		return nil, m.errReqCounts
	}
	return m.requestCounts, nil
}

func (m *mockStatsRepo) GetTokenUsageByPeriod(period string) ([]types.TimeSeriesPoint, error) {
	if m.errTokenUsage != nil {
		return nil, m.errTokenUsage
	}
	return m.tokenUsage, nil
}

func (m *mockStatsRepo) GetProviderStats() ([]types.ProviderStat, error) {
	if m.errProviderStats != nil {
		return nil, m.errProviderStats
	}
	return m.providerStats, nil
}

func newMockStatsRepo() *mockStatsRepo {
	return &mockStatsRepo{
		totalRequests:   10000,
		totalTokens:     5000000,
		activeUsers:     42,
		blockedCommands: 7,
		errorRate:       0.015,
		avgLatency:      245.5,
		requestCounts: []types.TimeSeriesPoint{
			{Timestamp: "2025-06-10T00:00:00Z", Count: 400},
			{Timestamp: "2025-06-10T01:00:00Z", Count: 350},
		},
		tokenUsage: []types.TimeSeriesPoint{
			{Timestamp: "2025-06-10T00:00:00Z", Count: 200000},
			{Timestamp: "2025-06-10T01:00:00Z", Count: 175000},
		},
		providerStats: []types.ProviderStat{
			{ProviderName: "anthropic", AvgLatencyMs: 200.0, ErrorRate: 0.01, RequestCount: 5000},
			{ProviderName: "openai", AvgLatencyMs: 300.0, ErrorRate: 0.02, RequestCount: 5000},
		},
	}
}

// adminCtxDashboard returns a context with admin privileges.
func adminCtxDashboard() context.Context {
	return context.WithValue(context.Background(), contextkeys.IsAdminKey, true)
}

// nonAdminCtxDashboard returns a context without admin privileges.
func nonAdminCtxDashboard() context.Context {
	return context.Background()
}

// newDashboardRequest creates an httptest request with the given context.
func newDashboardRequest(method, path string, ctx context.Context) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	if ctx != nil {
		req = req.WithContext(ctx)
	}
	return req
}

// decodeDashboardBody unmarshals JSON response body.
func decodeDashboardBody(t *testing.T, body []byte) map[string]interface{} {
	t.Helper()
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("failed to decode response body: %v", err)
	}
	return result
}

// decodeDashboardArray unmarshals a JSON array response body.
func decodeDashboardArray(t *testing.T, body []byte) []map[string]interface{} {
	t.Helper()
	var result []map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("failed to decode response array: %v", err)
	}
	return result
}

// ---- HandleStats tests ----

func TestHandleStats_ReturnsAllAggregatedMetrics(t *testing.T) {
	repo := newMockStatsRepo()
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats", adminCtxDashboard())
	handler.HandleStats(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	resp := decodeDashboardBody(t, w.Body.Bytes())

	if v, _ := resp["total_requests"].(float64); v != 10000 {
		t.Errorf("total_requests = %v, want 10000", v)
	}
	if v, _ := resp["total_tokens"].(float64); v != 5000000 {
		t.Errorf("total_tokens = %v, want 5000000", v)
	}
	if v, _ := resp["active_users"].(float64); v != 42 {
		t.Errorf("active_users = %v, want 42", v)
	}
	if v, _ := resp["blocked_commands"].(float64); v != 7 {
		t.Errorf("blocked_commands = %v, want 7", v)
	}
	if v, _ := resp["error_rate"].(float64); v != 0.015 {
		t.Errorf("error_rate = %v, want 0.015", v)
	}
	if v, _ := resp["avg_latency_ms"].(float64); v != 245.5 {
		t.Errorf("avg_latency_ms = %v, want 245.5", v)
	}
}

func TestHandleStats_NonAdmin_Returns403(t *testing.T) {
	repo := newMockStatsRepo()
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats", nonAdminCtxDashboard())
	handler.HandleStats(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", w.Code, http.StatusForbidden)
	}

	resp := decodeDashboardBody(t, w.Body.Bytes())
	errObj := resp["error"].(map[string]interface{})
	if code, _ := errObj["code"].(string); code != "forbidden" {
		t.Errorf("error code = %q, want forbidden", code)
	}
}

func TestHandleStats_RepoError_Returns500(t *testing.T) {
	repo := newMockStatsRepo()
	repo.errTotalRequests = errors.New("db down")
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats", adminCtxDashboard())
	handler.HandleStats(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", w.Code, http.StatusInternalServerError)
	}
}

// ---- HandleRequests tests ----

func TestHandleRequests_DefaultPeriodDay_ReturnsTimeSeries(t *testing.T) {
	repo := newMockStatsRepo()
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats/requests", adminCtxDashboard())
	handler.HandleRequests(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	points := decodeDashboardArray(t, w.Body.Bytes())
	if len(points) != 2 {
		t.Errorf("points length = %d, want 2", len(points))
	}
	if ts, _ := points[0]["timestamp"].(string); ts != "2025-06-10T00:00:00Z" {
		t.Errorf("first timestamp = %q", ts)
	}
	if c, _ := points[0]["count"].(float64); c != 400 {
		t.Errorf("first count = %v, want 400", c)
	}
}

func TestHandleRequests_PeriodDay_ReturnsOK(t *testing.T) {
	tests := []string{"day", "week", "month"}
	for _, period := range tests {
		t.Run(period, func(t *testing.T) {
			repo := newMockStatsRepo()
			handler := NewDashboardHandler(repo)

			w := httptest.NewRecorder()
			r := newDashboardRequest(http.MethodGet, "/api/admin/stats/requests?period="+period, adminCtxDashboard())
			handler.HandleRequests(w, r)

			if w.Code != http.StatusOK {
				t.Errorf("period=%s: status = %d, want %d", period, w.Code, http.StatusOK)
			}
		})
	}
}

func TestHandleRequests_InvalidPeriod_Returns400(t *testing.T) {
	repo := newMockStatsRepo()
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats/requests?period=year", adminCtxDashboard())
	handler.HandleRequests(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}

	resp := decodeDashboardBody(t, w.Body.Bytes())
	errObj := resp["error"].(map[string]interface{})
	if code, _ := errObj["code"].(string); code != "validation_error" {
		t.Errorf("error code = %q, want validation_error", code)
	}
}

func TestHandleRequests_NonAdmin_Returns403(t *testing.T) {
	repo := newMockStatsRepo()
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats/requests", nonAdminCtxDashboard())
	handler.HandleRequests(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", w.Code, http.StatusForbidden)
	}
}

func TestHandleRequests_RepoError_Returns500(t *testing.T) {
	repo := newMockStatsRepo()
	repo.errReqCounts = errors.New("query failure")
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats/requests?period=day", adminCtxDashboard())
	handler.HandleRequests(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", w.Code, http.StatusInternalServerError)
	}
}

func TestHandleRequests_NilResult_ReturnsEmptyArray(t *testing.T) {
	repo := newMockStatsRepo()
	repo.requestCounts = nil
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats/requests?period=day", adminCtxDashboard())
	handler.HandleRequests(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var points []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &points); err != nil {
		t.Fatalf("failed to decode: %v", err)
	}
	if len(points) != 0 {
		t.Errorf("expected empty array, got %d items", len(points))
	}
}

// ---- HandleTokens tests ----

func TestHandleTokens_ReturnsTimeSeries(t *testing.T) {
	repo := newMockStatsRepo()
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats/tokens?period=day", adminCtxDashboard())
	handler.HandleTokens(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	points := decodeDashboardArray(t, w.Body.Bytes())
	if len(points) != 2 {
		t.Errorf("points length = %d, want 2", len(points))
	}
	if c, _ := points[0]["count"].(float64); c != 200000 {
		t.Errorf("first count = %v, want 200000", c)
	}
}

func TestHandleTokens_DefaultPeriodDay(t *testing.T) {
	repo := newMockStatsRepo()
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats/tokens", adminCtxDashboard())
	handler.HandleTokens(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}
}

func TestHandleTokens_InvalidPeriod_Returns400(t *testing.T) {
	repo := newMockStatsRepo()
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats/tokens?period=year", adminCtxDashboard())
	handler.HandleTokens(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestHandleTokens_NonAdmin_Returns403(t *testing.T) {
	repo := newMockStatsRepo()
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats/tokens", nonAdminCtxDashboard())
	handler.HandleTokens(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", w.Code, http.StatusForbidden)
	}
}

func TestHandleTokens_RepoError_Returns500(t *testing.T) {
	repo := newMockStatsRepo()
	repo.errTokenUsage = errors.New("query failure")
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats/tokens?period=day", adminCtxDashboard())
	handler.HandleTokens(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", w.Code, http.StatusInternalServerError)
	}
}

func TestHandleTokens_NilResult_ReturnsEmptyArray(t *testing.T) {
	repo := newMockStatsRepo()
	repo.tokenUsage = nil
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats/tokens?period=day", adminCtxDashboard())
	handler.HandleTokens(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var points []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &points); err != nil {
		t.Fatalf("failed to decode: %v", err)
	}
	if len(points) != 0 {
		t.Errorf("expected empty array, got %d items", len(points))
	}
}

// ---- HandleProviders tests ----

func TestHandleProviders_ReturnsProviderStats(t *testing.T) {
	repo := newMockStatsRepo()
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats/providers", adminCtxDashboard())
	handler.HandleProviders(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	stats, ok := resp["provider_health"].([]interface{})
	if !ok {
		t.Fatalf("provider_health is not an array")
	}
	if len(stats) != 2 {
		t.Errorf("stats length = %d, want 2", len(stats))
	}

	first := stats[0].(map[string]interface{})
	if name, _ := first["provider_name"].(string); name != "anthropic" {
		t.Errorf("first provider = %q, want anthropic", name)
	}
	if lat, _ := first["avg_latency_ms"].(float64); lat != 200.0 {
		t.Errorf("avg_latency_ms = %v, want 200.0", lat)
	}
	if rate, _ := first["error_rate"].(float64); rate != 0.01 {
		t.Errorf("error_rate = %v, want 0.01", rate)
	}
	if reqs, _ := first["request_count"].(float64); reqs != 5000 {
		t.Errorf("request_count = %v, want 5000", reqs)
	}
}

func TestHandleProviders_NonAdmin_Returns403(t *testing.T) {
	repo := newMockStatsRepo()
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats/providers", nonAdminCtxDashboard())
	handler.HandleProviders(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", w.Code, http.StatusForbidden)
	}
}

func TestHandleProviders_RepoError_Returns500(t *testing.T) {
	repo := newMockStatsRepo()
	repo.errProviderStats = errors.New("provider query failure")
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats/providers", adminCtxDashboard())
	handler.HandleProviders(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", w.Code, http.StatusInternalServerError)
	}
}

func TestHandleProviders_NilResult_ReturnsEmptyArray(t *testing.T) {
	repo := newMockStatsRepo()
	repo.providerStats = nil
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats/providers", adminCtxDashboard())
	handler.HandleProviders(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode: %v", err)
	}
	stats, ok := resp["provider_health"].([]interface{})
	if !ok {
		t.Fatalf("provider_health is not an array")
	}
	if len(stats) != 0 {
		t.Errorf("expected empty array, got %d items", len(stats))
	}
}

// ---- Constructor tests ----

func TestNewDashboardHandler(t *testing.T) {
	repo := newMockStatsRepo()
	handler := NewDashboardHandler(repo)
	if handler == nil {
		t.Fatal("NewDashboardHandler returned nil")
	}
	if handler.repo == nil {
		t.Fatal("handler.repo is nil")
	}
}

// ---- Error propagation in HandleStats ----

func TestHandleStats_TokenCountError_Returns500(t *testing.T) {
	repo := newMockStatsRepo()
	repo.errTotalTokens = errors.New("token count failed")
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats", adminCtxDashboard())
	handler.HandleStats(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", w.Code, http.StatusInternalServerError)
	}
}

func TestHandleStats_ActiveUserError_Returns500(t *testing.T) {
	repo := newMockStatsRepo()
	repo.errActiveUsers = errors.New("active users failed")
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats", adminCtxDashboard())
	handler.HandleStats(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", w.Code, http.StatusInternalServerError)
	}
}

func TestHandleStats_BlockedCommandError_Returns500(t *testing.T) {
	repo := newMockStatsRepo()
	repo.errBlockedCmds = errors.New("blocked commands failed")
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats", adminCtxDashboard())
	handler.HandleStats(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", w.Code, http.StatusInternalServerError)
	}
}

func TestHandleStats_ErrorRateError_Returns500(t *testing.T) {
	repo := newMockStatsRepo()
	repo.errErrorRate = errors.New("error rate failed")
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats", adminCtxDashboard())
	handler.HandleStats(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", w.Code, http.StatusInternalServerError)
	}
}

func TestHandleStats_AvgLatencyError_Returns500(t *testing.T) {
	repo := newMockStatsRepo()
	repo.errAvgLatency = errors.New("avg latency failed")
	handler := NewDashboardHandler(repo)

	w := httptest.NewRecorder()
	r := newDashboardRequest(http.MethodGet, "/api/admin/stats", adminCtxDashboard())
	handler.HandleStats(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", w.Code, http.StatusInternalServerError)
	}
}
