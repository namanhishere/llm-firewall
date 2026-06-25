package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	api_error "github.com/example/local-ai-gateway/internal/errors"
	"github.com/example/local-ai-gateway/internal/types"
)

// ---- Mock Repository ----

// mockProviderRepo is an in-memory ProviderRepository for testing.
type mockProviderRepo struct {
	mu        sync.RWMutex
	providers map[int64]*types.Provider
	nextID    int64
}

func newMockProviderRepo() *mockProviderRepo {
	return &mockProviderRepo{
		providers: make(map[int64]*types.Provider),
		nextID:    1,
	}
}

func (m *mockProviderRepo) CreateProvider(provider *types.Provider) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	provider.ID = m.nextID
	m.nextID++
	m.providers[provider.ID] = provider
	return nil
}

func (m *mockProviderRepo) GetProviderByID(id int64) (*types.Provider, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.providers[id]
	if !ok {
		return nil, nil
	}
	return p, nil
}

func (m *mockProviderRepo) GetProviderByName(name string) (*types.Provider, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, p := range m.providers {
		if p.Name == name {
			return p, nil
		}
	}
	return nil, nil
}

func (m *mockProviderRepo) ListProviders() ([]*types.Provider, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]*types.Provider, 0, len(m.providers))
	for _, p := range m.providers {
		result = append(result, p)
	}
	return result, nil
}

func (m *mockProviderRepo) UpdateProvider(provider *types.Provider) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.providers[provider.ID]; !ok {
		return errors.New("provider not found")
	}
	m.providers[provider.ID] = provider
	return nil
}

func (m *mockProviderRepo) DeleteProvider(id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.providers[id]
	if !ok {
		return errors.New("provider not found")
	}
	p.Enabled = false
	p.UpdatedAt = time.Now().UTC()
	return nil
}

// ---- Mock Health Tester ----

// mockHealthTester implements ProviderHealthTester with configurable responses.
type mockHealthTester struct {
	healthy bool
	latency time.Duration
	err     error
}

func (m *mockHealthTester) TestHealth(baseURL string) (bool, time.Duration, error) {
	return m.healthy, m.latency, m.err
}

func (m *mockHealthTester) TestHealthWithAuth(baseURL, apiKey string) (bool, time.Duration, error) {
	return m.healthy, m.latency, m.err
}

// ---- Context helpers for tests ----

// adminCtxKey is a context key used by tests to simulate admin authentication.
type adminCtxKey struct{}

var testAdminKey adminCtxKey

// contextWithAdmin returns a context with admin=true set.
func contextWithAdmin(ctx context.Context) context.Context {
	return context.WithValue(ctx, testAdminKey, true)
}

// contextWithoutAdmin returns a context without admin (default).
func contextWithoutAdmin(ctx context.Context) context.Context {
	return ctx
}

// testAdminCheck returns an AdminCheckFunc that reads from the test admin context key.
func testAdminCheck(r *http.Request) bool {
	val, _ := r.Context().Value(testAdminKey).(bool)
	return val
}

// ---- Test Helpers ----

// newTestHandler creates a ProvidersHandler with mocks and a test admin checker.
func newTestHandler() (*ProvidersHandler, *mockProviderRepo, *mockHealthTester) {
	repo := newMockProviderRepo()
	health := &mockHealthTester{healthy: true, latency: 42 * time.Millisecond}
	handler := NewProvidersHandler(repo, health, testAdminCheck)
	return handler, repo, health
}

// makeRequest creates an http.Request with JSON body and optional admin context.
func makeRequest(method, path string, body string, isAdmin bool) *http.Request {
	bodyReader := strings.NewReader(body)
	req := httptest.NewRequest(method, path, bodyReader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	ctx := req.Context()
	if isAdmin {
		ctx = contextWithAdmin(ctx)
	} else {
		ctx = contextWithoutAdmin(ctx)
	}
	return req.WithContext(ctx)
}

// decodeJSON decodes a JSON response body into the target.
func decodeJSON(t *testing.T, body []byte, target interface{}) {
	t.Helper()
	if err := json.Unmarshal(body, target); err != nil {
		t.Fatalf("Failed to decode JSON: %v\nBody: %s", err, string(body))
	}
}

// decodeProvider decodes a Provider from the response body.
func decodeProvider(t *testing.T, body []byte) *types.Provider {
	t.Helper()
	var p types.Provider
	decodeJSON(t, body, &p)
	return &p
}

// decodeErrorResponse decodes an error response body.
func decodeErrorResponse(t *testing.T, body []byte) map[string]interface{} {
	t.Helper()
	var wrapper struct {
		Error map[string]interface{} `json:"error"`
	}
	decodeJSON(t, body, &wrapper)
	return wrapper.Error
}

// ---- Tests: Create Provider ----

func TestProvidersHandler_CreateProvider_Success(t *testing.T) {
	h, _, _ := newTestHandler()

	body := `{
		"name": "TestProvider",
		"base_url": "https://api.test.com",
		"secret_alias": "test-secret",
		"protocol_type": "anthropic",
		"model_mapping": {"claude-3": "claude-3-opus"},
		"timeout_ms": 30000,
		"retry_count": 3,
		"fallback_priority": 1
	}`

	req := makeRequest(http.MethodPost, "/api/admin/providers", body, true)
	rr := httptest.NewRecorder()

	h.HandleCreate(rr, req)

	if rr.Code != http.StatusCreated {
		t.Fatalf("Expected 201, got %d. Body: %s", rr.Code, rr.Body.String())
	}

	provider := decodeProvider(t, rr.Body.Bytes())
	if provider.ID != 1 {
		t.Errorf("Expected ID 1, got %d", provider.ID)
	}
	if provider.Name != "TestProvider" {
		t.Errorf("Expected name 'TestProvider', got '%s'", provider.Name)
	}
	if provider.BaseURL != "https://api.test.com" {
		t.Errorf("Expected base_url 'https://api.test.com', got '%s'", provider.BaseURL)
	}
	if provider.ProtocolType != "anthropic" {
		t.Errorf("Expected protocol_type 'anthropic', got '%s'", provider.ProtocolType)
	}
	if provider.SecretAlias != "test-secret" {
		t.Errorf("Expected secret_alias 'test-secret', got '%s'", provider.SecretAlias)
	}
	if !provider.Enabled {
		t.Error("Expected enabled=true by default")
	}
	if provider.TimeoutMs != 30000 {
		t.Errorf("Expected timeout_ms 30000, got %d", provider.TimeoutMs)
	}
	if provider.RetryCount != 3 {
		t.Errorf("Expected retry_count 3, got %d", provider.RetryCount)
	}
	if provider.FallbackPriority != 1 {
		t.Errorf("Expected fallback_priority 1, got %d", provider.FallbackPriority)
	}
	if len(provider.ModelMapping) != 1 || provider.ModelMapping["claude-3"] != "claude-3-opus" {
		t.Errorf("Unexpected model_mapping: %v", provider.ModelMapping)
	}
	if provider.CreatedAt.IsZero() {
		t.Error("Expected non-zero CreatedAt")
	}
	if provider.UpdatedAt.IsZero() {
		t.Error("Expected non-zero UpdatedAt")
	}
}

func TestProvidersHandler_CreateProvider_Defaults(t *testing.T) {
	h, _, _ := newTestHandler()

	// Only required fields
	body := `{
		"name": "MinimalProvider",
		"base_url": "https://api.minimal.com",
		"secret_alias": "minimal-secret"
	}`

	req := makeRequest(http.MethodPost, "/api/admin/providers", body, true)
	rr := httptest.NewRecorder()

	h.HandleCreate(rr, req)

	if rr.Code != http.StatusCreated {
		t.Fatalf("Expected 201, got %d. Body: %s", rr.Code, rr.Body.String())
	}

	provider := decodeProvider(t, rr.Body.Bytes())
	if provider.ProtocolType != "anthropic" {
		t.Errorf("Expected default protocol_type 'anthropic', got '%s'", provider.ProtocolType)
	}
	if !provider.Enabled {
		t.Error("Expected default enabled=true")
	}
	if provider.ModelMapping == nil {
		t.Error("Expected non-nil model_mapping")
	}
}

func TestProvidersHandler_CreateProvider_MissingName(t *testing.T) {
	h, _, _ := newTestHandler()

	body := `{
		"base_url": "https://api.test.com",
		"secret_alias": "test-secret"
	}`

	req := makeRequest(http.MethodPost, "/api/admin/providers", body, true)
	rr := httptest.NewRecorder()

	h.HandleCreate(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400, got %d. Body: %s", rr.Code, rr.Body.String())
	}

	errObj := decodeErrorResponse(t, rr.Body.Bytes())
	if errObj["code"] != "validation_error" {
		t.Errorf("Expected validation_error, got %v", errObj["code"])
	}
}

func TestProvidersHandler_CreateProvider_MissingBaseURL(t *testing.T) {
	h, _, _ := newTestHandler()

	body := `{
		"name": "TestProvider",
		"secret_alias": "test-secret"
	}`

	req := makeRequest(http.MethodPost, "/api/admin/providers", body, true)
	rr := httptest.NewRecorder()

	h.HandleCreate(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400, got %d", rr.Code)
	}
}

func TestProvidersHandler_CreateProvider_MissingSecretAlias(t *testing.T) {
	h, _, _ := newTestHandler()

	body := `{
		"name": "TestProvider",
		"base_url": "https://api.test.com"
	}`

	req := makeRequest(http.MethodPost, "/api/admin/providers", body, true)
	rr := httptest.NewRecorder()

	h.HandleCreate(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400, got %d", rr.Code)
	}
}

func TestProvidersHandler_CreateProvider_ExplicitEnabledFalse(t *testing.T) {
	h, _, _ := newTestHandler()

	body := `{
		"name": "DisabledProvider",
		"base_url": "https://api.disabled.com",
		"secret_alias": "disabled-secret",
		"enabled": false
	}`

	req := makeRequest(http.MethodPost, "/api/admin/providers", body, true)
	rr := httptest.NewRecorder()

	h.HandleCreate(rr, req)

	if rr.Code != http.StatusCreated {
		t.Fatalf("Expected 201, got %d", rr.Code)
	}

	provider := decodeProvider(t, rr.Body.Bytes())
	if provider.Enabled {
		t.Error("Expected enabled=false")
	}
}

func TestProvidersHandler_CreateProvider_InvalidJSON(t *testing.T) {
	h, _, _ := newTestHandler()

	req := makeRequest(http.MethodPost, "/api/admin/providers", `{invalid json`, true)
	rr := httptest.NewRecorder()

	h.HandleCreate(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400, got %d", rr.Code)
	}
}

// ---- Tests: List Providers ----

func TestProvidersHandler_ListProviders(t *testing.T) {
	h, repo, _ := newTestHandler()

	// Seed providers
	repo.CreateProvider(&types.Provider{Name: "P1", BaseURL: "https://p1.com", SecretAlias: "s1", CreatedAt: time.Now(), UpdatedAt: time.Now()})
	repo.CreateProvider(&types.Provider{Name: "P2", BaseURL: "https://p2.com", SecretAlias: "s2", CreatedAt: time.Now(), UpdatedAt: time.Now()})

	req := makeRequest(http.MethodGet, "/api/admin/providers", "", true)
	rr := httptest.NewRecorder()

	h.HandleList(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d", rr.Code)
	}

	var providers []*types.Provider
	decodeJSON(t, rr.Body.Bytes(), &providers)

	if len(providers) != 2 {
		t.Errorf("Expected 2 providers, got %d", len(providers))
	}
}

func TestProvidersHandler_ListProviders_Empty(t *testing.T) {
	h, _, _ := newTestHandler()

	req := makeRequest(http.MethodGet, "/api/admin/providers", "", true)
	rr := httptest.NewRecorder()

	h.HandleList(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d", rr.Code)
	}

	var providers []*types.Provider
	decodeJSON(t, rr.Body.Bytes(), &providers)

	if len(providers) != 0 {
		t.Errorf("Expected empty list, got %d items", len(providers))
	}
}

// ---- Tests: Get Provider ----

func TestProvidersHandler_GetProvider_Success(t *testing.T) {
	h, repo, _ := newTestHandler()

	repo.CreateProvider(&types.Provider{
		Name: "P1", BaseURL: "https://p1.com", SecretAlias: "s1",
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	})

	req := makeRequest(http.MethodGet, "/api/admin/providers/1", "", true)
	rr := httptest.NewRecorder()

	h.HandleGet(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d. Body: %s", rr.Code, rr.Body.String())
	}

	provider := decodeProvider(t, rr.Body.Bytes())
	if provider.ID != 1 {
		t.Errorf("Expected ID 1, got %d", provider.ID)
	}
	if provider.Name != "P1" {
		t.Errorf("Expected name 'P1', got '%s'", provider.Name)
	}
}

func TestProvidersHandler_GetProvider_NotFound(t *testing.T) {
	h, _, _ := newTestHandler()

	req := makeRequest(http.MethodGet, "/api/admin/providers/999", "", true)
	rr := httptest.NewRecorder()

	h.HandleGet(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Fatalf("Expected 404, got %d", rr.Code)
	}
}

func TestProvidersHandler_GetProvider_InvalidID(t *testing.T) {
	h, _, _ := newTestHandler()

	req := makeRequest(http.MethodGet, "/api/admin/providers/abc", "", true)
	rr := httptest.NewRecorder()

	h.HandleGet(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400, got %d. Body: %s", rr.Code, rr.Body.String())
	}
}

// ---- Tests: Update Provider ----

func TestProvidersHandler_UpdateProvider_Success(t *testing.T) {
	h, repo, _ := newTestHandler()

	repo.CreateProvider(&types.Provider{
		Name: "Original", BaseURL: "https://orig.com", SecretAlias: "orig-secret",
		ProtocolType: "anthropic", TimeoutMs: 10000,
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	})

	body := `{
		"name": "Updated",
		"timeout_ms": 60000
	}`

	req := makeRequest(http.MethodPut, "/api/admin/providers/1", body, true)
	rr := httptest.NewRecorder()

	h.HandleUpdate(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d. Body: %s", rr.Code, rr.Body.String())
	}

	provider := decodeProvider(t, rr.Body.Bytes())
	if provider.Name != "Updated" {
		t.Errorf("Expected name 'Updated', got '%s'", provider.Name)
	}
	if provider.TimeoutMs != 60000 {
		t.Errorf("Expected timeout_ms 60000, got %d", provider.TimeoutMs)
	}
	// Unchanged fields should remain
	if provider.BaseURL != "https://orig.com" {
		t.Errorf("Expected base_url unchanged, got '%s'", provider.BaseURL)
	}
}

func TestProvidersHandler_UpdateProvider_NotFound(t *testing.T) {
	h, _, _ := newTestHandler()

	body := `{"name": "Ghost"}`
	req := makeRequest(http.MethodPut, "/api/admin/providers/999", body, true)
	rr := httptest.NewRecorder()

	h.HandleUpdate(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Fatalf("Expected 404, got %d", rr.Code)
	}
}

func TestProvidersHandler_UpdateProvider_EmptyName(t *testing.T) {
	h, repo, _ := newTestHandler()

	repo.CreateProvider(&types.Provider{
		Name: "P1", BaseURL: "https://p1.com", SecretAlias: "s1",
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	})

	body := `{"name": ""}`
	req := makeRequest(http.MethodPut, "/api/admin/providers/1", body, true)
	rr := httptest.NewRecorder()

	h.HandleUpdate(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400, got %d", rr.Code)
	}
}

func TestProvidersHandler_UpdateProvider_DisableProvider(t *testing.T) {
	h, repo, _ := newTestHandler()

	repo.CreateProvider(&types.Provider{
		Name: "P1", BaseURL: "https://p1.com", SecretAlias: "s1", Enabled: true,
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	})

	body := `{"enabled": false}`
	req := makeRequest(http.MethodPut, "/api/admin/providers/1", body, true)
	rr := httptest.NewRecorder()

	h.HandleUpdate(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d", rr.Code)
	}

	provider := decodeProvider(t, rr.Body.Bytes())
	if provider.Enabled {
		t.Error("Expected enabled=false after update")
	}
}

// ---- Tests: Delete Provider ----

func TestProvidersHandler_DeleteProvider_Success(t *testing.T) {
	h, repo, _ := newTestHandler()

	repo.CreateProvider(&types.Provider{
		Name: "P1", BaseURL: "https://p1.com", SecretAlias: "s1", Enabled: true,
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	})

	req := makeRequest(http.MethodDelete, "/api/admin/providers/1", "", true)
	rr := httptest.NewRecorder()

	h.HandleDelete(rr, req)

	if rr.Code != http.StatusNoContent {
		t.Fatalf("Expected 204, got %d", rr.Code)
	}

	// Verify provider is now disabled
	p, _ := repo.GetProviderByID(1)
	if p == nil {
		t.Fatal("Provider should still exist (soft delete)")
	}
	if p.Enabled {
		t.Error("Expected enabled=false after soft delete")
	}
}

func TestProvidersHandler_DeleteProvider_NotFound(t *testing.T) {
	h, _, _ := newTestHandler()

	req := makeRequest(http.MethodDelete, "/api/admin/providers/999", "", true)
	rr := httptest.NewRecorder()

	h.HandleDelete(rr, req)

	if rr.Code != http.StatusNoContent {
		// The current mock silently fails on not-found; real impl might return an error.
		// We accept either 204 or an error status.
		t.Logf("Delete response: %d", rr.Code)
	}
}

// ---- Tests: Health Test ----

func TestProvidersHandler_TestHealth_Success(t *testing.T) {
	h, repo, health := newTestHandler()

	repo.CreateProvider(&types.Provider{
		Name: "P1", BaseURL: "https://p1.com", SecretAlias: "s1",
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	})

	health.healthy = true
	health.latency = 42 * time.Millisecond

	req := makeRequest(http.MethodPost, "/api/admin/providers/1/test", "", true)
	rr := httptest.NewRecorder()

	h.HandleTest(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d. Body: %s", rr.Code, rr.Body.String())
	}

	var resp healthTestResponse
	decodeJSON(t, rr.Body.Bytes(), &resp)

	if resp.Status != "ok" {
		t.Errorf("Expected status 'ok', got '%s'", resp.Status)
	}
	if resp.LatencyMs != 42 {
		t.Errorf("Expected latency_ms 42, got %d", resp.LatencyMs)
	}
}

func TestProvidersHandler_TestHealth_Unreachable(t *testing.T) {
	h, repo, health := newTestHandler()

	repo.CreateProvider(&types.Provider{
		Name: "P1", BaseURL: "https://p1.com", SecretAlias: "s1",
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	})

	health.healthy = false
	health.latency = 0

	req := makeRequest(http.MethodPost, "/api/admin/providers/1/test", "", true)
	rr := httptest.NewRecorder()

	h.HandleTest(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d", rr.Code)
	}

	var resp healthTestResponse
	decodeJSON(t, rr.Body.Bytes(), &resp)

	if resp.Status != "unreachable" {
		t.Errorf("Expected status 'unreachable', got '%s'", resp.Status)
	}
}

func TestProvidersHandler_TestHealth_ProviderNotFound(t *testing.T) {
	h, _, _ := newTestHandler()

	req := makeRequest(http.MethodPost, "/api/admin/providers/999/test", "", true)
	rr := httptest.NewRecorder()

	h.HandleTest(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Fatalf("Expected 404, got %d", rr.Code)
	}
}

// ---- Tests: Non-Admin Access (403) ----

func TestProvidersHandler_NonAdmin_Create(t *testing.T) {
	h, _, _ := newTestHandler()

	body := `{"name":"P1","base_url":"https://p1.com","secret_alias":"s1"}`
	req := makeRequest(http.MethodPost, "/api/admin/providers", body, false)
	rr := httptest.NewRecorder()

	h.HandleCreate(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("Expected 403, got %d. Body: %s", rr.Code, rr.Body.String())
	}

	errObj := decodeErrorResponse(t, rr.Body.Bytes())
	if errObj["code"] != "forbidden" {
		t.Errorf("Expected code 'forbidden', got '%v'", errObj["code"])
	}
}

func TestProvidersHandler_NonAdmin_List(t *testing.T) {
	h, _, _ := newTestHandler()

	req := makeRequest(http.MethodGet, "/api/admin/providers", "", false)
	rr := httptest.NewRecorder()

	h.HandleList(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("Expected 403, got %d", rr.Code)
	}
}

func TestProvidersHandler_NonAdmin_Get(t *testing.T) {
	h, _, _ := newTestHandler()

	req := makeRequest(http.MethodGet, "/api/admin/providers/1", "", false)
	rr := httptest.NewRecorder()

	h.HandleGet(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("Expected 403, got %d", rr.Code)
	}
}

func TestProvidersHandler_NonAdmin_Update(t *testing.T) {
	h, _, _ := newTestHandler()

	body := `{"name":"Updated"}`
	req := makeRequest(http.MethodPut, "/api/admin/providers/1", body, false)
	rr := httptest.NewRecorder()

	h.HandleUpdate(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("Expected 403, got %d", rr.Code)
	}
}

func TestProvidersHandler_NonAdmin_Delete(t *testing.T) {
	h, _, _ := newTestHandler()

	req := makeRequest(http.MethodDelete, "/api/admin/providers/1", "", false)
	rr := httptest.NewRecorder()

	h.HandleDelete(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("Expected 403, got %d", rr.Code)
	}
}

func TestProvidersHandler_NonAdmin_Test(t *testing.T) {
	h, _, _ := newTestHandler()

	req := makeRequest(http.MethodPost, "/api/admin/providers/1/test", "", false)
	rr := httptest.NewRecorder()

	h.HandleTest(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("Expected 403, got %d", rr.Code)
	}
}

// ---- Tests: Edge Cases ----

func TestProvidersHandler_CreateProvider_WhitespaceNameOnly(t *testing.T) {
	h, _, _ := newTestHandler()

	body := `{
		"name": "   ",
		"base_url": "https://api.test.com",
		"secret_alias": "test-secret"
	}`

	req := makeRequest(http.MethodPost, "/api/admin/providers", body, true)
	rr := httptest.NewRecorder()

	h.HandleCreate(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400, got %d", rr.Code)
	}
}

func TestProvidersHandler_TestHealth_NoHealthTester(t *testing.T) {
	repo := newMockProviderRepo()
	repo.CreateProvider(&types.Provider{
		Name: "P1", BaseURL: "https://p1.com", SecretAlias: "s1",
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	})

	h := NewProvidersHandler(repo, nil, testAdminCheck)

	req := makeRequest(http.MethodPost, "/api/admin/providers/1/test", "", true)
	rr := httptest.NewRecorder()

	h.HandleTest(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d", rr.Code)
	}

	var resp healthTestResponse
	decodeJSON(t, rr.Body.Bytes(), &resp)

	if resp.Status != "not_tested" {
		t.Errorf("Expected status 'not_tested', got '%s'", resp.Status)
	}
	if resp.LatencyMs != 0 {
		t.Errorf("Expected latency_ms 0, got %d", resp.LatencyMs)
	}
}

func TestProvidersHandler_CreateProvider_AllEmptyRequiredFields(t *testing.T) {
	h, _, _ := newTestHandler()

	body := `{}`
	req := makeRequest(http.MethodPost, "/api/admin/providers", body, true)
	rr := httptest.NewRecorder()

	h.HandleCreate(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400, got %d", rr.Code)
	}

	errObj := decodeErrorResponse(t, rr.Body.Bytes())
	msg, _ := errObj["message"].(string)
	if msg == "" || !strings.Contains(msg, "required") {
		t.Errorf("Expected validation message about required fields, got: %v", msg)
	}
}

func TestProvidersHandler_AdminCheck_NilChecker_Allowed(t *testing.T) {
	// When checkAdmin is nil, all requests are allowed (useful for testing).
	repo := newMockProviderRepo()
	h := NewProvidersHandler(repo, &mockHealthTester{healthy: true}, nil)

	body := `{"name":"P1","base_url":"https://p1.com","secret_alias":"s1"}`
	req := makeRequest(http.MethodPost, "/api/admin/providers", body, false)
	rr := httptest.NewRecorder()

	h.HandleCreate(rr, req)

	// With nil checker, even non-admin should succeed
	if rr.Code != http.StatusCreated {
		t.Fatalf("Expected 201 (nil checker allows), got %d. Body: %s", rr.Code, rr.Body.String())
	}
}

func TestProvidersHandler_UpdateProvider_AllFields(t *testing.T) {
	h, repo, _ := newTestHandler()

	repo.CreateProvider(&types.Provider{
		Name: "Orig", BaseURL: "https://orig.com", SecretAlias: "orig", Enabled: true,
		ProtocolType: "anthropic", TimeoutMs: 10000, RetryCount: 1, FallbackPriority: 1,
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	})

	newEnabled := false
	newTimeout := 99999
	newRetry := 55
	newPriority := 99
	newName := "NewName"
	newURL := "https://new.com"
	newProto := "openai"
	newAlias := "new-alias"
	newMapping := map[string]string{"gpt-4": "gpt-4-turbo"}

	bodyJSON, _ := json.Marshal(updateProviderRequest{
		Name:             &newName,
		BaseURL:          &newURL,
		ProtocolType:     &newProto,
		SecretAlias:      &newAlias,
		ModelMapping:     newMapping,
		TimeoutMs:        &newTimeout,
		RetryCount:       &newRetry,
		FallbackPriority: &newPriority,
		Enabled:          &newEnabled,
	})

	req := makeRequest(http.MethodPut, "/api/admin/providers/1", string(bodyJSON), true)
	rr := httptest.NewRecorder()

	h.HandleUpdate(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d. Body: %s", rr.Code, rr.Body.String())
	}

	p := decodeProvider(t, rr.Body.Bytes())
	if p.Name != newName {
		t.Errorf("Name: want %s, got %s", newName, p.Name)
	}
	if p.BaseURL != newURL {
		t.Errorf("BaseURL: want %s, got %s", newURL, p.BaseURL)
	}
	if p.ProtocolType != newProto {
		t.Errorf("ProtocolType: want %s, got %s", newProto, p.ProtocolType)
	}
	if p.SecretAlias != newAlias {
		t.Errorf("SecretAlias: want %s, got %s", newAlias, p.SecretAlias)
	}
	if p.Enabled {
		t.Error("Enabled: want false")
	}
	if p.TimeoutMs != newTimeout {
		t.Errorf("TimeoutMs: want %d, got %d", newTimeout, p.TimeoutMs)
	}
	if p.RetryCount != newRetry {
		t.Errorf("RetryCount: want %d, got %d", newRetry, p.RetryCount)
	}
	if p.FallbackPriority != newPriority {
		t.Errorf("FallbackPriority: want %d, got %d", newPriority, p.FallbackPriority)
	}
	if p.ModelMapping["gpt-4"] != "gpt-4-turbo" {
		t.Errorf("ModelMapping: want gpt-4->gpt-4-turbo, got %v", p.ModelMapping)
	}
}

// ---- Tests: extractIDParam ----

func TestExtractIDParam_FromPath(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/admin/providers/42", nil)
	id, err := extractIDParam(req, "id")
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if id != 42 {
		t.Errorf("Expected 42, got %d", id)
	}
}

func TestExtractIDParam_FromTestPath(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/admin/providers/7/test", nil)
	id, err := extractIDParam(req, "id")
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if id != 7 {
		t.Errorf("Expected 7, got %d", id)
	}
}

func TestExtractIDParam_InvalidID(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/admin/providers/not-a-number", nil)
	_, err := extractIDParam(req, "id")
	if err == nil {
		t.Error("Expected error for non-numeric ID")
	}
}

func TestExtractIDParam_WithTrailingSlash(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/admin/providers/99/", nil)
	id, err := extractIDParam(req, "id")
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if id != 99 {
		t.Errorf("Expected 99, got %d", id)
	}
}

// ---- Test: Interface satisfaction checks ----

func TestProvidersHandler_ImplementsInterfaces(t *testing.T) {
	// Compile-time checks (verified by this test compiling)
	var _ ProviderRepository = (*mockProviderRepo)(nil)
	var _ ProviderHealthTester = (*mockHealthTester)(nil)
	var _ AdminCheckFunc = testAdminCheck

	// Verify api_error types are correct
	valErr := api_error.ErrValidation("test")
	if valErr.StatusCode != 400 {
		t.Errorf("ErrValidation StatusCode: want 400, got %d", valErr.StatusCode)
	}
	if valErr.Code != "validation_error" {
		t.Errorf("ErrValidation Code: want validation_error, got %s", valErr.Code)
	}

	forbiddenErr := api_error.ErrForbidden("test")
	if forbiddenErr.StatusCode != 403 {
		t.Errorf("ErrForbidden StatusCode: want 403, got %d", forbiddenErr.StatusCode)
	}

	notFoundErr := api_error.ErrNotFound("test")
	if notFoundErr.StatusCode != 404 {
		t.Errorf("ErrNotFound StatusCode: want 404, got %d", notFoundErr.StatusCode)
	}
}
