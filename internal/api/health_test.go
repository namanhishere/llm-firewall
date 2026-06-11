package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// mockDB is a controllable HealthChecker for tests.
type mockDB struct {
	pingErr error
}

func (m *mockDB) Ping(ctx context.Context) error {
	return m.pingErr
}

// ---- Shallow health checks ----

func TestHealthHandler_Shallow_NoQuery(t *testing.T) {
	h := NewHealthHandler(nil, nil, nil)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/health", nil)

	h.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp["status"] != "ok" {
		t.Errorf("status = %q, want ok", resp["status"])
	}
}

func TestHealthHandler_Shallow_DeepFalse(t *testing.T) {
	h := NewHealthHandler(nil, nil, nil)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/health?deep=false", nil)

	h.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)
	if resp["status"] != "ok" {
		t.Errorf("status = %q, want ok", resp["status"])
	}
}

func TestHealthHandler_Shallow_DeepGarbage(t *testing.T) {
	h := NewHealthHandler(nil, nil, nil)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/health?deep=1", nil)

	h.ServeHTTP(w, r)

	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)
	if resp["status"] != "ok" {
		t.Errorf("status = %q, want ok", resp["status"])
	}
}

// ---- Deep health checks ----

func TestHealthHandler_Deep_DBHealthy_ProvidersHealthy(t *testing.T) {
	db := &mockDB{} // no error = healthy
	check := func(name, baseURL string) (bool, time.Duration, error) {
		return true, 5 * time.Millisecond, nil
	}
	providers := []ProviderInfo{
		{Name: "anthropic", BaseURL: "https://api.anthropic.com"},
		{Name: "openai", BaseURL: "https://api.openai.com"},
	}
	h := NewHealthHandler(db, providers, check)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/health?deep=true", nil)

	h.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp["status"] != "ok" {
		t.Errorf("status = %q, want ok", resp["status"])
	}
	if resp["db"] != "ok" {
		t.Errorf("db = %q, want ok", resp["db"])
	}
	providersMap, ok := resp["providers"].(map[string]interface{})
	if !ok {
		t.Fatal("providers missing or wrong type")
	}
	if providersMap["anthropic"] != "ok" {
		t.Errorf("providers.anthropic = %q, want ok", providersMap["anthropic"])
	}
	if providersMap["openai"] != "ok" {
		t.Errorf("providers.openai = %q, want ok", providersMap["openai"])
	}
}

func TestHealthHandler_Deep_DBError_Still200(t *testing.T) {
	db := &mockDB{pingErr: errors.New("connection refused")}
	h := NewHealthHandler(db, nil, nil)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/health?deep=true", nil)

	h.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d (must be 200 even on DB failure)", w.Code, http.StatusOK)
	}

	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)
	if resp["status"] != "ok" {
		t.Errorf("status = %q, want ok", resp["status"])
	}
	if resp["db"] != "error" {
		t.Errorf("db = %q, want error", resp["db"])
	}
}

func TestHealthHandler_Deep_ProviderUnreachable(t *testing.T) {
	check := func(name, baseURL string) (bool, time.Duration, error) {
		return false, 0, fmt.Errorf("%s: timeout", name)
	}
	providers := []ProviderInfo{
		{Name: "unstable-llm", BaseURL: "https://unstable.example.com"},
	}
	h := NewHealthHandler(nil, providers, check)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/health?deep=true", nil)

	h.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}

	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)
	providersMap := resp["providers"].(map[string]interface{})
	if providersMap["unstable-llm"] != "unreachable" {
		t.Errorf("providers.unstable-llm = %q, want unreachable", providersMap["unstable-llm"])
	}
}

func TestHealthHandler_Deep_NoDB(t *testing.T) {
	// No DB injected (nil) — db field should be empty string (zero value)
	check := func(name, baseURL string) (bool, time.Duration, error) {
		return true, 0, nil
	}
	providers := []ProviderInfo{{Name: "foo", BaseURL: "https://foo.example.com"}}
	h := NewHealthHandler(nil, providers, check)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/health?deep=true", nil)

	h.ServeHTTP(w, r)

	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)
	if v, ok := resp["db"]; ok && v != "" {
		t.Errorf("db = %q, want empty or absent when no DB set", v)
	}
}

func TestHealthHandler_Deep_NoProviders(t *testing.T) {
	db := &mockDB{}
	h := NewHealthHandler(db, nil, nil)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/health?deep=true", nil)

	h.ServeHTTP(w, r)

	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)
	if resp["db"] != "ok" {
		t.Errorf("db = %q, want ok", resp["db"])
	}
	// providers should be empty map, not nil (initialized via make in handler)
	prov, _ := resp["providers"].(map[string]interface{})
	if len(prov) != 0 {
		t.Errorf("providers should be empty map, got %v", prov)
	}
}

func TestHealthHandler_Deep_MixedFailures(t *testing.T) {
	// DB healthy, one provider healthy, one unreachable
	db := &mockDB{}
	callCount := 0
	check := func(name, baseURL string) (bool, time.Duration, error) {
		callCount++
		if name == "bad-provider" {
			return false, 0, errors.New("no route to host")
		}
		return true, 1 * time.Millisecond, nil
	}
	providers := []ProviderInfo{
		{Name: "good-provider", BaseURL: "https://good.example.com"},
		{Name: "bad-provider", BaseURL: "https://bad.example.com"},
	}
	h := NewHealthHandler(db, providers, check)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/health?deep=true", nil)

	h.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}

	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)
	if resp["db"] != "ok" {
		t.Errorf("db = %q, want ok", resp["db"])
	}
	providersMap := resp["providers"].(map[string]interface{})
	if providersMap["good-provider"] != "ok" {
		t.Errorf("good-provider = %q, want ok", providersMap["good-provider"])
	}
	if providersMap["bad-provider"] != "unreachable" {
		t.Errorf("bad-provider = %q, want unreachable", providersMap["bad-provider"])
	}
}
