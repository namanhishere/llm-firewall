package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/example/local-ai-gateway/internal/types"
)

func TestProvidersHandler_TestHealth_NilSecretsManager(t *testing.T) {
	repo := newMockProviderRepo()
	repo.CreateProvider(&types.Provider{
		Name: "P1", BaseURL: "https://p1.com", SecretAlias: "s1",
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	})

	health := &mockHealthTester{healthy: true, latency: 42 * time.Millisecond}
	h := NewProvidersHandler(repo, health, testAdminCheck)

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
}

func TestProvidersHandler_TestHealth_ProviderNotFoundWithSecretsManager(t *testing.T) {
	repo := newMockProviderRepo()
	health := &mockHealthTester{healthy: true, latency: 42 * time.Millisecond}
	h := NewProvidersHandler(repo, health, testAdminCheck)

	req := makeRequest(http.MethodPost, "/api/admin/providers/999/test", "", true)
	rr := httptest.NewRecorder()

	h.HandleTest(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("Expected 404, got %d", rr.Code)
	}
}
