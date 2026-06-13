package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/example/local-ai-gateway/internal/auth"
	"github.com/example/local-ai-gateway/internal/types"
)

// mockAdminUserStore implements AdminUserStore for tests.
type mockAdminUserStore struct {
	users map[string]*types.AdminUser
}

func (m *mockAdminUserStore) GetAdminUserByUsername(username string) (*types.AdminUser, error) {
	u, ok := m.users[username]
	if !ok {
		return nil, fmt.Errorf("not found")
	}
	return u, nil
}

func setupAuthTest() (*AdminAuthHandler, *mockAdminUserStore, []byte) {
	passwordHash, err := auth.HashPassword("correct-password")
	if err != nil {
		panic(err)
	}

	store := &mockAdminUserStore{
		users: map[string]*types.AdminUser{
			"admin": {
				Username:     "admin",
				PasswordHash: passwordHash,
			},
		},
	}

	secret := []byte("test-jwt-secret-32-bytes-long!!")
	ttl := 1 * time.Hour
	handler := NewAdminAuthHandler(store, secret, ttl)

	return handler, store, secret
}

func decodeResponse(t *testing.T, body []byte) map[string]interface{} {
	t.Helper()
	var raw map[string]interface{}
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatalf("failed to decode response: %v\nBody: %s", err, string(body))
	}
	return raw
}

// ---- Login Tests ----

func TestHandleLogin_CorrectCredentials(t *testing.T) {
	handler, _, _ := setupAuthTest()

	body := strings.NewReader(`{"username":"admin","password":"correct-password"}`)
	req := httptest.NewRequest(http.MethodPost, "/auth/login", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.HandleLogin(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}

	raw := decodeResponse(t, w.Body.Bytes())
	token, ok := raw["token"].(string)
	if !ok || token == "" {
		t.Fatal("expected non-empty token string")
	}

	expiresAt, ok := raw["expires_at"].(string)
	if !ok || expiresAt == "" {
		t.Fatal("expected non-empty expires_at string")
	}

	// Verify the token is a valid JWT
	claims, err := auth.ValidateToken(token, []byte("test-jwt-secret-32-bytes-long!!"))
	if err != nil {
		t.Fatalf("generated token is not valid: %v", err)
	}
	if claims.Subject != "admin" {
		t.Errorf("token subject = %q, want admin", claims.Subject)
	}
}

func TestHandleLogin_WrongPassword(t *testing.T) {
	handler, _, _ := setupAuthTest()

	body := strings.NewReader(`{"username":"admin","password":"wrong-password"}`)
	req := httptest.NewRequest(http.MethodPost, "/auth/login", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.HandleLogin(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}

	raw := decodeResponse(t, w.Body.Bytes())
	errObj := raw["error"].(map[string]interface{})
	if errObj["code"] != "unauthorized" {
		t.Errorf("error code = %v, want unauthorized", errObj["code"])
	}
	if _, hasToken := raw["token"]; hasToken {
		t.Error("response should not contain a token on failure")
	}
}

func TestHandleLogin_NonexistentUser(t *testing.T) {
	handler, _, _ := setupAuthTest()

	body := strings.NewReader(`{"username":"nonexistent","password":"anything"}`)
	req := httptest.NewRequest(http.MethodPost, "/auth/login", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.HandleLogin(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}

	raw := decodeResponse(t, w.Body.Bytes())
	errObj := raw["error"].(map[string]interface{})
	if errObj["code"] != "unauthorized" {
		t.Errorf("error code = %v, want unauthorized", errObj["code"])
	}
}

func TestHandleLogin_MissingUsername(t *testing.T) {
	handler, _, _ := setupAuthTest()

	body := strings.NewReader(`{"password":"anything"}`)
	req := httptest.NewRequest(http.MethodPost, "/auth/login", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.HandleLogin(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
}

func TestHandleLogin_MissingPassword(t *testing.T) {
	handler, _, _ := setupAuthTest()

	body := strings.NewReader(`{"username":"admin"}`)
	req := httptest.NewRequest(http.MethodPost, "/auth/login", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.HandleLogin(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
}

func TestHandleLogin_InvalidJSON(t *testing.T) {
	handler, _, _ := setupAuthTest()

	body := strings.NewReader(`not json`)
	req := httptest.NewRequest(http.MethodPost, "/auth/login", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.HandleLogin(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
}

// ---- Refresh Tests ----

func TestHandleRefresh_ValidToken(t *testing.T) {
	handler, _, secret := setupAuthTest()

	// Generate a token within the refresh window (15 min)
	shortTTL := 14 * time.Minute
	token, err := auth.GenerateToken("admin", secret, shortTTL, false)
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/auth/refresh", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()

	handler.HandleRefresh(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}

	raw := decodeResponse(t, w.Body.Bytes())
	newToken, ok := raw["token"].(string)
	if !ok || newToken == "" {
		t.Fatal("expected non-empty token string")
	}

	// New token should differ from old
	if newToken == token {
		t.Error("new token should be different from old token")
	}

	// Verify new token is valid
	claims, err := auth.ValidateToken(newToken, secret)
	if err != nil {
		t.Fatalf("refreshed token is not valid: %v", err)
	}
	if claims.Subject != "admin" {
		t.Errorf("token subject = %q, want admin", claims.Subject)
	}
}

func TestHandleRefresh_ExpiredToken(t *testing.T) {
	handler, _, secret := setupAuthTest()

	// Generate a token that expires very quickly
	token, err := auth.GenerateToken("admin", secret, 1*time.Millisecond, false)
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}
	time.Sleep(5 * time.Millisecond) // ensure token is expired

	req := httptest.NewRequest(http.MethodPost, "/auth/refresh", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()

	handler.HandleRefresh(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}

	raw := decodeResponse(t, w.Body.Bytes())
	errObj := raw["error"].(map[string]interface{})
	if errObj["code"] != "unauthorized" {
		t.Errorf("error code = %v, want unauthorized", errObj["code"])
	}
}

func TestHandleRefresh_NoAuthorizationHeader(t *testing.T) {
	handler, _, _ := setupAuthTest()

	req := httptest.NewRequest(http.MethodPost, "/auth/refresh", nil)
	w := httptest.NewRecorder()

	handler.HandleRefresh(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

func TestHandleRefresh_InvalidHeaderFormat(t *testing.T) {
	handler, _, _ := setupAuthTest()

	req := httptest.NewRequest(http.MethodPost, "/auth/refresh", nil)
	req.Header.Set("Authorization", "NotBearer token")
	w := httptest.NewRecorder()

	handler.HandleRefresh(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

func TestHandleRefresh_WrongSecret(t *testing.T) {
	handler, _, _ := setupAuthTest()

	// Generate token with a different secret
	differentSecret := []byte("different-secret-for-testing!!!")
	token, err := auth.GenerateToken("admin", differentSecret, 14*time.Minute, false)
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/auth/refresh", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()

	handler.HandleRefresh(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

func TestHandleRefresh_TokenOutsideRefreshWindow(t *testing.T) {
	handler, _, secret := setupAuthTest()

	// Token with 1 hour TTL — well outside the 15-min refresh window
	token, err := auth.GenerateToken("admin", secret, 1*time.Hour, false)
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/auth/refresh", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()

	handler.HandleRefresh(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

func TestHandleRefresh_ExtendsExpiry(t *testing.T) {
	handler, _, secret := setupAuthTest()

	shortTTL := 14 * time.Minute
	token, err := auth.GenerateToken("admin", secret, shortTTL, false)
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/auth/refresh", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()

	handler.HandleRefresh(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}

	raw := decodeResponse(t, w.Body.Bytes())
	expiresAtStr, ok := raw["expires_at"].(string)
	if !ok {
		t.Fatal("expected expires_at in response")
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, expiresAtStr)
	if err != nil {
		t.Fatalf("failed to parse expires_at: %v", err)
	}

	// New expiry should be roughly 1 hour from now (handler's tokenTTL)
	expectedMin := time.Now().Add(59 * time.Minute) // allow 1min for test execution
	if expiresAt.Before(expectedMin) {
		t.Errorf("expires_at %v too close to now, expected ~1h from now", expiresAt)
	}
}

// ---- NewAdminAuthHandler ----

func TestNewAdminAuthHandler_StoresDependencies(t *testing.T) {
	store := &mockAdminUserStore{}
	secret := []byte("secret")
	ttl := 30 * time.Minute

	handler := NewAdminAuthHandler(store, secret, ttl)

	if handler.store != store {
		t.Error("handler did not store the provided AdminUserStore")
	}
	if handler.tokenTTL != ttl {
		t.Errorf("tokenTTL = %v, want %v", handler.tokenTTL, ttl)
	}
}
