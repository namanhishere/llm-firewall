package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/example/local-ai-gateway/internal/auth"
	"github.com/example/local-ai-gateway/internal/types"
)

// mockUserStore implements UserStore for testing.
type mockUserStore struct {
	users      map[string]*types.User      // hash → user
	adminUsers map[string]*types.AdminUser  // username → admin user
}

func newMockUserStore() *mockUserStore {
	return &mockUserStore{
		users:      make(map[string]*types.User),
		adminUsers: make(map[string]*types.AdminUser),
	}
}

func (m *mockUserStore) GetUserByAPITokenHash(hash string) (*types.User, error) {
	user, ok := m.users[hash]
	if !ok {
		return nil, nil
	}
	return user, nil
}

func (m *mockUserStore) GetAdminUserByUsername(username string) (*types.AdminUser, error) {
	admin, ok := m.adminUsers[username]
	if !ok {
		return nil, nil
	}
	return admin, nil
}

func (m *mockUserStore) GetAdminUserByID(id int64) (*types.AdminUser, error) {
	for _, admin := range m.adminUsers {
		if admin.ID == id {
			return admin, nil
		}
	}
	return nil, nil
}

// statusHandler writes 200 with the context user info.
var statusHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	userOk := r.Context().Value(CtxKeyUser) != nil
	isAdmin := IsAdminFromContext(r.Context())

	if !userOk {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"authenticated":false}`))
		return
	}

	if isAdmin {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"authenticated":true,"is_admin":true}`))
	} else {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"authenticated":true,"is_admin":false}`))
	}
})

// ---- Helpers ----

func newAuthMiddleware(store UserStore, sessionStore SessionStore, sm *auth.SessionManager, jwtSecret []byte) *AuthMiddleware {
	return NewAuthMiddleware(store, sessionStore, sm, jwtSecret)
}

func makeRequest(mw *AuthMiddleware, method string, path string, headers map[string]string) *httptest.ResponseRecorder {
	var handler http.Handler = statusHandler
	handler = mw.Authenticate(handler)

	req := httptest.NewRequest(method, path, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

// ---- Test: No token → 401 ----

func TestAuthenticate_NoToken_Returns401(t *testing.T) {
	store := newMockUserStore()
	mw := newAuthMiddleware(store, nil, nil, []byte("secret"))

	rec := makeRequest(mw, "GET", "/v1/chat", nil)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "error") {
		t.Errorf("expected Anthropic-compatible JSON error, got %s", rec.Body.String())
	}
}

// ---- Test: Valid gw_ API token → 200, user in context ----

func TestAuthenticate_ValidAPIToken_AttachesUser(t *testing.T) {
	store := newMockUserStore()
	rawToken, hash, err := auth.GenerateAPIToken()
	if err != nil {
		t.Fatalf("failed to generate API token: %v", err)
	}
	store.users[hash] = &types.User{Username: "testuser", APITokenHash: hash, Enabled: true}

	mw := newAuthMiddleware(store, nil, nil, []byte("secret"))

	rec := makeRequest(mw, "POST", "/v1/chat", map[string]string{
		"x-api-key": rawToken,
	})

	if rec.Code != http.StatusOK {
		t.Errorf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"authenticated":true`) {
		t.Errorf("expected authenticated user in context, got %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"is_admin":false`) {
		t.Errorf("expected is_admin=false, got %s", rec.Body.String())
	}
}

// ---- Test: Valid gw_ API token via Authorization header ----

func TestAuthenticate_ValidAPIToken_Bearer_AttachesUser(t *testing.T) {
	store := newMockUserStore()
	rawToken, hash, err := auth.GenerateAPIToken()
	if err != nil {
		t.Fatalf("failed to generate API token: %v", err)
	}
	store.users[hash] = &types.User{Username: "testuser", APITokenHash: hash, Enabled: true}

	mw := newAuthMiddleware(store, nil, nil, []byte("secret"))

	rec := makeRequest(mw, "POST", "/v1/chat", map[string]string{
		"Authorization": "Bearer " + rawToken,
	})

	if rec.Code != http.StatusOK {
		t.Errorf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"authenticated":true`) {
		t.Errorf("expected authenticated user in context, got %s", rec.Body.String())
	}
}

// ---- Test: Invalid gw_ token (not in store) → 401 ----

func TestAuthenticate_InvalidAPIToken_Returns401(t *testing.T) {
	store := newMockUserStore()
	// Generate a token but don't add it to the store
	rawToken, _, err := auth.GenerateAPIToken()
	if err != nil {
		t.Fatalf("failed to generate API token: %v", err)
	}

	mw := newAuthMiddleware(store, nil, nil, []byte("secret"))

	rec := makeRequest(mw, "POST", "/v1/chat", map[string]string{
		"x-api-key": rawToken,
	})

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "error") {
		t.Errorf("expected error JSON, got %s", rec.Body.String())
	}
}

// ---- Test: Valid JWT → 200, admin user in context ----

func TestAuthenticate_ValidJWT_AttachesAdminUser(t *testing.T) {
	store := newMockUserStore()
	secret := []byte("super-secret-key")
	store.adminUsers["admin"] = &types.AdminUser{Username: "admin"}

	token, err := auth.GenerateToken("admin", secret, 1*time.Hour, false)
	if err != nil {
		t.Fatalf("failed to generate JWT: %v", err)
	}

	mw := newAuthMiddleware(store, nil, nil, secret)

	rec := makeRequest(mw, "GET", "/admin/users", map[string]string{
		"Authorization": "Bearer " + token,
	})

	if rec.Code != http.StatusOK {
		t.Errorf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"authenticated":true`) {
		t.Errorf("expected authenticated user in context, got %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"is_admin":true`) {
		t.Errorf("expected is_admin=true, got %s", rec.Body.String())
	}
}

// ---- Test: Expired JWT → 401 ----

func TestAuthenticate_ExpiredJWT_Returns401(t *testing.T) {
	store := newMockUserStore()
	secret := []byte("super-secret-key")
	store.adminUsers["admin"] = &types.AdminUser{Username: "admin"}

	// Generate a token that expired 1 hour ago
	token, err := auth.GenerateToken("admin", secret, -1*time.Hour, false)
	if err != nil {
		t.Fatalf("failed to generate JWT: %v", err)
	}

	mw := newAuthMiddleware(store, nil, nil, secret)

	rec := makeRequest(mw, "GET", "/admin/users", map[string]string{
		"Authorization": "Bearer " + token,
	})

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d: %s", rec.Code, rec.Body.String())
	}
}

// ---- Test: Tampered JWT → 401 ----

func TestAuthenticate_TamperedJWT_Returns401(t *testing.T) {
	store := newMockUserStore()
	secret := []byte("super-secret-key")
	store.adminUsers["admin"] = &types.AdminUser{Username: "admin"}

	token, err := auth.GenerateToken("admin", secret, 1*time.Hour, false)
	if err != nil {
		t.Fatalf("failed to generate JWT: %v", err)
	}

	// Tamper with the payload by changing one character
	parts := strings.Split(token, ".")
	// Flip a character in the payload (middle segment)
	payload := []byte(parts[1])
	if len(payload) > 3 {
		if payload[2] == 'A' {
			payload[2] = 'B'
		} else {
			payload[2] = 'A'
		}
	}
	parts[1] = string(payload)
	tamperedToken := strings.Join(parts, ".")

	mw := newAuthMiddleware(store, nil, nil, secret)

	rec := makeRequest(mw, "GET", "/admin/users", map[string]string{
		"Authorization": "Bearer " + tamperedToken,
	})

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for tampered token, got %d: %s", rec.Code, rec.Body.String())
	}
}

// ---- Test: /health path → passes through without token ----

func TestAuthenticate_HealthPath_PassesThrough(t *testing.T) {
	store := newMockUserStore()
	mw := newAuthMiddleware(store, nil, nil, []byte("secret"))

	rec := makeRequest(mw, "GET", "/health", nil)

	if rec.Code != http.StatusOK {
		t.Errorf("expected 200 for /health, got %d: %s", rec.Code, rec.Body.String())
	}
}

// ---- Test: /health path with token → still passes through ----

func TestAuthenticate_HealthPathWithToken_PassesThrough(t *testing.T) {
	store := newMockUserStore()
	rawToken, hash, err := auth.GenerateAPIToken()
	if err != nil {
		t.Fatalf("failed to generate API token: %v", err)
	}
	store.users[hash] = &types.User{Username: "testuser", APITokenHash: hash}
	mw := newAuthMiddleware(store, nil, nil, []byte("secret"))

	rec := makeRequest(mw, "GET", "/health", map[string]string{
		"x-api-key": rawToken,
	})

	if rec.Code != http.StatusOK {
		t.Errorf("expected 200 for /health, got %d: %s", rec.Code, rec.Body.String())
	}
}

// ---- Test: RequireAdmin blocks non-admin user → 403 ----

func TestRequireAdmin_NonAdminUser_Returns403(t *testing.T) {
	store := newMockUserStore()
	rawToken, hash, err := auth.GenerateAPIToken()
	if err != nil {
		t.Fatalf("failed to generate API token: %v", err)
	}
	store.users[hash] = &types.User{Username: "testuser", APITokenHash: hash}

	mw := newAuthMiddleware(store, nil, nil, []byte("secret"))

	// Chain: Authenticate → RequireAdmin → handler
	handler := RequireAdmin(statusHandler)
	handler = mw.Authenticate(handler)

	req := httptest.NewRequest("GET", "/admin/secrets", nil)
	req.Header.Set("x-api-key", rawToken)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
}

// ---- Test: Valid JWT + RequireAdmin → 200 ----

func TestRequireAdmin_AdminUser_Returns200(t *testing.T) {
	store := newMockUserStore()
	secret := []byte("super-secret-key")
	store.adminUsers["admin"] = &types.AdminUser{Username: "admin"}

	token, err := auth.GenerateToken("admin", secret, 1*time.Hour, false)
	if err != nil {
		t.Fatalf("failed to generate JWT: %v", err)
	}

	mw := newAuthMiddleware(store, nil, nil, secret)

	// Chain: Authenticate → RequireAdmin → handler
	handler := RequireAdmin(statusHandler)
	handler = mw.Authenticate(handler)

	req := httptest.NewRequest("GET", "/admin/secrets", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"is_admin":true`) {
		t.Errorf("expected is_admin=true, got %s", rec.Body.String())
	}
}

// ---- Test: RequireAuth with no user in context → 401 ----

func TestRequireAuth_NoUser_Returns401(t *testing.T) {
	handler := RequireAuth(statusHandler)

	req := httptest.NewRequest("GET", "/protected", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d: %s", rec.Code, rec.Body.String())
	}
}

// ---- Test: RequireAuth with user in context → 200 ----

func TestRequireAuth_WithUser_Returns200(t *testing.T) {
	handler := RequireAuth(statusHandler)

	req := httptest.NewRequest("GET", "/protected", nil)
	// Manually set user in context to simulate Authenticate having run
	ctx := req.Context()
	ctx = contextWithUser(ctx, &types.User{Username: "testuser"})
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
}

// ---- Test: JWT with wrong secret → 401 ----

func TestAuthenticate_WrongSecret_Returns401(t *testing.T) {
	store := newMockUserStore()
	store.adminUsers["admin"] = &types.AdminUser{Username: "admin"}

	// Generate token with secret "correct-key"
	token, err := auth.GenerateToken("admin", []byte("correct-key"), 1*time.Hour, false)
	if err != nil {
		t.Fatalf("failed to generate JWT: %v", err)
	}

	// But use a different secret in the middleware
	mw := newAuthMiddleware(store, nil, nil, []byte("different-key"))

	rec := makeRequest(mw, "GET", "/admin/users", map[string]string{
		"Authorization": "Bearer " + token,
	})

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d: %s", rec.Code, rec.Body.String())
	}
}

// ---- Test: JWT admin user not in store → 401 ----

func TestAuthenticate_JWTAdminNotFound_Returns401(t *testing.T) {
	store := newMockUserStore()
	secret := []byte("super-secret-key")
	// Admin "admin" is NOT added to the store

	token, err := auth.GenerateToken("admin", secret, 1*time.Hour, false)
	if err != nil {
		t.Fatalf("failed to generate JWT: %v", err)
	}

	mw := newAuthMiddleware(store, nil, nil, secret)

	rec := makeRequest(mw, "GET", "/admin/users", map[string]string{
		"Authorization": "Bearer " + token,
	})

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for unknown admin, got %d: %s", rec.Code, rec.Body.String())
	}
}

// ---- Test: Unrecognized token format → 401 ----

func TestAuthenticate_UnknownTokenFormat_Returns401(t *testing.T) {
	store := newMockUserStore()
	mw := newAuthMiddleware(store, nil, nil, []byte("secret"))

	rec := makeRequest(mw, "GET", "/v1/chat", map[string]string{
		"Authorization": "Bearer notavalidjwt.nordots",
	})

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d: %s", rec.Code, rec.Body.String())
	}
}

// ---- Test: Context helpers ----

func TestGetUserFromContext_NilContext_ReturnsFalse(t *testing.T) {
	ctx := contextWithoutUser()
	_, ok := GetUserFromContext(ctx)
	if ok {
		t.Error("expected false for empty context")
	}
}

func TestGetUserFromContext_WithUser_ReturnsUser(t *testing.T) {
	expectedUser := &types.User{Username: "bob"}
	ctx := contextWithUser(contextWithoutUser(), expectedUser)
	user, ok := GetUserFromContext(ctx)
	if !ok {
		t.Fatal("expected user in context")
	}
	if user != expectedUser {
		t.Errorf("expected user %v, got %v", expectedUser, user)
	}
}

func TestIsAdminFromContext_NotAdmin_ReturnsFalse(t *testing.T) {
	ctx := contextWithoutUser()
	if IsAdminFromContext(ctx) {
		t.Error("expected false for empty context")
	}
}

func TestIsAdminFromContext_AdminUser_ReturnsTrue(t *testing.T) {
	ctx := contextWithUserAndAdmin(contextWithoutUser(), &types.AdminUser{Username: "admin"}, true)
	if !IsAdminFromContext(ctx) {
		t.Error("expected true for admin context")
	}
}

// ---- Context helper functions (for test use only) ----

func contextWithoutUser() context.Context {
	return context.Background()
}

func contextWithUser(ctx context.Context, user interface{}) context.Context {
	ctx = context.WithValue(ctx, CtxKeyUser, user)
	ctx = context.WithValue(ctx, CtxKeyIsAdmin, false)
	return ctx
}

func contextWithUserAndAdmin(ctx context.Context, user interface{}, isAdmin bool) context.Context {
	ctx = context.WithValue(ctx, CtxKeyUser, user)
	ctx = context.WithValue(ctx, CtxKeyIsAdmin, isAdmin)
	return ctx
}
