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

func (m *mockAdminUserStore) ResetFailedLogin(adminUserID int64) error {
	for _, u := range m.users {
		if u.ID == adminUserID {
			u.FailedLoginCount = 0
			now := time.Now()
			u.LastLoginAt = &now
			return nil
		}
	}
	return nil
}

func (m *mockAdminUserStore) IncrementFailedLogin(adminUserID int64) error {
	for _, u := range m.users {
		if u.ID == adminUserID {
			u.FailedLoginCount++
			return nil
		}
	}
	return nil
}

func (m *mockAdminUserStore) SetLockedUntil(adminUserID int64, lockedUntil time.Time) error {
	for _, u := range m.users {
		if u.ID == adminUserID {
			u.LockedUntil = &lockedUntil
			return nil
		}
	}
	return nil
}

func (m *mockAdminUserStore) UpdateAdminPassword(adminUserID int64, passwordHash string) error {
	for _, u := range m.users {
		if u.ID == adminUserID {
			u.PasswordHash = passwordHash
			u.MustChangePassword = false
			now := time.Now()
			u.PasswordChangedAt = &now
			return nil
		}
	}
	return nil
}

func (m *mockAdminUserStore) InvalidateAllSessionsForUser(adminUserID int64) error {
	return nil
}

type mockSessionStore struct {
	sessions map[string]*auth.SessionRecord
}

func newMockSessionStore() *mockSessionStore {
	return &mockSessionStore{sessions: make(map[string]*auth.SessionRecord)}
}

func (m *mockSessionStore) CreateSession(session *auth.SessionRecord) error {
	m.sessions[session.ID] = session
	return nil
}

func (m *mockSessionStore) GetSessionByID(id string) (*auth.SessionRecord, error) {
	s, ok := m.sessions[id]
	if !ok {
		return nil, nil
	}
	return s, nil
}

func (m *mockSessionStore) ListSessionsByUserID(adminUserID int64) ([]*auth.SessionRecord, error) {
	var result []*auth.SessionRecord
	for _, s := range m.sessions {
		if s.AdminUserID == adminUserID {
			result = append(result, s)
		}
	}
	return result, nil
}

func (m *mockSessionStore) UpdateLastSeen(id string, t time.Time) error {
	if s, ok := m.sessions[id]; ok {
		s.LastSeenAt = &t
	}
	return nil
}

func (m *mockSessionStore) RevokeSession(id string, t time.Time) error {
	if s, ok := m.sessions[id]; ok {
		s.RevokedAt = &t
	}
	return nil
}

func (m *mockSessionStore) RotateRefreshToken(id string, newRefreshTokenHash string) error {
	if s, ok := m.sessions[id]; ok {
		s.RefreshTokenHash = newRefreshTokenHash
	}
	return nil
}

func setupAuthTest() (*AdminAuthHandler, *mockAdminUserStore, *mockSessionStore, []byte) {
	passwordHash, err := auth.HashPassword("correct-password")
	if err != nil {
		panic(err)
	}

	store := &mockAdminUserStore{
		users: map[string]*types.AdminUser{
			"admin": {
				ID:                  1,
				Username:            "admin",
				PasswordHash:        passwordHash,
				MustChangePassword:  false,
				FailedLoginCount:    0,
				LockedUntil:         nil,
				LastLoginAt:         nil,
				PasswordChangedAt:   nil,
			},
			"mustchange": {
				ID:                  2,
				Username:            "mustchange",
				PasswordHash:        passwordHash,
				MustChangePassword:  true,
				FailedLoginCount:    0,
				LockedUntil:         nil,
			},
		},
	}

	sessionStore := newMockSessionStore()
	secret := []byte("test-jwt-secret-32-bytes-long!!")
	ttl := 1 * time.Hour
	handler := NewAdminAuthHandler(store, sessionStore, secret, ttl, ttl, true)

	return handler, store, sessionStore, secret
}

func decodeResponse(t *testing.T, body []byte) map[string]interface{} {
	t.Helper()
	var raw map[string]interface{}
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatalf("failed to decode response: %v\nBody: %s", err, string(body))
	}
	return raw
}

func TestHandleLogin_CookieBased(t *testing.T) {
	handler, _, _, _ := setupAuthTest()

	body := strings.NewReader(`{"username":"admin","password":"correct-password"}`)
	req := httptest.NewRequest(http.MethodPost, "/auth/login", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.HandleLogin(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}

	cookies := w.Result().Cookies()
	var sessionCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == CookieName {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatal("expected gateway_session cookie")
	}
	if !sessionCookie.HttpOnly {
		t.Error("cookie HttpOnly should be true")
	}
	if !sessionCookie.Secure {
		t.Error("cookie Secure should be true in production")
	}
	if sessionCookie.SameSite != http.SameSiteStrictMode {
		t.Errorf("cookie SameSite = %v, want SameSiteStrictMode", sessionCookie.SameSite)
	}
	if sessionCookie.Path != "/api" {
		t.Errorf("cookie Path = %s, want /api", sessionCookie.Path)
	}

	raw := decodeResponse(t, w.Body.Bytes())
	if raw["token"] == "" {
		t.Error("expected token in response")
	}
	if _, ok := raw["expires_at"]; !ok {
		t.Error("expected expires_at in response")
	}
	if raw["must_change_password"] != false {
		t.Errorf("must_change_password = %v, want false", raw["must_change_password"])
	}
}

func TestHandleLogin_WrongPassword(t *testing.T) {
	handler, _, _, _ := setupAuthTest()

	body := strings.NewReader(`{"username":"admin","password":"wrong-password"}`)
	req := httptest.NewRequest(http.MethodPost, "/auth/login", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.HandleLogin(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

func TestHandleLogin_NonexistentUser(t *testing.T) {
	handler, _, _, _ := setupAuthTest()

	body := strings.NewReader(`{"username":"nonexistent","password":"anything"}`)
	req := httptest.NewRequest(http.MethodPost, "/auth/login", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.HandleLogin(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

func TestHandleLogin_MissingUsername(t *testing.T) {
	handler, _, _, _ := setupAuthTest()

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
	handler, _, _, _ := setupAuthTest()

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
	handler, _, _, _ := setupAuthTest()

	body := strings.NewReader(`not json`)
	req := httptest.NewRequest(http.MethodPost, "/auth/login", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.HandleLogin(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
}

func TestHandleLogout(t *testing.T) {
	handler, _, sessionStore, _ := setupAuthTest()

	sessionStore.sessions["test-session"] = &auth.SessionRecord{
		ID:               "test-session",
		AdminUserID:      1,
		RefreshTokenHash: "hash",
		CsrfSecretHash:   "hash",
		ExpiresAt:        time.Now().Add(1 * time.Hour),
	}

	req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: "test-session"})
	w := httptest.NewRecorder()

	handler.HandleLogout(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}

	cookies := w.Result().Cookies()
	var cleared *http.Cookie
	for _, c := range cookies {
		if c.Name == CookieName {
			cleared = c
			break
		}
	}
	if cleared == nil {
		t.Fatal("expected cookie to be cleared")
	}
	if cleared.MaxAge != -1 {
		t.Errorf("cookie MaxAge = %d, want -1", cleared.MaxAge)
	}

	if sessionStore.sessions["test-session"].RevokedAt == nil {
		t.Error("session should be revoked")
	}
}

func TestHandleLogoutNoCookie(t *testing.T) {
	handler, _, _, _ := setupAuthTest()

	req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	w := httptest.NewRecorder()

	handler.HandleLogout(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}
}

func TestHandleSession(t *testing.T) {
	handler, _, sessionStore, _ := setupAuthTest()

	sessionStore.sessions["valid-session"] = &auth.SessionRecord{
		ID:               "valid-session",
		AdminUserID:      1,
		RefreshTokenHash: "hash",
		CsrfSecretHash:   "hash",
		ExpiresAt:        time.Now().Add(1 * time.Hour),
		ClientIP:         "192.168.1.1",
		UserAgent:        "Test/1.0",
		CreatedAt:        time.Now(),
	}

	req := httptest.NewRequest(http.MethodGet, "/api/auth/session", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: "valid-session"})
	w := httptest.NewRecorder()

	handler.HandleSession(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}

	raw := decodeResponse(t, w.Body.Bytes())
	if raw["session_id"] != "valid-session" {
		t.Errorf("session_id = %v, want valid-session", raw["session_id"])
	}
}

func TestHandleSessionNoCookie(t *testing.T) {
	handler, _, _, _ := setupAuthTest()

	req := httptest.NewRequest(http.MethodGet, "/api/auth/session", nil)
	w := httptest.NewRecorder()

	handler.HandleSession(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

func TestHandleSessionExpired(t *testing.T) {
	handler, _, sessionStore, _ := setupAuthTest()

	sessionStore.sessions["expired-session"] = &auth.SessionRecord{
		ID:               "expired-session",
		AdminUserID:      1,
		RefreshTokenHash: "hash",
		CsrfSecretHash:   "hash",
		ExpiresAt:        time.Now().Add(-1 * time.Hour),
	}

	req := httptest.NewRequest(http.MethodGet, "/api/auth/session", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: "expired-session"})
	w := httptest.NewRecorder()

	handler.HandleSession(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

func TestHandleRefresh_SessionBased(t *testing.T) {
	handler, _, sessionStore, _ := setupAuthTest()

	sessionStore.sessions["refresh-session"] = &auth.SessionRecord{
		ID:               "refresh-session",
		AdminUserID:      1,
		RefreshTokenHash: "hash",
		CsrfSecretHash:   "hash",
		ExpiresAt:        time.Now().Add(1 * time.Hour),
	}

	req := httptest.NewRequest(http.MethodPost, "/api/auth/refresh", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: "refresh-session"})
	w := httptest.NewRecorder()

	handler.HandleRefresh(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}

	cookies := w.Result().Cookies()
	var sessionCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == CookieName {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatal("expected cookie refresh")
	}
	if sessionCookie.Value != "refresh-session" {
		t.Errorf("cookie value = %s, want refresh-session", sessionCookie.Value)
	}
}

func TestHandleRefresh_JWTFallback(t *testing.T) {
	handler, _, _, secret := setupAuthTest()

	token, _ := auth.GenerateToken("admin", secret, 14*time.Minute, true)

	req := httptest.NewRequest(http.MethodPost, "/auth/refresh", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()

	handler.HandleRefresh(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}

	raw := decodeResponse(t, w.Body.Bytes())
	if raw["token"] == "" {
		t.Error("expected token in JWT fallback response")
	}
}

func TestHandleRefresh_ExpiredToken(t *testing.T) {
	handler, _, _, secret := setupAuthTest()

	token, _ := auth.GenerateToken("admin", secret, 1*time.Millisecond, false)
	time.Sleep(5 * time.Millisecond)

	req := httptest.NewRequest(http.MethodPost, "/auth/refresh", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()

	handler.HandleRefresh(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

func TestHandleRefresh_NoAuth(t *testing.T) {
	handler, _, _, _ := setupAuthTest()

	req := httptest.NewRequest(http.MethodPost, "/api/auth/refresh", nil)
	w := httptest.NewRecorder()

	handler.HandleRefresh(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

func TestHandleRefresh_ExtendsExpiry(t *testing.T) {
	handler, _, sessionStore, _ := setupAuthTest()

	sessionStore.sessions["extend-session"] = &auth.SessionRecord{
		ID:               "extend-session",
		AdminUserID:      1,
		RefreshTokenHash: "hash",
		CsrfSecretHash:   "hash",
		ExpiresAt:        time.Now().Add(1 * time.Hour),
	}

	req := httptest.NewRequest(http.MethodPost, "/api/auth/refresh", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: "extend-session"})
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

	expectedMin := time.Now().Add(59 * time.Minute)
	if expiresAt.Before(expectedMin) {
		t.Errorf("expires_at %v too close to now, expected ~1h from now", expiresAt)
	}
}

func TestNewAdminAuthHandler_StoresDependencies(t *testing.T) {
	store := &mockAdminUserStore{}
	sessionStore := newMockSessionStore()
	secret := []byte("secret")
	ttl := 30 * time.Minute

	handler := NewAdminAuthHandler(store, sessionStore, secret, ttl, ttl, true)

	if handler.store != store {
		t.Error("handler did not store the provided AdminUserStore")
	}
	if handler.tokenTTL != ttl {
		t.Errorf("tokenTTL = %v, want %v", handler.tokenTTL, ttl)
	}
	if handler.sessionTTL != ttl {
		t.Errorf("sessionTTL = %v, want %v", handler.sessionTTL, ttl)
	}
}

func TestHandleLogin_LockedAccount(t *testing.T) {
	handler, store, _, _ := setupAuthTest()

	store.users["admin"].LockedUntil = func() *time.Time {
		t := time.Now().Add(15 * time.Minute)
		return &t
	}()

	body := strings.NewReader(`{"username":"admin","password":"correct-password"}`)
	req := httptest.NewRequest(http.MethodPost, "/auth/login", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

handler.HandleLogin(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403 for locked account", w.Code)
	}

	errResp := decodeErrorResponse(t, w.Body.Bytes())
	if errResp["code"] != "account_locked" {
		t.Errorf("code = %v, want account_locked", errResp["code"])
	}
}

func TestHandleLogin_IncrementFailedCount(t *testing.T) {
	handler, store, _, _ := setupAuthTest()

	initialCount := store.users["admin"].FailedLoginCount

	body := strings.NewReader(`{"username":"admin","password":"wrong-password"}`)
	req := httptest.NewRequest(http.MethodPost, "/auth/login", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.HandleLogin(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}

	if store.users["admin"].FailedLoginCount != initialCount+1 {
		t.Errorf("FailedLoginCount = %d, want %d", store.users["admin"].FailedLoginCount, initialCount+1)
	}
}

func TestHandleLogin_LockoutAfterThreshold(t *testing.T) {
	handler, store, _, _ := setupAuthTest()

	store.users["admin"].FailedLoginCount = 4

	for i := 0; i < 5; i++ {
		body := strings.NewReader(`{"username":"admin","password":"wrong-password"}`)
		req := httptest.NewRequest(http.MethodPost, "/auth/login", body)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.HandleLogin(w, req)
	}

	if store.users["admin"].LockedUntil == nil {
		t.Error("expected locked_until to be set after 5 failed attempts")
	}

	expectedLock := time.Now().Add(LockoutDuration)
	if store.users["admin"].LockedUntil.After(expectedLock.Add(1 * time.Second)) {
		t.Error("locked_until should be approximately 15 minutes from now")
	}
}

func TestHandleLogin_ResetFailedCountOnSuccess(t *testing.T) {
	handler, store, _, _ := setupAuthTest()

	store.users["admin"].FailedLoginCount = 3

	body := strings.NewReader(`{"username":"admin","password":"correct-password"}`)
	req := httptest.NewRequest(http.MethodPost, "/auth/login", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.HandleLogin(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}

	if store.users["admin"].FailedLoginCount != 0 {
		t.Errorf("FailedLoginCount = %d, want 0 after successful login", store.users["admin"].FailedLoginCount)
	}
}

func TestHandleLogin_MustChangePasswordFlag(t *testing.T) {
	handler, _, _, _ := setupAuthTest()

	body := strings.NewReader(`{"username":"mustchange","password":"correct-password"}`)
	req := httptest.NewRequest(http.MethodPost, "/auth/login", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.HandleLogin(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}

	raw := decodeResponse(t, w.Body.Bytes())
	if raw["must_change_password"] != true {
		t.Errorf("must_change_password = %v, want true", raw["must_change_password"])
	}
}

func TestHandlePasswordChange_Success(t *testing.T) {
	handler, store, sessionStore, _ := setupAuthTest()

	sessionStore.sessions["change-session"] = &auth.SessionRecord{
		ID:               "change-session",
		AdminUserID:      1,
		Username:         "admin",
		RefreshTokenHash: "hash",
		CsrfSecretHash:   "hash",
		ExpiresAt:        time.Now().Add(1 * time.Hour),
	}

	body := strings.NewReader(`{"old_password":"correct-password","new_password":"new-secure-pass123"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/auth/password/change", body)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: CookieName, Value: "change-session"})
	w := httptest.NewRecorder()

	handler.HandlePasswordChange(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}

	if !auth.VerifyPassword("new-secure-pass123", store.users["admin"].PasswordHash) {
		t.Error("password should be updated with new hash")
	}

	if store.users["admin"].MustChangePassword {
		t.Error("must_change_password should be false after password change")
	}
}

func TestHandlePasswordChange_WrongOldPassword(t *testing.T) {
	handler, _, sessionStore, _ := setupAuthTest()

	sessionStore.sessions["change-session"] = &auth.SessionRecord{
		ID:               "change-session",
		AdminUserID:      1,
		Username:         "admin",
		RefreshTokenHash: "hash",
		CsrfSecretHash:   "hash",
		ExpiresAt:        time.Now().Add(1 * time.Hour),
	}

	body := strings.NewReader(`{"old_password":"wrong-password","new_password":"new-secure-pass123"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/auth/password/change", body)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: CookieName, Value: "change-session"})
	w := httptest.NewRecorder()

	handler.HandlePasswordChange(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

func TestHandlePasswordChange_MissingOldPassword(t *testing.T) {
	handler, _, sessionStore, _ := setupAuthTest()

	sessionStore.sessions["change-session"] = &auth.SessionRecord{
		ID:               "change-session",
		AdminUserID:      1,
		Username:         "admin",
		RefreshTokenHash: "hash",
		CsrfSecretHash:   "hash",
		ExpiresAt:        time.Now().Add(1 * time.Hour),
	}

	body := strings.NewReader(`{"new_password":"new-secure-pass123"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/auth/password/change", body)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: CookieName, Value: "change-session"})
	w := httptest.NewRecorder()

	handler.HandlePasswordChange(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
}

func TestHandlePasswordChange_NoSession(t *testing.T) {
	handler, _, _, _ := setupAuthTest()

	body := strings.NewReader(`{"old_password":"correct-password","new_password":"new-secure-pass123"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/auth/password/change", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.HandlePasswordChange(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

func TestHandlePasswordChange_SessionExpired(t *testing.T) {
	handler, _, sessionStore, _ := setupAuthTest()

	sessionStore.sessions["expired-session"] = &auth.SessionRecord{
		ID:               "expired-session",
		AdminUserID:      1,
		Username:         "admin",
		RefreshTokenHash: "hash",
		CsrfSecretHash:   "hash",
		ExpiresAt:        time.Now().Add(-1 * time.Hour),
	}

	body := strings.NewReader(`{"old_password":"correct-password","new_password":"new-secure-pass123"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/auth/password/change", body)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: CookieName, Value: "expired-session"})
	w := httptest.NewRecorder()

	handler.HandlePasswordChange(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}

	errResp := decodeErrorResponse(t, w.Body.Bytes())
	if errResp["code"] != "session_expired" {
		t.Errorf("code = %v, want session_expired", errResp["code"])
	}
}
