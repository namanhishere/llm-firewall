package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/example/local-ai-gateway/internal/auth"
)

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

func TestRequireCSRF_SafeMethods(t *testing.T) {
	store := newMockSessionStore()
	sm := auth.NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	middleware := RequireCSRF(sm)
	handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace} {
		req := httptest.NewRequest(method, "/api/admin/test", nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("RequireCSRF() %s status = %d, want 200", method, w.Code)
		}
	}
}

func TestRequireCSRF_MissingToken(t *testing.T) {
	store := newMockSessionStore()
	sm := auth.NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	middleware := RequireCSRF(sm)
	handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/api/admin/test", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: "some-session"})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("RequireCSRF() POST without CSRF token status = %d, want 403", w.Code)
	}
}

func TestRequireCSRF_ValidToken(t *testing.T) {
	store := newMockSessionStore()
	sm := auth.NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	result, _ := sm.GenerateSession(1, "TestUser", "127.0.0.1", "Test/1.0")

	middleware := RequireCSRF(sm)
	handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/api/admin/test", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: result.SessionID})
	req.Header.Set(CSRFHeaderName, result.CSRFSecret)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("RequireCSRF() with valid token status = %d, want 200", w.Code)
	}
}

func TestRequireCSRF_InvalidToken(t *testing.T) {
	store := newMockSessionStore()
	sm := auth.NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	result, _ := sm.GenerateSession(1, "TestUser", "127.0.0.1", "Test/1.0")

	middleware := RequireCSRF(sm)
	handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/api/admin/test", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: result.SessionID})
	req.Header.Set(CSRFHeaderName, "invalid-csrf-token")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("RequireCSRF() with invalid token status = %d, want 403", w.Code)
	}
}

func TestRequireCSRF_NoSessionCookie(t *testing.T) {
	store := newMockSessionStore()
	sm := auth.NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	middleware := RequireCSRF(sm)
	handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/api/admin/test", nil)
	req.Header.Set(CSRFHeaderName, "some-token")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("RequireCSRF() POST without session cookie status = %d, want 403", w.Code)
	}
}

func TestExtractSessionCookie(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: "test-session-id"})

	sessionID := extractSessionCookie(req)
	if sessionID != "test-session-id" {
		t.Errorf("extractSessionCookie() = %s, want test-session-id", sessionID)
	}
}

func TestExtractSessionCookie_NoCookie(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)

	sessionID := extractSessionCookie(req)
	if sessionID != "" {
		t.Errorf("extractSessionCookie() = %s, want empty string", sessionID)
	}
}

func TestExtractSessionCookie_WrongCookie(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "other_cookie", Value: "test-session-id"})

	sessionID := extractSessionCookie(req)
	if sessionID != "" {
		t.Errorf("extractSessionCookie() = %s, want empty string", sessionID)
	}
}
