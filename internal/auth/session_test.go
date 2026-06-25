package auth

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

type mockSessionStore struct {
	sessions map[string]*SessionRecord
}

func newMockSessionStore() *mockSessionStore {
	return &mockSessionStore{sessions: make(map[string]*SessionRecord)}
}

func (m *mockSessionStore) CreateSession(session *SessionRecord) error {
	m.sessions[session.ID] = session
	return nil
}

func (m *mockSessionStore) GetSessionByID(id string) (*SessionRecord, error) {
	s, ok := m.sessions[id]
	if !ok {
		return nil, nil
	}
	return s, nil
}

func (m *mockSessionStore) ListSessionsByUserID(adminUserID int64) ([]*SessionRecord, error) {
	var result []*SessionRecord
	for _, s := range m.sessions {
		if s.AdminUserID == adminUserID && s.RevokedAt == nil {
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

func TestGenerateSession(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	result, err := sm.GenerateSession(1, "admin", "192.168.1.1", "TestAgent/1.0")
	if err != nil {
		t.Fatalf("GenerateSession() error = %v", err)
	}

	if result.SessionID == "" {
		t.Error("GenerateSession() returned empty SessionID")
	}

	if len(result.SessionID) != 36 {
		t.Errorf("GenerateSession() SessionID length = %d, want 36 (UUID)", len(result.SessionID))
	}

	if result.RefreshToken == "" {
		t.Error("GenerateSession() returned empty RefreshToken")
	}

	if result.CSRFSecret == "" {
		t.Error("GenerateSession() returned empty CSRFSecret")
	}

	if result.ExpiresAt.Before(time.Now()) {
		t.Error("GenerateSession() returned past ExpiresAt")
	}

	session, err := store.GetSessionByID(result.SessionID)
	if err != nil || session == nil {
		t.Fatalf("GenerateSession() did not persist session: err=%v, session=%v", err, session)
	}

	if session.RefreshTokenHash == "" {
		t.Error("GenerateSession() did not hash refresh token")
	}

	if session.CsrfSecretHash == "" {
		t.Error("GenerateSession() did not hash CSRF secret")
	}

	if session.AdminUserID != 1 {
		t.Errorf("GenerateSession() AdminUserID = %d, want 1", session.AdminUserID)
	}

	if session.ClientIP != "192.168.1.1" {
		t.Errorf("GenerateSession() ClientIP = %s, want 192.168.1.1", session.ClientIP)
	}
}

func TestValidateSession(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	result, _ := sm.GenerateSession(1, "admin", "127.0.0.1", "Test/1.0")

	t.Run("valid session", func(t *testing.T) {
		session, err := sm.ValidateSession(result.SessionID)
		if err != nil {
			t.Errorf("ValidateSession() error = %v", err)
		}
		if session == nil {
			t.Error("ValidateSession() returned nil session")
		}
	})

	t.Run("empty session ID", func(t *testing.T) {
		_, err := sm.ValidateSession("")
		if err == nil {
			t.Error("ValidateSession() expected error for empty session ID")
		}
	})

	t.Run("nonexistent session", func(t *testing.T) {
		_, err := sm.ValidateSession("nonexistent-uuid")
		if err == nil {
			t.Error("ValidateSession() expected error for nonexistent session")
		}
	})

	t.Run("expired session", func(t *testing.T) {
		expiredSession := &SessionRecord{
			ID:               "expired-test-session",
			AdminUserID:      1,
			RefreshTokenHash: "hash",
			CsrfSecretHash:   "hash",
			ExpiresAt:        time.Now().Add(-1 * time.Hour),
		}
		store.CreateSession(expiredSession)

		_, err := sm.ValidateSession("expired-test-session")
		if err == nil {
			t.Error("ValidateSession() expected error for expired session")
		}
	})

	t.Run("revoked session", func(t *testing.T) {
		now := time.Now()
		revokedSession := &SessionRecord{
			ID:               "revoked-test-session",
			AdminUserID:      1,
			RefreshTokenHash: "hash",
			CsrfSecretHash:   "hash",
			ExpiresAt:        time.Now().Add(1 * time.Hour),
			RevokedAt:        &now,
		}
		store.CreateSession(revokedSession)

		_, err := sm.ValidateSession("revoked-test-session")
		if err == nil {
			t.Error("ValidateSession() expected error for revoked session")
		}
	})
}

func TestValidateCSRFToken(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	result, _ := sm.GenerateSession(1, "admin", "127.0.0.1", "Test/1.0")

	t.Run("valid CSRF token", func(t *testing.T) {
		err := sm.ValidateCSRFToken(result.SessionID, result.CSRFSecret)
		if err != nil {
			t.Errorf("ValidateCSRFToken() error = %v", err)
		}
	})

	t.Run("invalid CSRF token", func(t *testing.T) {
		err := sm.ValidateCSRFToken(result.SessionID, "invalid-token")
		if err == nil {
			t.Error("ValidateCSRFToken() expected error for invalid token")
		}
	})

	t.Run("CSRF token with wrong session", func(t *testing.T) {
		result2, _ := sm.GenerateSession(2, "admin", "127.0.0.1", "Test/1.0")
		err := sm.ValidateCSRFToken(result2.SessionID, result.CSRFSecret)
		if err == nil {
			t.Error("ValidateCSRFToken() expected error for token from different session")
		}
	})
}

func TestRevokeSession(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	result, _ := sm.GenerateSession(1, "admin", "127.0.0.1", "Test/1.0")

	err := sm.RevokeSession(result.SessionID)
	if err != nil {
		t.Fatalf("RevokeSession() error = %v", err)
	}

	session, _ := sm.ValidateSession(result.SessionID)
	if session != nil {
		t.Error("RevokeSession() did not invalidate session")
	}

	t.Run("revoke empty session ID", func(t *testing.T) {
		err := sm.RevokeSession("")
		if err == nil {
			t.Error("RevokeSession() expected error for empty session ID")
		}
	})
}

func TestRefreshSession(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	result, _ := sm.GenerateSession(1, "admin", "127.0.0.1", "Test/1.0")
	oldHash := store.sessions[result.SessionID].RefreshTokenHash

	newToken, err := sm.RefreshSession(result.SessionID)
	if err != nil {
		t.Fatalf("RefreshSession() error = %v", err)
	}

	if newToken == "" {
		t.Error("RefreshSession() returned empty token")
	}

	if newToken == result.RefreshToken {
		t.Error("RefreshSession() did not rotate refresh token")
	}

	newHash := store.sessions[result.SessionID].RefreshTokenHash
	if newHash == oldHash {
		t.Error("RefreshSession() did not update stored hash")
	}

	if newHash == "" {
		t.Error("RefreshSession() stored empty hash")
	}
}

func TestListSessionsByUserID(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	r1, _ := sm.GenerateSession(1, "admin", "127.0.0.1", "Test/1.0")
	r2, _ := sm.GenerateSession(1, "admin", "127.0.0.1", "Test/1.0")
	sm.GenerateSession(2, "admin", "127.0.0.1", "Test/1.0")

	sessions, err := sm.ListSessionsByUserID(1)
	if err != nil {
		t.Fatalf("ListSessionsByUserID() error = %v", err)
	}

	if len(sessions) != 2 {
		t.Errorf("ListSessionsByUserID() returned %d sessions, want 2", len(sessions))
	}

	for _, s := range sessions {
		if s.ID == r1.SessionID || s.ID == r2.SessionID {
			continue
		}
		t.Errorf("ListSessionsByUserID() returned unexpected session %s", s.ID)
	}
}

func TestCookieSettings(t *testing.T) {
	store := newMockSessionStore()
	now := time.Now()

	t.Run("production cookie", func(t *testing.T) {
		sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)
		cookie := sm.CookieSettings("test-session-id", now.Add(1*time.Hour))

		if cookie.Name != "gateway_session" {
			t.Errorf("CookieSettings() Name = %s, want gateway_session", cookie.Name)
		}
		if cookie.Value != "test-session-id" {
			t.Errorf("CookieSettings() Value = %s, want test-session-id", cookie.Value)
		}
		if cookie.Path != "/api" {
			t.Errorf("CookieSettings() Path = %s, want /api", cookie.Path)
		}
		if !cookie.HttpOnly {
			t.Error("CookieSettings() HttpOnly = false, want true")
		}
		if !cookie.Secure {
			t.Error("CookieSettings() Secure = false, want true (production)")
		}
		if cookie.SameSite != http.SameSiteStrictMode {
			t.Errorf("CookieSettings() SameSite = %v, want SameSiteStrictMode", cookie.SameSite)
		}
	})

	t.Run("development cookie", func(t *testing.T) {
		sm := NewSessionManager(store, 1*time.Hour, "gateway_session", false)
		cookie := sm.CookieSettings("test-session-id", now.Add(1*time.Hour))

		if cookie.Secure {
			t.Error("CookieSettings() Secure = true, want false (development)")
		}
	})
}

func TestHashToken(t *testing.T) {
	token := "test-token-123"
	hash1 := HashToken(token)
	hash2 := HashToken(token)

	if hash1 != hash2 {
		t.Error("HashToken() not deterministic")
	}

	if len(hash1) != 64 {
		t.Errorf("HashToken() hash length = %d, want 64 (SHA-256 hex)", len(hash1))
	}

	hash3 := HashToken("different-token")
	if hash1 == hash3 {
		t.Error("HashToken() produced same hash for different tokens")
	}
}

func TestValidateRefreshToken(t *testing.T) {
	token := "my-refresh-token-123"
	hash := HashToken(token)

	if !ValidateRefreshToken(token, hash) {
		t.Error("ValidateRefreshToken() returned false for valid token")
	}

	if ValidateRefreshToken("wrong-token", hash) {
		t.Error("ValidateRefreshToken() returned true for invalid token")
	}
}

func TestNeedsCSRFValidation(t *testing.T) {
	safeMethods := []string{http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace}
	for _, m := range safeMethods {
		if NeedsCSRFValidation(m) {
			t.Errorf("NeedsCSRFValidation(%s) = true, want false", m)
		}
	}

	unsafeMethods := []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}
	for _, m := range unsafeMethods {
		if !NeedsCSRFValidation(m) {
			t.Errorf("NeedsCSRFValidation(%s) = false, want true", m)
		}
	}
}

func TestIsCSRFSafeMethod(t *testing.T) {
	if !IsCSRFSafeMethod(http.MethodGet) {
		t.Error("IsCSRFSafeMethod(GET) = false, want true")
	}
	if !IsCSRFSafeMethod(http.MethodHead) {
		t.Error("IsCSRFSafeMethod(HEAD) = false, want true")
	}
	if !IsCSRFSafeMethod(http.MethodOptions) {
		t.Error("IsCSRFSafeMethod(OPTIONS) = false, want true")
	}
	if !IsCSRFSafeMethod(http.MethodTrace) {
		t.Error("IsCSRFSafeMethod(TRACE) = false, want true")
	}

	if IsCSRFSafeMethod(http.MethodPost) {
		t.Error("IsCSRFSafeMethod(POST) = true, want false")
	}
	if IsCSRFSafeMethod(http.MethodPut) {
		t.Error("IsCSRFSafeMethod(PUT) = true, want false")
	}
	if IsCSRFSafeMethod(http.MethodDelete) {
		t.Error("IsCSRFSafeMethod(DELETE) = true, want false")
	}
}

func TestSessionExpiryEnforcement(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	result, _ := sm.GenerateSession(1, "admin", "127.0.0.1", "Test/1.0")

	store.sessions[result.SessionID].ExpiresAt = time.Now().Add(-1 * time.Minute)

	_, err := sm.ValidateSession(result.SessionID)
	if err == nil {
		t.Error("ValidateSession() should reject expired session")
	}

	if !strings.Contains(err.Error(), "expired") {
		t.Errorf("ValidateSession() error message = %q, want to contain 'expired'", err.Error())
	}
}

func TestSessionFixationPrevention(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	result1, _ := sm.GenerateSession(1, "admin", "127.0.0.1", "Test/1.0")

	sm.RevokeSession(result1.SessionID)

	_, err := sm.ValidateSession(result1.SessionID)
	if err == nil {
		t.Error("ValidateSession() should reject revoked session (session fixation prevention)")
	}
}
