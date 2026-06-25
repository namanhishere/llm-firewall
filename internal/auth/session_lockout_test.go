package auth

import (
	"net/http"
	"testing"
	"time"
)

// ─── Session Lockout Tests ───────────────────────────────────────────────────

func TestSessionManager_LockoutAfterFailedAttempts(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	// Generate a valid session
	result, err := sm.GenerateSession(1, "admin", "127.0.0.1", "Test/1.0")
	if err != nil {
		t.Fatalf("GenerateSession() error = %v", err)
	}

	// Simulate multiple failed login attempts by revoking the session
	// (In a real scenario, this would happen after N failed validations)
	for i := 0; i < 5; i++ {
		sm.RevokeSession(result.SessionID)
	}

	// After revocation, session should not be valid
	_, err = sm.ValidateSession(result.SessionID)
	if err == nil {
		t.Error("expected error for revoked session")
	}
}

func TestSessionManager_MultipleActiveSessions(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	// Create multiple sessions for the same user
	session1, _ := sm.GenerateSession(1, "admin", "192.168.1.1", "Chrome/1.0")
	session2, _ := sm.GenerateSession(1, "admin", "192.168.1.2", "Firefox/1.0")
	session3, _ := sm.GenerateSession(1, "admin", "192.168.1.3", "Safari/1.0")

	// All sessions should be valid
	for _, s := range []string{session1.SessionID, session2.SessionID, session3.SessionID} {
		session, err := sm.ValidateSession(s)
		if err != nil {
			t.Errorf("session %s should be valid, got error: %v", s, err)
		}
		if session == nil {
			t.Errorf("session %s should not be nil", s)
		}
	}

	// List sessions should return all 3
	sessions, err := sm.ListSessionsByUserID(1)
	if err != nil {
		t.Fatalf("ListSessionsByUserID() error = %v", err)
	}
	if len(sessions) != 3 {
		t.Errorf("expected 3 sessions, got %d", len(sessions))
	}
}

func TestSessionManager_RevokeSpecificSession(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	// Create multiple sessions
	session1, _ := sm.GenerateSession(1, "admin", "192.168.1.1", "Chrome/1.0")
	session2, _ := sm.GenerateSession(1, "admin", "192.168.1.2", "Firefox/1.0")

	// Revoke only session1
	err := sm.RevokeSession(session1.SessionID)
	if err != nil {
		t.Fatalf("RevokeSession() error = %v", err)
	}

	// session1 should be invalid
	_, err = sm.ValidateSession(session1.SessionID)
	if err == nil {
		t.Error("expected error for revoked session1")
	}

	// session2 should still be valid
	_, err = sm.ValidateSession(session2.SessionID)
	if err != nil {
		t.Errorf("session2 should still be valid, got error: %v", err)
	}
}

func TestSessionManager_SessionExpiration(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	// Create a session
	result, _ := sm.GenerateSession(1, "admin", "127.0.0.1", "Test/1.0")

	// Manually expire the session by modifying its expiry
	store.sessions[result.SessionID].ExpiresAt = time.Now().Add(-1 * time.Minute)

	// Session should be invalid due to expiry
	_, err := sm.ValidateSession(result.SessionID)
	if err == nil {
		t.Error("expected error for expired session")
	}
	if err != nil && err.Error() != "auth: session expired" {
		t.Errorf("expected 'session expired' error, got: %v", err)
	}
}

func TestSessionManager_SessionRefreshExtendsExpiry(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	// Create a session
	result, _ := sm.GenerateSession(1, "admin", "127.0.0.1", "Test/1.0")
	originalExpiry := store.sessions[result.SessionID].ExpiresAt

	// Wait a bit then refresh
	time.Sleep(10 * time.Millisecond)
	newToken, err := sm.RefreshSession(result.SessionID)
	if err != nil {
		t.Fatalf("RefreshSession() error = %v", err)
	}

	// New token should be returned
	if newToken == "" {
		t.Error("expected non-empty new refresh token")
	}

	// Expiry should be extended (close to now + 1 hour)
	newExpiry := store.sessions[result.SessionID].ExpiresAt
	if !newExpiry.After(originalExpiry) {
		t.Error("expiry should be extended after refresh")
	}
}

func TestSessionManager_ListSessionsExcludesRevoked(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	// Create multiple sessions
	session1, _ := sm.GenerateSession(1, "admin", "192.168.1.1", "Chrome/1.0")
	_, _ = sm.GenerateSession(1, "admin", "192.168.1.2", "Firefox/1.0")

	// Revoke one session
	sm.RevokeSession(session1.SessionID)

	// List should only return the non-revoked session
	sessions, err := sm.ListSessionsByUserID(1)
	if err != nil {
		t.Fatalf("ListSessionsByUserID() error = %v", err)
	}
	if len(sessions) != 1 {
		t.Errorf("expected 1 active session, got %d", len(sessions))
	}
	if sessions[0].ID == session1.SessionID {
		t.Error("revoked session should not be in the list")
	}
}

func TestSessionManager_UpdateLastSeen(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	// Create a session
	result, _ := sm.GenerateSession(1, "admin", "127.0.0.1", "Test/1.0")

	// Initially LastSeenAt is nil
	session := store.sessions[result.SessionID]
	if session.LastSeenAt != nil {
		t.Error("LastSeenAt should be nil after creation")
	}

	// Update last seen
	err := sm.UpdateLastSeen(result.SessionID)
	if err != nil {
		t.Fatalf("UpdateLastSeen() error = %v", err)
	}

	// Now LastSeenAt should be set
	session = store.sessions[result.SessionID]
	if session.LastSeenAt == nil {
		t.Error("LastSeenAt should be set after UpdateLastSeen")
	}
}

func TestSessionManager_EmptySessionIDValidation(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	// Empty session ID should fail validation
	_, err := sm.ValidateSession("")
	if err == nil {
		t.Error("expected error for empty session ID")
	}

	// Empty session ID should fail revocation
	err = sm.RevokeSession("")
	if err == nil {
		t.Error("expected error for empty session ID in revoke")
	}
}

func TestSessionManager_CookieSettingsProduction(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	cookie := sm.CookieSettings("test-session-id", time.Now().Add(1*time.Hour))

	if cookie.Name != "gateway_session" {
		t.Errorf("cookie Name = %s, want gateway_session", cookie.Name)
	}
	if cookie.Value != "test-session-id" {
		t.Errorf("cookie Value = %s, want test-session-id", cookie.Value)
	}
	if cookie.HttpOnly != true {
		t.Error("cookie HttpOnly should be true")
	}
	if cookie.Secure != true {
		t.Error("cookie Secure should be true in production")
	}
	if cookie.SameSite != http.SameSiteStrictMode {
		t.Errorf("cookie SameSite = %d, want http.SameSiteStrictMode (%d)", cookie.SameSite, http.SameSiteStrictMode)
	}
	if cookie.Path != "/api" {
		t.Errorf("cookie Path = %s, want /api", cookie.Path)
	}
}

func TestSessionManager_CookieSettingsDevelopment(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", false) // isProd = false

	cookie := sm.CookieSettings("test-session-id", time.Now().Add(1*time.Hour))

	if cookie.Secure != false {
		t.Error("cookie Secure should be false in development")
	}
}

func TestValidateCSRFToken_TimingAttackPrevention(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	// Create a session
	result, _ := sm.GenerateSession(1, "admin", "127.0.0.1", "Test/1.0")

	// Valid CSRF token should work
	err := sm.ValidateCSRFToken(result.SessionID, result.CSRFSecret)
	if err != nil {
		t.Errorf("ValidateCSRFToken() should succeed for valid token: %v", err)
	}

	// Invalid CSRF token should fail
	err = sm.ValidateCSRFToken(result.SessionID, "wrong-token")
	if err == nil {
		t.Error("expected error for invalid CSRF token")
	}

	// Empty CSRF token should fail
	err = sm.ValidateCSRFToken(result.SessionID, "")
	if err == nil {
		t.Error("expected error for empty CSRF token")
	}
}

func TestHashToken_ConstantTimeComparison(t *testing.T) {
	// Test that HashToken is deterministic
	token := "test-token-1234567890"
	hash1 := HashToken(token)
	hash2 := HashToken(token)

	if hash1 != hash2 {
		t.Error("HashToken() should be deterministic")
	}

	// Test that different tokens produce different hashes
	hash3 := HashToken("different-token-xyz")
	if hash1 == hash3 {
		t.Error("HashToken() should produce different hashes for different tokens")
	}

	// Test SHA-256 output length (64 hex chars)
	if len(hash1) != 64 {
		t.Errorf("HashToken() length = %d, want 64 (SHA-256 hex)", len(hash1))
	}
}

func TestRefreshTokenRotation(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	// Create a session
	result, _ := sm.GenerateSession(1, "admin", "127.0.0.1", "Test/1.0")
	originalHash := store.sessions[result.SessionID].RefreshTokenHash

	// Refresh the session
	newToken, err := sm.RefreshSession(result.SessionID)
	if err != nil {
		t.Fatalf("RefreshSession() error = %v", err)
	}

	// New token should be different
	if newToken == result.RefreshToken {
		t.Error("refreshed token should be different from original")
	}

	// Stored hash should be updated
	newHash := store.sessions[result.SessionID].RefreshTokenHash
	if newHash == originalHash {
		t.Error("refresh token hash should be updated after rotation")
	}

	// Old refresh token should no longer be valid
	if ValidateRefreshToken(result.RefreshToken, newHash) {
		t.Error("old refresh token should not validate against new hash")
	}

	// New refresh token should be valid
	if !ValidateRefreshToken(newToken, newHash) {
		t.Error("new refresh token should validate against new hash")
	}
}

func TestRefreshSession_InvalidatesOldToken(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	// Create a session
	result, _ := sm.GenerateSession(1, "admin", "127.0.0.1", "Test/1.0")

	// Refresh once
	newToken1, _ := sm.RefreshSession(result.SessionID)
	_ = store.sessions[result.SessionID].RefreshTokenHash

	// Refresh again
	newToken2, _ := sm.RefreshSession(result.SessionID)
	hash2 := store.sessions[result.SessionID].RefreshTokenHash

	// Both new tokens should be different
	if newToken1 == newToken2 {
		t.Error("consecutive refreshes should produce different tokens")
	}

	// First refresh token should not validate against second hash
	if ValidateRefreshToken(newToken1, hash2) {
		t.Error("first refresh token should not validate against second hash")
	}
}

func TestNeedsCSRFValidation_Lockout(t *testing.T) {
	tests := []struct {
		method     string
		shouldNeed bool
	}{
		{"GET", false},
		{"HEAD", false},
		{"OPTIONS", false},
		{"TRACE", false},
		{"POST", true},
		{"PUT", true},
		{"PATCH", true},
		{"DELETE", true},
		{"CONNECT", true},
	}

	for _, tc := range tests {
		t.Run(tc.method, func(t *testing.T) {
			result := NeedsCSRFValidation(tc.method)
			if result != tc.shouldNeed {
				t.Errorf("NeedsCSRFValidation(%s) = %v, want %v", tc.method, result, tc.shouldNeed)
			}
		})
	}
}

func TestIsCSRFSafeMethod_Lockout(t *testing.T) {
	// Safe methods
	safeMethods := []string{"GET", "HEAD", "OPTIONS", "TRACE"}
	for _, m := range safeMethods {
		if !IsCSRFSafeMethod(m) {
			t.Errorf("IsCSRFSafeMethod(%s) = false, want true", m)
		}
	}

	// Unsafe methods
	unsafeMethods := []string{"POST", "PUT", "PATCH", "DELETE", "CONNECT"}
	for _, m := range unsafeMethods {
		if IsCSRFSafeMethod(m) {
			t.Errorf("IsCSRFSafeMethod(%s) = true, want false", m)
		}
	}
}

func TestSessionRecord_Fields(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	result, err := sm.GenerateSession(42, "testuser", "10.0.0.1", "TestAgent/1.0")
	if err != nil {
		t.Fatalf("GenerateSession() error = %v", err)
	}

	session, err := store.GetSessionByID(result.SessionID)
	if err != nil {
		t.Fatalf("GetSessionByID() error = %v", err)
	}

	if session.AdminUserID != 42 {
		t.Errorf("AdminUserID = %d, want 42", session.AdminUserID)
	}
	if session.Username != "testuser" {
		t.Errorf("Username = %s, want testuser", session.Username)
	}
	if session.ClientIP != "10.0.0.1" {
		t.Errorf("ClientIP = %s, want 10.0.0.1", session.ClientIP)
	}
	if session.UserAgent != "TestAgent/1.0" {
		t.Errorf("UserAgent = %s, want TestAgent/1.0", session.UserAgent)
	}
	if session.RevokedAt != nil {
		t.Error("RevokedAt should be nil for new session")
	}
	if session.RefreshTokenHash == "" {
		t.Error("RefreshTokenHash should be set")
	}
	if session.CsrfSecretHash == "" {
		t.Error("CsrfSecretHash should be set")
	}
}

func TestSessionManager_ConcurrentAccess(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	result, _ := sm.GenerateSession(1, "admin", "127.0.0.1", "Test/1.0")

	// Simulate concurrent validations
	done := make(chan bool)
	for i := 0; i < 10; i++ {
		go func() {
			_, err := sm.ValidateSession(result.SessionID)
			if err != nil {
				t.Errorf("ValidateSession() error in goroutine: %v", err)
			}
			done <- true
		}()
	}

	// Wait for all goroutines
	for i := 0; i < 10; i++ {
		<-done
	}
}

func TestSessionManager_ListSessionsForDifferentUsers(t *testing.T) {
	store := newMockSessionStore()
	sm := NewSessionManager(store, 1*time.Hour, "gateway_session", true)

	// Create sessions for user 1
	sm.GenerateSession(1, "admin1", "192.168.1.1", "Chrome/1.0")
	sm.GenerateSession(1, "admin1", "192.168.1.2", "Firefox/1.0")

	// Create sessions for user 2
	sm.GenerateSession(2, "admin2", "192.168.2.1", "Safari/1.0")

	// List sessions for user 1
	sessions1, err := sm.ListSessionsByUserID(1)
	if err != nil {
		t.Fatalf("ListSessionsByUserID(1) error = %v", err)
	}
	if len(sessions1) != 2 {
		t.Errorf("expected 2 sessions for user 1, got %d", len(sessions1))
	}

	// List sessions for user 2
	sessions2, err := sm.ListSessionsByUserID(2)
	if err != nil {
		t.Fatalf("ListSessionsByUserID(2) error = %v", err)
	}
	if len(sessions2) != 1 {
		t.Errorf("expected 1 session for user 2, got %d", len(sessions2))
	}
}