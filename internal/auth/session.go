// Package auth provides authentication and authorization primitives.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"
)

// SessionStore defines the interface for persisting admin sessions.
// Implementations must store hashed values only (never raw tokens or secrets).
type SessionStore interface {
	// CreateSession inserts a new session record. The refreshTokenHash and
	// csrfSecretHash are the SHA-256 hex-encoded hashes of the raw values.
	CreateSession(session *SessionRecord) error

	// GetSessionByID retrieves a session by its UUID, or nil if not found.
	GetSessionByID(id string) (*SessionRecord, error)

	// ListSessionsByUserID returns all non-revoked sessions for a given admin user.
	ListSessionsByUserID(adminUserID int64) ([]*SessionRecord, error)

	// UpdateLastSeen updates the last_seen_at timestamp for a session.
	UpdateLastSeen(id string, t time.Time) error

	// RevokeSession sets the revoked_at timestamp for a session.
	RevokeSession(id string, t time.Time) error

	// RotateRefreshToken updates the refresh_token_hash for a session.
	RotateRefreshToken(id string, newRefreshTokenHash string) error
}

// SessionRecord represents a persisted admin session.
type SessionRecord struct {
	ID               string
	AdminUserID      int64
	Username         string
	RefreshTokenHash string
	CsrfSecretHash   string
	ExpiresAt        time.Time
	RevokedAt        *time.Time
	LastSeenAt       *time.Time
	ClientIP         string
	UserAgent        string
	CreatedAt        time.Time
}

// SessionManager handles creation, validation, revocation, and refresh of
// cookie-based admin sessions with CSRF protection.
type SessionManager struct {
	store       SessionStore
	sessionTTL  time.Duration
	cookieName string
	isProd     bool
}

// NewSessionManager creates a SessionManager with the given store, session TTL,
// and cookie name. isProd controls whether the Secure cookie flag is set.
func NewSessionManager(store SessionStore, sessionTTL time.Duration, cookieName string, isProd bool) *SessionManager {
	return &SessionManager{
		store:       store,
		sessionTTL:  sessionTTL,
		cookieName:  cookieName,
		isProd:      isProd,
	}
}

// GenerateSessionResult holds the outputs of GenerateSession.
type GenerateSessionResult struct {
	SessionID     string // UUID stored in the session cookie
	RefreshToken   string // Raw refresh token (returned once, must be stored securely)
	CSRFSecret     string // Raw CSRF secret (returned once, used as X-CSRF-Token header)
	ExpiresAt     time.Time
}

// GenerateSession creates a new session for the given admin user.
// It generates a UUID session ID, a cryptographically random refresh token,
// and a cryptographically random CSRF secret. Both the refresh token and CSRF
// secret are hashed with SHA-256 before storage. Returns the raw values
// (which must be sent to the client) along with the expiry time.
func (sm *SessionManager) GenerateSession(adminUserID int64, username string, clientIP, userAgent string) (*GenerateSessionResult, error) {
	sessionID, err := uuid.NewRandom()
	if err != nil {
		return nil, fmt.Errorf("auth: failed to generate session UUID: %w", err)
	}

	refreshToken, err := generateSecureToken(32)
	if err != nil {
		return nil, fmt.Errorf("auth: failed to generate refresh token: %w", err)
	}

	csrfSecret, err := generateSecureToken(32)
	if err != nil {
		return nil, fmt.Errorf("auth: failed to generate CSRF secret: %w", err)
	}

	expiresAt := time.Now().Add(sm.sessionTTL)

	record := &SessionRecord{
		ID:               sessionID.String(),
		AdminUserID:      adminUserID,
		Username:         username,
		RefreshTokenHash: HashToken(refreshToken),
		CsrfSecretHash:   HashToken(csrfSecret),
		ExpiresAt:        expiresAt,
		ClientIP:         clientIP,
		UserAgent:        userAgent,
		CreatedAt:        time.Now(),
	}

	if err := sm.store.CreateSession(record); err != nil {
		return nil, fmt.Errorf("auth: failed to persist session: %w", err)
	}

	return &GenerateSessionResult{
		SessionID:   sessionID.String(),
		RefreshToken: refreshToken,
		CSRFSecret:   csrfSecret,
		ExpiresAt:   expiresAt,
	}, nil
}

// ValidateSession checks that the session ID exists, is not expired, and has
// not been revoked. Returns the session record on success, or an error otherwise.
func (sm *SessionManager) ValidateSession(sessionID string) (*SessionRecord, error) {
	if sessionID == "" {
		return nil, fmt.Errorf("auth: session ID is required")
	}

	record, err := sm.store.GetSessionByID(sessionID)
	if err != nil {
		return nil, fmt.Errorf("auth: failed to retrieve session: %w", err)
	}
	if record == nil {
		return nil, fmt.Errorf("auth: session not found")
	}

	if time.Now().After(record.ExpiresAt) {
		return nil, fmt.Errorf("auth: session expired")
	}

	if record.RevokedAt != nil {
		return nil, fmt.Errorf("auth: session revoked")
	}

	return record, nil
}

// ValidateCSRFToken checks that the provided CSRF token matches the stored hash.
// Uses constant-time comparison to prevent timing side-channel attacks.
func (sm *SessionManager) ValidateCSRFToken(sessionID string, csrfToken string) error {
	record, err := sm.ValidateSession(sessionID)
	if err != nil {
		return err
	}

	// Constant-time comparison to prevent timing attacks.
	if subtle.ConstantTimeCompare([]byte(record.CsrfSecretHash), []byte(HashToken(csrfToken))) != 1 {
		return fmt.Errorf("auth: invalid CSRF token")
	}

	return nil
}

// RevokeSession marks the session as revoked by setting the revoked_at timestamp.
func (sm *SessionManager) RevokeSession(sessionID string) error {
	if sessionID == "" {
		return fmt.Errorf("auth: session ID is required")
	}

	if err := sm.store.RevokeSession(sessionID, time.Now()); err != nil {
		return fmt.Errorf("auth: failed to revoke session: %w", err)
	}

	return nil
}

// RefreshSession rotates the refresh token by generating a new one, hashing it,
// and updating the store. Returns the new raw refresh token. The old refresh token
// is invalidated immediately (refresh token rotation).
func (sm *SessionManager) RefreshSession(sessionID string) (string, error) {
	record, err := sm.ValidateSession(sessionID)
	if err != nil {
		return "", err
	}

	newRefreshToken, err := generateSecureToken(32)
	if err != nil {
		return "", fmt.Errorf("auth: failed to generate new refresh token: %w", err)
	}

	newHash := HashToken(newRefreshToken)
	if err := sm.store.RotateRefreshToken(sessionID, newHash); err != nil {
		return "", fmt.Errorf("auth: failed to rotate refresh token: %w", err)
	}

	// Extend expiry from now.
	newExpiry := time.Now().Add(sm.sessionTTL)
	record.ExpiresAt = newExpiry

	return newRefreshToken, nil
}

// ListSessionsByUserID returns all active (non-revoked) sessions for the given
// admin user. Expired sessions are excluded.
func (sm *SessionManager) ListSessionsByUserID(adminUserID int64) ([]*SessionRecord, error) {
	records, err := sm.store.ListSessionsByUserID(adminUserID)
	if err != nil {
		return nil, fmt.Errorf("auth: failed to list sessions: %w", err)
	}

	// Filter out expired sessions.
	active := make([]*SessionRecord, 0, len(records))
	for _, r := range records {
		if time.Now().Before(r.ExpiresAt) {
			active = append(active, r)
		}
	}

	return active, nil
}

// UpdateLastSeen updates the last_seen_at timestamp for a session.
func (sm *SessionManager) UpdateLastSeen(sessionID string) error {
	if sessionID == "" {
		return nil // No-op for empty session ID.
	}
	return sm.store.UpdateLastSeen(sessionID, time.Now())
}

// CookieSettings returns the http.Cookie fields appropriate for the session cookie.
func (sm *SessionManager) CookieSettings(sessionID string, expiry time.Time) http.Cookie {
	return http.Cookie{
		Name:     sm.cookieName,
		Value:    sessionID,
		Path:     "/api",
		Expires: expiry,
		HttpOnly: true,
		Secure:   sm.isProd,
		SameSite: http.SameSiteStrictMode,
	}
}

// generateSecureToken generates a cryptographically random base64url-encoded token
// with the given number of random bytes.
func generateSecureToken(byteCount int) (string, error) {
	buf := make([]byte, byteCount)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("auth: failed to read random bytes: %w", err)
	}
	return base64.URLEncoding.EncodeToString(buf), nil
}



// ValidateRefreshToken performs constant-time comparison of a raw refresh token
// against a stored hash. Returns true if valid, false otherwise.
func ValidateRefreshToken(rawToken string, storedHash string) bool {
	return subtle.ConstantTimeCompare([]byte(HashToken(rawToken)), []byte(storedHash)) == 1
}

// IsCSRFSafeMethod returns true if the HTTP method is considered safe for CSRF
// purposes (i.e., it does not modify server state).
func IsCSRFSafeMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	return false
}

// NeedsCSRFValidation returns true if the request method requires CSRF token validation.
// Safe methods (GET, HEAD, OPTIONS, TRACE) do not need CSRF validation.
func NeedsCSRFValidation(method string) bool {
	return !IsCSRFSafeMethod(method)
}
