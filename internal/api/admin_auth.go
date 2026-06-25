// Package api provides HTTP handlers and response helpers.
package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/example/local-ai-gateway/internal/auth"
	api_error "github.com/example/local-ai-gateway/internal/errors"
	"github.com/example/local-ai-gateway/internal/types"
)

const (
	CookieName         = "gateway_session"
	CSRFHeaderName     = "X-CSRF-Token"
	LockoutThreshold   = 5
	LockoutDuration    = 15 * time.Minute
)

// AdminUserStore is the interface for retrieving and updating admin user data.
type AdminUserStore interface {
	GetAdminUserByUsername(username string) (*types.AdminUser, error)
	ResetFailedLogin(adminUserID int64) error
	IncrementFailedLogin(adminUserID int64) error
	SetLockedUntil(adminUserID int64, lockedUntil time.Time) error
	UpdateAdminPassword(adminUserID int64, passwordHash string) error
	InvalidateAllSessionsForUser(adminUserID int64) error
}

// SessionStore is the interface for session management.
type SessionStore interface {
	CreateSession(session *auth.SessionRecord) error
	GetSessionByID(id string) (*auth.SessionRecord, error)
	ListSessionsByUserID(adminUserID int64) ([]*auth.SessionRecord, error)
	UpdateLastSeen(id string, t time.Time) error
	RevokeSession(id string, t time.Time) error
	RotateRefreshToken(id string, newRefreshTokenHash string) error
}

// AdminAuthHandler handles admin authentication endpoints.
type AdminAuthHandler struct {
	store          AdminUserStore
	sessionStore   SessionStore
	jwtSecret      []byte
	tokenTTL       time.Duration
	sessionTTL     time.Duration
	sessionManager *auth.SessionManager
	isProd         bool
}

// NewAdminAuthHandler creates a new AdminAuthHandler with the given dependencies.
func NewAdminAuthHandler(store AdminUserStore, sessionStore SessionStore, jwtSecret []byte, tokenTTL, sessionTTL time.Duration, isProd bool) *AdminAuthHandler {
	sm := auth.NewSessionManager(sessionStore, sessionTTL, CookieName, isProd)
	return &AdminAuthHandler{
		store:          store,
		sessionStore:   sessionStore,
		jwtSecret:      jwtSecret,
		tokenTTL:       tokenTTL,
		sessionTTL:     sessionTTL,
		sessionManager: sm,
		isProd:         isProd,
	}
}

// HandleLogin processes POST /auth/login.
// Validates credentials, checks lockout, and returns a session on success.
func (h *AdminAuthHandler) HandleLogin(w http.ResponseWriter, r *http.Request) {
	var req types.LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, api_error.ErrValidation("invalid request body"))
		return
	}

	if req.Username == "" {
		WriteError(w, api_error.ErrValidation("username is required"))
		return
	}
	if req.Password == "" {
		WriteError(w, api_error.ErrValidation("password is required"))
		return
	}

	admin, err := h.store.GetAdminUserByUsername(req.Username)
	if err != nil || admin == nil {
		WriteError(w, api_error.ErrUnauthorized("invalid credentials"))
		return
	}

	if admin.IsLocked() {
		remaining := admin.RemainingLockout()
		WriteError(w, &api_error.APIError{
			StatusCode: http.StatusForbidden,
			Code:       "account_locked",
			Message:    "account is temporarily locked due to too many failed login attempts",
			Details:    map[string]interface{}{"retry_after_seconds": fmt.Sprintf("%d", int(remaining.Seconds()))},
		})
		return
	}

	if !auth.VerifyPassword(req.Password, admin.PasswordHash) {
		if err := h.store.IncrementFailedLogin(admin.ID); err != nil {
		}
		count := admin.FailedLoginCount + 1
		if count >= LockoutThreshold {
			lockUntil := time.Now().Add(LockoutDuration)
			if err := h.store.SetLockedUntil(admin.ID, lockUntil); err != nil {
			}
		}
		WriteError(w, api_error.ErrUnauthorized("invalid credentials"))
		return
	}

	if err := h.store.ResetFailedLogin(admin.ID); err != nil {
	}

	clientIP := clientIP(r)
	userAgent := r.UserAgent()

	sessionResult, err := h.sessionManager.GenerateSession(admin.ID, admin.Username, clientIP, userAgent)
	if err != nil {
		WriteError(w, api_error.ErrUnauthorized("failed to create session"))
		return
	}

	cookie := h.sessionManager.CookieSettings(sessionResult.SessionID, sessionResult.ExpiresAt)
	http.SetCookie(w, &cookie)

	// Return CSRF token in header for the client to store
	w.Header().Set(CSRFHeaderName, sessionResult.CSRFSecret)

	resp := types.LoginResponse{
		Token:              sessionResult.SessionID,
		ExpiresAt:          sessionResult.ExpiresAt,
		MustChangePassword: admin.MustChangePassword,
	}
	WriteJSON(w, http.StatusOK, resp)
}

// HandleLogout processes POST /api/auth/logout.
// Revokes the current session and clears the cookie.
func (h *AdminAuthHandler) HandleLogout(w http.ResponseWriter, r *http.Request) {
	sessionID := extractSessionCookie(r)
	if sessionID == "" {
		http.SetCookie(w, &http.Cookie{
			Name:   CookieName,
			Value:  "",
			Path:   "/api",
			MaxAge: -1,
		})
		WriteJSON(w, http.StatusOK, map[string]string{"message": "logged out"})
		return
	}

	if err := h.sessionManager.RevokeSession(sessionID); err != nil {
	}

	http.SetCookie(w, &http.Cookie{
		Name:   CookieName,
		Value:  "",
		Path:   "/api",
		MaxAge: -1,
	})

	WriteJSON(w, http.StatusOK, map[string]string{"message": "logged out"})
}

// HandleSession processes GET /api/auth/session.
// Returns the current session info if valid.
func (h *AdminAuthHandler) HandleSession(w http.ResponseWriter, r *http.Request) {
	sessionID := extractSessionCookie(r)
	if sessionID == "" {
		WriteError(w, api_error.ErrUnauthorized("no session cookie"))
		return
	}

	record, err := h.sessionManager.ValidateSession(sessionID)
	if err != nil {
		WriteError(w, api_error.ErrUnauthorized("invalid or expired session"))
		return
	}

	h.sessionManager.UpdateLastSeen(sessionID)

	resp := types.SessionInfo{
		SessionID: record.ID,
		ExpiresAt: record.ExpiresAt,
		ClientIP:  record.ClientIP,
		UserAgent: record.UserAgent,
		CreatedAt: record.CreatedAt,
	}
	WriteJSON(w, http.StatusOK, resp)
}

// HandleRefresh processes POST /api/auth/refresh.
// Refreshes an existing JWT or session.
func (h *AdminAuthHandler) HandleRefresh(w http.ResponseWriter, r *http.Request) {
	authHeader := r.Header.Get("Authorization")
	if authHeader != "" {
		token, ok := strings.CutPrefix(authHeader, "Bearer ")
		if ok {
			newToken, err := auth.RefreshToken(token, h.jwtSecret, h.tokenTTL)
			if err == nil {
				resp := types.LoginResponse{
					Token:     newToken,
					ExpiresAt: time.Now().Add(h.tokenTTL),
				}
				WriteJSON(w, http.StatusOK, resp)
				return
			}
		}
	}

	sessionID := extractSessionCookie(r)
	if sessionID == "" {
		WriteError(w, api_error.ErrUnauthorized("missing authorization"))
		return
	}

	newRefreshToken, err := h.sessionManager.RefreshSession(sessionID)
	if err != nil {
		WriteError(w, api_error.ErrUnauthorized("invalid or expired session"))
		return
	}
	_ = newRefreshToken

	record, _ := h.sessionManager.ValidateSession(sessionID)
	expiresAt := time.Now().Add(h.sessionTTL)
	if record != nil {
		expiresAt = record.ExpiresAt
	}

	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    sessionID,
		Path:     "/api",
		Expires:  expiresAt,
		HttpOnly: true,
		Secure:   h.isProd,
		SameSite: http.SameSiteStrictMode,
	})

	resp := types.RefreshResponse{
		ExpiresAt: expiresAt,
	}
	WriteJSON(w, http.StatusOK, resp)
}

// HandlePasswordChange processes POST /api/auth/password/change.
// Changes the admin password after verifying the old password.
func (h *AdminAuthHandler) HandlePasswordChange(w http.ResponseWriter, r *http.Request) {
	sessionID := extractSessionCookie(r)
	if sessionID == "" {
		WriteError(w, api_error.ErrUnauthorized("no session cookie"))
		return
	}

	record, err := h.sessionManager.ValidateSession(sessionID)
	if err != nil {
		WriteError(w, &api_error.APIError{
			StatusCode: http.StatusUnauthorized,
			Code:       "session_expired",
			Message:    "session expired",
			Details:    map[string]interface{}{},
		})
		return
	}

	var req types.PasswordChangeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, api_error.ErrValidation("invalid request body"))
		return
	}

	if req.OldPassword == "" {
		WriteError(w, api_error.ErrValidation("old_password is required"))
		return
	}
	if req.NewPassword == "" {
		WriteError(w, api_error.ErrValidation("new_password is required"))
		return
	}
	if len(req.NewPassword) < 8 {
		WriteError(w, api_error.ErrValidation("new_password must be at least 8 characters"))
		return
	}

	admin, err := h.store.GetAdminUserByUsername(record.Username)
	if err != nil || admin == nil {
		WriteError(w, api_error.ErrUnauthorized("user not found"))
		return
	}

	if !auth.VerifyPassword(req.OldPassword, admin.PasswordHash) {
		WriteError(w, api_error.ErrUnauthorized("invalid old password"))
		return
	}

	newHash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("failed to hash new password"))
		return
	}

	if err := h.store.UpdateAdminPassword(admin.ID, newHash); err != nil {
		WriteError(w, api_error.ErrInternalServer("failed to update password"))
		return
	}

	if err := h.store.InvalidateAllSessionsForUser(admin.ID); err != nil {
	}

	WriteJSON(w, http.StatusOK, types.PasswordChangeResponse{
		Message: "password changed successfully",
	})
}

func extractSessionCookie(r *http.Request) string {
	cookie, err := r.Cookie(CookieName)
	if err != nil {
		return ""
	}
	return cookie.Value
}

func clientIP(r *http.Request) string {
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		parts := strings.SplitN(fwd, ",", 2)
		return strings.TrimSpace(parts[0])
	}
	if fwd := r.Header.Get("X-Real-IP"); fwd != "" {
		return fwd
	}
	return r.RemoteAddr
}
