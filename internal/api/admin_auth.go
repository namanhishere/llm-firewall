// Package api provides HTTP handlers and response helpers.
package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/example/local-ai-gateway/internal/auth"
	api_error "github.com/example/local-ai-gateway/internal/errors"
	"github.com/example/local-ai-gateway/internal/types"
)

// AdminUserStore provides admin user lookups for authentication handlers.
type AdminUserStore interface {
	GetAdminUserByUsername(username string) (*types.AdminUser, error)
}

// AdminAuthHandler handles admin authentication endpoints.
type AdminAuthHandler struct {
	store     AdminUserStore
	jwtSecret []byte
	tokenTTL  time.Duration
}

// NewAdminAuthHandler creates a new AdminAuthHandler with the given dependencies.
func NewAdminAuthHandler(store AdminUserStore, jwtSecret []byte, tokenTTL time.Duration) *AdminAuthHandler {
	return &AdminAuthHandler{
		store:     store,
		jwtSecret: jwtSecret,
		tokenTTL:  tokenTTL,
	}
}

// HandleLogin processes POST /auth/login.
// Validates credentials and returns a JWT on success.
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

	if !auth.VerifyPassword(req.Password, admin.PasswordHash) {
		WriteError(w, api_error.ErrUnauthorized("invalid credentials"))
		return
	}

	token, err := auth.GenerateToken(admin.Username, h.jwtSecret, h.tokenTTL, true)
	if err != nil {
		WriteError(w, api_error.ErrUnauthorized("failed to generate token"))
		return
	}

	resp := types.LoginResponse{
		Token:     token,
		ExpiresAt: time.Now().Add(h.tokenTTL),
	}
	WriteJSON(w, http.StatusOK, resp)
}

// HandleRefresh processes POST /auth/refresh.
// Validates the existing JWT and issues a new one with extended expiry.
func (h *AdminAuthHandler) HandleRefresh(w http.ResponseWriter, r *http.Request) {
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		WriteError(w, api_error.ErrUnauthorized("missing authorization header"))
		return
	}

	token, ok := strings.CutPrefix(authHeader, "Bearer ")
	if !ok {
		WriteError(w, api_error.ErrUnauthorized("invalid authorization header format"))
		return
	}

	newToken, err := auth.RefreshToken(token, h.jwtSecret, h.tokenTTL)
	if err != nil {
		WriteError(w, api_error.ErrUnauthorized("invalid or expired token"))
		return
	}

	resp := types.LoginResponse{
		Token:     newToken,
		ExpiresAt: time.Now().Add(h.tokenTTL),
	}
	WriteJSON(w, http.StatusOK, resp)
}
