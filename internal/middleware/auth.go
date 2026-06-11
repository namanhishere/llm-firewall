// Package middleware provides HTTP middleware components for the local AI gateway,
// including authentication, authorization, and secret detection.
package middleware

import (
	"context"
	"net/http"
	"strings"

	"github.com/example/local-ai-gateway/internal/api"
	"github.com/example/local-ai-gateway/internal/auth"
	"github.com/example/local-ai-gateway/internal/contextkeys"
	api_error "github.com/example/local-ai-gateway/internal/errors"
	"github.com/example/local-ai-gateway/internal/types"
)

// Context keys for type-safe context value storage.
// Types and keys are defined in the contextkeys package to avoid import cycles.
var (
	// CtxKeyUser is the context key for the authenticated user (*types.User or *types.AdminUser).
	CtxKeyUser = contextkeys.UserKey
	// CtxKeyIsAdmin is the context key for the admin boolean flag.
	CtxKeyIsAdmin = contextkeys.IsAdminKey
)

// UserStore defines the interface for looking up users and admin users.
// The concrete implementation lives in the data layer and is injected at construction time.
type UserStore interface {
	// GetUserByAPITokenHash returns the User for a given API token hash, or nil if not found.
	GetUserByAPITokenHash(hash string) (*types.User, error)
	// GetAdminUserByUsername returns the AdminUser for a given username, or nil if not found.
	GetAdminUserByUsername(username string) (*types.AdminUser, error)
}

// AuthMiddleware provides JWT and API token authentication as chi-compatible middleware.
// It uses constructor injection for the user store, keeping it decoupled from any
// specific database implementation.
type AuthMiddleware struct {
	store           UserStore
	jwtSecret       []byte
	unauthenticated map[string]bool
}

// NewAuthMiddleware creates a new AuthMiddleware with the given dependencies.
// The jwtSecret is used to validate HS256-signed JWT tokens.
// Unauthenticated paths (e.g. /health) are configured during construction and
// allow requests through without a token.
func NewAuthMiddleware(store UserStore, jwtSecret []byte) *AuthMiddleware {
	return &AuthMiddleware{
		store:     store,
		jwtSecret: jwtSecret,
		unauthenticated: map[string]bool{
			"/health": true,
		},
	}
}

// Authenticate is the main authentication middleware. It extracts tokens from
// the Authorization header (Bearer scheme) or the x-api-key header, validates
// them as either API tokens (gw_ prefix) or JWT tokens (3 dot-separated segments),
// and attaches the resolved user/admin to the request context.
//
// Unauthenticated paths configured in the middleware are allowed through without
// a token. On authentication failure, an Anthropic-compatible JSON error response
// is written with status 401.
func (a *AuthMiddleware) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Allow unauthenticated paths to pass through without a token.
		if a.unauthenticated[r.URL.Path] {
			next.ServeHTTP(w, r)
			return
		}

		token := extractToken(r)
		if token == "" {
			api.WriteError(w, api_error.ErrUnauthorized("Missing authentication token"))
			return
		}

		// API token path — tokens starting with "gw_" are hashed and looked up
		// via the user store.
		if strings.HasPrefix(token, "gw_") {
			hash := auth.HashToken(token)
			user, err := a.store.GetUserByAPITokenHash(hash)
			if err != nil || user == nil {
				api.WriteError(w, api_error.ErrUnauthorized("Invalid API token"))
				return
			}
			ctx := context.WithValue(r.Context(), CtxKeyUser, user)
			ctx = context.WithValue(ctx, CtxKeyIsAdmin, false)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		// JWT path — tokens with exactly two dots (three segments) are validated
		// as HS256-signed JWTs, then the subject (username) is used to look up
		// the admin user.
		if strings.Count(token, ".") == 2 {
			claims, err := auth.ValidateToken(token, a.jwtSecret)
			if err != nil {
				api.WriteError(w, api_error.ErrUnauthorized("Invalid or expired token"))
				return
			}
			adminUser, err := a.store.GetAdminUserByUsername(claims.Subject)
			if err != nil || adminUser == nil {
				api.WriteError(w, api_error.ErrUnauthorized("Invalid credentials"))
				return
			}
			ctx := context.WithValue(r.Context(), CtxKeyUser, adminUser)
			ctx = context.WithValue(ctx, CtxKeyIsAdmin, true)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		// Unknown token format
		api.WriteError(w, api_error.ErrUnauthorized("Invalid token format"))
	})
}

// RequireAuth is middleware that checks for the presence of an authenticated
// user in the request context. It should be placed after Authenticate in the
// middleware chain for routes that require authentication.
func RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Context().Value(CtxKeyUser) == nil {
			api.WriteError(w, api_error.ErrUnauthorized("Authentication required"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireAdmin is middleware that checks for admin privileges in the request
// context. It should be placed after RequireAuth (or after Authenticate when
// admin-only access is needed) in the middleware chain.
func RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !IsAdminFromContext(r.Context()) {
			api.WriteError(w, api_error.ErrForbidden("Admin access required"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// GetUserFromContext retrieves the authenticated user from the context.
// Returns the user value and true if found, nil and false otherwise.
// The caller must type-assert the returned value to *types.User or *types.AdminUser
// as appropriate.
func GetUserFromContext(ctx context.Context) (interface{}, bool) {
	user := ctx.Value(CtxKeyUser)
	return user, user != nil
}

// IsAdminFromContext checks whether the authenticated context has admin privileges.
// Returns false if the context has no user or the user is not an admin.
func IsAdminFromContext(ctx context.Context) bool {
	isAdmin, _ := ctx.Value(CtxKeyIsAdmin).(bool)
	return isAdmin
}

// extractToken extracts the authentication token from the request headers.
// It checks the Authorization header (Bearer scheme) first, then falls back
// to the x-api-key header.
func extractToken(r *http.Request) string {
	// Authorization: Bearer <token>
	authHeader := r.Header.Get("Authorization")
	if authHeader != "" {
		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			return parts[1]
		}
	}

	// x-api-key: <token>
	if apiKey := r.Header.Get("x-api-key"); apiKey != "" {
		return apiKey
	}

	return ""
}
