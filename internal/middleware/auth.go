// Package middleware provides HTTP middleware components for the local AI gateway,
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

const (
	CookieName     = "gateway_session"
	CSRFHeaderName = "X-CSRF-Token"
)

var (
	CtxKeyUser = contextkeys.UserKey
	CtxKeyIsAdmin = contextkeys.IsAdminKey
)

type UserStore interface {
	GetUserByAPITokenHash(hash string) (*types.User, error)
	GetAdminUserByUsername(username string) (*types.AdminUser, error)
	GetAdminUserByID(id int64) (*types.AdminUser, error)
}

type SessionStore interface {
	GetSessionByID(id string) (*auth.SessionRecord, error)
}

type AuthMiddleware struct {
	store           UserStore
	sessionStore    SessionStore
	sessionManager  *auth.SessionManager
	jwtSecret       []byte
	unauthenticated map[string]bool
}

func NewAuthMiddleware(store UserStore, sessionStore SessionStore, sessionManager *auth.SessionManager, jwtSecret []byte) *AuthMiddleware {
	return &AuthMiddleware{
		store:          store,
		sessionStore:   sessionStore,
		sessionManager: sessionManager,
		jwtSecret:      jwtSecret,
		unauthenticated: map[string]bool{
			"/health": true,
		},
	}
}

func (a *AuthMiddleware) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.unauthenticated[r.URL.Path] {
			next.ServeHTTP(w, r)
			return
		}

		sessionID := extractSessionCookie(r)
		if sessionID != "" {
			if a.sessionManager != nil {
				record, err := a.sessionManager.ValidateSession(sessionID)
				if err == nil && record != nil {
					adminUser, err := a.store.GetAdminUserByID(record.AdminUserID)
					if err == nil && adminUser != nil {
						ctx := context.WithValue(r.Context(), CtxKeyUser, adminUser)
						ctx = context.WithValue(ctx, CtxKeyIsAdmin, true)
						a.sessionManager.UpdateLastSeen(sessionID)
						next.ServeHTTP(w, r.WithContext(ctx))
						return
					}
				}
			}
		}

		token := extractToken(r)
		if token == "" {
			api.WriteError(w, api_error.ErrUnauthorized("Missing authentication token"))
			return
		}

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

		api.WriteError(w, api_error.ErrUnauthorized("Invalid token format"))
	})
}

func RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Context().Value(CtxKeyUser) == nil {
			api.WriteError(w, api_error.ErrUnauthorized("Authentication required"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !IsAdminFromContext(r.Context()) {
			api.WriteError(w, api_error.ErrForbidden("Admin access required"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func GetUserFromContext(ctx context.Context) (interface{}, bool) {
	user := ctx.Value(CtxKeyUser)
	return user, user != nil
}

func IsAdminFromContext(ctx context.Context) bool {
	isAdmin, _ := ctx.Value(CtxKeyIsAdmin).(bool)
	return isAdmin
}

func extractToken(r *http.Request) string {
	authHeader := r.Header.Get("Authorization")
	if authHeader != "" {
		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			return parts[1]
		}
	}

	if apiKey := r.Header.Get("x-api-key"); apiKey != "" {
		return apiKey
	}

	return ""
}

func extractSessionCookie(r *http.Request) string {
	cookie, err := r.Cookie(CookieName)
	if err != nil {
		return ""
	}
	return cookie.Value
}

func RequireCSRF(sessionManager *auth.SessionManager) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if auth.NeedsCSRFValidation(r.Method) {
				sessionID := extractSessionCookie(r)
				if sessionID == "" {
					api.WriteError(w, api_error.ErrForbidden("CSRF validation required"))
					return
				}

				csrfToken := r.Header.Get(CSRFHeaderName)
				if csrfToken == "" {
					api.WriteError(w, api_error.ErrForbidden("missing CSRF token"))
					return
				}

				if sessionManager != nil {
					if err := sessionManager.ValidateCSRFToken(sessionID, csrfToken); err != nil {
						api.WriteError(w, api_error.ErrForbidden("invalid CSRF token"))
						return
					}
				}
			}

			next.ServeHTTP(w, r)
		})
	}
}
