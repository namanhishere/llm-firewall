package middleware

import (
	"net/http"
	"strings"

	"github.com/example/local-ai-gateway/internal/api"
	api_error "github.com/example/local-ai-gateway/internal/errors"
)

// AliasResolver resolves an alias name to its real API key bytes.
// Implementations must not log or expose real keys in error messages.
type AliasResolver interface {
	Resolve(alias string) ([]byte, error)
}

// AliasMiddleware intercepts x-provider-key: alias:xxx headers, resolves
// them via the AliasResolver, and injects the real API key into x-api-key.
type AliasMiddleware struct {
	resolver AliasResolver
}

// NewAliasMiddleware creates an AliasMiddleware backed by the given resolver.
func NewAliasMiddleware(resolver AliasResolver) *AliasMiddleware {
	return &AliasMiddleware{resolver: resolver}
}

// ResolveAlias returns an http.Handler that resolves alias-prefixed
// x-provider-key headers before passing the request downstream.
func (a *AliasMiddleware) ResolveAlias(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		providerKey := r.Header.Get("x-provider-key")

		// Pass through if no header or not an alias.
		if providerKey == "" || !strings.HasPrefix(providerKey, "alias:") {
			next.ServeHTTP(w, r)
			return
		}

		aliasName := strings.TrimPrefix(providerKey, "alias:")

		// Empty alias name after prefix is invalid.
		if aliasName == "" {
			api.WriteError(w, api_error.ErrForbidden("empty alias name"))
			return
		}

		realKeyBytes, err := a.resolver.Resolve(aliasName)
		if err != nil {
			api.WriteError(w, api_error.ErrForbidden(err.Error()))
			return
		}

		// Remove the alias header to avoid leaking the pattern upstream.
		r.Header.Del("x-provider-key")

		// Inject the real key for downstream handlers.
		r.Header.Set("x-api-key", string(realKeyBytes))

		next.ServeHTTP(w, r)
	})
}
