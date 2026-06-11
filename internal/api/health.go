// Package api provides HTTP handlers for the gateway API.
package api

import (
	"context"
	"net/http"
	"time"

	"github.com/example/local-ai-gateway/internal/types"
)

// HealthChecker abstracts a database ping for health checks.
type HealthChecker interface {
	Ping(ctx context.Context) error
}

// ProviderCheckFunc checks a single provider for availability.
// Returns healthy=true if the provider responds, along with latency and any error.
type ProviderCheckFunc func(name, baseURL string) (healthy bool, latency time.Duration, err error)

// ProviderInfo holds the name and base URL of a provider for health checks.
type ProviderInfo struct {
	Name    string
	BaseURL string
}

// HealthHandler serves GET /health with optional deep=?true dependency checks.
type HealthHandler struct {
	db            HealthChecker
	providerCheck ProviderCheckFunc
	providers     []ProviderInfo
}

// NewHealthHandler creates a HealthHandler with the given DB and provider check function.
// providers is the list of upstream providers whose health should be checked in deep mode.
func NewHealthHandler(db HealthChecker, providers []ProviderInfo, providerCheck ProviderCheckFunc) *HealthHandler {
	return &HealthHandler{
		db:            db,
		providerCheck: providerCheck,
		providers:     providers,
	}
}

// ServeHTTP implements http.Handler (chi-compatible) for GET /health.
// Shallow: returns {"status":"ok"} with 200.
// Deep (?deep=true): also checks DB and providers, always returns 200.
func (h *HealthHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !isDeep(r) {
		WriteJSON(w, http.StatusOK, types.HealthResponse{
			Status: "ok",
		})
		return
	}

	resp := types.HealthResponse{
		Status:    "ok",
		Providers: make(map[string]string),
	}

	// DB health check
	if h.db != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := h.db.Ping(ctx); err != nil {
			resp.DB = "error"
		} else {
			resp.DB = "ok"
		}
	}

	// Provider health checks
	if h.providerCheck != nil {
		for _, p := range h.providers {
			healthy, _, _ := h.providerCheck(p.Name, p.BaseURL)
			if healthy {
				resp.Providers[p.Name] = "ok"
			} else {
				resp.Providers[p.Name] = "unreachable"
			}
		}
	}

	// Always 200 — even when deps are down.
	WriteJSON(w, http.StatusOK, resp)
}

// isDeep returns true when r.URL.Query() indicates a deep health check.
// Only exact "?deep=true" triggers deep mode; all other values (or missing) are shallow.
func isDeep(r *http.Request) bool {
	return r.URL.Query().Get("deep") == "true"
}
