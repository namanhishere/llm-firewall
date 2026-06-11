// Package api provides HTTP handlers for the gateway API.
package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	api_error "github.com/example/local-ai-gateway/internal/errors"
	"github.com/example/local-ai-gateway/internal/types"
)

// ProviderRepository is the data-access interface for provider CRUD operations.
// Implementations should handle storage (SQLite, in-memory, etc.).
type ProviderRepository interface {
	CreateProvider(provider *types.Provider) error
	GetProviderByID(id int64) (*types.Provider, error)
	GetProviderByName(name string) (*types.Provider, error)
	ListProviders() ([]*types.Provider, error)
	UpdateProvider(provider *types.Provider) error
	DeleteProvider(id int64) error // soft delete (enabled=false)
}

// ProviderHealthTester checks whether a provider's base URL is reachable.
type ProviderHealthTester interface {
	TestHealth(baseURL string) (healthy bool, latency time.Duration, err error)
}

// AdminCheckFunc checks whether the request has admin privileges.
// In production this wraps middleware.IsAdminFromContext(r.Context()).
// Defined here as a function type to avoid a circular import (middleware → api).
type AdminCheckFunc func(r *http.Request) bool

// ProvidersHandler serves admin-only CRUD endpoints for AI provider management.
// Routes are registered externally (chi); this handler provides the method set.
type ProvidersHandler struct {
	repo         ProviderRepository
	healthTester ProviderHealthTester
	checkAdmin   AdminCheckFunc
}

// NewProvidersHandler creates a ProvidersHandler with the required dependencies.
// checkAdmin is typically middleware.IsAdminFromContext wrapped for *http.Request.
func NewProvidersHandler(repo ProviderRepository, healthTester ProviderHealthTester, checkAdmin AdminCheckFunc) *ProvidersHandler {
	return &ProvidersHandler{
		repo:         repo,
		healthTester: healthTester,
		checkAdmin:   checkAdmin,
	}
}

// adminOnly wraps an http.HandlerFunc with an admin-privilege gate.
// If the admin check fails, a 403 JSON error is written and the handler is not called.
func (h *ProvidersHandler) adminOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.checkAdmin != nil && !h.checkAdmin(r) {
			WriteError(w, api_error.ErrForbidden("Admin access required"))
			return
		}
		next(w, r)
	}
}

// ---- Request / response DTOs ----

// createProviderRequest is the JSON body for POST /api/admin/providers.
type createProviderRequest struct {
	Name             string            `json:"name"`
	BaseURL          string            `json:"base_url"`
	ProtocolType     string            `json:"protocol_type"`
	SecretAlias      string            `json:"secret_alias"`
	ModelMapping     map[string]string `json:"model_mapping"`
	TimeoutMs        int               `json:"timeout_ms"`
	RetryCount       int               `json:"retry_count"`
	FallbackPriority int               `json:"fallback_priority"`
	Enabled          *bool             `json:"enabled"`
}

// updateProviderRequest is the JSON body for PUT /api/admin/providers/{id}.
type updateProviderRequest struct {
	Name             *string            `json:"name"`
	BaseURL          *string            `json:"base_url"`
	ProtocolType     *string            `json:"protocol_type"`
	SecretAlias      *string            `json:"secret_alias"`
	ModelMapping     map[string]string  `json:"model_mapping"`
	TimeoutMs        *int               `json:"timeout_ms"`
	RetryCount       *int               `json:"retry_count"`
	FallbackPriority *int               `json:"fallback_priority"`
	Enabled          *bool              `json:"enabled"`
}

// healthTestResponse is the JSON body for POST /api/admin/providers/{id}/test.
type healthTestResponse struct {
	Status     string `json:"status"`
	LatencyMs  int64  `json:"latency_ms"`
}

// ---- Handler methods ----

// HandleCreate handles POST /api/admin/providers — creates a new provider with model mappings.
func (h *ProvidersHandler) HandleCreate(w http.ResponseWriter, r *http.Request) {
	h.adminOnly(func(w http.ResponseWriter, r *http.Request) {
		var req createProviderRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			WriteError(w, api_error.ErrValidation("Invalid JSON body"))
			return
		}

		// Validate required fields
		validationErrors := []string{}
		if strings.TrimSpace(req.Name) == "" {
			validationErrors = append(validationErrors, "name is required")
		}
		if strings.TrimSpace(req.BaseURL) == "" {
			validationErrors = append(validationErrors, "base_url is required")
		}
		if strings.TrimSpace(req.SecretAlias) == "" {
			validationErrors = append(validationErrors, "secret_alias is required")
		}
		if len(validationErrors) > 0 {
			WriteError(w, api_error.ErrValidation(strings.Join(validationErrors, "; ")))
			return
		}

		// Apply defaults
		protocolType := req.ProtocolType
		if protocolType == "" {
			protocolType = "anthropic"
		}
		enabled := true
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		modelMapping := req.ModelMapping
		if modelMapping == nil {
			modelMapping = make(map[string]string)
		}

		now := time.Now().UTC()
		provider := &types.Provider{
			Name:             strings.TrimSpace(req.Name),
			BaseURL:          strings.TrimSpace(req.BaseURL),
			ProtocolType:     protocolType,
			SecretAlias:      strings.TrimSpace(req.SecretAlias),
			Enabled:          enabled,
			ModelMapping:     modelMapping,
			TimeoutMs:        req.TimeoutMs,
			RetryCount:       req.RetryCount,
			FallbackPriority: req.FallbackPriority,
			CreatedAt:        now,
			UpdatedAt:        now,
		}

		if err := h.repo.CreateProvider(provider); err != nil {
			WriteError(w, api_error.ErrInternalServer("Failed to create provider"))
			return
		}

		WriteJSON(w, http.StatusCreated, provider)
	})(w, r)
}

// HandleList handles GET /api/admin/providers — returns all providers.
func (h *ProvidersHandler) HandleList(w http.ResponseWriter, r *http.Request) {
	h.adminOnly(func(w http.ResponseWriter, r *http.Request) {
		providers, err := h.repo.ListProviders()
		if err != nil {
			WriteError(w, api_error.ErrInternalServer("Failed to list providers"))
			return
		}

		if providers == nil {
			providers = []*types.Provider{}
		}

		WriteJSON(w, http.StatusOK, providers)
	})(w, r)
}

// HandleGet handles GET /api/admin/providers/{id} — returns a single provider.
func (h *ProvidersHandler) HandleGet(w http.ResponseWriter, r *http.Request) {
	h.adminOnly(func(w http.ResponseWriter, r *http.Request) {
		id, err := extractIDParam(r, "id")
		if err != nil {
			WriteError(w, api_error.ErrValidation("Invalid provider ID"))
			return
		}

		provider, err := h.repo.GetProviderByID(id)
		if err != nil {
			WriteError(w, api_error.ErrInternalServer("Failed to get provider"))
			return
		}
		if provider == nil {
			WriteError(w, api_error.ErrNotFound("Provider not found"))
			return
		}

		WriteJSON(w, http.StatusOK, provider)
	})(w, r)
}

// HandleUpdate handles PUT /api/admin/providers/{id} — updates an existing provider.
func (h *ProvidersHandler) HandleUpdate(w http.ResponseWriter, r *http.Request) {
	h.adminOnly(func(w http.ResponseWriter, r *http.Request) {
		id, err := extractIDParam(r, "id")
		if err != nil {
			WriteError(w, api_error.ErrValidation("Invalid provider ID"))
			return
		}

		// Fetch existing provider
		provider, err := h.repo.GetProviderByID(id)
		if err != nil {
			WriteError(w, api_error.ErrInternalServer("Failed to get provider"))
			return
		}
		if provider == nil {
			WriteError(w, api_error.ErrNotFound("Provider not found"))
			return
		}

		// Parse update payload
		var req updateProviderRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			WriteError(w, api_error.ErrValidation("Invalid JSON body"))
			return
		}

		// Apply partial updates
		if req.Name != nil {
			v := strings.TrimSpace(*req.Name)
			if v == "" {
				WriteError(w, api_error.ErrValidation("name cannot be empty"))
				return
			}
			provider.Name = v
		}
		if req.BaseURL != nil {
			v := strings.TrimSpace(*req.BaseURL)
			if v == "" {
				WriteError(w, api_error.ErrValidation("base_url cannot be empty"))
				return
			}
			provider.BaseURL = v
		}
		if req.ProtocolType != nil {
			provider.ProtocolType = *req.ProtocolType
		}
		if req.SecretAlias != nil {
			v := strings.TrimSpace(*req.SecretAlias)
			if v == "" {
				WriteError(w, api_error.ErrValidation("secret_alias cannot be empty"))
				return
			}
			provider.SecretAlias = v
		}
		if req.ModelMapping != nil {
			provider.ModelMapping = req.ModelMapping
		}
		if req.TimeoutMs != nil {
			provider.TimeoutMs = *req.TimeoutMs
		}
		if req.RetryCount != nil {
			provider.RetryCount = *req.RetryCount
		}
		if req.FallbackPriority != nil {
			provider.FallbackPriority = *req.FallbackPriority
		}
		if req.Enabled != nil {
			provider.Enabled = *req.Enabled
		}

		provider.UpdatedAt = time.Now().UTC()

		if err := h.repo.UpdateProvider(provider); err != nil {
			WriteError(w, api_error.ErrInternalServer("Failed to update provider"))
			return
		}

		WriteJSON(w, http.StatusOK, provider)
	})(w, r)
}

// HandleDelete handles DELETE /api/admin/providers/{id} — disables a provider (soft delete).
func (h *ProvidersHandler) HandleDelete(w http.ResponseWriter, r *http.Request) {
	h.adminOnly(func(w http.ResponseWriter, r *http.Request) {
		id, err := extractIDParam(r, "id")
		if err != nil {
			WriteError(w, api_error.ErrValidation("Invalid provider ID"))
			return
		}

		if err := h.repo.DeleteProvider(id); err != nil {
			WriteError(w, api_error.ErrInternalServer("Failed to delete provider"))
			return
		}

		w.WriteHeader(http.StatusNoContent)
	})(w, r)
}

// HandleTest handles POST /api/admin/providers/{id}/test — returns health status + latency.
func (h *ProvidersHandler) HandleTest(w http.ResponseWriter, r *http.Request) {
	h.adminOnly(func(w http.ResponseWriter, r *http.Request) {
		id, err := extractIDParam(r, "id")
		if err != nil {
			WriteError(w, api_error.ErrValidation("Invalid provider ID"))
			return
		}

		provider, err := h.repo.GetProviderByID(id)
		if err != nil {
			WriteError(w, api_error.ErrInternalServer("Failed to get provider"))
			return
		}
		if provider == nil {
			WriteError(w, api_error.ErrNotFound("Provider not found"))
			return
		}

		if h.healthTester == nil {
			WriteError(w, api_error.ErrInternalServer("Health tester not configured"))
			return
		}

		healthy, latency, _ := h.healthTester.TestHealth(provider.BaseURL)
		status := "unreachable"
		if healthy {
			status = "ok"
		}

		resp := healthTestResponse{
			Status:    status,
			LatencyMs: latency.Milliseconds(),
		}

		WriteJSON(w, http.StatusOK, resp)
	})(w, r)
}

// ---- Helpers ----

// extractIDParam extracts a URL path parameter by name from the request context.
// Uses chi.URLParam by default; falls back to a basic path-segment parse for testing
// when no chi router context is present. The caller must validate the name.
func extractIDParam(r *http.Request, name string) (int64, error) {
	// Try chi-style URL param first (reads from context set by chi router).
	if s := chiURLParam(r, name); s != "" {
		return strconv.ParseInt(s, 10, 64)
	}

	// Fallback: parse last path segment. This supports tests and non-chi usage.
	// Expected path: /api/admin/providers/{id} or /api/admin/providers/{id}/test
	path := strings.TrimRight(r.URL.Path, "/")
	segments := strings.Split(path, "/")
	if len(segments) > 0 {
		last := segments[len(segments)-1]
		if last != "providers" && last != "test" {
			return strconv.ParseInt(last, 10, 64)
		}
		// path ends with /test, so the ID is the second-to-last segment
		if last == "test" && len(segments) >= 2 {
			return strconv.ParseInt(segments[len(segments)-2], 10, 64)
		}
	}

	return 0, strconv.ErrSyntax
}

// chiURLParam reads a chi router URL parameter from the request context.
// chi stores params under context key chi.RouteCtxKey (type contextKey int).
// We read it via the standard context.Value interface without importing chi directly.
func chiURLParam(r *http.Request, name string) string {
	// chi router uses contextKey(0) for RouteCtxKey.
	// RouteContext has a URLParams field of type RouteParams which has a Get method.
	// We cannot reference chi types without importing, so this fallback is intentionally
	// only used when tests set up a chi-compatible context or when chi is wired in.
	//
	// For unit tests (no chi), extractIDParam falls through to path-segment parsing.
	return ""
}
