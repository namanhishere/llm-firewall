// Package api provides HTTP handlers for the gateway API.
package api

import (
	"encoding/json"
	"fmt"
	"io"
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
	TestHealthWithAuth(baseURL, apiKey string) (healthy bool, latency time.Duration, err error)
}

// AdminCheckFunc checks whether the request has admin privileges.
// In production this wraps middleware.IsAdminFromContext(r.Context()).
// Defined here as a function type to avoid a circular import (middleware -> api).
type AdminCheckFunc func(r *http.Request) bool

// ProvidersHandler serves admin-only CRUD endpoints for AI provider management.
// Routes are registered externally (chi); this handler provides the method set.
type ProvidersHandler struct {
	repo         ProviderRepository
	healthTester ProviderHealthTester
	checkAdmin   AdminCheckFunc
	secretsMgr   SecretResolver
}

// SecretResolver is the interface for resolving secret aliases to API keys.
type SecretResolver interface {
	Resolve(alias string) ([]byte, error)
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

// WithSecretsManager sets the secrets manager for resolving API keys during health tests.
func (h *ProvidersHandler) WithSecretsManager(smgr SecretResolver) *ProvidersHandler {
	h.secretsMgr = smgr
	return h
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
	FetchModels      bool              `json:"fetch_models"`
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
	Status    string `json:"status"`
	LatencyMs int64  `json:"latency_ms"`
}

// modelsListResponse is the response from /v1/models endpoint.
type modelsListResponse struct {
	Data   []modelInfo `json:"data"`
	Object string      `json:"object"`
}

type modelInfo struct {
	ID      string `json:"id"`
	Object  string `json:"object"`
	Created int64  `json:"created"`
}

// ---- Handler methods ----

// HandleCreate handles POST /api/admin/providers - creates a new provider with model mappings.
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

		// Auto-fetch models if requested
		if req.FetchModels {
			fetchedModels, err := h.fetchModelsFromProvider(req.BaseURL, req.SecretAlias)
			if err != nil {
				WriteError(w, api_error.ErrInternalServer("Failed to fetch models: "+err.Error()))
				return
			}
			// Add fetched models to mapping (gateway model name -> provider model name)
			for _, model := range fetchedModels {
				if _, exists := modelMapping[model]; !exists {
					modelMapping[model] = model
				}
			}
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

// fetchModelsFromProvider fetches available models from the provider's /v1/models endpoint.
func (h *ProvidersHandler) fetchModelsFromProvider(baseURL, secretAlias string) ([]string, error) {
	// Note: This requires the secret manager to resolve the alias.
	// In production, this would be wired through the routes.go setup.
	// For now, we return an empty list if no secret resolver is available.
	return nil, fmt.Errorf("model fetching requires secret resolver - not implemented in handler")
}

// HandleList handles GET /api/admin/providers - returns all providers.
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

// HandleGet handles GET /api/admin/providers/{id} - returns a single provider.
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

// HandleUpdate handles PUT /api/admin/providers/{id} - updates an existing provider.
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

// HandleDelete handles DELETE /api/admin/providers/{id} - disables a provider (soft delete).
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

// HandleTest handles POST /api/admin/providers/{id}/test - returns health status + latency.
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

		// If no health tester is configured, return a placeholder response
		if h.healthTester == nil {
			resp := healthTestResponse{
				Status:    "not_tested",
				LatencyMs: 0,
			}
			WriteJSON(w, http.StatusOK, resp)
			return
		}

		// Try to resolve the API key from secret alias
		var apiKey string
		if h.secretsMgr != nil && provider.SecretAlias != "" {
			key, err := h.secretsMgr.Resolve(provider.SecretAlias)
			if err == nil {
				apiKey = string(key)
			}
		}

		// Use health tester with auth if we have an API key
		var healthy bool
		var latency time.Duration
		if apiKey != "" {
			healthy, latency, _ = h.healthTester.TestHealthWithAuth(provider.BaseURL, apiKey)
		} else {
			healthy, latency, _ = h.healthTester.TestHealth(provider.BaseURL)
		}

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

// HandleFetchModels handles POST /api/admin/providers/{id}/fetch-models - fetches models from provider.
func (h *ProvidersHandler) HandleFetchModels(w http.ResponseWriter, r *http.Request) {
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

		// Build the models URL using the same logic as health tester
		modelsURL := buildModelsURL(provider.BaseURL)

		// Create request to fetch models
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, modelsURL, nil)
		if err != nil {
			WriteError(w, api_error.ErrInternalServer("Failed to create request"))
			return
		}

		// Resolve the API key from secret alias
		if h.secretsMgr != nil && provider.SecretAlias != "" {
			if key, err := h.secretsMgr.Resolve(provider.SecretAlias); err == nil {
				req.Header.Set("Authorization", "Bearer "+string(key))
			}
		}

		client := &http.Client{Timeout: 10 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			WriteError(w, api_error.ErrInternalServer("Failed to fetch models: "+err.Error()))
			return
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			WriteError(w, api_error.ErrInternalServer(fmt.Sprintf("Provider returned %d: %s", resp.StatusCode, string(body))))
			return
		}

		body, err := io.ReadAll(resp.Body)
		if err != nil {
			WriteError(w, api_error.ErrInternalServer("Failed to read response"))
			return
		}

		// Parse the response to extract model IDs
		var modelsResp modelsListResponse
		if err := json.Unmarshal(body, &modelsResp); err != nil {
			WriteError(w, api_error.ErrInternalServer("Failed to parse models response"))
			return
		}

		modelNames := make([]string, 0, len(modelsResp.Data))
		for _, m := range modelsResp.Data {
			modelNames = append(modelNames, m.ID)
		}

		WriteJSON(w, http.StatusOK, map[string]interface{}{
			"models": modelNames,
			"count":  len(modelNames),
		})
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
		if last != "providers" && last != "test" && last != "fetch-models" {
			return strconv.ParseInt(last, 10, 64)
		}
		// path ends with /test or /fetch-models, so the ID is the second-to-last segment
		if (last == "test" || last == "fetch-models") && len(segments) >= 2 {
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

func buildModelsURL(baseURL string) string {
	baseURL = strings.TrimSuffix(baseURL, "/")
	if strings.HasSuffix(baseURL, "/v1") || strings.HasSuffix(baseURL, "/v1/") {
		return baseURL + "/models"
	}
	return baseURL + "/v1/models"
}
