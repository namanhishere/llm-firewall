// Package api provides HTTP handlers and response helpers.
package api

import (
	"encoding/json"
	"net/http"
	"sync"

	"github.com/example/local-ai-gateway/internal/audit"
	"github.com/example/local-ai-gateway/internal/config"
	api_error "github.com/example/local-ai-gateway/internal/errors"
)

// SecurityHandler provides read-only access to the effective security policy
// and optional runtime DLP overrides when the config explicitly allows it.
type SecurityHandler struct {
	baseConfig  *config.SecurityConfig
	auditLogger *audit.AuditLogger
	runtimeMu   sync.RWMutex
	runtimeDLPOption
}

// runtimeDLPOption holds the runtime DLP override state.
// Only enabled when baseConfig.AllowRuntimeOverrides is true.
type runtimeDLPOption struct {
	enabled bool
	mode    config.DLPMode
}

// SecurityConfigSnapshot is the read-only policy snapshot returned by GET.
type SecurityConfigSnapshot struct {
	DLPMode                  config.DLPMode `json:"dlp_mode"`
	RollingWindowSeconds    int            `json:"rolling_window_seconds"`
	AllowDevFallback        bool           `json:"allow_dev_fallback"`
	AllowInlineSecrets      bool           `json:"allow_inline_secrets"`
	AllowEnvAccess          bool           `json:"allow_env_access"`
	RuntimeOverridesEnabled bool           `json:"runtime_overrides_enabled"`
	// Effective DLP mode after applying runtime override (if active).
	EffectiveDLPMode config.DLPMode `json:"effective_dlp_mode"`
	// Whether a runtime override is currently active.
	RuntimeOverrideActive bool `json:"runtime_override_active"`
}

// RuntimeDLPOverrideRequest is the allowed PUT body for runtime DLP overrides.
// Only `enabled` and `mode` fields may be changed; structural settings are
// immutable.
type RuntimeDLPOverrideRequest struct {
	// Enabled activates or deactivates the runtime DLP override.
	Enabled bool `json:"enabled"`
	// Mode sets the effective DLP mode at runtime (block, redact, log_only).
	// Only accepted when Enabled is true.
	Mode config.DLPMode `json:"mode"`
}

// NewSecurityHandler creates a SecurityHandler backed by the given config snapshot.
// The auditLogger is optional; if provided, DLP override events will be logged.
func NewSecurityHandler(cfg *config.SecurityConfig, auditLogger *audit.AuditLogger) *SecurityHandler {
	return &SecurityHandler{
		baseConfig: cfg,
		auditLogger: auditLogger,
		runtimeDLPOption: runtimeDLPOption{
			enabled: false,
			mode:    cfg.DLPMode,
		},
	}
}

// HandleGetConfig returns the effective security policy snapshot.
// This is a read-only endpoint; it never modifies state.
func (h *SecurityHandler) HandleGetConfig(w http.ResponseWriter, r *http.Request) {
	h.runtimeMu.RLock()
	defer h.runtimeMu.RUnlock()

	snapshot := SecurityConfigSnapshot{
		DLPMode:                  h.baseConfig.DLPMode,
		RollingWindowSeconds:    h.baseConfig.RollingWindowSeconds,
		AllowDevFallback:        h.baseConfig.AllowDevFallback,
		AllowInlineSecrets:      h.baseConfig.AllowInlineSecrets,
		AllowEnvAccess:          h.baseConfig.AllowEnvAccess,
		RuntimeOverridesEnabled: h.baseConfig.AllowRuntimeOverrides,
		EffectiveDLPMode:        h.effectiveModeLocked(),
		RuntimeOverrideActive:  h.enabled && h.baseConfig.AllowRuntimeOverrides,
	}

	WriteJSON(w, http.StatusOK, snapshot)
}

// HandleRuntimeDLPOverride handles PUT /api/admin/security/runtime/dlp.
// Runtime overrides are only accepted when config.AllowRuntimeOverrides is true.
// Only the `enabled` and `mode` fields may be changed via this endpoint.
func (h *SecurityHandler) HandleRuntimeDLPOverride(w http.ResponseWriter, r *http.Request) {
	if !h.baseConfig.AllowRuntimeOverrides {
		WriteError(w, api_error.ErrForbidden("runtime DLP overrides are disabled by configuration"))
		return
	}

	var req RuntimeDLPOverrideRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, api_error.ErrValidation("invalid request body"))
		return
	}

	// Validate mode if override is being enabled.
	if req.Enabled && !isValidDLPMode(req.Mode) {
		WriteError(w, api_error.ErrValidation("invalid dlp_mode: must be block, redact, or log_only"))
		return
	}

	h.runtimeMu.Lock()
	h.enabled = req.Enabled
	if req.Enabled {
		h.mode = req.Mode
	} else {
		// Restore base config mode when disabled.
		h.mode = h.baseConfig.DLPMode
	}
	h.runtimeMu.Unlock()

	actor := extractActorFromRequest(r)
	if h.auditLogger != nil {
		h.auditLogger.Log(r.Context(), "security_dlp_override", "runtime_dlp", map[string]interface{}{
			"actor":   actor,
			"enabled": req.Enabled,
			"mode":    string(req.Mode),
		})
	}

	snapshot := SecurityConfigSnapshot{
		DLPMode:                  h.baseConfig.DLPMode,
		RollingWindowSeconds:    h.baseConfig.RollingWindowSeconds,
		AllowDevFallback:        h.baseConfig.AllowDevFallback,
		AllowInlineSecrets:      h.baseConfig.AllowInlineSecrets,
		AllowEnvAccess:          h.baseConfig.AllowEnvAccess,
		RuntimeOverridesEnabled: h.baseConfig.AllowRuntimeOverrides,
		EffectiveDLPMode:        h.effectiveMode(),
		RuntimeOverrideActive:   req.Enabled,
	}

	WriteJSON(w, http.StatusOK, snapshot)
}

// effectiveMode returns the active DLP mode (runtime override if active, else base).
func (h *SecurityHandler) effectiveMode() config.DLPMode {
	h.runtimeMu.RLock()
	defer h.runtimeMu.RUnlock()
	return h.effectiveModeLocked()
}

func (h *SecurityHandler) effectiveModeLocked() config.DLPMode {
	if h.enabled && h.baseConfig.AllowRuntimeOverrides {
		return h.mode
	}
	return h.baseConfig.DLPMode
}

func isValidDLPMode(m config.DLPMode) bool {
	switch m {
	case config.DLPModeBlock, config.DLPModeRedact, config.DLPModeLogOnly:
		return true
	default:
		return false
	}
}

func extractActorFromRequest(r *http.Request) string {
	return "admin"
}
