package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/example/local-ai-gateway/internal/config"
)

func TestHandleGetConfig_BasicSnapshot(t *testing.T) {
	cfg := &config.SecurityConfig{
		DLPMode:                config.DLPModeBlock,
		RollingWindowSeconds:   60,
		AllowDevFallback:       false,
		AllowInlineSecrets:     false,
		AllowEnvAccess:         false,
		AllowRuntimeOverrides:  false,
	}
	handler := NewSecurityHandler(cfg, nil)

	req := httptest.NewRequest(http.MethodGet, "/api/admin/security/config", nil)
	w := httptest.NewRecorder()

	handler.HandleGetConfig(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}

	var snapshot SecurityConfigSnapshot
	if err := json.Unmarshal(w.Body.Bytes(), &snapshot); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}

	if snapshot.DLPMode != config.DLPModeBlock {
		t.Errorf("dlp_mode = %v, want block", snapshot.DLPMode)
	}
	if snapshot.RollingWindowSeconds != 60 {
		t.Errorf("rolling_window_seconds = %d, want 60", snapshot.RollingWindowSeconds)
	}
	if snapshot.AllowDevFallback {
		t.Error("allow_dev_fallback should be false")
	}
	if snapshot.AllowInlineSecrets {
		t.Error("allow_inline_secrets should be false")
	}
	if snapshot.AllowEnvAccess {
		t.Error("allow_env_access should be false")
	}
	if snapshot.RuntimeOverridesEnabled {
		t.Error("runtime_overrides_enabled should be false")
	}
	if snapshot.RuntimeOverrideActive {
		t.Error("runtime_override_active should be false when no override is set")
	}
	if snapshot.EffectiveDLPMode != config.DLPModeBlock {
		t.Errorf("effective_dlp_mode = %v, want block", snapshot.EffectiveDLPMode)
	}
}

func TestHandleGetConfig_RedactMode(t *testing.T) {
	cfg := &config.SecurityConfig{
		DLPMode:                config.DLPModeRedact,
		RollingWindowSeconds:   120,
		AllowDevFallback:       true,
		AllowInlineSecrets:     true,
		AllowEnvAccess:         true,
		AllowRuntimeOverrides:  true,
	}
	handler := NewSecurityHandler(cfg, nil)

	req := httptest.NewRequest(http.MethodGet, "/api/admin/security/config", nil)
	w := httptest.NewRecorder()

	handler.HandleGetConfig(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}

	var snapshot SecurityConfigSnapshot
	if err := json.Unmarshal(w.Body.Bytes(), &snapshot); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}

	if snapshot.DLPMode != config.DLPModeRedact {
		t.Errorf("dlp_mode = %v, want redact", snapshot.DLPMode)
	}
	if snapshot.RollingWindowSeconds != 120 {
		t.Errorf("rolling_window_seconds = %d, want 120", snapshot.RollingWindowSeconds)
	}
	if !snapshot.AllowDevFallback {
		t.Error("allow_dev_fallback should be true")
	}
	if !snapshot.AllowInlineSecrets {
		t.Error("allow_inline_secrets should be true")
	}
	if !snapshot.AllowEnvAccess {
		t.Error("allow_env_access should be true")
	}
	if !snapshot.RuntimeOverridesEnabled {
		t.Error("runtime_overrides_enabled should be true")
	}
	if snapshot.RuntimeOverrideActive {
		t.Error("runtime_override_active should be false when no override is set")
	}
	if snapshot.EffectiveDLPMode != config.DLPModeRedact {
		t.Errorf("effective_dlp_mode = %v, want redact", snapshot.EffectiveDLPMode)
	}
}

func TestHandleRuntimeDLPOverride_DisabledByConfig(t *testing.T) {
	cfg := &config.SecurityConfig{
		DLPMode:                config.DLPModeBlock,
		AllowRuntimeOverrides:  false,
	}
	handler := NewSecurityHandler(cfg, nil)

	body := strings.NewReader(`{"enabled":true,"mode":"log_only"}`)
	req := httptest.NewRequest(http.MethodPut, "/api/admin/security/runtime/dlp", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.HandleRuntimeDLPOverride(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", w.Code)
	}

	var errResp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("failed to unmarshal error response: %v", err)
	}
	errObj, ok := errResp["error"].(map[string]interface{})
	if !ok {
		t.Fatalf("error response missing 'error' field, got: %s", w.Body.String())
	}
	if errObj["code"] != "forbidden" {
		t.Errorf("error code = %v, want forbidden", errObj["code"])
	}
}

func TestHandleRuntimeDLPOverride_EnabledByConfig_ValidRequest(t *testing.T) {
	cfg := &config.SecurityConfig{
		DLPMode:                config.DLPModeBlock,
		RollingWindowSeconds:   60,
		AllowRuntimeOverrides:  true,
	}
	handler := NewSecurityHandler(cfg, nil)

	body := strings.NewReader(`{"enabled":true,"mode":"log_only"}`)
	req := httptest.NewRequest(http.MethodPut, "/api/admin/security/runtime/dlp", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.HandleRuntimeDLPOverride(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}

	var snapshot SecurityConfigSnapshot
	if err := json.Unmarshal(w.Body.Bytes(), &snapshot); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}

	if !snapshot.RuntimeOverrideActive {
		t.Error("runtime_override_active should be true after enabling override")
	}
	if snapshot.EffectiveDLPMode != config.DLPModeLogOnly {
		t.Errorf("effective_dlp_mode = %v, want log_only", snapshot.EffectiveDLPMode)
	}
}

func TestHandleRuntimeDLPOverride_EnableRedactMode(t *testing.T) {
	cfg := &config.SecurityConfig{
		DLPMode:                config.DLPModeBlock,
		AllowRuntimeOverrides:  true,
	}
	handler := NewSecurityHandler(cfg, nil)

	body := strings.NewReader(`{"enabled":true,"mode":"redact"}`)
	req := httptest.NewRequest(http.MethodPut, "/api/admin/security/runtime/dlp", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.HandleRuntimeDLPOverride(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}

	var snapshot SecurityConfigSnapshot
	if err := json.Unmarshal(w.Body.Bytes(), &snapshot); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}

	if !snapshot.RuntimeOverrideActive {
		t.Error("runtime_override_active should be true")
	}
	if snapshot.EffectiveDLPMode != config.DLPModeRedact {
		t.Errorf("effective_dlp_mode = %v, want redact", snapshot.EffectiveDLPMode)
	}
}

func TestHandleRuntimeDLPOverride_DisableOverride(t *testing.T) {
	cfg := &config.SecurityConfig{
		DLPMode:                config.DLPModeBlock,
		AllowRuntimeOverrides:  true,
	}
	handler := NewSecurityHandler(cfg, nil)

	// First enable the override.
	body := strings.NewReader(`{"enabled":true,"mode":"log_only"}`)
	req := httptest.NewRequest(http.MethodPut, "/api/admin/security/runtime/dlp", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.HandleRuntimeDLPOverride(w, req)

	// Then disable it.
	body = strings.NewReader(`{"enabled":false,"mode":"block"}`)
	req = httptest.NewRequest(http.MethodPut, "/api/admin/security/runtime/dlp", body)
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	handler.HandleRuntimeDLPOverride(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}

	var snapshot SecurityConfigSnapshot
	if err := json.Unmarshal(w.Body.Bytes(), &snapshot); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}

	if snapshot.RuntimeOverrideActive {
		t.Error("runtime_override_active should be false after disabling")
	}
	if snapshot.EffectiveDLPMode != config.DLPModeBlock {
		t.Errorf("effective_dlp_mode = %v, want block (base config)", snapshot.EffectiveDLPMode)
	}
}

func TestHandleRuntimeDLPOverride_InvalidMode(t *testing.T) {
	cfg := &config.SecurityConfig{
		DLPMode:                config.DLPModeBlock,
		AllowRuntimeOverrides:  true,
	}
	handler := NewSecurityHandler(cfg, nil)

	body := strings.NewReader(`{"enabled":true,"mode":"invalid_mode"}`)
	req := httptest.NewRequest(http.MethodPut, "/api/admin/security/runtime/dlp", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.HandleRuntimeDLPOverride(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}

	var errResp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("failed to unmarshal error response: %v", err)
	}
	errObj, ok := errResp["error"].(map[string]interface{})
	if !ok {
		t.Fatalf("error response missing 'error' field")
	}
	if errObj["code"] != "validation_error" {
		t.Errorf("error code = %v, want validation_error", errObj["code"])
	}
}

func TestHandleRuntimeDLPOverride_InvalidJSON(t *testing.T) {
	cfg := &config.SecurityConfig{
		DLPMode:                config.DLPModeBlock,
		AllowRuntimeOverrides:  true,
	}
	handler := NewSecurityHandler(cfg, nil)

	body := strings.NewReader(`not json`)
	req := httptest.NewRequest(http.MethodPut, "/api/admin/security/runtime/dlp", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.HandleRuntimeDLPOverride(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
}

func TestHandleRuntimeDLPOverride_AllValidModes(t *testing.T) {
	validModes := []config.DLPMode{
		config.DLPModeBlock,
		config.DLPModeRedact,
		config.DLPModeLogOnly,
	}

	for _, mode := range validModes {
		cfg := &config.SecurityConfig{
			DLPMode:                config.DLPModeBlock,
			AllowRuntimeOverrides:  true,
		}
		handler := NewSecurityHandler(cfg, nil)

		body := strings.NewReader(`{"enabled":true,"mode":"` + string(mode) + `"}`)
		req := httptest.NewRequest(http.MethodPut, "/api/admin/security/runtime/dlp", body)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()

		handler.HandleRuntimeDLPOverride(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("mode=%s: status = %d, want 200", mode, w.Code)
		}

		var snapshot SecurityConfigSnapshot
		if err := json.Unmarshal(w.Body.Bytes(), &snapshot); err != nil {
			t.Fatalf("mode=%s: failed to unmarshal response: %v", mode, err)
		}

		if snapshot.EffectiveDLPMode != mode {
			t.Errorf("mode=%s: effective_dlp_mode = %v, want %v", mode, snapshot.EffectiveDLPMode, mode)
		}
	}
}

func TestIsValidDLPMode(t *testing.T) {
	tests := []struct {
		mode    config.DLPMode
		isValid bool
	}{
		{config.DLPModeBlock, true},
		{config.DLPModeRedact, true},
		{config.DLPModeLogOnly, true},
		{config.DLPMode("invalid"), false},
		{config.DLPMode(""), false},
	}

	for _, tc := range tests {
		t.Run(string(tc.mode), func(t *testing.T) {
			if got := isValidDLPMode(tc.mode); got != tc.isValid {
				t.Errorf("isValidDLPMode(%q) = %v, want %v", tc.mode, got, tc.isValid)
			}
		})
	}
}
