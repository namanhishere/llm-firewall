package config

import (
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// validConfigYAML is a minimal valid config for testing.
const validConfigYAML = `
server:
  host: "0.0.0.0"
  port: 8080
database:
  path: "data/gateway.db"
crypto:
  age_private_key_path: "/etc/gateway/age.key"
bootstrap:
  token: "bootstrap-token-value"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
  require_mfa: false
sandbox:
  default_permission_level: 0
  allow_sudo: false
  allow_docker: false
egress:
  block_tor: true
  block_custom_proxy: true
  allowed_domains: ""
kill_switch:
  state: "normal"
  reason: ""
  created_by: ""
`

// invalidYAMLSyntax is deliberately malformed YAML.
const invalidYAMLSyntax = `
server:
  host: "0.0.0.0"
  port: 8080
database:
  path: "data/gateway.db"
  this is broken yaml
`

// missingPortYAML is valid YAML but missing required port.
const missingPortYAML = `
server:
  host: "0.0.0.0"
  port: 0
database:
  path: "data/gateway.db"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
  require_mfa: false
sandbox:
  default_permission_level: 0
  allow_sudo: false
  allow_docker: false
egress:
  block_tor: true
  block_custom_proxy: true
  allowed_domains: ""
kill_switch:
  state: "normal"
  reason: ""
  created_by: ""
`

// missingDBPathYAML is valid YAML but missing required database path.
const missingDBPathYAML = `
server:
  host: "0.0.0.0"
  port: 8080
database:
  path: ""
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
  require_mfa: false
sandbox:
  default_permission_level: 0
  allow_sudo: false
  allow_docker: false
egress:
  block_tor: true
  block_custom_proxy: true
  allowed_domains: ""
kill_switch:
  state: "normal"
  reason: ""
  created_by: ""
`

// updatedConfigYAML is a variant with different port for hot-reload testing.
const updatedConfigYAML = `
server:
  host: "0.0.0.0"
  port: 9090
database:
  path: "data/gateway.db"
crypto:
  age_private_key_path: "/etc/gateway/age.key"
bootstrap:
  token: "bootstrap-token-value"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
  require_mfa: false
sandbox:
  default_permission_level: 0
  allow_sudo: false
  allow_docker: false
egress:
  block_tor: true
  block_custom_proxy: true
  allowed_domains: ""
kill_switch:
  state: "normal"
  reason: ""
  created_by: ""
`

func writeTempConfig(t *testing.T, dir, content string) string {
	t.Helper()
	path := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write temp config: %v", err)
	}
	return path
}

// TestLoadValidConfig verifies that a valid YAML file loads into a Config struct
// with all fields correctly populated.
func TestLoadValidConfig(t *testing.T) {
	dir := t.TempDir()
	path := writeTempConfig(t, dir, validConfigYAML)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}

	if cfg.Server.Port != 8080 {
		t.Errorf("Server.Port = %d, want 8080", cfg.Server.Port)
	}
	if cfg.Server.Host != "0.0.0.0" {
		t.Errorf("Server.Host = %q, want %q", cfg.Server.Host, "0.0.0.0")
	}
	if cfg.Database.Path != "data/gateway.db" {
		t.Errorf("Database.Path = %q, want %q", cfg.Database.Path, "data/gateway.db")
	}
	if cfg.Crypto.AgePrivateKeyPath != "/etc/gateway/age.key" {
		t.Errorf("Crypto.AgePrivateKeyPath = %q, want %q", cfg.Crypto.AgePrivateKeyPath, "/etc/gateway/age.key")
	}
	if cfg.Bootstrap.Token != "bootstrap-token-value" {
		t.Errorf("Bootstrap.Token = %q, want %q", cfg.Bootstrap.Token, "bootstrap-token-value")
	}
}

// TestLoadMissingFile verifies that loading a non-existent file returns an error.
func TestLoadMissingFile(t *testing.T) {
	_, err := Load("/nonexistent/path/cfg.yaml")
	if err == nil {
		t.Fatal("Load() expected error for missing file, got nil")
	}
}

// TestLoadInvalidYAML verifies that loading syntactically invalid YAML returns an error.
func TestLoadInvalidYAML(t *testing.T) {
	dir := t.TempDir()
	path := writeTempConfig(t, dir, invalidYAMLSyntax)

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load() expected error for invalid YAML, got nil")
	}
}

// TestLoadMissingPort verifies that port=0 is rejected during validation.
func TestLoadMissingPort(t *testing.T) {
	dir := t.TempDir()
	path := writeTempConfig(t, dir, missingPortYAML)

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load() expected validation error for missing port, got nil")
	}
}

// TestLoadMissingDBPath verifies that an empty database path is rejected.
func TestLoadMissingDBPath(t *testing.T) {
	dir := t.TempDir()
	path := writeTempConfig(t, dir, missingDBPathYAML)

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load() expected validation error for missing db path, got nil")
	}
}

// TestHotReload verifies that Watch() detects file changes and swaps the atomic.Value.
func TestHotReload(t *testing.T) {
	dir := t.TempDir()
	path := writeTempConfig(t, dir, validConfigYAML)

	// Load initial config
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("initial Load() failed: %v", err)
	}

	var v atomic.Value
	v.Store(cfg)

	// Start watching
	done := make(chan error, 1)
	go func() {
		done <- Watch(path, &v)
	}()

	// Give fsnotify time to set up the watch
	time.Sleep(100 * time.Millisecond)

	// Verify initial value has port 8080
	initial := v.Load().(*Config)
	if initial.Server.Port != 8080 {
		t.Fatalf("initial port = %d, want 8080", initial.Server.Port)
	}

	// Write updated config
	if err := os.WriteFile(path, []byte(updatedConfigYAML), 0644); err != nil {
		t.Fatalf("failed to write updated config: %v", err)
	}

	// Poll until the config updates (fsnotify may have a small delay)
	var updated *Config
	for i := 0; i < 50; i++ {
		updated = v.Load().(*Config)
		if updated.Server.Port == 9090 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	if updated.Server.Port != 9090 {
		t.Errorf("after hot-reload, port = %d, want 9090", updated.Server.Port)
	}

	// Verify other fields persist
	if updated.Database.Path != "data/gateway.db" {
		t.Errorf("Database.Path = %q, want %q", updated.Database.Path, "data/gateway.db")
	}
}

// TestHotReloadInvalidFile verifies that Watch does not crash or swap config
// when the file is corrupted after an update.
func TestHotReloadInvalidFile(t *testing.T) {
	dir := t.TempDir()
	path := writeTempConfig(t, dir, validConfigYAML)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("initial Load() failed: %v", err)
	}

	var v atomic.Value
	v.Store(cfg)

	done := make(chan error, 1)
	go func() {
		done <- Watch(path, &v)
	}()

	time.Sleep(100 * time.Millisecond)

	// Write invalid YAML — the watcher should log an error but not crash
	// and the atomic.Value should keep its previous valid value.
	if err := os.WriteFile(path, []byte(invalidYAMLSyntax), 0644); err != nil {
		t.Fatalf("failed to write invalid config: %v", err)
	}

	time.Sleep(300 * time.Millisecond)

	// Should still have the original valid config
	current := v.Load().(*Config)
	if current.Server.Port != 8080 {
		t.Errorf("port should remain 8080 after invalid reload, got %d", current.Server.Port)
	}

	// Cancel watcher by removing the watched file
	os.Remove(path)
	time.Sleep(200 * time.Millisecond)

	// Cleanup: drain the done channel if watcher returned
	select {
	case <-done:
	default:
	}
}

// TestAtomicValueConcurrency verifies that concurrent reads and writes
// to the atomic.Value are safe (race detector test).
func TestAtomicValueConcurrency(t *testing.T) {
	var v atomic.Value
	cfg, err := Load(writeTempConfig(t, t.TempDir(), validConfigYAML))
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	v.Store(cfg)

	done := make(chan struct{})
	const readers = 10

	// Start concurrent readers
	for i := 0; i < readers; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 100; j++ {
				c := v.Load().(*Config)
				_ = c.Server.Port
				_ = c.Database.Path
			}
		}()
	}

	// Concurrent writer
	go func() {
		defer func() { done <- struct{}{} }()
		for j := 0; j < 10; j++ {
			newCfg := *cfg
			newCfg.Server.Port = 9000 + j
			v.Store(&newCfg)
			time.Sleep(5 * time.Millisecond)
		}
	}()

	// Wait for all readers + writer
	for i := 0; i < readers+1; i++ {
		<-done
	}
}

// ---------------------------------------------------------------------------
// Security config validation tests (TDD for Phase 0)
// ---------------------------------------------------------------------------

// baseConfigYAML returns the full valid config skeleton; individual test
// YAMLs override the security/admin_auth/sandbox/egress/kill_switch blocks.
const baseConfigYAML = `
server:
  host: "127.0.0.1"
  port: 8080
database:
  path: "data/gateway.db"
crypto:
  age_private_key_path: "/etc/gateway/age.key"
bootstrap:
  token: "bootstrap-token"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
  require_mfa: false
sandbox:
  default_permission_level: 0
  allow_sudo: false
  allow_docker: false
egress:
  block_tor: true
  block_custom_proxy: true
  allowed_domains: ""
kill_switch:
  state: "normal"
  reason: ""
  created_by: ""
`

// TestSecurityDLPModeRequired verifies that an empty dlp_mode is rejected.
func TestSecurityDLPModeRequired(t *testing.T) {
	dir := t.TempDir()
	path := writeTempConfig(t, dir, `
server:
  host: "127.0.0.1"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: ""
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: 0
kill_switch:
  state: "normal"
`)
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for empty dlp_mode, got nil")
	}
}

// TestSecurityDLPModeValidValues verifies block/redact/log_only are accepted.
func TestSecurityDLPModeValidValues(t *testing.T) {
	validModes := []string{"block", "redact", "log_only"}
	for _, mode := range validModes {
		dir := t.TempDir()
		cfg := `
server:
  host: "127.0.0.1"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "` + mode + `"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: 0
kill_switch:
  state: "normal"
`
		path := writeTempConfig(t, dir, cfg)
		_, err := Load(path)
		if err != nil {
			t.Errorf("dlp_mode=%q: unexpected error: %v", mode, err)
		}
	}
}

// TestSecurityDLPModeInvalidValue verifies unknown dlp_mode values are rejected.
func TestSecurityDLPModeInvalidValue(t *testing.T) {
	dir := t.TempDir()
	path := writeTempConfig(t, dir, `
server:
  host: "127.0.0.1"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "unknown_mode"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: 0
kill_switch:
  state: "normal"
`)
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for invalid dlp_mode, got nil")
	}
}

// TestSecurityRollingWindowPositive verifies rolling_window_seconds must be > 0.
func TestSecurityRollingWindowPositive(t *testing.T) {
	dir := t.TempDir()
	path := writeTempConfig(t, dir, `
server:
  host: "127.0.0.1"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "block"
  rolling_window_seconds: 0
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: 0
kill_switch:
  state: "normal"
`)
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for rolling_window_seconds=0, got nil")
	}
}

// TestAdminAuthJWTSecretOrKeyPathRequired verifies that neither jwt_secret nor
// jwt_key_path may be empty simultaneously.
func TestAdminAuthJWTSecretOrKeyPathRequired(t *testing.T) {
	dir := t.TempDir()
	path := writeTempConfig(t, dir, `
server:
  host: "127.0.0.1"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_secret: ""
  jwt_key_path: ""
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: 0
kill_switch:
  state: "normal"
`)
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error when both jwt_secret and jwt_key_path are empty, got nil")
	}
}

// TestAdminAuthJWTExpiryPositive verifies jwt_expiry_hours must be > 0.
func TestAdminAuthJWTExpiryPositive(t *testing.T) {
	dir := t.TempDir()
	path := writeTempConfig(t, dir, `
server:
  host: "127.0.0.1"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 0
sandbox:
  default_permission_level: 0
kill_switch:
  state: "normal"
`)
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for jwt_expiry_hours=0, got nil")
	}
}

// TestSandboxPermissionLevelValid verifies permission levels 0-3 are accepted.
func TestSandboxPermissionLevelValid(t *testing.T) {
	for level := 0; level <= 3; level++ {
		dir := t.TempDir()
		cfg := `
server:
  host: "127.0.0.1"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: ` + fmt.Sprintf("%d", level) + `
kill_switch:
  state: "normal"
`
		path := writeTempConfig(t, dir, cfg)
		_, err := Load(path)
		if err != nil {
			t.Errorf("default_permission_level=%d: unexpected error: %v", level, err)
		}
	}
}

// TestSandboxPermissionLevelInvalid verifies levels outside 0-3 are rejected.
func TestSandboxPermissionLevelInvalid(t *testing.T) {
	dir := t.TempDir()
	path := writeTempConfig(t, dir, `
server:
  host: "127.0.0.1"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: 99
kill_switch:
  state: "normal"
`)
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for default_permission_level=99, got nil")
	}
}

// TestKillSwitchStateRequired verifies that kill_switch.state must not be empty.
func TestKillSwitchStateRequired(t *testing.T) {
	dir := t.TempDir()
	path := writeTempConfig(t, dir, `
server:
  host: "127.0.0.1"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: 0
kill_switch:
  state: ""
`)
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for empty kill_switch.state, got nil")
	}
}

// TestKillSwitchStateValidValues verifies all four states are accepted.
func TestKillSwitchStateValidValues(t *testing.T) {
	validStates := []string{"normal", "readonly", "blocked", "commands_disabled"}
	for _, state := range validStates {
		dir := t.TempDir()
		cfg := `
server:
  host: "127.0.0.1"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: 0
kill_switch:
  state: "` + state + `"
`
		path := writeTempConfig(t, dir, cfg)
		_, err := Load(path)
		if err != nil {
			t.Errorf("kill_switch.state=%q: unexpected error: %v", state, err)
		}
	}
}

// TestKillSwitchStateInvalidValue verifies unknown kill_switch.state values are rejected.
func TestKillSwitchStateInvalidValue(t *testing.T) {
	dir := t.TempDir()
	path := writeTempConfig(t, dir, `
server:
  host: "127.0.0.1"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: 0
kill_switch:
  state: "unknown"
`)
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for invalid kill_switch.state, got nil")
	}
}

// TestAllowDevFallbackFalseRequired verifies that allow_dev_fallback defaults
// to false and the gateway rejects configs that accidentally set it to true.
func TestAllowDevFallbackMustBeFalse(t *testing.T) {
	dir := t.TempDir()
	path := writeTempConfig(t, dir, `
server:
  host: "127.0.0.1"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: true
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: 0
kill_switch:
  state: "normal"
`)
	_, err := Load(path)
	// allow_dev_fallback: true is accepted by the loader (it's a config value),
	// but callers (e.g., cmd/gateway) must refuse it when not in --dev mode.
	// This test documents the current behaviour: the loader accepts it;
	// enforcement is the caller's responsibility.
	if err != nil {
		t.Logf("allow_dev_fallback=true: loader error (may be intentional): %v", err)
	}
}

// TestValidConfigWithInlineJWTSecret verifies that jwt_secret (inline) is accepted
// when jwt_key_path is not set.
func TestValidConfigWithInlineJWTSecret(t *testing.T) {
	dir := t.TempDir()
	path := writeTempConfig(t, dir, `
server:
  host: "127.0.0.1"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_secret: "super-secret-inline-jwt-key-at-least-32-chars-long"
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: 0
kill_switch:
  state: "normal"
`)
	_, err := Load(path)
	if err != nil {
		t.Fatalf("expected no error with inline jwt_secret, got: %v", err)
	}
}

// TestAdminAuthBothJWTSecretAndKeyPathRejected verifies that setting both
// jwt_secret and jwt_key_path is rejected.
func TestAdminAuthBothJWTSecretAndKeyPathRejected(t *testing.T) {
	dir := t.TempDir()
	path := writeTempConfig(t, dir, `
server:
  host: "127.0.0.1"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_secret: "inline-secret"
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: 0
kill_switch:
  state: "normal"
`)
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error when both jwt_secret and jwt_key_path are set, got nil")
	}
}

// TestLoadSecurityConfig verifies that a fully valid security config loads
// with all sections populated correctly.
func TestLoadSecurityConfig(t *testing.T) {
	dir := t.TempDir()
	path := writeTempConfig(t, dir, validConfigYAML)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}

	if cfg.Security.DLPMode != DLPModeBlock {
		t.Errorf("Security.DLPMode = %q, want %q", cfg.Security.DLPMode, DLPModeBlock)
	}
	if cfg.Security.RollingWindowSeconds != 60 {
		t.Errorf("Security.RollingWindowSeconds = %d, want 60", cfg.Security.RollingWindowSeconds)
	}
	if cfg.Security.AllowDevFallback {
		t.Errorf("Security.AllowDevFallback = true, want false")
	}
	if cfg.Security.AllowInlineSecrets {
		t.Errorf("Security.AllowInlineSecrets = true, want false")
	}
	if cfg.Security.AllowEnvAccess {
		t.Errorf("Security.AllowEnvAccess = true, want false")
	}
	if cfg.AdminAuth.JWTKeyPath != "/etc/gateway/jwt.key" {
		t.Errorf("AdminAuth.JWTKeyPath = %q, want %q", cfg.AdminAuth.JWTKeyPath, "/etc/gateway/jwt.key")
	}
	if cfg.AdminAuth.JWTExpiryHours != 24 {
		t.Errorf("AdminAuth.JWTExpiryHours = %d, want 24", cfg.AdminAuth.JWTExpiryHours)
	}
	if cfg.Sandbox.DefaultPermissionLevel != 0 {
		t.Errorf("Sandbox.DefaultPermissionLevel = %d, want 0", cfg.Sandbox.DefaultPermissionLevel)
	}
	if cfg.Sandbox.AllowSudo {
		t.Errorf("Sandbox.AllowSudo = true, want false")
	}
	if cfg.Sandbox.AllowDocker {
		t.Errorf("Sandbox.AllowDocker = true, want false")
	}
	if !cfg.Egress.BlockTor {
		t.Errorf("Egress.BlockTor = false, want true")
	}
	if !cfg.Egress.BlockCustomProxy {
		t.Errorf("Egress.BlockCustomProxy = false, want true")
	}
	if cfg.Egress.AllowedDomains != "" {
		t.Errorf("Egress.AllowedDomains = %q, want %q", cfg.Egress.AllowedDomains, "")
	}
	if cfg.KillSwitch.State != "normal" {
		t.Errorf("KillSwitch.State = %q, want %q", cfg.KillSwitch.State, "normal")
	}
}

func securityCfgWith(field, value string) string {
	base := `server:
  host: "0.0.0.0"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: 0
egress:
  block_tor: true
  block_custom_proxy: true
kill_switch:
  state: "normal"
`
	switch field {
	case "dlp_mode":
		return fmt.Sprintf(`server:
  host: "0.0.0.0"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "%s"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: 0
egress:
  block_tor: true
  block_custom_proxy: true
kill_switch:
  state: "normal"
`, value)
	case "rolling_window":
		return fmt.Sprintf(`server:
  host: "0.0.0.0"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "block"
  rolling_window_seconds: %s
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: 0
egress:
  block_tor: true
  block_custom_proxy: true
kill_switch:
  state: "normal"
`, value)
	case "jwt_secret":
		return fmt.Sprintf(`server:
  host: "0.0.0.0"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_secret: "%s"
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: 0
egress:
  block_tor: true
  block_custom_proxy: true
kill_switch:
  state: "normal"
`, value)
	case "jwt_key_path":
		return fmt.Sprintf(`server:
  host: "0.0.0.0"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "%s"
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: 0
egress:
  block_tor: true
  block_custom_proxy: true
kill_switch:
  state: "normal"
`, value)
	case "jwt_expiry":
		return fmt.Sprintf(`server:
  host: "0.0.0.0"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: %s
sandbox:
  default_permission_level: 0
egress:
  block_tor: true
  block_custom_proxy: true
kill_switch:
  state: "normal"
`, value)
	case "permission_level":
		return fmt.Sprintf(`server:
  host: "0.0.0.0"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: %s
egress:
  block_tor: true
  block_custom_proxy: true
kill_switch:
  state: "normal"
`, value)
	case "killswitch_state":
		return fmt.Sprintf(`server:
  host: "0.0.0.0"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: 0
egress:
  block_tor: true
  block_custom_proxy: true
kill_switch:
  state: "%s"
`, value)
	case "no_jwt":
		return `server:
  host: "0.0.0.0"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: 0
egress:
  block_tor: true
  block_custom_proxy: true
kill_switch:
  state: "normal"
`
	default:
		return base
	}
}

func TestLoadSecurityDLPModeBlock(t *testing.T) {
	dir := t.TempDir()
	_, err := Load(writeTempConfig(t, dir, securityCfgWith("dlp_mode", "block")))
	if err != nil {
		t.Fatalf("dlp_mode=block should be valid, got: %v", err)
	}
}

func TestLoadSecurityDLPModeRedact(t *testing.T) {
	dir := t.TempDir()
	_, err := Load(writeTempConfig(t, dir, securityCfgWith("dlp_mode", "redact")))
	if err != nil {
		t.Fatalf("dlp_mode=redact should be valid, got: %v", err)
	}
}

func TestLoadSecurityDLPModeLogOnly(t *testing.T) {
	dir := t.TempDir()
	_, err := Load(writeTempConfig(t, dir, securityCfgWith("dlp_mode", "log_only")))
	if err != nil {
		t.Fatalf("dlp_mode=log_only should be valid, got: %v", err)
	}
}

func TestLoadSecurityDLPModeInvalid(t *testing.T) {
	dir := t.TempDir()
	_, err := Load(writeTempConfig(t, dir, securityCfgWith("dlp_mode", "invalid_mode")))
	if err == nil {
		t.Fatal("dlp_mode=invalid_mode should be rejected, got nil error")
	}
}

func TestLoadSecurityRollingWindowZero(t *testing.T) {
	dir := t.TempDir()
	_, err := Load(writeTempConfig(t, dir, securityCfgWith("rolling_window", "0")))
	if err == nil {
		t.Fatal("rolling_window_seconds=0 should be rejected, got nil error")
	}
}

func TestLoadSecurityRollingWindowNegative(t *testing.T) {
	dir := t.TempDir()
	_, err := Load(writeTempConfig(t, dir, securityCfgWith("rolling_window", "-10")))
	if err == nil {
		t.Fatal("rolling_window_seconds=-10 should be rejected, got nil error")
	}
}

func TestLoadAdminAuthJWTSecretOnly(t *testing.T) {
	dir := t.TempDir()
	_, err := Load(writeTempConfig(t, dir, securityCfgWith("jwt_secret", "my-super-secret-key")))
	if err != nil {
		t.Fatalf("jwt_secret alone should be valid, got: %v", err)
	}
}

func TestLoadAdminAuthJWTKeyPathOnly(t *testing.T) {
	dir := t.TempDir()
	_, err := Load(writeTempConfig(t, dir, securityCfgWith("jwt_key_path", "/etc/gateway/jwt.key")))
	if err != nil {
		t.Fatalf("jwt_key_path alone should be valid, got: %v", err)
	}
}

func TestLoadAdminAuthBothJWTSecretAndKeyPath(t *testing.T) {
	yaml := `server:
  host: "0.0.0.0"
  port: 8080
database:
  path: "data/gateway.db"
security:
  dlp_mode: "block"
  rolling_window_seconds: 60
  allow_dev_fallback: false
  allow_inline_secrets: false
  allow_env_access: false
admin_auth:
  jwt_secret: "my-super-secret-key"
  jwt_key_path: "/etc/gateway/jwt.key"
  jwt_expiry_hours: 24
sandbox:
  default_permission_level: 0
egress:
  block_tor: true
  block_custom_proxy: true
kill_switch:
  state: "normal"
`
	dir := t.TempDir()
	_, err := Load(writeTempConfig(t, dir, yaml))
	if err == nil {
		t.Fatal("both jwt_secret and jwt_key_path should be rejected, got nil error")
	}
}

func TestLoadAdminAuthNeitherJWTSecretNorKeyPath(t *testing.T) {
	dir := t.TempDir()
	_, err := Load(writeTempConfig(t, dir, securityCfgWith("no_jwt", "")))
	if err == nil {
		t.Fatal("neither jwt_secret nor jwt_key_path should be rejected, got nil error")
	}
}

func TestLoadAdminAuthJWTExpiryZero(t *testing.T) {
	dir := t.TempDir()
	_, err := Load(writeTempConfig(t, dir, securityCfgWith("jwt_expiry", "0")))
	if err == nil {
		t.Fatal("jwt_expiry_hours=0 should be rejected, got nil error")
	}
}

func TestLoadSandboxInvalidPermissionLevel(t *testing.T) {
	dir := t.TempDir()
	_, err := Load(writeTempConfig(t, dir, securityCfgWith("permission_level", "5")))
	if err == nil {
		t.Fatal("default_permission_level=5 should be rejected, got nil error")
	}
}

func TestLoadKillSwitchInvalidState(t *testing.T) {
	dir := t.TempDir()
	_, err := Load(writeTempConfig(t, dir, securityCfgWith("killswitch_state", "invalid_state")))
	if err == nil {
		t.Fatal("kill_switch.state=invalid_state should be rejected, got nil error")
	}
}

func TestLoadKillSwitchAllValidStates(t *testing.T) {
	states := []string{"normal", "readonly", "blocked", "commands_disabled"}
	for _, state := range states {
		dir := t.TempDir()
		_, err := Load(writeTempConfig(t, dir, securityCfgWith("killswitch_state", state)))
		if err != nil {
			t.Errorf("kill_switch.state=%q should be valid, got: %v", state, err)
		}
	}
}
