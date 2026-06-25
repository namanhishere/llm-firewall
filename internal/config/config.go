// Package config provides YAML-based configuration loading with fsnotify-based
// hot-reloading and atomic snapshots for concurrent-safe access.
package config

// ---------------------------------------------------------------------------
// Security / DLP
// ---------------------------------------------------------------------------

// DLPMode defines how detected secrets / sensitive content are handled.
// File-only: cannot be overridden at runtime.
//   - block:     reject request with a 400 + error code
//   - redact:    strip matched patterns from request/response, proceed
//   - log_only:  log match, continue processing (least restrictive, dev-only)
type DLPMode string

const (
	DLPModeBlock   DLPMode = "block"
	DLPModeRedact  DLPMode = "redact"
	DLPModeLogOnly DLPMode = "log_only"
)

// SecurityConfig holds production-safe defaults for the prompt firewall,
// secret detection, and data-loss-prevention pipeline.
//
// RUNTIME-OVERRIDABLE KEYS (hot-reload via Watch):
//   none – all fields are file-only to prevent accidental relaxation at runtime.
//
// FILE-ONLY KEYS (require server restart to change):
//   dlp_mode, rolling_window_seconds, allow_dev_fallback,
//   allow_inline_secrets, allow_env_access, allow_runtime_overrides
type SecurityConfig struct {
	// DLP mode – file-only. Controls how the prompt firewall reacts to a hit.
	// Secure prod default: "block".
	DLPMode DLPMode `yaml:"dlp_mode"`

	// Rolling window (seconds) for the sliding-window token quota counter.
	// Must be > 0. File-only.
	RollingWindowSeconds int `yaml:"rolling_window_seconds"`

	// allow_dev_fallback – file-only. When false (the secure default), the
	// gateway refuses to boot if any required security key is missing or
	// ambiguous. Set to true only when running with --dev.
	AllowDevFallback bool `yaml:"allow_dev_fallback"`

	// allow_inline_secrets – file-only. Controls whether the firewall blocks
	// requests that embed raw provider keys (sk-ant-*, sk-*, etc.) directly in
	// the prompt. Recommended: false in production.
	AllowInlineSecrets bool `yaml:"allow_inline_secrets"`

	// allow_env_access – file-only. Controls whether the firewall blocks
	// commands that read environment variables (printenv, $VAR expansion, etc.).
	// Recommended: false in production.
	AllowEnvAccess bool `yaml:"allow_env_access"`

	// allow_runtime_overrides – file-only. When true, runtime DLP overrides
	// are permitted via PUT /api/admin/security/runtime/dlp. Defaults to false.
	// Recommended: false in production; only enable in controlled dev/test envs.
	AllowRuntimeOverrides bool `yaml:"allow_runtime_overrides"`
}

// ---------------------------------------------------------------------------
// Admin Auth
// ---------------------------------------------------------------------------

// AdminAuthConfig controls JWT signing and admin session behaviour.
// RUNTIME-OVERRIDABLE: none – file-only.
// FILE-ONLY KEYS: jwt_secret, jwt_key_path, jwt_expiry_hours, require_mfa
type AdminAuthConfig struct {
	// JWT secret source – exactly one of Secret or KeyPath must be set.
	// Inline secret (not recommended in production – prefer KeyPath).
	// File-only.
	JWTSecret string `yaml:"jwt_secret"`

	// Path to a file containing the JWT signing secret (HS256).
	// If set, JWTSecret is ignored. File-only.
	JWTKeyPath string `yaml:"jwt_key_path"`

	// JWT expiry in hours. Must be > 0. Default: 24. File-only.
	JWTExpiryHours int `yaml:"jwt_expiry_hours"`

	// Require MFA for admin login. Not yet implemented; reserve the flag.
	// File-only.
	RequireMFA bool `yaml:"require_mfa"`
}

// ---------------------------------------------------------------------------
// Sandbox / Egress
// ---------------------------------------------------------------------------

// SandboxConfig holds defaults for the command-safety sandbox.
// RUNTIME-OVERRIDABLE: none – file-only.
// FILE-ONLY KEYS: default_permission_level, allow_sudo, allow_docker
type SandboxConfig struct {
	// Default command permission level for newly created users.
	// 0=Low, 1=Medium, 2=High, 3=Full. Default: 0 (Low). File-only.
	DefaultPermissionLevel int `yaml:"default_permission_level"`

	// Allow sudo / privilege escalation commands. Default: false. File-only.
	AllowSudo bool `yaml:"allow_sudo"`

	// Allow docker / container management commands. Default: false. File-only.
	AllowDocker bool `yaml:"allow_docker"`
}

// EgressConfig holds defaults for outbound egress controls.
// RUNTIME-OVERRIDABLE: none – file-only.
// FILE-ONLY KEYS: block_tor, block_custom_proxy, allowed_domains
type EgressConfig struct {
	// Block Tor exit node destinations. Default: true. File-only.
	BlockTor bool `yaml:"block_tor"`

	// Block requests that route through user-provided proxy headers.
	// Default: true. File-only.
	BlockCustomProxy bool `yaml:"block_custom_proxy"`

	// Comma-separated list of allowed destination domains / CIDRs.
	// If empty, no restriction is applied (ALL destinations allowed).
	// Example: "api.anthropic.com,api.openai.com". Default: "". File-only.
	AllowedDomains string `yaml:"allowed_domains"`
}

// ---------------------------------------------------------------------------
// Kill Switch Defaults
// ---------------------------------------------------------------------------

// KillSwitchConfig holds the default (boot-time) global kill-switch state.
// RUNTIME-OVERRIDABLE KEYS: state (hot-reload via Watch).
// FILE-ONLY KEYS: reason, created_by (immutable after boot).
type KillSwitchConfig struct {
	// Initial global state. Values: normal, readonly, blocked, commands_disabled.
	// Default: normal. Runtime-overridable.
	State string `yaml:"state"`

	// Human-readable reason set at boot (not updated by runtime changes).
	// Default: "". File-only.
	Reason string `yaml:"reason"`

	// Admin username who set the initial reason (immutable after boot).
	// Default: "". File-only.
	CreatedBy string `yaml:"created_by"`
}

// ---------------------------------------------------------------------------
// Top-level
// ---------------------------------------------------------------------------

// ServerConfig holds HTTP server settings.
type ServerConfig struct {
	Host string `yaml:"host"`
	Port int    `yaml:"port"`
	// TLS controls whether the server expects TLS-terminated connections.
	// When true, session cookies set the Secure flag (requiring HTTPS).
	// When false or unset, cookies omit Secure (suitable for plain HTTP).
	// Default: false (HTTP). Set to true behind a reverse proxy that terminates TLS.
	TLS bool `yaml:"tls"`
}

// DatabaseConfig holds SQLite database settings.
type DatabaseConfig struct {
	Path string `yaml:"path"`
}

// CryptoConfig holds encryption key settings.
type CryptoConfig struct {
	AgePrivateKeyPath string `yaml:"age_private_key_path"`
}

// BootstrapConfig holds the initial admin bootstrap token (GATEWAY_BOOTSTRAP_TOKEN env var).
type BootstrapConfig struct {
	Token string `yaml:"token"`
}

// Config is the top-level application configuration.
type Config struct {
	Server     ServerConfig    `yaml:"server"`
	Database   DatabaseConfig  `yaml:"database"`
	Crypto     CryptoConfig    `yaml:"crypto"`
	Bootstrap  BootstrapConfig `yaml:"bootstrap"`
	Security   SecurityConfig  `yaml:"security"`
	AdminAuth  AdminAuthConfig `yaml:"admin_auth"`
	Sandbox    SandboxConfig   `yaml:"sandbox"`
	Egress     EgressConfig    `yaml:"egress"`
	KillSwitch KillSwitchConfig `yaml:"kill_switch"`
}
