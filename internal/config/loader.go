package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Load reads a YAML config file from path, unmarshals it into a Config struct,
// and validates required fields. Returns the parsed Config or an error.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config YAML: %w", err)
	}

	if err := validate(&cfg); err != nil {
		return nil, fmt.Errorf("validate config: %w", err)
	}

	return &cfg, nil
}

// validate checks that required config fields are present and valid.
func validate(cfg *Config) error {
	if cfg.Server.Port <= 0 {
		return fmt.Errorf("server.port must be > 0, got %d", cfg.Server.Port)
	}
	if cfg.Database.Path == "" {
		return fmt.Errorf("database.path must not be empty")
	}

	// ── Security / DLP ──────────────────────────────────────────────────────

	if cfg.Security.DLPMode == "" {
		return fmt.Errorf("security.dlp_mode must not be empty (block|redact|log_only)")
	}
	switch cfg.Security.DLPMode {
	case DLPModeBlock, DLPModeRedact, DLPModeLogOnly:
		// valid
	default:
		return fmt.Errorf("security.dlp_mode must be one of block|redact|log_only, got %q", cfg.Security.DLPMode)
	}

	if cfg.Security.RollingWindowSeconds <= 0 {
		return fmt.Errorf("security.rolling_window_seconds must be > 0, got %d", cfg.Security.RollingWindowSeconds)
	}

	// ── Admin Auth ──────────────────────────────────────────────────────────

	if cfg.AdminAuth.JWTSecret == "" && cfg.AdminAuth.JWTKeyPath == "" {
		return fmt.Errorf("admin_auth must have either jwt_secret or jwt_key_path set (not both empty)")
	}
	if cfg.AdminAuth.JWTSecret != "" && cfg.AdminAuth.JWTKeyPath != "" {
		return fmt.Errorf("admin_auth must have only one of jwt_secret or jwt_key_path, not both")
	}

	if cfg.AdminAuth.JWTExpiryHours <= 0 {
		return fmt.Errorf("admin_auth.jwt_expiry_hours must be > 0, got %d", cfg.AdminAuth.JWTExpiryHours)
	}

	// ── Sandbox ─────────────────────────────────────────────────────────────

	switch cfg.Sandbox.DefaultPermissionLevel {
	case 0, 1, 2, 3:
		// valid
	default:
		return fmt.Errorf("sandbox.default_permission_level must be 0-3, got %d", cfg.Sandbox.DefaultPermissionLevel)
	}

	// ── Kill Switch ─────────────────────────────────────────────────────────

	validStates := map[string]bool{"normal": true, "readonly": true, "blocked": true, "commands_disabled": true}
	if cfg.KillSwitch.State == "" {
		return fmt.Errorf("kill_switch.state must not be empty")
	}
	if !validStates[cfg.KillSwitch.State] {
		return fmt.Errorf("kill_switch.state must be one of normal|readonly|blocked|commands_disabled, got %q", cfg.KillSwitch.State)
	}

	return nil
}