// Package config provides YAML-based configuration loading with fsnotify-based
// hot-reloading and atomic snapshots for concurrent-safe access.
package config

// ServerConfig holds HTTP server settings.
type ServerConfig struct {
	Host string `yaml:"host"`
	Port int    `yaml:"port"`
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
	Server    ServerConfig    `yaml:"server"`
	Database  DatabaseConfig  `yaml:"database"`
	Crypto    CryptoConfig    `yaml:"crypto"`
	Bootstrap BootstrapConfig `yaml:"bootstrap"`
}
