package config

import (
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
`

// missingDBPathYAML is valid YAML but missing required database path.
const missingDBPathYAML = `
server:
  host: "0.0.0.0"
  port: 8080
database:
  path: ""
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
