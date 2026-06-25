package secrets

import (
	"testing"
)

func TestManager_Resolve_NilAliases(t *testing.T) {
	m := &Manager{
		aliases: nil,
	}
	_, err := m.Resolve("test-alias")
	if err == nil {
		t.Error("Expected error when aliases is nil, got nil")
	}
	if err.Error() != "secrets: keyring not loaded" {
		t.Errorf("Expected 'keyring not loaded' error, got: %v", err)
	}
}

func TestManager_Mask_NilAliases(t *testing.T) {
	m := &Manager{
		aliases: nil,
	}
	result := m.Mask("test-alias")
	if result != "****" {
		t.Errorf("Expected '****', got '%s'", result)
	}
}

func TestManager_ListAliases_NilAliases(t *testing.T) {
	m := &Manager{
		aliases: nil,
	}
	result := m.ListAliases()
	if len(result) != 0 {
		t.Errorf("Expected empty slice, got %d items", len(result))
	}
}

func TestManager_Resolve_NilManager(t *testing.T) {
	var m *Manager
	_, err := m.Resolve("test-alias")
	if err == nil {
		t.Error("Expected error when manager is nil, got nil")
	}
	if err.Error() != "secrets: manager is nil" {
		t.Errorf("Expected 'manager is nil' error, got: %v", err)
	}
}
