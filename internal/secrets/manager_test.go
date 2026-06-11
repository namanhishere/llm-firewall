package secrets

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/example/local-ai-gateway/internal/crypto"
)

// testFixture holds shared test resources.
type testFixture struct {
	dir         string
	mgr         *Manager
	pubKey      string
	privKeyPath string
}

// setupFixture creates a temp directory, generates an age keypair, writes the
// private key to a file, and returns a Manager. A keyring is NOT loaded yet.
func setupFixture(t *testing.T) *testFixture {
	t.Helper()

	dir := t.TempDir()

	pubKey, privKey, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}

	privKeyPath := filepath.Join(dir, "master.key")
	if err := os.WriteFile(privKeyPath, []byte(privKey), 0600); err != nil {
		t.Fatalf("write private key: %v", err)
	}

	mgr, err := NewManager(privKeyPath)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	return &testFixture{
		dir:         dir,
		mgr:         mgr,
		pubKey:      pubKey,
		privKeyPath: privKeyPath,
	}
}

// writeKeyring creates a keyring file encrypted with the master key.
func (f *testFixture) writeKeyring(t *testing.T, aliases map[string]keyringAlias) string {
	t.Helper()

	raw, err := json.Marshal(keyringFile{Aliases: aliases})
	if err != nil {
		t.Fatalf("marshal keyring: %v", err)
	}

	encrypted, err := crypto.Encrypt(f.pubKey, raw)
	if err != nil {
		t.Fatalf("encrypt keyring: %v", err)
	}

	path := filepath.Join(f.dir, "keyring.age")
	if err := os.WriteFile(path, encrypted, 0600); err != nil {
		t.Fatalf("write keyring: %v", err)
	}

	return path
}

// encryptValue encrypts plaintext with the fixture's public key and returns
// a base64-encoded representation suitable for keyring JSON storage.
func (f *testFixture) encryptValue(t *testing.T, plaintext []byte) string {
	t.Helper()
	ct, err := crypto.Encrypt(f.pubKey, plaintext)
	if err != nil {
		t.Fatalf("encrypt value: %v", err)
	}
	return base64.StdEncoding.EncodeToString(ct)
}

func (f *testFixture) fakeKey(suffix string) []byte {
	return []byte("sk-ant-fake-" + suffix)
}

// ---- NewManager ----

func TestNewManager_ValidKey(t *testing.T) {
	f := setupFixture(t)
	if f.mgr == nil {
		t.Fatal("manager must not be nil")
	}
	if f.mgr.masterPubKey == "" {
		t.Fatal("master public key must be set")
	}
	if f.mgr.masterPrivKey == nil {
		t.Fatal("master private key must be set")
	}
}

func TestNewManager_MissingKeyFile(t *testing.T) {
	_, err := NewManager("/nonexistent/path/master.key")
	if err == nil {
		t.Fatal("expected error for missing key file")
	}
}

// ---- LoadKeyring ----

func TestLoadKeyring_Valid(t *testing.T) {
	f := setupFixture(t)

	key := f.fakeKey("valid12345")
	aliases := map[string]keyringAlias{
		"provider_main": {
			Value:     f.encryptValue(t, key),
			Enabled:   true,
			PublicKey: f.pubKey,
		},
	}
	krPath := f.writeKeyring(t, aliases)

	if err := f.mgr.LoadKeyring(krPath); err != nil {
		t.Fatalf("LoadKeyring: %v", err)
	}

	resolved, err := f.mgr.Resolve("provider_main")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if !bytes.Equal(resolved, key) {
		t.Errorf("resolved key mismatch: got %q, want %q", resolved, key)
	}
}

func TestLoadKeyring_MissingFile(t *testing.T) {
	f := setupFixture(t)
	err := f.mgr.LoadKeyring("/nonexistent/keyring.age")
	if err == nil {
		t.Fatal("expected error for missing keyring file")
	}
}

func TestLoadKeyring_DoubleLoad(t *testing.T) {
	f := setupFixture(t)
	aliases := map[string]keyringAlias{}
	krPath := f.writeKeyring(t, aliases)

	if err := f.mgr.LoadKeyring(krPath); err != nil {
		t.Fatalf("first LoadKeyring: %v", err)
	}
	err := f.mgr.LoadKeyring(krPath)
	if err == nil {
		t.Fatal("expected error for double LoadKeyring")
	}
	if !strings.Contains(err.Error(), "already loaded") {
		t.Errorf("error should mention already loaded: %v", err)
	}
}

func TestLoadKeyring_DisabledAlias(t *testing.T) {
	f := setupFixture(t)

	key := f.fakeKey("disabled_key")
	aliases := map[string]keyringAlias{
		"disabled_alias": {
			Value:     f.encryptValue(t, key),
			Enabled:   false,
			PublicKey: f.pubKey,
		},
	}
	krPath := f.writeKeyring(t, aliases)

	if err := f.mgr.LoadKeyring(krPath); err != nil {
		t.Fatalf("LoadKeyring: %v", err)
	}

	_, err := f.mgr.Resolve("disabled_alias")
	if err == nil {
		t.Fatal("expected error resolving disabled alias")
	}
	if !strings.Contains(err.Error(), "disabled") {
		t.Errorf("error should mention disabled: %v", err)
	}
}

func TestLoadKeyring_InvalidJSON(t *testing.T) {
	f := setupFixture(t)

	encrypted, err := crypto.Encrypt(f.pubKey, []byte("not valid json {{{"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	krPath := filepath.Join(f.dir, "bad.json.age")
	if err := os.WriteFile(krPath, encrypted, 0600); err != nil {
		t.Fatalf("write: %v", err)
	}

	err = f.mgr.LoadKeyring(krPath)
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

// ---- Resolve ----

func TestResolve_NotFound(t *testing.T) {
	f := setupFixture(t)
	krPath := f.writeKeyring(t, map[string]keyringAlias{})
	if err := f.mgr.LoadKeyring(krPath); err != nil {
		t.Fatalf("LoadKeyring: %v", err)
	}

	_, err := f.mgr.Resolve("nonexistent")
	if err == nil {
		t.Fatal("expected error for unknown alias")
	}
	if !strings.Contains(err.Error(), "not found") {
		t.Errorf("error should mention 'not found': %v", err)
	}
}

func TestResolve_NoKeyLeakInError(t *testing.T) {
	f := setupFixture(t)

	key := f.fakeKey("secret_key_xyz")
	aliases := map[string]keyringAlias{
		"my_alias": {
			Value:     f.encryptValue(t, key),
			Enabled:   true,
			PublicKey: f.pubKey,
		},
	}
	krPath := f.writeKeyring(t, aliases)
	if err := f.mgr.LoadKeyring(krPath); err != nil {
		t.Fatalf("LoadKeyring: %v", err)
	}

	_, err := f.mgr.Resolve("nonexistent")
	if err == nil {
		t.Fatal("expected error")
	}
	errStr := err.Error()
	if strings.Contains(errStr, string(key)) {
		t.Errorf("error message contains real key: %q", errStr)
	}
}

// ---- Mask ----

func TestMask_ValidKey(t *testing.T) {
	f := setupFixture(t)

	key := f.fakeKey("abcdef1234567890abcdef123456")
	aliases := map[string]keyringAlias{
		"provider_main": {
			Value:     f.encryptValue(t, key),
			Enabled:   true,
			PublicKey: f.pubKey,
		},
	}
	krPath := f.writeKeyring(t, aliases)
	if err := f.mgr.LoadKeyring(krPath); err != nil {
		t.Fatalf("LoadKeyring: %v", err)
	}

	masked := f.mgr.Mask("provider_main")

	expectedPrefix := string(key[:3])
	expectedSuffix := string(key[len(key)-4:])
	expected := expectedPrefix + "****" + expectedSuffix

	if masked != expected {
		t.Errorf("Mask: got %q, want %q", masked, expected)
	}
}

func TestMask_ShortKey(t *testing.T) {
	f := setupFixture(t)

	key := []byte("short")
	aliases := map[string]keyringAlias{
		"short_alias": {
			Value:     f.encryptValue(t, key),
			Enabled:   true,
			PublicKey: f.pubKey,
		},
	}
	krPath := f.writeKeyring(t, aliases)
	if err := f.mgr.LoadKeyring(krPath); err != nil {
		t.Fatalf("LoadKeyring: %v", err)
	}

	masked := f.mgr.Mask("short_alias")
	if masked != "****" {
		t.Errorf("Mask: got %q, want %q", masked, "****")
	}
}

func TestMask_UnknownAlias(t *testing.T) {
	f := setupFixture(t)
	krPath := f.writeKeyring(t, map[string]keyringAlias{})
	if err := f.mgr.LoadKeyring(krPath); err != nil {
		t.Fatalf("LoadKeyring: %v", err)
	}

	masked := f.mgr.Mask("nonexistent")
	if masked != "****" {
		t.Errorf("Mask of unknown alias: got %q, want %q", masked, "****")
	}
}

// ---- AddAlias ----

func TestAddAlias_NoKeyring(t *testing.T) {
	f := setupFixture(t)

	key := f.fakeKey("added_key")
	keyCopy := append([]byte(nil), key...)
	if err := f.mgr.AddAlias("new_alias", key, f.pubKey); err != nil {
		t.Fatalf("AddAlias: %v", err)
	}

	resolved, err := f.mgr.Resolve("new_alias")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if !bytes.Equal(resolved, keyCopy) {
		t.Errorf("resolved key mismatch: got %q, want %q", resolved, keyCopy)
	}
}

func TestAddAlias_WithKeyring(t *testing.T) {
	f := setupFixture(t)

	krPath := f.writeKeyring(t, map[string]keyringAlias{})
	if err := f.mgr.LoadKeyring(krPath); err != nil {
		t.Fatalf("LoadKeyring: %v", err)
	}

	key := f.fakeKey("persisted_key")
	keyCopy := append([]byte(nil), key...)
	if err := f.mgr.AddAlias("persisted", key, f.pubKey); err != nil {
		t.Fatalf("AddAlias: %v", err)
	}

	// Resolve from in-memory
	resolved, err := f.mgr.Resolve("persisted")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if !bytes.Equal(resolved, keyCopy) {
		t.Errorf("resolved key mismatch: got %q, want %q", resolved, keyCopy)
	}

	// Verify keyring was written
	data, err := os.ReadFile(krPath)
	if err != nil {
		t.Fatalf("read keyring: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("keyring file is empty after AddAlias")
	}
}

func TestAddAlias_Duplicate(t *testing.T) {
	f := setupFixture(t)

	key := f.fakeKey("first_key")
	if err := f.mgr.AddAlias("dup", key, f.pubKey); err != nil {
		t.Fatalf("first AddAlias: %v", err)
	}

	err := f.mgr.AddAlias("dup", f.fakeKey("second_key"), f.pubKey)
	if err == nil {
		t.Fatal("expected error for duplicate alias")
	}
	if !strings.Contains(err.Error(), "already exists") {
		t.Errorf("error should mention 'already exists': %v", err)
	}
}

// ---- RemoveAlias ----

func TestRemoveAlias(t *testing.T) {
	f := setupFixture(t)

	key := f.fakeKey("removable_key")
	if err := f.mgr.AddAlias("to_remove", key, f.pubKey); err != nil {
		t.Fatalf("AddAlias: %v", err)
	}

	if err := f.mgr.RemoveAlias("to_remove"); err != nil {
		t.Fatalf("RemoveAlias: %v", err)
	}

	_, err := f.mgr.Resolve("to_remove")
	if err == nil {
		t.Fatal("expected error after removal")
	}
}

func TestRemoveAlias_NotFound(t *testing.T) {
	f := setupFixture(t)
	err := f.mgr.RemoveAlias("nonexistent")
	if err == nil {
		t.Fatal("expected error for removing unknown alias")
	}
}

func TestRemoveAlias_WithKeyring(t *testing.T) {
	f := setupFixture(t)

	aliases := map[string]keyringAlias{
		"keep_me": {
			Value:     f.encryptValue(t, f.fakeKey("keep_key")),
			Enabled:   true,
			PublicKey: f.pubKey,
		},
		"delete_me": {
			Value:     f.encryptValue(t, f.fakeKey("del_key")),
			Enabled:   true,
			PublicKey: f.pubKey,
		},
	}
	krPath := f.writeKeyring(t, aliases)
	if err := f.mgr.LoadKeyring(krPath); err != nil {
		t.Fatalf("LoadKeyring: %v", err)
	}

	if err := f.mgr.RemoveAlias("delete_me"); err != nil {
		t.Fatalf("RemoveAlias: %v", err)
	}

	_, err := f.mgr.Resolve("delete_me")
	if err == nil {
		t.Fatal("delete_me should be gone")
	}

	_, err = f.mgr.Resolve("keep_me")
	if err != nil {
		t.Fatalf("keep_me should still exist: %v", err)
	}
}

// ---- RotateAlias ----

func TestRotateAlias(t *testing.T) {
	f := setupFixture(t)

	oldKey := f.fakeKey("old_secret")
	oldKeyCopy := append([]byte(nil), oldKey...)
	if err := f.mgr.AddAlias("rotating", oldKey, f.pubKey); err != nil {
		t.Fatalf("AddAlias: %v", err)
	}

	newKey := f.fakeKey("new_secret_xyz")
	newKeyCopy := append([]byte(nil), newKey...)
	if err := f.mgr.RotateAlias("rotating", newKey); err != nil {
		t.Fatalf("RotateAlias: %v", err)
	}

	resolved, err := f.mgr.Resolve("rotating")
	if err != nil {
		t.Fatalf("Resolve after rotate: %v", err)
	}
	if bytes.Equal(resolved, oldKeyCopy) {
		t.Error("resolved key should be new key, not old key")
	}
	if !bytes.Equal(resolved, newKeyCopy) {
		t.Errorf("resolved key mismatch: got %q, want %q", resolved, newKeyCopy)
	}
}

func TestRotateAlias_NotFound(t *testing.T) {
	f := setupFixture(t)
	err := f.mgr.RotateAlias("nonexistent", f.fakeKey("new_key"))
	if err == nil {
		t.Fatal("expected error for rotating unknown alias")
	}
}

func TestRotateAlias_WithKeyring(t *testing.T) {
	f := setupFixture(t)

	oldKey := f.fakeKey("old_persisted")
	aliases := map[string]keyringAlias{
		"rotating_persisted": {
			Value:     f.encryptValue(t, oldKey),
			Enabled:   true,
			PublicKey: f.pubKey,
		},
	}
	krPath := f.writeKeyring(t, aliases)
	if err := f.mgr.LoadKeyring(krPath); err != nil {
		t.Fatalf("LoadKeyring: %v", err)
	}

	newKey := f.fakeKey("new_persisted_abc")
	newKeyCopy := append([]byte(nil), newKey...)
	if err := f.mgr.RotateAlias("rotating_persisted", newKey); err != nil {
		t.Fatalf("RotateAlias: %v", err)
	}

	resolved, err := f.mgr.Resolve("rotating_persisted")
	if err != nil {
		t.Fatalf("Resolve after rotate: %v", err)
	}
	if !bytes.Equal(resolved, newKeyCopy) {
		t.Errorf("resolved key mismatch: got %q, want %q", resolved, newKeyCopy)
	}
}

// ---- ListAliases ----

func TestListAliases(t *testing.T) {
	f := setupFixture(t)

	key1 := f.fakeKey("list_key_one_12345")
	key2 := f.fakeKey("list_key_two_67890")
	aliases := map[string]keyringAlias{
		"alias_one": {
			Value:     f.encryptValue(t, key1),
			Enabled:   true,
			PublicKey: f.pubKey,
		},
		"alias_two": {
			Value:     f.encryptValue(t, key2),
			Enabled:   true,
			PublicKey: f.pubKey,
		},
		"alias_three_disabled": {
			Value:     f.encryptValue(t, f.fakeKey("disabled_key")),
			Enabled:   false,
			PublicKey: f.pubKey,
		},
	}
	krPath := f.writeKeyring(t, aliases)
	if err := f.mgr.LoadKeyring(krPath); err != nil {
		t.Fatalf("LoadKeyring: %v", err)
	}

	list := f.mgr.ListAliases()
	if len(list) != 3 {
		t.Fatalf("ListAliases: got %d entries, want 3", len(list))
	}

	for _, info := range list {
		if info.Name == "" {
			t.Error("AliasInfo.Name must not be empty")
		}
		// Masked values must not contain the raw key
		if info.Enabled && !strings.Contains(info.Masked, "****") {
			t.Errorf("Masked value for %q should contain '****': %q", info.Name, info.Masked)
		}
		if info.Name == "alias_three_disabled" && info.Enabled {
			t.Error("alias_three_disabled should have Enabled=false")
		}
		// Real key must not appear in any field
		if strings.Contains(info.Masked, string(key1)) {
			t.Errorf("real key leaked in Masked for %q", info.Name)
		}
		if strings.Contains(info.Masked, string(key2)) {
			t.Errorf("real key leaked in Masked for %q", info.Name)
		}
	}
}

func TestListAliases_Empty(t *testing.T) {
	f := setupFixture(t)
	krPath := f.writeKeyring(t, map[string]keyringAlias{})
	if err := f.mgr.LoadKeyring(krPath); err != nil {
		t.Fatalf("LoadKeyring: %v", err)
	}

	list := f.mgr.ListAliases()
	if len(list) != 0 {
		t.Errorf("ListAliases: got %d entries, want 0", len(list))
	}
}

// ---- Shutdown ----

func TestShutdown_DestroysAll(t *testing.T) {
	f := setupFixture(t)

	key := f.fakeKey("shutdown_key")
	keyCopy := append([]byte(nil), key...)
	if err := f.mgr.AddAlias("sd_alias", key, f.pubKey); err != nil {
		t.Fatalf("AddAlias: %v", err)
	}

	// Verify resolve works before shutdown
	resolved, err := f.mgr.Resolve("sd_alias")
	if err != nil {
		t.Fatalf("Resolve before shutdown: %v", err)
	}
	if !bytes.Equal(resolved, keyCopy) {
		t.Fatalf("pre-shutdown resolve mismatch")
	}

	mgr := f.mgr
	mgr.Shutdown()

	if mgr.masterPrivKey != nil {
		t.Error("masterPrivKey should be nil after Shutdown")
	}
	if mgr.aliases != nil {
		t.Error("aliases map should be nil after Shutdown")
	}
}

// ---- Concurrent resolves ----

func TestConcurrentResolve_RaceClean(t *testing.T) {
	f := setupFixture(t)

	key := f.fakeKey("concurrent_key_test_abc")
	aliases := map[string]keyringAlias{
		"concurrent_alias": {
			Value:     f.encryptValue(t, key),
			Enabled:   true,
			PublicKey: f.pubKey,
		},
	}
	krPath := f.writeKeyring(t, aliases)
	if err := f.mgr.LoadKeyring(krPath); err != nil {
		t.Fatalf("LoadKeyring: %v", err)
	}

	const goroutines = 50
	var wg sync.WaitGroup
	errCh := make(chan error, goroutines)

	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			resolved, err := f.mgr.Resolve("concurrent_alias")
			if err != nil {
				errCh <- fmt.Errorf("goroutine %d: %w", id, err)
				return
			}
			if !bytes.Equal(resolved, key) {
				errCh <- fmt.Errorf("goroutine %d: key mismatch", id)
			}
		}(i)
	}

	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Error(err)
	}
}

func TestConcurrentAddResolve_RaceClean(t *testing.T) {
	f := setupFixture(t)

	var wg sync.WaitGroup
	errCh := make(chan error, 200)

	// Concurrent adds
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			aliasName := fmt.Sprintf("alias_%d", id)
			key := f.fakeKey(fmt.Sprintf("key_%d_abcdef", id))
			if err := f.mgr.AddAlias(aliasName, key, f.pubKey); err != nil {
				errCh <- fmt.Errorf("AddAlias %d: %w", id, err)
			}
		}(i)
	}

	wg.Wait()

	// Concurrent resolves
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			aliasName := fmt.Sprintf("alias_%d", id)
			_, err := f.mgr.Resolve(aliasName)
			if err != nil {
				errCh <- fmt.Errorf("Resolve %d: %w", id, err)
			}
		}(i)
	}

	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Error(err)
	}
}

// ---- Edge cases ----

func TestResolve_ReturnsCopy(t *testing.T) {
	f := setupFixture(t)

	key := f.fakeKey("copy_test_key_xyz")
	aliases := map[string]keyringAlias{
		"copy_alias": {
			Value:     f.encryptValue(t, key),
			Enabled:   true,
			PublicKey: f.pubKey,
		},
	}
	krPath := f.writeKeyring(t, aliases)
	if err := f.mgr.LoadKeyring(krPath); err != nil {
		t.Fatalf("LoadKeyring: %v", err)
	}

	resolved1, err := f.mgr.Resolve("copy_alias")
	if err != nil {
		t.Fatalf("Resolve 1: %v", err)
	}
	resolved2, err := f.mgr.Resolve("copy_alias")
	if err != nil {
		t.Fatalf("Resolve 2: %v", err)
	}

	// Modify resolved1 and verify resolved2 is unaffected
	resolved1[0] ^= 0xFF
	if bytes.Equal(resolved1, resolved2) {
		t.Error("resolved copies should be independent")
	}
}

func TestAliasNameOnlyInErrors(t *testing.T) {
	f := setupFixture(t)

	key := f.fakeKey("secret_do_not_leak_123")
	aliases := map[string]keyringAlias{
		"safe_alias": {
			Value:     f.encryptValue(t, key),
			Enabled:   true,
			PublicKey: f.pubKey,
		},
	}
	krPath := f.writeKeyring(t, aliases)
	if err := f.mgr.LoadKeyring(krPath); err != nil {
		t.Fatalf("LoadKeyring: %v", err)
	}

	// Test various error paths
	errs := []error{
		// This won't compile as a direct call but demonstrates the pattern
		func() error { _, err := f.mgr.Resolve("safe_alias"); return err }(),
	}

	// Actual error from a bad call
	_, err := f.mgr.Resolve("nonexistent_alias_xyz")
	errs = append(errs, err)

	for _, e := range errs {
		if e != nil && strings.Contains(e.Error(), string(key)) {
			t.Errorf("error contains real key: %q", e.Error())
		}
	}
}

func TestNewManager_InvalidKeyFile(t *testing.T) {
	dir := t.TempDir()
	badPath := filepath.Join(dir, "bad.key")
	if err := os.WriteFile(badPath, []byte("not a valid age key\n"), 0600); err != nil {
		t.Fatalf("write bad key: %v", err)
	}

	mgr, err := NewManager(badPath)
	if err == nil {
		t.Fatal("expected error for invalid age key")
	}
	if mgr != nil {
		t.Error("manager should be nil on error")
	}
}
