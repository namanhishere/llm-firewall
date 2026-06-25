// Package secrets manages age-encrypted API key aliases with memguard-protected
// in-memory storage. It loads a keyring file at startup and provides thread-safe
// resolve, add, remove, rotate, and list operations.
package secrets

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"

	"filippo.io/age"
	"github.com/awnumar/memguard"

	"github.com/example/local-ai-gateway/internal/crypto"
)

// AliasInfo is a public-safe view of an alias entry (no real keys exposed).
type AliasInfo struct {
	Name    string `json:"name"`
	Masked  string `json:"masked"`
	Enabled bool   `json:"enabled"`
}

// aliasEntry holds the in-memory state for a single alias.
type aliasEntry struct {
	value     *memguard.LockedBuffer
	enabled   bool
	publicKey string
}

// keyringFile is the on-disk format decrypted JSON structure.
type keyringFile struct {
	Aliases map[string]keyringAlias `json:"aliases"`
}

// keyringAlias is a single alias entry in the on-disk JSON.
type keyringAlias struct {
	Value     string `json:"value"`
	Enabled   bool   `json:"enabled"`
	PublicKey string `json:"public_key"`
}

// Manager loads, caches, and manages encrypted API key aliases.
type Manager struct {
	mu            sync.RWMutex
	aliases       map[string]*aliasEntry
	masterPrivKey *memguard.LockedBuffer
	masterPubKey  string
	keyringPath   string
}

// NewManager creates a Manager by reading the age private key from the given path.
// The private key is stored in a memguard LockedBuffer.
func NewManager(masterPrivKeyPath string) (*Manager, error) {
	data, err := os.ReadFile(masterPrivKeyPath)
	if err != nil {
		return nil, fmt.Errorf("secrets: read master private key: %w", err)
	}

	privKeyStr := extractAgePrivateKey(string(data))
	pubKey, err := pubKeyFromIdentity(privKeyStr)
	if err != nil {
		return nil, fmt.Errorf("secrets: derive public key: %w", err)
	}

	lb := memguard.NewBufferFromBytes(data)

	return &Manager{
		aliases:       make(map[string]*aliasEntry),
		masterPrivKey: lb,
		masterPubKey:  pubKey,
	}, nil
}

func extractAgePrivateKey(fileContent string) string {
	lines := strings.Split(fileContent, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "AGE-SECRET-KEY-") {
			return line
		}
	}
	return strings.TrimSpace(fileContent)
}

// LoadKeyring reads and decrypts the age-encrypted keyring JSON file.
// It decrypts each alias value and stores them in memguard LockedBuffers.
// Can only be called once — subsequent calls return an error.
func (m *Manager) LoadKeyring(keyringPath string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.keyringPath != "" {
		return fmt.Errorf("secrets: keyring already loaded from %q", m.keyringPath)
	}

	data, err := os.ReadFile(keyringPath)
	if err != nil {
		return fmt.Errorf("secrets: read keyring: %w", err)
	}

	privKeyStr := m.masterPrivKey.String()

	jsonData, err := crypto.Decrypt(privKeyStr, data)
	if err != nil {
		return fmt.Errorf("secrets: decrypt keyring: %w", err)
	}

	var kf keyringFile
	if err := json.Unmarshal(jsonData, &kf); err != nil {
		return fmt.Errorf("secrets: parse keyring JSON: %w", err)
	}

	m.aliases = make(map[string]*aliasEntry)
	for name, alias := range kf.Aliases {
		decodedValue, err := base64.StdEncoding.DecodeString(alias.Value)
		if err != nil {
			return fmt.Errorf("secrets: decode alias %q value: %w", name, err)
		}

		plaintext, err := crypto.Decrypt(privKeyStr, decodedValue)
		if err != nil {
			return fmt.Errorf("secrets: decrypt alias %q: %w", name, err)
		}

		lb := memguard.NewBufferFromBytes(plaintext)

		m.aliases[name] = &aliasEntry{
			value:     lb,
			enabled:   alias.Enabled,
			publicKey: alias.PublicKey,
		}
	}

	m.keyringPath = keyringPath
	return nil
}

// Resolve looks up an alias name and returns a copy of the decrypted real key bytes.
// Returns an error if the alias is not found or disabled.
func (m *Manager) Resolve(alias string) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("secrets: manager is nil")
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.aliases == nil {
		return nil, fmt.Errorf("secrets: keyring not loaded")
	}

	entry, ok := m.aliases[alias]
	if !ok {
		return nil, fmt.Errorf("secrets: alias %q not found", alias)
	}

	if !entry.enabled {
		return nil, fmt.Errorf("secrets: alias %q is disabled", alias)
	}

	val := entry.value.Bytes()
	out := make([]byte, len(val))
	copy(out, val)
	return out, nil
}

// Mask resolves an alias and returns a masked representation of the real key.
// Format: first 3 chars + "****" + last 4 chars. Short keys return "****".
func (m *Manager) Mask(alias string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.aliases == nil {
		return "****"
	}

	entry, ok := m.aliases[alias]
	if !ok || !entry.enabled || entry.value == nil {
		return "****"
	}

	key := entry.value.Bytes()
	if len(key) <= 7 {
		return "****"
	}

	return string(key[:3]) + "****" + string(key[len(key)-4:])
}

// AddAlias encrypts the real key with the given public key and appends it to the
// in-memory map and the on-disk keyring.
func (m *Manager) AddAlias(aliasName string, realKey []byte, pubKey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.aliases[aliasName]; exists {
		return fmt.Errorf("secrets: alias %q already exists", aliasName)
	}

	lb := memguard.NewBufferFromBytes(realKey)

	m.aliases[aliasName] = &aliasEntry{
		value:     lb,
		enabled:   true,
		publicKey: pubKey,
	}

	if m.keyringPath != "" {
		if err := m.rewriteKeyring(); err != nil {
			return fmt.Errorf("secrets: add alias %q: %w", aliasName, err)
		}
	}

	return nil
}

// RemoveAlias deletes an alias from the in-memory map and rewrites the keyring file.
func (m *Manager) RemoveAlias(aliasName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	entry, ok := m.aliases[aliasName]
	if !ok {
		return fmt.Errorf("secrets: alias %q not found", aliasName)
	}

	if entry.value != nil {
		entry.value.Destroy()
	}
	delete(m.aliases, aliasName)

	if m.keyringPath != "" {
		if err := m.rewriteKeyring(); err != nil {
			return fmt.Errorf("secrets: remove alias %q: %w", aliasName, err)
		}
	}

	return nil
}

// RotateAlias replaces the real key for an existing alias with a new key.
// The old key's memguard buffer is destroyed.
func (m *Manager) RotateAlias(aliasName string, newKey []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	entry, ok := m.aliases[aliasName]
	if !ok {
		return fmt.Errorf("secrets: alias %q not found", aliasName)
	}

	if entry.value != nil {
		entry.value.Destroy()
	}

	lb := memguard.NewBufferFromBytes(newKey)
	entry.value = lb

	if m.keyringPath != "" {
		if err := m.rewriteKeyring(); err != nil {
			return fmt.Errorf("secrets: rotate alias %q: %w", aliasName, err)
		}
	}

	return nil
}

// ListAliases returns a slice of AliasInfo with masked keys. No real keys are exposed.
func (m *Manager) ListAliases() []AliasInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.aliases == nil {
		return []AliasInfo{}
	}

	result := make([]AliasInfo, 0, len(m.aliases))
	for name, entry := range m.aliases {
		ai := AliasInfo{
			Name:    name,
			Masked:  "****",
			Enabled: entry.enabled,
		}
		if entry.value != nil && entry.enabled {
			ai.Masked = m.maskBytes(entry.value.Bytes())
		}
		result = append(result, ai)
	}
	return result
}

// Shutdown destroys all memguard LockedBuffers and zeroes the master private key.
func (m *Manager) Shutdown() {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, entry := range m.aliases {
		if entry.value != nil {
			entry.value.Destroy()
		}
	}
	m.aliases = nil

	if m.masterPrivKey != nil {
		m.masterPrivKey.Destroy()
		m.masterPrivKey = nil
	}
}

func (m *Manager) maskBytes(key []byte) string {
	if len(key) <= 7 {
		return "****"
	}
	return string(key[:3]) + "****" + string(key[len(key)-4:])
}

func (m *Manager) rewriteKeyring() error {
	aliases := make(map[string]keyringAlias)
	for name, entry := range m.aliases {
		encrypted, err := crypto.Encrypt(entry.publicKey, entry.value.Bytes())
		if err != nil {
			return fmt.Errorf("re-encrypt alias %q: %w", name, err)
		}
		aliases[name] = keyringAlias{
			Value:     base64.StdEncoding.EncodeToString(encrypted),
			Enabled:   entry.enabled,
			PublicKey: entry.publicKey,
		}
	}

	kf := keyringFile{Aliases: aliases}
	data, err := json.Marshal(kf)
	if err != nil {
		return fmt.Errorf("marshal keyring: %w", err)
	}

	encrypted, err := crypto.Encrypt(m.masterPubKey, data)
	if err != nil {
		return fmt.Errorf("encrypt keyring: %w", err)
	}

	if err := os.WriteFile(m.keyringPath, encrypted, 0600); err != nil {
		return fmt.Errorf("write keyring: %w", err)
	}

	return nil
}

func pubKeyFromIdentity(privKeyStr string) (string, error) {
	normalized := privKeyStr
	if strings.ToUpper(privKeyStr) != privKeyStr {
		normalized = strings.ToUpper(privKeyStr)
	}
	identity, err := age.ParseX25519Identity(normalized)
	if err != nil {
		return "", fmt.Errorf("secrets: parse identity: %w", err)
	}
	return identity.Recipient().String(), nil
}

func DerivePublicKey(privKeyStr string) (string, error) {
	return pubKeyFromIdentity(privKeyStr)
}
