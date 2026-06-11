package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/example/local-ai-gateway/internal/secrets"
)

// ---- Mock SecretManager ----

// mockAliasEntry holds the in-memory state for a single alias in the mock.
type mockAliasEntry struct {
	key       []byte
	publicKey string
	enabled   bool
}

// mockSecretManager is a fully in-memory implementation of SecretManager for testing.
// It mirrors the real secrets.Manager behavior (masking, error messages) without
// any age encryption or memguard usage.
type mockSecretManager struct {
	mu      sync.Mutex
	aliases map[string]*mockAliasEntry
}

func newMockSecretManager() *mockSecretManager {
	return &mockSecretManager{
		aliases: make(map[string]*mockAliasEntry),
	}
}

func (m *mockSecretManager) AddAlias(aliasName string, realKey []byte, pubKey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.aliases[aliasName]; exists {
		return fmt.Errorf("secrets: alias %q already exists", aliasName)
	}
	keyCopy := make([]byte, len(realKey))
	copy(keyCopy, realKey)
	m.aliases[aliasName] = &mockAliasEntry{
		key:       keyCopy,
		publicKey: pubKey,
		enabled:   true,
	}
	return nil
}

func (m *mockSecretManager) RemoveAlias(aliasName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.aliases[aliasName]; !ok {
		return fmt.Errorf("secrets: alias %q not found", aliasName)
	}
	delete(m.aliases, aliasName)
	return nil
}

func (m *mockSecretManager) RotateAlias(aliasName string, newKey []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.aliases[aliasName]
	if !ok {
		return fmt.Errorf("secrets: alias %q not found", aliasName)
	}
	keyCopy := make([]byte, len(newKey))
	copy(keyCopy, newKey)
	entry.key = keyCopy
	return nil
}

func (m *mockSecretManager) ListAliases() []secrets.AliasInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := make([]secrets.AliasInfo, 0, len(m.aliases))
	for name, entry := range m.aliases {
		ai := secrets.AliasInfo{
			Name:    name,
			Masked:  m.maskBytesLocked(entry.key),
			Enabled: entry.enabled,
		}
		result = append(result, ai)
	}
	return result
}

func (m *mockSecretManager) Mask(alias string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.aliases[alias]
	if !ok {
		return "****"
	}
	return m.maskBytesLocked(entry.key)
}

func (m *mockSecretManager) maskBytesLocked(key []byte) string {
	if len(key) <= 7 {
		return "****"
	}
	return string(key[:3]) + "****" + string(key[len(key)-4:])
}

// ---- Test helpers ----

// isAdminFunc returns a function that reads the admin flag from the request context.
// This matches how middleware.IsAdminFromContext works but avoids the import cycle.
func isAdminFromContext(r *http.Request) bool {
	// The middleware package stores this bool at middleware.CtxKeyIsAdmin.
	// Since we cannot import middleware (circular dependency), we check the context
	// for any bool value stored at any key. Tests set a bool directly at the context.
	// In production, this function would wrap middleware.IsAdminFromContext.
	return r.Context().Value(isAdminTestKey) == true
}

// isAdminTestKey is a context key used in tests to signal admin privileges.
// It is separate from middleware.CtxKeyIsAdmin to avoid the import cycle.
type adminTestKeyType struct{}

var isAdminTestKey adminTestKeyType

// isNotAdmin is a function that always returns false (non-admin).
func isNotAdmin(r *http.Request) bool {
	return false
}

// newAdminRequest creates a request with admin privileges in the test context.
func newAdminRequest(method, target string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, target, body)
	ctx := context.WithValue(r.Context(), isAdminTestKey, true)
	return r.WithContext(ctx)
}

// newNonAdminRequest creates a request without admin privileges.
func newNonAdminRequest(method, target string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, target, body)
	ctx := context.WithValue(r.Context(), isAdminTestKey, false)
	return r.WithContext(ctx)
}

// newAdminRequestWithAlias creates a request with admin context and a chi route context
// containing the alias URL parameter.
func newAdminRequestWithAlias(method, target, alias string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, target, body)
	ctx := context.WithValue(r.Context(), isAdminTestKey, true)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("alias", alias)
	ctx = context.WithValue(ctx, chi.RouteCtxKey, rctx)
	return r.WithContext(ctx)
}

// decodeBody is a helper that decodes the response body into the given target.
func decodeBody(t *testing.T, body *bytes.Buffer, target interface{}) {
	t.Helper()
	if err := json.NewDecoder(body).Decode(target); err != nil {
		t.Fatalf("failed to decode response body: %v\nBody: %s", err, body.String())
	}
}

// newSecretsHandler is a test helper that creates a SecretsHandler with isAdminFromContext.
func newSecretsHandler(mgr *mockSecretManager) *SecretsHandler {
	return NewSecretsHandler(mgr, isAdminFromContext)
}

// ---- HandleCreate tests ----

func TestSecretsHandler_HandleCreate_Success(t *testing.T) {
	mgr := newMockSecretManager()
	h := newSecretsHandler(mgr)

	body := strings.NewReader(`{"alias":"provider_main","value":"sk-ant-real-key-12345","public_key":"age1abc"}`)
	r := newAdminRequest(http.MethodPost, "/api/admin/secrets", body)
	w := httptest.NewRecorder()

	h.HandleCreate(w, r)

	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusCreated)
	}

	var resp map[string]string
	decodeBody(t, w.Body, &resp)

	if resp["alias"] != "provider_main" {
		t.Errorf("alias = %q, want provider_main", resp["alias"])
	}
	if resp["masked"] != "sk-****2345" {
		t.Errorf("masked = %q, want sk-****2345", resp["masked"])
	}
	if resp["message"] != "alias created" {
		t.Errorf("message = %q, want alias created", resp["message"])
	}

	// Critical: raw key must NEVER appear in the response body.
	bodyStr := w.Body.String()
	if strings.Contains(bodyStr, "sk-ant-real-key-12345") {
		t.Fatal("CRITICAL: raw key leaked in response body")
	}
}

func TestSecretsHandler_HandleCreate_RawKeyNeverLeaked(t *testing.T) {
	mgr := newMockSecretManager()
	h := newSecretsHandler(mgr)

	// Use a distinctive raw key that would be obvious if leaked
	rawKey := "sk-ant-super-secret-key-that-must-not-leak-98765"
	body := strings.NewReader(fmt.Sprintf(
		`{"alias":"test_alias","value":"%s","public_key":"age1xyz"}`,
		rawKey,
	))
	r := newAdminRequest(http.MethodPost, "/api/admin/secrets", body)
	w := httptest.NewRecorder()

	h.HandleCreate(w, r)

	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusCreated)
	}

	bodyStr := w.Body.String()

	// The raw key must not appear anywhere in the response
	if strings.Contains(bodyStr, rawKey) {
		t.Fatalf("CRITICAL: raw key leaked in Create response: %s", bodyStr)
	}

	// The masked display should only show first 3 + **** + last 4
	expectedMasked := "sk-****8765"
	var resp map[string]string
	json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["masked"] != expectedMasked {
		t.Errorf("masked = %q, want %q", resp["masked"], expectedMasked)
	}
}

func TestSecretsHandler_HandleCreate_DuplicateAlias(t *testing.T) {
	mgr := newMockSecretManager()
	h := newSecretsHandler(mgr)

	// Create first alias
	body1 := strings.NewReader(`{"alias":"dup","value":"key-one","public_key":"age1aaa"}`)
	r1 := newAdminRequest(http.MethodPost, "/api/admin/secrets", body1)
	w1 := httptest.NewRecorder()
	h.HandleCreate(w1, r1)
	if w1.Code != http.StatusCreated {
		t.Fatalf("first create: status = %d, want %d", w1.Code, http.StatusCreated)
	}

	// Try duplicate
	body2 := strings.NewReader(`{"alias":"dup","value":"key-two","public_key":"age1bbb"}`)
	r2 := newAdminRequest(http.MethodPost, "/api/admin/secrets", body2)
	w2 := httptest.NewRecorder()
	h.HandleCreate(w2, r2)

	if w2.Code != http.StatusConflict {
		t.Fatalf("status = %d, want %d (Conflict)", w2.Code, http.StatusConflict)
	}

	var resp map[string]interface{}
	decodeBody(t, w2.Body, &resp)
	errObj := resp["error"].(map[string]interface{})
	if errObj["code"] != "conflict" {
		t.Errorf("error code = %v, want conflict", errObj["code"])
	}
	if errObj["message"] != "alias already exists" {
		t.Errorf("error message = %v, want alias already exists", errObj["message"])
	}
}

func TestSecretsHandler_HandleCreate_MissingAlias(t *testing.T) {
	mgr := newMockSecretManager()
	h := newSecretsHandler(mgr)

	body := strings.NewReader(`{"value":"some-key","public_key":"age1abc"}`)
	r := newAdminRequest(http.MethodPost, "/api/admin/secrets", body)
	w := httptest.NewRecorder()

	h.HandleCreate(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestSecretsHandler_HandleCreate_MissingValue(t *testing.T) {
	mgr := newMockSecretManager()
	h := newSecretsHandler(mgr)

	body := strings.NewReader(`{"alias":"my_alias","public_key":"age1abc"}`)
	r := newAdminRequest(http.MethodPost, "/api/admin/secrets", body)
	w := httptest.NewRecorder()

	h.HandleCreate(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestSecretsHandler_HandleCreate_MissingPublicKey(t *testing.T) {
	mgr := newMockSecretManager()
	h := newSecretsHandler(mgr)

	body := strings.NewReader(`{"alias":"my_alias","value":"some-key"}`)
	r := newAdminRequest(http.MethodPost, "/api/admin/secrets", body)
	w := httptest.NewRecorder()

	h.HandleCreate(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestSecretsHandler_HandleCreate_InvalidJSON(t *testing.T) {
	mgr := newMockSecretManager()
	h := newSecretsHandler(mgr)

	body := strings.NewReader(`not json`)
	r := newAdminRequest(http.MethodPost, "/api/admin/secrets", body)
	w := httptest.NewRecorder()

	h.HandleCreate(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestSecretsHandler_HandleCreate_WhitespaceTrimmed(t *testing.T) {
	mgr := newMockSecretManager()
	h := newSecretsHandler(mgr)

	body := strings.NewReader(`{"alias":"  ws_alias  ","value":"  ws-key-abc123  ","public_key":"  age1def  "}`)
	r := newAdminRequest(http.MethodPost, "/api/admin/secrets", body)
	w := httptest.NewRecorder()

	h.HandleCreate(w, r)

	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusCreated)
	}

	var resp map[string]string
	decodeBody(t, w.Body, &resp)
	if resp["alias"] != "ws_alias" {
		t.Errorf("alias = %q, want ws_alias", resp["alias"])
	}
	if resp["masked"] != "ws-****c123" {
		t.Errorf("masked = %q, want ws-****c123", resp["masked"])
	}
}

// ---- HandleList tests ----

func TestSecretsHandler_HandleList_Success(t *testing.T) {
	mgr := newMockSecretManager()
	h := newSecretsHandler(mgr)

	// Pre-populate some aliases
	mgr.AddAlias("alias_one", []byte("key-alpha-12345"), "age1aaa")
	mgr.AddAlias("alias_two", []byte("key-beta-67890"), "age1bbb")

	r := newAdminRequest(http.MethodGet, "/api/admin/secrets", nil)
	w := httptest.NewRecorder()

	h.HandleList(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var resp map[string]interface{}
	decodeBody(t, w.Body, &resp)

	aliases, ok := resp["aliases"].([]interface{})
	if !ok {
		t.Fatalf("aliases missing or wrong type: %T", resp["aliases"])
	}
	if len(aliases) != 2 {
		t.Fatalf("got %d aliases, want 2", len(aliases))
	}

	// All values must be masked
	bodyStr := w.Body.String()
	if strings.Contains(bodyStr, "key-alpha-12345") {
		t.Fatal("CRITICAL: raw key 'key-alpha-12345' leaked in list response")
	}
	if strings.Contains(bodyStr, "key-beta-67890") {
		t.Fatal("CRITICAL: raw key 'key-beta-67890' leaked in list response")
	}
}

func TestSecretsHandler_HandleList_Empty(t *testing.T) {
	mgr := newMockSecretManager()
	h := newSecretsHandler(mgr)

	r := newAdminRequest(http.MethodGet, "/api/admin/secrets", nil)
	w := httptest.NewRecorder()

	h.HandleList(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var resp map[string]interface{}
	decodeBody(t, w.Body, &resp)

	aliases := resp["aliases"].([]interface{})
	if len(aliases) != 0 {
		t.Errorf("expected empty aliases array, got %d entries", len(aliases))
	}
}

func TestSecretsHandler_HandleList_MaskedValues(t *testing.T) {
	mgr := newMockSecretManager()
	h := newSecretsHandler(mgr)

	mgr.AddAlias("prod_key", []byte("sk-ant-production-key-99999"), "age1prod")

	r := newAdminRequest(http.MethodGet, "/api/admin/secrets", nil)
	w := httptest.NewRecorder()

	h.HandleList(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}

	bodyStr := w.Body.String()

	// Raw key must never appear
	if strings.Contains(bodyStr, "sk-ant-production-key-99999") {
		t.Fatal("CRITICAL: raw production key leaked in list response")
	}

	// Must contain masked format
	if !strings.Contains(bodyStr, "sk-****9999") {
		t.Errorf("list response should contain masked value 'sk-****9999', got: %s", bodyStr)
	}
}

// ---- HandleRotate tests ----

func TestSecretsHandler_HandleRotate_Success(t *testing.T) {
	mgr := newMockSecretManager()
	h := newSecretsHandler(mgr)

	mgr.AddAlias("provider_main", []byte("sk-ant-old-key-12345"), "age1abc")

	body := strings.NewReader(`{"value":"sk-ant-new-key-67890"}`)
	r := newAdminRequestWithAlias(http.MethodPut, "/api/admin/secrets/provider_main/rotate", "provider_main", body)
	w := httptest.NewRecorder()

	h.HandleRotate(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var resp map[string]string
	decodeBody(t, w.Body, &resp)

	if resp["alias"] != "provider_main" {
		t.Errorf("alias = %q, want provider_main", resp["alias"])
	}
	if resp["masked"] != "sk-****7890" {
		t.Errorf("masked = %q, want sk-****7890", resp["masked"])
	}
	if resp["message"] != "alias rotated" {
		t.Errorf("message = %q, want alias rotated", resp["message"])
	}

	// Raw key must never leak
	bodyStr := w.Body.String()
	if strings.Contains(bodyStr, "sk-ant-new-key-67890") {
		t.Fatal("CRITICAL: raw key leaked in rotate response")
	}
	if strings.Contains(bodyStr, "sk-ant-old-key-12345") {
		t.Fatal("CRITICAL: old raw key leaked in rotate response")
	}

	// Verify the key was actually rotated
	newMasked := mgr.Mask("provider_main")
	if newMasked != "sk-****7890" {
		t.Errorf("manager Mask after rotate = %q, want sk-****7890", newMasked)
	}
}

func TestSecretsHandler_HandleRotate_NotFound(t *testing.T) {
	mgr := newMockSecretManager()
	h := newSecretsHandler(mgr)

	body := strings.NewReader(`{"value":"some-key"}`)
	r := newAdminRequestWithAlias(http.MethodPut, "/api/admin/secrets/nonexistent/rotate", "nonexistent", body)
	w := httptest.NewRecorder()

	h.HandleRotate(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusNotFound)
	}

	var resp map[string]interface{}
	decodeBody(t, w.Body, &resp)
	errObj := resp["error"].(map[string]interface{})
	if errObj["code"] != "not_found" {
		t.Errorf("error code = %v, want not_found", errObj["code"])
	}
}

func TestSecretsHandler_HandleRotate_MissingValue(t *testing.T) {
	mgr := newMockSecretManager()
	h := newSecretsHandler(mgr)

	mgr.AddAlias("alias1", []byte("old-key"), "age1abc")

	body := strings.NewReader(`{}`)
	r := newAdminRequestWithAlias(http.MethodPut, "/api/admin/secrets/alias1/rotate", "alias1", body)
	w := httptest.NewRecorder()

	h.HandleRotate(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestSecretsHandler_HandleRotate_InvalidJSON(t *testing.T) {
	mgr := newMockSecretManager()
	h := newSecretsHandler(mgr)

	mgr.AddAlias("alias1", []byte("old-key"), "age1abc")

	body := strings.NewReader(`not json`)
	r := newAdminRequestWithAlias(http.MethodPut, "/api/admin/secrets/alias1/rotate", "alias1", body)
	w := httptest.NewRecorder()

	h.HandleRotate(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

// ---- HandleDelete tests ----

func TestSecretsHandler_HandleDelete_Success(t *testing.T) {
	mgr := newMockSecretManager()
	h := newSecretsHandler(mgr)

	mgr.AddAlias("to_remove", []byte("key-to-delete"), "age1abc")

	r := newAdminRequestWithAlias(http.MethodDelete, "/api/admin/secrets/to_remove", "to_remove", nil)
	w := httptest.NewRecorder()

	h.HandleDelete(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var resp map[string]string
	decodeBody(t, w.Body, &resp)

	if resp["alias"] != "to_remove" {
		t.Errorf("alias = %q, want to_remove", resp["alias"])
	}
	if resp["message"] != "alias removed" {
		t.Errorf("message = %q, want alias removed", resp["message"])
	}

	// Raw key must never leak
	bodyStr := w.Body.String()
	if strings.Contains(bodyStr, "key-to-delete") {
		t.Fatal("CRITICAL: raw key leaked in delete response")
	}

	// Verify alias was actually removed
	aliases := mgr.ListAliases()
	if len(aliases) != 0 {
		t.Errorf("expected 0 aliases after delete, got %d", len(aliases))
	}
}

func TestSecretsHandler_HandleDelete_NotFound(t *testing.T) {
	mgr := newMockSecretManager()
	h := newSecretsHandler(mgr)

	r := newAdminRequestWithAlias(http.MethodDelete, "/api/admin/secrets/nonexistent", "nonexistent", nil)
	w := httptest.NewRecorder()

	h.HandleDelete(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusNotFound)
	}

	var resp map[string]interface{}
	decodeBody(t, w.Body, &resp)
	errObj := resp["error"].(map[string]interface{})
	if errObj["code"] != "not_found" {
		t.Errorf("error code = %v, want not_found", errObj["code"])
	}
}

// ---- Non-admin tests ----

func TestSecretsHandler_HandleCreate_NonAdmin(t *testing.T) {
	mgr := newMockSecretManager()
	h := NewSecretsHandler(mgr, isNotAdmin)

	body := strings.NewReader(`{"alias":"test","value":"key","public_key":"age1abc"}`)
	r := newNonAdminRequest(http.MethodPost, "/api/admin/secrets", body)
	w := httptest.NewRecorder()

	h.HandleCreate(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusForbidden)
	}
}

func TestSecretsHandler_HandleList_NonAdmin(t *testing.T) {
	mgr := newMockSecretManager()
	h := NewSecretsHandler(mgr, isNotAdmin)

	r := newNonAdminRequest(http.MethodGet, "/api/admin/secrets", nil)
	w := httptest.NewRecorder()

	h.HandleList(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusForbidden)
	}
}

func TestSecretsHandler_HandleRotate_NonAdmin(t *testing.T) {
	mgr := newMockSecretManager()
	h := NewSecretsHandler(mgr, isNotAdmin)

	mgr.AddAlias("alias1", []byte("key"), "age1abc")

	body := strings.NewReader(`{"value":"new-key"}`)
	r := httptest.NewRequest(http.MethodPut, "/api/admin/secrets/alias1/rotate", body)
	ctx := context.WithValue(r.Context(), isAdminTestKey, false)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("alias", "alias1")
	ctx = context.WithValue(ctx, chi.RouteCtxKey, rctx)
	r = r.WithContext(ctx)
	w := httptest.NewRecorder()

	h.HandleRotate(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusForbidden)
	}
}

func TestSecretsHandler_HandleDelete_NonAdmin(t *testing.T) {
	mgr := newMockSecretManager()
	h := NewSecretsHandler(mgr, isNotAdmin)

	mgr.AddAlias("alias1", []byte("key"), "age1abc")

	r := httptest.NewRequest(http.MethodDelete, "/api/admin/secrets/alias1", nil)
	ctx := context.WithValue(r.Context(), isAdminTestKey, false)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("alias", "alias1")
	ctx = context.WithValue(ctx, chi.RouteCtxKey, rctx)
	r = r.WithContext(ctx)
	w := httptest.NewRecorder()

	h.HandleDelete(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusForbidden)
	}
}

// ---- Constructor test ----

func TestNewSecretsHandler(t *testing.T) {
	mgr := newMockSecretManager()
	h := NewSecretsHandler(mgr, isAdminFromContext)

	if h == nil {
		t.Fatal("NewSecretsHandler returned nil")
	}
	if h.manager == nil {
		t.Fatal("SecretsHandler.manager is nil")
	}
	if h.isAdmin == nil {
		t.Fatal("SecretsHandler.isAdmin is nil")
	}
}
