package audit

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/local-ai-gateway/internal/contextkeys"
	"github.com/example/local-ai-gateway/internal/types"
)

// --- Test Helpers ---

// mockStore records audit log entries in memory and supports configurable latency.
type mockStore struct {
	mu      sync.Mutex
	entries []*types.AuditLog
	latency func()
	onWrite func()
	err     error
	done    chan struct{} // buffered; InsertAuditLog sends, waitForEntries receives
}

func (m *mockStore) InsertAuditLog(entry *types.AuditLog) error {
	if m.latency != nil {
		m.latency()
	}
	m.mu.Lock()
	if m.onWrite != nil {
		m.onWrite()
	}
	m.entries = append(m.entries, entry)
	m.mu.Unlock()
	if m.done != nil {
		m.done <- struct{}{}
	}
	return m.err
}

func (m *mockStore) InsertSafetyEvent(event *types.SafetyEvent) error {
	return m.err
}

func (m *mockStore) getEntries() []*types.AuditLog {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*types.AuditLog, len(m.entries))
	copy(out, m.entries)
	return out
}

func (m *mockStore) waitForEntries(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-m.done:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for audit entries (got %d, want %d)", len(m.getEntries()), n)
		}
	}
}

func newMockStore() *mockStore {
	return &mockStore{
		done: make(chan struct{}, 128), // buffered for concurrent tests
	}
}

// mockRedactor replaces recognized patterns with [REDACTED:<name>] markers.
type mockRedactor struct {
	rules []mockRedactRule
}

type mockRedactRule struct {
	pattern     string
	replacement string
}

func (r *mockRedactor) Redact(body []byte) []byte {
	s := string(body)
	for _, rule := range r.rules {
		s = strings.ReplaceAll(s, rule.pattern, rule.replacement)
	}
	return []byte(s)
}

func newDefaultMockRedactor() *mockRedactor {
	return &mockRedactor{
		rules: []mockRedactRule{
			{pattern: "sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456", replacement: "[REDACTED:anthropic_api_key]"},
			{pattern: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNvYXa_6hx7KVkL7vRrZ4P0", replacement: "[REDACTED:jwt_token]"},
			{pattern: "super_secret_password_12345", replacement: "[REDACTED:password_in_json]"},
		},
	}
}

func contextWithUser(username string) context.Context {
	return context.WithValue(context.Background(), contextkeys.UserKey, &types.User{Username: username})
}

func contextWithAdmin(username string) context.Context {
	return context.WithValue(context.Background(), contextkeys.UserKey, &types.AdminUser{Username: username})
}

// --- Tests ---

func TestNewAuditLogger(t *testing.T) {
	store := newMockStore()
	redactor := newDefaultMockRedactor()
	logger := NewAuditLogger(store, redactor)

	if logger.store != store {
		t.Error("store not assigned")
	}
	if logger.redactor != redactor {
		t.Error("redactor not assigned")
	}
}

func TestNewAuditLogger_NilParams(t *testing.T) {
	logger := NewAuditLogger(nil, nil)
	if logger == nil {
		t.Fatal("expected non-nil logger with nil params")
	}
}

func TestLog_WriteAndVerify(t *testing.T) {
	store := newMockStore()
	redactor := newDefaultMockRedactor()
	logger := NewAuditLogger(store, redactor)

	ctx := contextWithUser("testuser")
	logger.Log(ctx, "api_request", "POST /v1/messages", map[string]interface{}{
		"model": "claude-sonnet-4-20250514",
	})

	store.waitForEntries(t, 1)
	entries := store.getEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}

	e := entries[0]
	if e.Actor != "testuser" {
		t.Errorf("expected actor 'testuser', got %q", e.Actor)
	}
	if e.Action != "api_request" {
		t.Errorf("expected action 'api_request', got %q", e.Action)
	}
	if e.Target != "POST /v1/messages" {
		t.Errorf("expected target 'POST /v1/messages', got %q", e.Target)
	}
	var details map[string]interface{}
	if err := json.Unmarshal(e.Details, &details); err != nil {
		t.Fatalf("failed to unmarshal details: %v", err)
	}
	if details["model"] != "claude-sonnet-4-20250514" {
		t.Errorf("expected model in details, got %v", details)
	}
}

func TestLog_DetailsRedacted(t *testing.T) {
	store := newMockStore()
	redactor := newDefaultMockRedactor()
	logger := NewAuditLogger(store, redactor)

	ctx := contextWithUser("testuser")
	apiKey := "sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456"

	logger.Log(ctx, "provider_call", "anthropic", map[string]interface{}{
		"api_key": apiKey,
		"model":   "claude-sonnet-4-20250514",
	})

	store.waitForEntries(t, 1)
	entries := store.getEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}

	detailsStr := string(entries[0].Details)
	if strings.Contains(detailsStr, apiKey) {
		t.Errorf("raw API key was NOT redacted from details: %s", detailsStr)
	}
	if !strings.Contains(detailsStr, "[REDACTED:anthropic_api_key]") {
		t.Errorf("expected redacted marker in details, got: %s", detailsStr)
	}
	if !strings.Contains(detailsStr, "claude-sonnet-4-20250514") {
		t.Errorf("non-sensitive field 'model' was lost during redaction: %s", detailsStr)
	}
}

func TestLog_NonBlocking(t *testing.T) {
	writeStarted := make(chan struct{})
	writeFinished := make(chan struct{})

	store := &mockStore{
		latency: func() {
			writeStarted <- struct{}{}
			<-writeFinished
		},
	}
	redactor := newDefaultMockRedactor()
	logger := NewAuditLogger(store, redactor)

	ctx := contextWithUser("testuser")
	logger.Log(ctx, "api_request", "GET /test", nil)

	<-writeStarted

	entries := store.getEntries()
	if len(entries) != 0 {
		t.Fatalf("expected 0 entries while goroutine is blocked, got %d", len(entries))
	}

	writeFinished <- struct{}{}

	// Use timeout-based wait for the non-blocking test since done channel
	// isn't set up on this manually-constructed store.
	deadline := time.After(2 * time.Second)
	for {
		if len(store.getEntries()) == 1 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("timed out waiting for blocked goroutine to complete")
		default:
			time.Sleep(time.Millisecond)
		}
	}
}

func TestLog_ActorExtraction_User(t *testing.T) {
	store := newMockStore()
	logger := NewAuditLogger(store, nil)

	logger.Log(contextWithUser("alice"), "login", "admin_panel", nil)

	store.waitForEntries(t, 1)
	entries := store.getEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if entries[0].Actor != "alice" {
		t.Errorf("expected actor 'alice', got %q", entries[0].Actor)
	}
}

func TestLog_ActorExtraction_Admin(t *testing.T) {
	store := newMockStore()
	logger := NewAuditLogger(store, nil)

	logger.Log(contextWithAdmin("admin_bob"), "provider_config_change", "anthropic", nil)

	store.waitForEntries(t, 1)
	entries := store.getEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if entries[0].Actor != "admin_bob" {
		t.Errorf("expected actor 'admin_bob', got %q", entries[0].Actor)
	}
}

func TestLog_ActorExtraction_NoUser_System(t *testing.T) {
	store := newMockStore()
	logger := NewAuditLogger(store, nil)

	logger.Log(context.Background(), "kill_switch_activation", "global", nil)

	store.waitForEntries(t, 1)
	entries := store.getEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if entries[0].Actor != "system" {
		t.Errorf("expected actor 'system', got %q", entries[0].Actor)
	}
}

func TestLog_ActorExtraction_NilUser_System(t *testing.T) {
	store := newMockStore()
	logger := NewAuditLogger(store, nil)

	ctx := context.WithValue(context.Background(), contextkeys.UserKey, nil)
	logger.Log(ctx, "quota_reset", "user-42", nil)

	store.waitForEntries(t, 1)
	entries := store.getEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if entries[0].Actor != "system" {
		t.Errorf("expected actor 'system', got %q", entries[0].Actor)
	}
}

func TestLog_EmptyDetails(t *testing.T) {
	store := newMockStore()
	logger := NewAuditLogger(store, nil)

	logger.Log(contextWithUser("user"), "login", "dashboard", map[string]interface{}{})

	store.waitForEntries(t, 1)
	entries := store.getEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if string(entries[0].Details) != "{}" {
		t.Errorf("expected details '{}', got %s", string(entries[0].Details))
	}
}

func TestLog_NilDetails(t *testing.T) {
	store := newMockStore()
	logger := NewAuditLogger(store, nil)

	logger.Log(contextWithUser("user"), "login", "dashboard", nil)

	store.waitForEntries(t, 1)
	entries := store.getEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if string(entries[0].Details) != "null" {
		t.Errorf("expected details 'null', got %s", string(entries[0].Details))
	}
}

func TestLog_Concurrent(t *testing.T) {
	store := newMockStore()
	logger := NewAuditLogger(store, nil)
	ctx := contextWithUser("concurrent-user")

	const numGoroutines = 50
	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		i := i
		go func() {
			defer wg.Done()
			logger.Log(ctx, "api_request", "concurrent-test", map[string]interface{}{
				"index": i,
			})
		}()
	}

	wg.Wait()

	store.waitForEntries(t, numGoroutines)
	entries := store.getEntries()
	if len(entries) != numGoroutines {
		t.Fatalf("expected %d entries, got %d", numGoroutines, len(entries))
	}

	for _, e := range entries {
		if e.Actor != "concurrent-user" {
			t.Errorf("expected actor 'concurrent-user', got %q", e.Actor)
		}
	}
}

func TestLog_StoreError(t *testing.T) {
	store := &mockStore{err: context.DeadlineExceeded, done: make(chan struct{})}
	logger := NewAuditLogger(store, nil)

	logger.Log(contextWithUser("user"), "api_request", "test", nil)

	select {
	case <-store.done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for store write goroutine")
	}
	if len(store.getEntries()) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(store.getEntries()))
	}
}

func TestLog_AllActionTypes(t *testing.T) {
	store := newMockStore()
	logger := NewAuditLogger(store, nil)
	ctx := contextWithUser("action-tester")

	actions := []string{
		"login",
		"api_request",
		"provider_call",
		"command_check",
		"blocked_command",
		"approved_command",
		"secret_alias_created",
		"secret_rotation",
		"provider_config_change",
		"user_config_change",
		"kill_switch_activation",
		"quota_reset",
	}

	for i, action := range actions {
		logger.Log(ctx, action, "test-target", map[string]interface{}{
			"index": i,
		})
	}

	store.waitForEntries(t, len(actions))
	entries := store.getEntries()
	if len(entries) != len(actions) {
		t.Fatalf("expected %d entries, got %d", len(actions), len(entries))
	}

	seen := make(map[string]bool)
	for _, e := range entries {
		seen[e.Action] = true
		if e.Actor != "action-tester" {
			t.Errorf("expected actor 'action-tester', got %q for action %q", e.Actor, e.Action)
		}
	}
	for _, action := range actions {
		if !seen[action] {
			t.Errorf("action %q not recorded", action)
		}
	}
}

func TestLog_NilRedactor(t *testing.T) {
	store := newMockStore()
	logger := NewAuditLogger(store, nil)

	ctx := contextWithUser("user")
	secret := "sk-ant-api03-secret-key-should-not-be-redacted-since-no-redactor"

	logger.Log(ctx, "api_request", "test", map[string]interface{}{
		"key": secret,
	})

	store.waitForEntries(t, 1)
	entries := store.getEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}

	if !strings.Contains(string(entries[0].Details), secret) {
		t.Errorf("expected raw secret in details (no redactor configured), got: %s", string(entries[0].Details))
	}
}
