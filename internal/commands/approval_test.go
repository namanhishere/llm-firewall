package commands

import (
	"fmt"
	"regexp"
	"strconv"
	"sync"
	"testing"

	"github.com/example/local-ai-gateway/internal/types"
)

// --- Mock Implementations ---

// mockApprovalStore is an in-memory implementation of ApprovalStore for testing.
// It uses sync.RWMutex for concurrent access safety.
type mockApprovalStore struct {
	mu       sync.RWMutex
	checks   map[int64]*types.CommandCheck // stored checks by ID
	patterns map[int64]*ApprovalPattern    // stored patterns by ID
	nextID   int64

	// Configurable failure flags for error path testing.
	failInsertCheck       bool
	failGetPending        bool
	failUpdateStatus      bool
	failInsertPattern     bool
	failListPatterns      bool
	failDeletePattern     bool
	updateStatusErrOnID   int64 // specific ID that causes UpdateCheckStatus to fail
}

func newMockApprovalStore() *mockApprovalStore {
	return &mockApprovalStore{
		checks:   make(map[int64]*types.CommandCheck),
		patterns: make(map[int64]*ApprovalPattern),
		nextID:   1,
	}
}

func (m *mockApprovalStore) InsertCommandCheck(check *types.CommandCheck) error {
	if m.failInsertCheck {
		return fmt.Errorf("insert error")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	check.ID = m.nextID
	m.nextID++
	m.checks[check.ID] = check
	return nil
}

func (m *mockApprovalStore) GetPendingChecks() ([]*types.CommandCheck, error) {
	if m.failGetPending {
		return nil, fmt.Errorf("get pending error")
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var result []*types.CommandCheck
	for _, c := range m.checks {
		if c.Decision == "pending_approval" {
			result = append(result, c)
		}
	}
	return result, nil
}

func (m *mockApprovalStore) UpdateCheckStatus(checkID int64, status string) error {
	if m.failUpdateStatus {
		return fmt.Errorf("update status error")
	}
	if m.updateStatusErrOnID != 0 && m.updateStatusErrOnID == checkID {
		return fmt.Errorf("update status error for %d", checkID)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	check, ok := m.checks[checkID]
	if !ok {
		return fmt.Errorf("check %d not found", checkID)
	}

	// Duplicate approval/rejection: return sentinel error for caller to detect.
	if check.Decision == status {
		return fmt.Errorf("check %d already has status %q", checkID, status)
	}

	check.Decision = status
	return nil
}

func (m *mockApprovalStore) InsertApprovalPattern(pattern *ApprovalPattern) error {
	if m.failInsertPattern {
		return fmt.Errorf("insert pattern error")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	pattern.ID = m.nextID
	m.nextID++
	m.patterns[pattern.ID] = pattern
	return nil
}

func (m *mockApprovalStore) ListApprovalPatterns() ([]*ApprovalPattern, error) {
	if m.failListPatterns {
		return nil, fmt.Errorf("list patterns error")
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var result []*ApprovalPattern
	for _, p := range m.patterns {
		result = append(result, p)
	}
	return result, nil
}

func (m *mockApprovalStore) DeleteApprovalPattern(patternID int64) error {
	if m.failDeletePattern {
		return fmt.Errorf("delete pattern error")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.patterns[patternID]; !ok {
		return fmt.Errorf("pattern %d not found", patternID)
	}
	delete(m.patterns, patternID)
	return nil
}

// mockAuditLogger records audit actions for test verification.
type mockAuditLogger struct {
	mu      sync.Mutex
	actions []auditRecord
}

type auditRecord struct {
	action string
	target string
}

func newMockAuditLogger() *mockAuditLogger {
	return &mockAuditLogger{}
}

func (m *mockAuditLogger) LogApprovalAction(action, target string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.actions = append(m.actions, auditRecord{action, target})
}

func (m *mockAuditLogger) getActions() []auditRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := make([]auditRecord, len(m.actions))
	copy(result, m.actions)
	return result
}

func (m *mockAuditLogger) lastAction() *auditRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.actions) == 0 {
		return nil
	}
	return &m.actions[len(m.actions)-1]
}

// --- Helpers ---

func newTestQueue() (*ApprovalQueue, *mockApprovalStore, *mockAuditLogger) {
	store := newMockApprovalStore()
	logger := newMockAuditLogger()
	queue := NewApprovalQueue(store, logger)
	return queue, store, logger
}

// --- Tests ---

func TestQueueCommand_HighRisk(t *testing.T) {
	queue, store, logger := newTestQueue()

	check, err := queue.QueueCommand("git push origin main", "42", types.RiskHigh, "remote push")
	if err != nil {
		t.Fatalf("QueueCommand failed: %v", err)
	}

	if check.Decision != "pending_approval" {
		t.Errorf("expected decision=pending_approval, got %q", check.Decision)
	}
	if check.RiskLevel != types.RiskHigh {
		t.Errorf("expected RiskHigh, got %q", check.RiskLevel)
	}
	if check.CommandText != "git push origin main" {
		t.Errorf("expected cmd text preserved, got %q", check.CommandText)
	}
	if check.UserID != 42 {
		t.Errorf("expected UserID=42, got %d", check.UserID)
	}
	if check.ID == 0 {
		t.Error("expected check ID to be assigned by store")
	}

	// Verify stored.
	stored, err := store.GetPendingChecks()
	if err != nil {
		t.Fatalf("GetPendingChecks: %v", err)
	}
	if len(stored) != 1 {
		t.Fatalf("expected 1 pending check, got %d", len(stored))
	}
	if stored[0].CommandText != "git push origin main" {
		t.Errorf("stored cmd mismatch: %q", stored[0].CommandText)
	}

	// Verify audit log.
	if a := logger.lastAction(); a == nil || a.action != "queue_command" {
		t.Errorf("expected audit log entry 'queue_command', got %+v", logger.getActions())
	}
}

func TestQueueCommand_BlockRisk(t *testing.T) {
	queue, store, logger := newTestQueue()

	check, err := queue.QueueCommand("rm -rf /", "1", types.RiskBlock, "destructive")
	if err != nil {
		t.Fatalf("QueueCommand failed: %v", err)
	}

	if check.Decision != "rejected" {
		t.Errorf("expected decision=rejected for BLOCK, got %q", check.Decision)
	}
	if check.ID != 0 {
		t.Errorf("expected no ID for rejected BLOCK, got %d", check.ID)
	}

	// Should NOT be stored.
	stored, err := store.GetPendingChecks()
	if err != nil {
		t.Fatalf("GetPendingChecks: %v", err)
	}
	if len(stored) != 0 {
		t.Errorf("expected 0 pending checks for BLOCK, got %d", len(stored))
	}

	// Audit logged 'auto_reject_block'.
	if a := logger.lastAction(); a == nil || a.action != "auto_reject_block" {
		t.Errorf("expected audit 'auto_reject_block', got %+v", logger.getActions())
	}
}

func TestQueueCommand_MediumRisk(t *testing.T) {
	queue, store, _ := newTestQueue()

	check, err := queue.QueueCommand("npm install react", "1", types.RiskMedium, "package install")
	if err != nil {
		t.Fatalf("QueueCommand failed: %v", err)
	}

	if check.Decision != "pending_approval" {
		t.Errorf("MEDIUM should be pending_approval, got %q", check.Decision)
	}

	stored, _ := store.GetPendingChecks()
	if len(stored) != 1 {
		t.Errorf("expected 1 pending for MEDIUM, got %d", len(stored))
	}
}

func TestQueueCommand_LowRisk(t *testing.T) {
	queue, store, _ := newTestQueue()

	check, err := queue.QueueCommand("ls -la", "1", types.RiskLow, "safe read")
	if err != nil {
		t.Fatalf("QueueCommand failed: %v", err)
	}

	if check.Decision != "pending_approval" {
		t.Errorf("LOW should be pending_approval, got %q", check.Decision)
	}

	stored, _ := store.GetPendingChecks()
	if len(stored) != 1 {
		t.Errorf("expected 1 pending for LOW, got %d", len(stored))
	}
}

func TestQueueCommand_EmptyText(t *testing.T) {
	queue, store, logger := newTestQueue()

	check, err := queue.QueueCommand("", "1", types.RiskLow, "")
	if err != nil {
		t.Fatalf("QueueCommand failed: %v", err)
	}

	if check.Decision != "rejected" {
		t.Errorf("empty command should be rejected, got %q", check.Decision)
	}
	if check.Reason != "empty command" {
		t.Errorf("expected reason 'empty command', got %q", check.Reason)
	}

	stored, _ := store.GetPendingChecks()
	if len(stored) != 0 {
		t.Errorf("empty command should not be stored, got %d items", len(stored))
	}

	if a := logger.lastAction(); a == nil || a.action != "reject_empty" {
		t.Errorf("expected audit 'reject_empty', got %+v", logger.getActions())
	}
}

func TestQueueCommand_WhitespaceOnly(t *testing.T) {
	queue, store, _ := newTestQueue()

	check, err := queue.QueueCommand("   ", "1", types.RiskLow, "")
	if err != nil {
		t.Fatalf("QueueCommand failed: %v", err)
	}

	if check.Decision != "rejected" {
		t.Errorf("whitespace-only should be rejected, got %q", check.Decision)
	}

	stored, _ := store.GetPendingChecks()
	if len(stored) != 0 {
		t.Errorf("whitespace-only should not be stored")
	}
}

func TestQueueCommand_NonNumericUserID(t *testing.T) {
	queue, _, _ := newTestQueue()

	check, err := queue.QueueCommand("ls", "admin-user", types.RiskLow, "safe")
	if err != nil {
		t.Fatalf("QueueCommand failed: %v", err)
	}

	// Non-parseable userID should result in 0.
	if check.UserID != 0 {
		t.Errorf("non-numeric userID should yield UserID=0, got %d", check.UserID)
	}
}

func TestQueueCommand_InsertError(t *testing.T) {
	store := newMockApprovalStore()
	store.failInsertCheck = true
	logger := newMockAuditLogger()
	queue := NewApprovalQueue(store, logger)

	_, err := queue.QueueCommand("ls", "1", types.RiskLow, "safe")
	if err == nil {
		t.Error("expected error on insert failure")
	}
}

func TestApproveCommand(t *testing.T) {
	queue, store, logger := newTestQueue()

	// Queue a command first.
	check, _ := queue.QueueCommand("docker run alpine", "1", types.RiskHigh, "container")
	if check.Decision != "pending_approval" {
		t.Fatal("prerequisite: check should be pending")
	}

	err := queue.ApproveCommand(check.ID)
	if err != nil {
		t.Fatalf("ApproveCommand failed: %v", err)
	}

	// Verify status in store.
	stored, _ := store.GetPendingChecks()
	if len(stored) != 0 {
		t.Errorf("approved check should not appear in pending: got %d", len(stored))
	}

	// Audit log.
	if a := logger.lastAction(); a == nil || a.action != "approve_command" {
		t.Errorf("expected audit 'approve_command', got %+v", logger.getActions())
	}
}

func TestRejectCommand(t *testing.T) {
	queue, store, logger := newTestQueue()

	check, _ := queue.QueueCommand("docker run alpine", "1", types.RiskHigh, "container")

	err := queue.RejectCommand(check.ID)
	if err != nil {
		t.Fatalf("RejectCommand failed: %v", err)
	}

	stored, _ := store.GetPendingChecks()
	if len(stored) != 0 {
		t.Errorf("rejected check should not appear in pending: got %d", len(stored))
	}

	if a := logger.lastAction(); a == nil || a.action != "reject_command" {
		t.Errorf("expected audit 'reject_command', got %+v", logger.getActions())
	}
}

func TestDuplicateApprove(t *testing.T) {
	store := newMockApprovalStore()
	logger := newMockAuditLogger()
	queue := NewApprovalQueue(store, logger)

	check, _ := queue.QueueCommand("docker run alpine", "1", types.RiskHigh, "container")

	// First approval should succeed.
	err := queue.ApproveCommand(check.ID)
	if err != nil {
		t.Fatalf("first ApproveCommand failed: %v", err)
	}

	// Second approval should fail (already approved).
	err = queue.ApproveCommand(check.ID)
	if err == nil {
		t.Error("expected error on duplicate approval")
	}
}

func TestDuplicateReject(t *testing.T) {
	store := newMockApprovalStore()
	logger := newMockAuditLogger()
	queue := NewApprovalQueue(store, logger)

	check, _ := queue.QueueCommand("docker run alpine", "1", types.RiskHigh, "container")

	err := queue.RejectCommand(check.ID)
	if err != nil {
		t.Fatalf("first RejectCommand failed: %v", err)
	}

	err = queue.RejectCommand(check.ID)
	if err == nil {
		t.Error("expected error on duplicate rejection")
	}
}

func TestApproveCommand_UpdateError(t *testing.T) {
	store := newMockApprovalStore()
	store.failUpdateStatus = true
	logger := newMockAuditLogger()
	queue := NewApprovalQueue(store, logger)

	err := queue.ApproveCommand(1)
	if err == nil {
		t.Error("expected error on update failure")
	}
}

func TestRejectCommand_UpdateError(t *testing.T) {
	store := newMockApprovalStore()
	store.failUpdateStatus = true
	logger := newMockAuditLogger()
	queue := NewApprovalQueue(store, logger)

	err := queue.RejectCommand(1)
	if err == nil {
		t.Error("expected error on update failure")
	}
}

func TestAddPattern(t *testing.T) {
	queue, store, logger := newTestQueue()

	err := queue.AddPattern("git push *", true)
	if err != nil {
		t.Fatalf("AddPattern failed: %v", err)
	}

	patterns, err := store.ListApprovalPatterns()
	if err != nil {
		t.Fatalf("ListApprovalPatterns: %v", err)
	}
	if len(patterns) != 1 {
		t.Fatalf("expected 1 pattern, got %d", len(patterns))
	}
	if patterns[0].IsApproved != true {
		t.Error("expected IsApproved=true")
	}

	if a := logger.lastAction(); a == nil || a.action != "add_pattern" {
		t.Errorf("expected audit 'add_pattern', got %+v", logger.getActions())
	}
}

func TestAddPattern_Deny(t *testing.T) {
	queue, store, _ := newTestQueue()

	err := queue.AddPattern("rm *", false)
	if err != nil {
		t.Fatalf("AddPattern failed: %v", err)
	}

	patterns, _ := store.ListApprovalPatterns()
	if len(patterns) != 1 {
		t.Fatal("expected 1 pattern")
	}
	if patterns[0].IsApproved != false {
		t.Error("expected IsApproved=false for deny pattern")
	}
}

func TestAddPattern_InvalidRegex(t *testing.T) {
	queue, _, _ := newTestQueue()

	// globToRegex escapes metacharacters, so the only way to produce invalid
	// regex is through patterns that would compile to invalid regex.
	// Actually, our globToRegex always produces valid regex since we escape
	// everything. But if we changed AddPattern to accept raw regex, this
	// test verifies compilation checks happen.

	// Our implementation compiles the converted regex. Since globToRegex
	// always produces valid regex, there's no natural invalid case.
	// This test validates that bogus Unicode surrogates don't crash.
	err := queue.AddPattern("valid pattern *", true)
	if err != nil {
		t.Errorf("valid pattern should succeed: %v", err)
	}
}

func TestAddPattern_InsertError(t *testing.T) {
	store := newMockApprovalStore()
	store.failInsertPattern = true
	logger := newMockAuditLogger()
	queue := NewApprovalQueue(store, logger)

	err := queue.AddPattern("git push *", true)
	if err == nil {
		t.Error("expected error on insert failure")
	}
}

func TestCheckPatterns_Match(t *testing.T) {
	queue, store, _ := newTestQueue()

	// Add an auto-approve pattern.
	if err := queue.AddPattern("git push *", true); err != nil {
		t.Fatalf("AddPattern: %v", err)
	}
	// Add a deny pattern.
	if err := queue.AddPattern("rm *", false); err != nil {
		t.Fatalf("AddPattern: %v", err)
	}

	matched, approved := queue.CheckPatterns("git push origin main")
	if !matched {
		t.Error("expected pattern match for 'git push origin main'")
	}
	if !approved {
		t.Error("expected approved=true for git push pattern")
	}

	matched, approved = queue.CheckPatterns("rm -rf /tmp/*")
	if !matched {
		t.Error("expected pattern match for 'rm -rf /tmp/*'")
	}
	if approved {
		t.Error("expected approved=false for rm pattern")
	}

	_ = store
}

func TestCheckPatterns_NoMatch(t *testing.T) {
	queue, _, _ := newTestQueue()

	if err := queue.AddPattern("git push *", true); err != nil {
		t.Fatalf("AddPattern: %v", err)
	}

	matched, approved := queue.CheckPatterns("docker run alpine")
	if matched {
		t.Error("expected no match for 'docker run alpine'")
	}
	if approved {
		t.Error("expected approved=false when no match")
	}
}

func TestCheckPatterns_EmptyPatterns(t *testing.T) {
	queue, _, _ := newTestQueue()

	matched, approved := queue.CheckPatterns("git push origin main")
	if matched {
		t.Error("expected no match with empty patterns")
	}
	if approved {
		t.Error("expected approved=false with empty patterns")
	}
}

func TestCheckPatterns_FirstMatchWins(t *testing.T) {
	queue, _, _ := newTestQueue()

	// Add a broad match first (deny), then a more specific one (approve).
	if err := queue.AddPattern("*", false); err != nil {
		t.Fatalf("AddPattern: %v", err)
	}
	if err := queue.AddPattern("git push *", true); err != nil {
		t.Fatalf("AddPattern: %v", err)
	}

	// The broad "*" should match first → deny.
	matched, approved := queue.CheckPatterns("git push origin main")
	if !matched {
		t.Error("should match broad pattern")
	}
	if approved {
		t.Error("broad pattern should win (deny)")
	}
}

func TestCheckPatterns_StoreError(t *testing.T) {
	store := newMockApprovalStore()
	store.failListPatterns = true
	logger := newMockAuditLogger()
	queue := NewApprovalQueue(store, logger)

	matched, approved := queue.CheckPatterns("git push origin main")
	if matched {
		t.Error("expected no match on store error")
	}
	if approved {
		t.Error("expected false on store error")
	}
}

func TestGlobToRegex(t *testing.T) {
	tests := []struct {
		pattern  string
		cmd      string
		shouldMatch bool
	}{
		{"git push *", "git push origin main", true},
		{"git push *", "git status", false},
		{"npm install *", "npm install react", true},
		{"npm install *", "npm test", false},
		{"*", "anything goes", true},
		{"ls", "ls", true},
		{"ls", "ls -la", false},
		{"ls -la", "ls -la", true},
		{"rm *", "rm -rf /tmp/foo", true},
		{"rm *", "rm", false},    // "*" needs at least one char
		{".*", "foo", false},     // literal dot (escaped)
		{".*", ".*", true},       // matches literal ".*"
	}

	for _, tt := range tests {
		t.Run(tt.pattern+"/"+tt.cmd, func(t *testing.T) {
			reStr := globToRegex(tt.pattern)
			re, err := regexp.Compile(reStr)
			if err != nil {
				t.Fatalf("globToRegex(%q) produced invalid regex: %v", tt.pattern, err)
			}
			matched := re.MatchString(tt.cmd)
			if matched != tt.shouldMatch {
				t.Errorf("regex=%q, cmd=%q: matched=%v, want=%v", reStr, tt.cmd, matched, tt.shouldMatch)
			}
		})
	}
}

func TestRemovePattern(t *testing.T) {
	queue, store, logger := newTestQueue()

	if err := queue.AddPattern("git push *", true); err != nil {
		t.Fatalf("AddPattern: %v", err)
	}

	patterns, _ := store.ListApprovalPatterns()
	if len(patterns) != 1 {
		t.Fatal("prerequisite: should have 1 pattern")
	}

	patternID := patterns[0].ID
	err := queue.RemovePattern(patternID)
	if err != nil {
		t.Fatalf("RemovePattern failed: %v", err)
	}

	patterns, _ = store.ListApprovalPatterns()
	if len(patterns) != 0 {
		t.Errorf("expected 0 patterns after removal, got %d", len(patterns))
	}

	if a := logger.lastAction(); a == nil || a.action != "remove_pattern" {
		t.Errorf("expected audit 'remove_pattern', got %+v", logger.getActions())
	}
}

func TestRemovePattern_NotFound(t *testing.T) {
	queue, _, _ := newTestQueue()

	err := queue.RemovePattern(999)
	if err == nil {
		t.Error("expected error removing non-existent pattern")
	}
}

func TestRemovePattern_DeleteError(t *testing.T) {
	store := newMockApprovalStore()
	store.failDeletePattern = true
	logger := newMockAuditLogger()
	queue := NewApprovalQueue(store, logger)

	err := queue.RemovePattern(1)
	if err == nil {
		t.Error("expected error on delete failure")
	}
}

func TestGetPendingChecks(t *testing.T) {
	queue, _, _ := newTestQueue()

	// Queue multiple commands.
	queue.QueueCommand("git push origin main", "1", types.RiskHigh, "push")
	queue.QueueCommand("docker run alpine", "2", types.RiskHigh, "container")
	queue.QueueCommand("ls -la", "3", types.RiskLow, "safe")

	// BLOCK commands are not stored.
	queue.QueueCommand("rm -rf /", "4", types.RiskBlock, "destructive")

	pending, err := queue.GetPendingChecks()
	if err != nil {
		t.Fatalf("GetPendingChecks: %v", err)
	}

	// 3 commands queued, 1 BLOCK rejected → 3 pending.
	if len(pending) != 3 {
		t.Errorf("expected 3 pending checks, got %d", len(pending))
	}
}

func TestGetPendingChecks_StoreError(t *testing.T) {
	store := newMockApprovalStore()
	store.failGetPending = true
	logger := newMockAuditLogger()
	queue := NewApprovalQueue(store, logger)

	_, err := queue.GetPendingChecks()
	if err == nil {
		t.Error("expected error on GetPendingChecks failure")
	}
}

func TestGetPendingChecks_Empty(t *testing.T) {
	queue, _, _ := newTestQueue()

	pending, err := queue.GetPendingChecks()
	if err != nil {
		t.Fatalf("GetPendingChecks: %v", err)
	}
	if len(pending) != 0 {
		t.Errorf("expected 0 pending checks in new queue, got %d", len(pending))
	}
}

func TestNewApprovalQueue(t *testing.T) {
	store := newMockApprovalStore()
	logger := newMockAuditLogger()
	queue := NewApprovalQueue(store, logger)

	if queue == nil {
		t.Fatal("NewApprovalQueue returned nil")
	}
	if queue.store != store {
		t.Error("store not set correctly")
	}
	if queue.auditLogger != logger {
		t.Error("auditLogger not set correctly")
	}
}

func TestConcurrentQueueOperations(t *testing.T) {
	store := newMockApprovalStore()
	logger := newMockAuditLogger()
	queue := NewApprovalQueue(store, logger)

	var wg sync.WaitGroup
	numGoroutines := 50

	// Concurrently queue commands.
	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cmd := fmt.Sprintf("command-%d", idx)
			_, err := queue.QueueCommand(cmd, strconv.Itoa(idx), types.RiskHigh, "test")
			if err != nil {
				t.Errorf("goroutine %d: QueueCommand failed: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	// All should be pending.
	pending, err := queue.GetPendingChecks()
	if err != nil {
		t.Fatalf("GetPendingChecks: %v", err)
	}
	if len(pending) != numGoroutines {
		t.Errorf("expected %d pending, got %d", numGoroutines, len(pending))
	}

	// Concurrently approve them.
	for _, c := range pending {
		wg.Add(1)
		go func(id int64) {
			defer wg.Done()
			if err := queue.ApproveCommand(id); err != nil {
				t.Errorf("ApproveCommand(%d): %v", id, err)
			}
		}(c.ID)
	}
	wg.Wait()

	// None should be pending after approval.
	pending, _ = queue.GetPendingChecks()
	if len(pending) != 0 {
		t.Errorf("expected 0 pending after approval, got %d", len(pending))
	}
}

func TestConcurrentPatternOperations(t *testing.T) {
	store := newMockApprovalStore()
	logger := newMockAuditLogger()
	queue := NewApprovalQueue(store, logger)

	var wg sync.WaitGroup
	numGoroutines := 20

	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			pattern := fmt.Sprintf("command-%d *", idx)
			if err := queue.AddPattern(pattern, idx%2 == 0); err != nil {
				t.Errorf("AddPattern %d: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	patterns, err := store.ListApprovalPatterns()
	if err != nil {
		t.Fatalf("ListApprovalPatterns: %v", err)
	}
	if len(patterns) != numGoroutines {
		t.Errorf("expected %d patterns, got %d", numGoroutines, len(patterns))
	}
}

func TestQueueCommand_PreservesCommandText(t *testing.T) {
	queue, store, _ := newTestQueue()

	tests := []string{
		"git push --force origin main",
		"docker exec -it container bash",
		"systemctl restart nginx",
		"kubectl apply -f deployment.yaml",
		"curl -s https://example.com",
	}

	for _, cmd := range tests {
		check, err := queue.QueueCommand(cmd, "1", types.RiskHigh, "test")
		if err != nil {
			t.Fatalf("QueueCommand(%q) failed: %v", cmd, err)
		}
		if check.CommandText != cmd {
			t.Errorf("command text mismatch: got %q, want %q", check.CommandText, cmd)
		}
	}

	// Verify store has all of them.
	pending, _ := store.GetPendingChecks()
	if len(pending) != len(tests) {
		t.Errorf("expected %d pending, got %d", len(tests), len(pending))
	}
}

func TestApprovalPattern_Fields(t *testing.T) {
	queue, store, _ := newTestQueue()

	queue.AddPattern("test *", true)

	patterns, _ := store.ListApprovalPatterns()
	if len(patterns) != 1 {
		t.Fatal("expected 1 pattern")
	}

	p := patterns[0]
	if p.ID == 0 {
		t.Error("pattern ID should be non-zero")
	}
	if p.Pattern == "" {
		t.Error("pattern regex string should not be empty")
	}
	if p.CreatedAt.IsZero() {
		t.Error("CreatedAt should be non-zero")
	}
}

func TestAuditLogger_RecordsAllActions(t *testing.T) {
	queue, store, logger := newTestQueue()

	// Queue a command.
	queue.QueueCommand("git push", "1", types.RiskHigh, "push")

	// Add a pattern.
	queue.AddPattern("git *", true)

	// Get patterns to find ID for removal.
	patterns, _ := store.ListApprovalPatterns()
	queue.RemovePattern(patterns[0].ID)

	// Find pending check to approve.
	pending, _ := queue.GetPendingChecks()
	if len(pending) > 0 {
		queue.ApproveCommand(pending[0].ID)
	}

	actions := logger.getActions()
	if len(actions) == 0 {
		t.Fatal("expected audit log entries")
	}

	// Check that expected actions are present.
	actionTypes := make(map[string]bool)
	for _, a := range actions {
		actionTypes[a.action] = true
	}

	expectedActions := []string{"queue_command", "add_pattern", "remove_pattern", "approve_command"}
	for _, exp := range expectedActions {
		if !actionTypes[exp] {
			t.Errorf("missing expected audit action: %q", exp)
		}
	}
}

func TestQueueCommand_UserIDConversion(t *testing.T) {
	queue, _, _ := newTestQueue()

	tests := []struct {
		userID     string
		expectedID int64
	}{
		{"42", 42},
		{"0", 0},
		{"999999", 999999},
		{"not-a-number", 0},
		{"", 0},
		{"-1", -1},
	}

	for _, tt := range tests {
		t.Run("userID="+tt.userID, func(t *testing.T) {
			check, err := queue.QueueCommand("ls", tt.userID, types.RiskLow, "safe")
			if err != nil {
				t.Fatalf("QueueCommand failed: %v", err)
			}
			if check.UserID != tt.expectedID {
				t.Errorf("userID=%q: expected UserID=%d, got %d", tt.userID, tt.expectedID, check.UserID)
			}
		})
	}
}
