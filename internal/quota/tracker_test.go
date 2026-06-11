package quota

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/local-ai-gateway/internal/types"
)

// ---------------------------------------------------------------------------
// Mock QuotaStore
// ---------------------------------------------------------------------------

type userLimitPair struct {
	daily   int64
	monthly int64
}

type mockQuotaStore struct {
	mu       sync.RWMutex
	quotas   map[string]*types.QuotaUsage // key: "userID|periodType"
	limits   map[int64]userLimitPair

	getQuotaErr error
	getLimitErr  error
	upsertErr    error

	upsertCalls int32 // total UpsertQuotaUsage calls
}

func newMockStore() *mockQuotaStore {
	return &mockQuotaStore{
		quotas: make(map[string]*types.QuotaUsage),
		limits: make(map[int64]userLimitPair),
	}
}

func (m *mockQuotaStore) setLimits(userID int64, daily, monthly int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.limits[userID] = userLimitPair{daily: daily, monthly: monthly}
}

func (m *mockQuotaStore) setQuota(userID int64, periodType string, periodStart string, used int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := fmt.Sprintf("%d|%s", userID, periodType)
	m.quotas[key] = &types.QuotaUsage{
		UserID:        userID,
		PeriodType:    periodType,
		PeriodStart:   periodStart,
		TokensUsed:    used,
		RequestsCount: 1,
	}
}

func (m *mockQuotaStore) GetQuotaByPeriod(userID int64, periodType string) (*types.QuotaUsage, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.getQuotaErr != nil {
		return nil, m.getQuotaErr
	}
	key := fmt.Sprintf("%d|%s", userID, periodType)
	if q, ok := m.quotas[key]; ok {
		cp := *q
		return &cp, nil
	}
	return nil, fmt.Errorf("not found")
}

func (m *mockQuotaStore) UpsertQuotaUsage(usage *types.QuotaUsage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	atomic.AddInt32(&m.upsertCalls, 1)
	if m.upsertErr != nil {
		return m.upsertErr
	}
	key := fmt.Sprintf("%d|%s", usage.UserID, usage.PeriodType)
	cp := *usage
	m.quotas[key] = &cp
	return nil
}

func (m *mockQuotaStore) GetUserLimits(userID int64) (int64, int64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.getLimitErr != nil {
		return 0, 0, m.getLimitErr
	}
	if l, ok := m.limits[userID]; ok {
		return l.daily, l.monthly, nil
	}
	return 0, 0, nil
}

func (m *mockQuotaStore) getQuota(userID int64, periodType string) *types.QuotaUsage {
	m.mu.RLock()
	defer m.mu.RUnlock()
	key := fmt.Sprintf("%d|%s", userID, periodType)
	q := m.quotas[key]
	return q
}

func (m *mockQuotaStore) upsertCallCount() int32 {
	return atomic.LoadInt32(&m.upsertCalls)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const testUserID int64 = 42

func newTracker(store *mockQuotaStore, perMinute int) *QuotaTracker {
	return NewQuotaTracker(store, perMinute)
}

// ---------------------------------------------------------------------------
// Constructor
// ---------------------------------------------------------------------------

func TestNewQuotaTracker(t *testing.T) {
	store := newMockStore()

	t.Run("explicit limit", func(t *testing.T) {
		tr := NewQuotaTracker(store, 30)
		if tr.perMinuteLimit != 30 {
			t.Fatalf("expected perMinuteLimit=30, got %d", tr.perMinuteLimit)
		}
		if tr.store == nil {
			t.Fatal("store should not be nil")
		}
	})

	t.Run("defaults zero to 60", func(t *testing.T) {
		tr := NewQuotaTracker(store, 0)
		if tr.perMinuteLimit != 60 {
			t.Fatalf("expected default 60, got %d", tr.perMinuteLimit)
		}
	})

	t.Run("defaults negative to 60", func(t *testing.T) {
		tr := NewQuotaTracker(store, -5)
		if tr.perMinuteLimit != 60 {
			t.Fatalf("expected default 60, got %d", tr.perMinuteLimit)
		}
	})
}

// ---------------------------------------------------------------------------
// CheckRequest — under limit
// ---------------------------------------------------------------------------

func TestCheckRequest_UnderLimit(t *testing.T) {
	store := newMockStore()
	store.setLimits(testUserID, 10000, 500000)
	store.setQuota(testUserID, "daily", dailyPeriodStart(time.Now().UTC()), 500)
	store.setQuota(testUserID, "monthly", monthlyPeriodStart(time.Now().UTC()), 5000)

	tr := newTracker(store, 60)
	err := tr.CheckRequest(testUserID, 100)
	if err != nil {
		t.Fatalf("expected nil, got %v", err)
	}
}

func TestCheckRequest_NoExistingQuota(t *testing.T) {
	store := newMockStore()
	store.setLimits(testUserID, 10000, 500000)
	// No quota records → treated as 0 usage.

	tr := newTracker(store, 60)
	err := tr.CheckRequest(testUserID, 100)
	if err != nil {
		t.Fatalf("expected nil when no quota records exist, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// CheckRequest — daily limit exceeded
// ---------------------------------------------------------------------------

func TestCheckRequest_DailyLimitExceeded(t *testing.T) {
	store := newMockStore()
	store.setLimits(testUserID, 1000, 500000)
	store.setQuota(testUserID, "daily", dailyPeriodStart(time.Now().UTC()), 950)

	tr := newTracker(store, 60)
	err := tr.CheckRequest(testUserID, 100) // 950 + 100 = 1050 > 1000
	if err == nil {
		t.Fatal("expected daily limit error, got nil")
	}
	if err.Error() == "" {
		t.Fatal("error message should not be empty")
	}
}

func TestCheckRequest_DailyLimitNotExceeded_WrongPeriod(t *testing.T) {
	store := newMockStore()
	store.setLimits(testUserID, 1000, 500000)
	// Old period — should not count against current.
	store.setQuota(testUserID, "daily", "2020-01-01T00:00:00Z", 999)

	tr := newTracker(store, 60)
	err := tr.CheckRequest(testUserID, 100)
	if err != nil {
		t.Fatalf("old period usage should not block: %v", err)
	}
}

// ---------------------------------------------------------------------------
// CheckRequest — monthly limit exceeded
// ---------------------------------------------------------------------------

func TestCheckRequest_MonthlyLimitExceeded(t *testing.T) {
	store := newMockStore()
	store.setLimits(testUserID, 10000, 5000)
	store.setQuota(testUserID, "monthly", monthlyPeriodStart(time.Now().UTC()), 4950)

	tr := newTracker(store, 60)
	err := tr.CheckRequest(testUserID, 100) // 4950 + 100 = 5050 > 5000
	if err == nil {
		t.Fatal("expected monthly limit error, got nil")
	}
}

func TestCheckRequest_MonthlyLimitNotExceeded_WrongPeriod(t *testing.T) {
	store := newMockStore()
	store.setLimits(testUserID, 10000, 5000)
	store.setQuota(testUserID, "monthly", "2020-01-01T00:00:00Z", 4999)

	tr := newTracker(store, 60)
	err := tr.CheckRequest(testUserID, 100)
	if err != nil {
		t.Fatalf("old period should not block: %v", err)
	}
}

// ---------------------------------------------------------------------------
// CheckRequest — per-minute limit exceeded
// ---------------------------------------------------------------------------

func TestCheckRequest_PerMinuteLimitExceeded(t *testing.T) {
	store := newMockStore()
	store.setLimits(testUserID, 100000, 1000000)
	store.setQuota(testUserID, "daily", dailyPeriodStart(time.Now().UTC()), 0)
	store.setQuota(testUserID, "monthly", monthlyPeriodStart(time.Now().UTC()), 0)

	perMinLimit := 5
	tr := newTracker(store, perMinLimit)

	// Exhaust the limit.
	for i := 0; i < perMinLimit; i++ {
		err := tr.CheckRequest(testUserID, 1)
		if err != nil {
			t.Fatalf("request %d: unexpected error: %v", i, err)
		}
	}

	// Next one should fail.
	err := tr.CheckRequest(testUserID, 1)
	if err == nil {
		t.Fatal("expected per-minute limit error")
	}
}

func TestCheckRequest_PerMinuteResetsAfterWindow(t *testing.T) {
	store := newMockStore()
	store.setLimits(testUserID, 100000, 1000000)

	tr := newTracker(store, 2)

	// Exhaust.
	if err := tr.CheckRequest(testUserID, 1); err != nil {
		t.Fatal(err)
	}
	if err := tr.CheckRequest(testUserID, 1); err != nil {
		t.Fatal(err)
	}
	if err := tr.CheckRequest(testUserID, 1); err == nil {
		t.Fatal("expected error")
	}

	// Manually advance the reset time for this user to simulate the window
	// rolling over.
	tr.mu.Lock()
	tr.perMinute[testUserID].resetAt = time.Now().Add(-time.Second) // already in the past
	tr.mu.Unlock()

	// Now it should pass again.
	if err := tr.CheckRequest(testUserID, 1); err != nil {
		t.Fatalf("expected pass after window reset: %v", err)
	}
}

// ---------------------------------------------------------------------------
// CheckRequest — limits disabled (limit = 0 means unlimited)
// ---------------------------------------------------------------------------

func TestCheckRequest_UnlimitedDaily(t *testing.T) {
	store := newMockStore()
	store.setLimits(testUserID, 0, 10000) // daily unlimited
	store.setQuota(testUserID, "daily", dailyPeriodStart(time.Now().UTC()), 999_999)
	store.setQuota(testUserID, "monthly", monthlyPeriodStart(time.Now().UTC()), 100)

	tr := newTracker(store, 60)
	err := tr.CheckRequest(testUserID, 1)
	if err != nil {
		t.Fatalf("unlimited daily should not block: %v", err)
	}
}

func TestCheckRequest_UnlimitedMonthly(t *testing.T) {
	store := newMockStore()
	store.setLimits(testUserID, 1000, 0) // monthly unlimited
	store.setQuota(testUserID, "daily", dailyPeriodStart(time.Now().UTC()), 100)
	store.setQuota(testUserID, "monthly", monthlyPeriodStart(time.Now().UTC()), 999_999)

	tr := newTracker(store, 60)
	err := tr.CheckRequest(testUserID, 1)
	if err != nil {
		t.Fatalf("unlimited monthly should not block: %v", err)
	}
}

// ---------------------------------------------------------------------------
// CheckRequest — store errors
// ---------------------------------------------------------------------------

func TestCheckRequest_GetUserLimitsError(t *testing.T) {
	store := newMockStore()
	store.getLimitErr = fmt.Errorf("db down")

	tr := newTracker(store, 60)
	err := tr.CheckRequest(testUserID, 1)
	if err == nil {
		t.Fatal("expected error when GetUserLimits fails")
	}
}

// ---------------------------------------------------------------------------
// RecordUsage
// ---------------------------------------------------------------------------

func TestRecordUsage_Basic(t *testing.T) {
	store := newMockStore()
	store.setLimits(testUserID, 10000, 100000)

	tr := newTracker(store, 60)
	tr.RecordUsage(testUserID, 100, 50) // 150 total

	// Fire-and-forget — wait for goroutine.
	time.Sleep(50 * time.Millisecond)

	daily := store.getQuota(testUserID, "daily")
	if daily == nil {
		t.Fatal("daily quota should have been created")
	}
	if daily.TokensUsed != 150 {
		t.Fatalf("expected 150 daily tokens, got %d", daily.TokensUsed)
	}
	if daily.RequestsCount != 1 {
		t.Fatalf("expected 1 request, got %d", daily.RequestsCount)
	}

	monthly := store.getQuota(testUserID, "monthly")
	if monthly == nil {
		t.Fatal("monthly quota should have been created")
	}
	if monthly.TokensUsed != 150 {
		t.Fatalf("expected 150 monthly tokens, got %d", monthly.TokensUsed)
	}
}

func TestRecordUsage_ZeroTokens_Noop(t *testing.T) {
	store := newMockStore()
	tr := newTracker(store, 60)
	tr.RecordUsage(testUserID, 0, 0)
	time.Sleep(20 * time.Millisecond)
	if store.upsertCallCount() != 0 {
		t.Fatal("zero-token RecordUsage should not trigger upsert")
	}
}

func TestRecordUsage_NegativeTokensClamped(t *testing.T) {
	store := newMockStore()
	store.setLimits(testUserID, 10000, 100000)

	tr := newTracker(store, 60)
	tr.RecordUsage(testUserID, -100, -50) // clamped to 0 each → total 0

	time.Sleep(20 * time.Millisecond)
	if store.upsertCallCount() != 0 {
		t.Fatal("negative-only tokens should result in zero total → no-op")
	}
}

func TestRecordUsage_MixedNegativeAndPositive(t *testing.T) {
	store := newMockStore()
	store.setLimits(testUserID, 10000, 100000)

	tr := newTracker(store, 60)
	tr.RecordUsage(testUserID, 200, -50) // clamped to 200 + 0 = 200 total

	time.Sleep(50 * time.Millisecond)

	daily := store.getQuota(testUserID, "daily")
	if daily == nil || daily.TokensUsed != 200 {
		t.Fatalf("expected 200 daily tokens, got %v", daily)
	}
}

// ---------------------------------------------------------------------------
// Period helpers
// ---------------------------------------------------------------------------

func TestDailyPeriodStart(t *testing.T) {
	// 2026-06-10 15:04:05 UTC
	tm := time.Date(2026, 6, 10, 15, 4, 5, 0, time.UTC)
	got := dailyPeriodStart(tm)
	want := "2026-06-10T00:00:00Z"
	if got != want {
		t.Fatalf("dailyPeriodStart: got %q, want %q", got, want)
	}
}

func TestMonthlyPeriodStart(t *testing.T) {
	tm := time.Date(2026, 6, 10, 15, 4, 5, 0, time.UTC)
	got := monthlyPeriodStart(tm)
	want := "2026-06-01T00:00:00Z"
	if got != want {
		t.Fatalf("monthlyPeriodStart: got %q, want %q", got, want)
	}

	// January edge.
	tm2 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	got2 := monthlyPeriodStart(tm2)
	want2 := "2026-01-01T00:00:00Z"
	if got2 != want2 {
		t.Fatalf("monthlyPeriodStart jan: got %q, want %q", got2, want2)
	}

	// December edge.
	tm3 := time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)
	got3 := monthlyPeriodStart(tm3)
	want3 := "2026-12-01T00:00:00Z"
	if got3 != want3 {
		t.Fatalf("monthlyPeriodStart dec: got %q, want %q", got3, want3)
	}
}

// ---------------------------------------------------------------------------
// Concurrent access — atomic check-and-increment
// ---------------------------------------------------------------------------

func TestCheckRequest_ConcurrentAtomic(t *testing.T) {
	store := newMockStore()
	store.setLimits(testUserID, 100_000, 1_000_000)
	store.setQuota(testUserID, "daily", dailyPeriodStart(time.Now().UTC()), 0)
	store.setQuota(testUserID, "monthly", monthlyPeriodStart(time.Now().UTC()), 0)

	perMinLimit := 50
	tr := newTracker(store, perMinLimit)

	var (
		successCount int32
		failCount    int32
		wg           sync.WaitGroup
	)

	goroutines := 100
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			err := tr.CheckRequest(testUserID, 1)
			if err == nil {
				atomic.AddInt32(&successCount, 1)
			} else {
				atomic.AddInt32(&failCount, 1)
			}
		}()
	}
	wg.Wait()

	// Exactly perMinLimit should succeed.
	if int(successCount) != perMinLimit {
		t.Fatalf("expected exactly %d successes, got %d (failures: %d)", perMinLimit, successCount, failCount)
	}
	if int(failCount) != goroutines-perMinLimit {
		t.Fatalf("expected %d failures, got %d", goroutines-perMinLimit, failCount)
	}
}

func TestCheckRequest_ConcurrentIndependentUsers(t *testing.T) {
	store := newMockStore()
	store.setLimits(1, 100_000, 1_000_000)
	store.setLimits(2, 100_000, 1_000_000)

	tr := newTracker(store, 60)

	var wg sync.WaitGroup
	wg.Add(100)
	for i := 0; i < 50; i++ {
		go func() {
			defer wg.Done()
			if err := tr.CheckRequest(1, 1); err != nil {
				t.Errorf("user 1 unexpected error: %v", err)
			}
		}()
	}
	for i := 0; i < 50; i++ {
		go func() {
			defer wg.Done()
			if err := tr.CheckRequest(2, 1); err != nil {
				t.Errorf("user 2 unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()
}

// ---------------------------------------------------------------------------
// Period rollover — in-memory counter resets
// ---------------------------------------------------------------------------

func TestCheckRequest_PeriodRolloverInMemory(t *testing.T) {
	store := newMockStore()
	store.setLimits(testUserID, 100_000, 1_000_000)

	tr := newTracker(store, 3)

	// Exhaust per-minute.
	for i := 0; i < 3; i++ {
		if err := tr.CheckRequest(testUserID, 1); err != nil {
			t.Fatalf("unexpected error on request %d: %v", i, err)
		}
	}
	if err := tr.CheckRequest(testUserID, 1); err == nil {
		t.Fatal("should be rate-limited now")
	}

	// Simulate rollover by advancing resetAt into the past.
	tr.mu.Lock()
	tr.perMinute[testUserID].resetAt = time.Now().Add(-time.Minute)
	tr.mu.Unlock()

	// Should pass again.
	if err := tr.CheckRequest(testUserID, 1); err != nil {
		t.Fatalf("expected pass after period rollover: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Estimated tokens edge cases
// ---------------------------------------------------------------------------

func TestCheckRequest_NegativeEstimatedTokens(t *testing.T) {
	store := newMockStore()
	store.setLimits(testUserID, 1000, 5000)
	store.setQuota(testUserID, "daily", dailyPeriodStart(time.Now().UTC()), 999)
	store.setQuota(testUserID, "monthly", monthlyPeriodStart(time.Now().UTC()), 4999)

	tr := newTracker(store, 60)
	// Negative tokens → clamped to 0 → should pass.
	err := tr.CheckRequest(testUserID, -100)
	if err != nil {
		t.Fatalf("negative estimated tokens should be clamped to 0: %v", err)
	}
}

func TestCheckRequest_ZeroEstimatedTokens(t *testing.T) {
	store := newMockStore()
	store.setLimits(testUserID, 1000, 5000)
	store.setQuota(testUserID, "daily", dailyPeriodStart(time.Now().UTC()), 999)
	store.setQuota(testUserID, "monthly", monthlyPeriodStart(time.Now().UTC()), 4999)

	tr := newTracker(store, 60)
	err := tr.CheckRequest(testUserID, 0)
	if err != nil {
		t.Fatalf("zero estimated tokens should pass: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Multiple RecordUsage calls accumulate
// ---------------------------------------------------------------------------

func TestRecordUsage_Accumulates(t *testing.T) {
	store := newMockStore()
	store.setLimits(testUserID, 10000, 100000)

	tr := newTracker(store, 60)
	tr.RecordUsage(testUserID, 10, 20) // 30
	tr.RecordUsage(testUserID, 5, 15)  // 20

	time.Sleep(100 * time.Millisecond)

	daily := store.getQuota(testUserID, "daily")
	if daily == nil {
		t.Fatal("daily quota missing")
	}
	// Both flushes are serialised via flushMu, so total should be 50.
	if daily.TokensUsed != 50 {
		t.Fatalf("expected 50 accumulated tokens, got %d", daily.TokensUsed)
	}
	if daily.RequestsCount != 2 {
		t.Fatalf("expected 2 requests, got %d", daily.RequestsCount)
	}
}

// ---------------------------------------------------------------------------
// Upsert error (logged, not propagated)
// ---------------------------------------------------------------------------

func TestRecordUsage_UpsertErrorLogged(t *testing.T) {
	store := newMockStore()
	store.setLimits(testUserID, 10000, 100000)
	store.upsertErr = fmt.Errorf("disk full")

	tr := newTracker(store, 60)
	tr.RecordUsage(testUserID, 100, 50)

	// Should not panic. Give goroutine time.
	time.Sleep(50 * time.Millisecond)
	// Upsert was attempted.
	if store.upsertCallCount() == 0 {
		t.Fatal("expected upsert to be called even when it errors")
	}
}
