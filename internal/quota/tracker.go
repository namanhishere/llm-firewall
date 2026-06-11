// Package quota provides a concurrent-safe token-usage tracker with per-minute,
// daily, and monthly rate limiting. It uses in-memory counters for per-minute
// sliding-window checks and delegates persistent quota tracking to a pluggable
// QuotaStore interface.
package quota

import (
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/example/local-ai-gateway/internal/types"
)

// QuotaStore defines the persistence contract required by QuotaTracker.
// GetQuotaByPeriod returns the current-period usage record for the given user and
// period type ("daily" or "monthly"). It returns an error (typically a "not found"
// sentinel) when no record exists. UpsertQuotaUsage inserts or replaces the
// record. GetUserLimits returns the user's configured daily and monthly token caps.
type QuotaStore interface {
	GetQuotaByPeriod(userID int64, periodType string) (*types.QuotaUsage, error)
	UpsertQuotaUsage(usage *types.QuotaUsage) error
	GetUserLimits(userID int64) (int64, int64, error)
}

// perMinuteCounter tracks a single user's request count within a rolling 1-minute
// window. count resets when time.Now() passes resetAt.
type perMinuteCounter struct {
	count   int
	resetAt time.Time
}

// QuotaTracker checks and records token usage against configurable per-minute,
// daily, and monthly limits. All in-memory counters are protected by mu.
// Persistent quota records are written via fire-and-forget goroutines serialized
// through flushMu to avoid read-modify-write races.
type QuotaTracker struct {
	store QuotaStore

	mu             sync.Mutex
	perMinute      map[int64]*perMinuteCounter
	perMinuteLimit int

	flushMu sync.Mutex // serialises DB flushes to prevent lost updates
}

// NewQuotaTracker creates a QuotaTracker. perMinuteLimit caps the number of
// requests a single user can make per minute (defaults to 60 if <= 0).
func NewQuotaTracker(store QuotaStore, perMinuteLimit int) *QuotaTracker {
	if perMinuteLimit <= 0 {
		perMinuteLimit = 60
	}
	return &QuotaTracker{
		store:          store,
		perMinute:      make(map[int64]*perMinuteCounter),
		perMinuteLimit: perMinuteLimit,
	}
}

// CheckRequest atomically checks whether the user is allowed to make a request
// that will consume approximately estimatedTokens. It checks three limits in order:
//  1. Per-minute rate limit (in-memory counter, atomically incremented on success).
//  2. Daily token quota (from QuotaStore).
//  3. Monthly token quota (from QuotaStore).
//
// If any limit is exceeded the call returns a descriptive error; the per-minute
// counter is NOT incremented for the per-minute check on failure.  Estimated
// tokens are clamped to 0 when negative.
func (t *QuotaTracker) CheckRequest(userID int64, estimatedTokens int) error {
	if estimatedTokens < 0 {
		estimatedTokens = 0
	}

	// 1. Per-minute rate limit (atomic check-and-increment).
	if err := t.checkPerMinute(userID); err != nil {
		return err
	}

	// 2. Load user limits.
	dailyLimit, monthlyLimit, err := t.store.GetUserLimits(userID)
	if err != nil {
		return fmt.Errorf("quota: failed to get user limits: %w", err)
	}

	now := time.Now().UTC()
	dailyStart := dailyPeriodStart(now)
	monthlyStart := monthlyPeriodStart(now)

	// 3. Check daily quota.
	if dailyLimit > 0 {
		dailyUsage, dailyErr := t.store.GetQuotaByPeriod(userID, "daily")
		if dailyErr == nil &&
			dailyUsage.PeriodStart == dailyStart &&
			dailyUsage.TokensUsed+int64(estimatedTokens) > dailyLimit {
			return fmt.Errorf("quota: daily token limit exceeded (%d/%d tokens used)",
				dailyUsage.TokensUsed, dailyLimit)
		}
		// Non-nil error means no record yet → treat as 0 usage.
	}

	// 4. Check monthly quota.
	if monthlyLimit > 0 {
		monthlyUsage, monthlyErr := t.store.GetQuotaByPeriod(userID, "monthly")
		if monthlyErr == nil &&
			monthlyUsage.PeriodStart == monthlyStart &&
			monthlyUsage.TokensUsed+int64(estimatedTokens) > monthlyLimit {
			return fmt.Errorf("quota: monthly token limit exceeded (%d/%d tokens used)",
				monthlyUsage.TokensUsed, monthlyLimit)
		}
	}

	return nil
}

// RecordUsage records actual token consumption after a request completes.
// Negative token values are clamped to 0. A zero total is a no-op.
//
// The per-minute counter is NOT incremented here — CheckRequest already accounts
// for the request in the in-memory window. RecordUsage performs a fire-and-forget
// DB upsert to persist cumulative daily/monthly usage.
func (t *QuotaTracker) RecordUsage(userID int64, tokensIn int, tokensOut int) {
	if tokensIn < 0 {
		tokensIn = 0
	}
	if tokensOut < 0 {
		tokensOut = 0
	}
	total := int64(tokensIn) + int64(tokensOut)
	if total == 0 {
		return
	}

	go t.flushUsage(userID, total)
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

// checkPerMinute performs an atomic check-and-increment on the per-minute
// sliding-window counter. Caller must NOT hold t.mu.
func (t *QuotaTracker) checkPerMinute(userID int64) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.ensureCounterLocked(userID)
	pc := t.perMinute[userID]

	now := time.Now()
	if now.After(pc.resetAt) {
		pc.count = 0
		pc.resetAt = now.Add(time.Minute)
	}

	if pc.count >= t.perMinuteLimit {
		return fmt.Errorf("quota: per-minute rate limit exceeded (%d/%d requests)",
			pc.count, t.perMinuteLimit)
	}
	pc.count++
	return nil
}

func (t *QuotaTracker) ensureCounterLocked(userID int64) {
	if _, ok := t.perMinute[userID]; !ok {
		t.perMinute[userID] = &perMinuteCounter{
			resetAt: time.Now().Add(time.Minute),
		}
	}
}

// flushUsage upserts daily and monthly quota records with the given token delta.
// Serialised via flushMu to prevent concurrent goroutines from racing on the
// load→modify→save cycle for the same user.
func (t *QuotaTracker) flushUsage(userID int64, total int64) {
	t.flushMu.Lock()
	defer t.flushMu.Unlock()

	now := time.Now().UTC()
	dailyStart := dailyPeriodStart(now)
	monthlyStart := monthlyPeriodStart(now)

	// ---- daily ----
	daily, err := t.store.GetQuotaByPeriod(userID, "daily")
	if err != nil {
		daily = &types.QuotaUsage{
			UserID:      userID,
			PeriodType:  "daily",
			PeriodStart: dailyStart,
		}
	}
	daily.TokensUsed += total
	daily.RequestsCount++
	if err := t.store.UpsertQuotaUsage(daily); err != nil {
		log.Printf("[quota] failed to upsert daily usage for user %d: %v", userID, err)
	}

	// ---- monthly ----
	monthly, err := t.store.GetQuotaByPeriod(userID, "monthly")
	if err != nil {
		monthly = &types.QuotaUsage{
			UserID:      userID,
			PeriodType:  "monthly",
			PeriodStart: monthlyStart,
		}
	}
	monthly.TokensUsed += total
	monthly.RequestsCount++
	if err := t.store.UpsertQuotaUsage(monthly); err != nil {
		log.Printf("[quota] failed to upsert monthly usage for user %d: %v", userID, err)
	}
}

// dailyPeriodStart returns the RFC 3339 representation of the current day at
// midnight UTC.
func dailyPeriodStart(t time.Time) string {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
}

// monthlyPeriodStart returns the RFC 3339 representation of the first day of
// the current month at midnight UTC.
func monthlyPeriodStart(t time.Time) string {
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
}
