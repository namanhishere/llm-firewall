// Package commands provides AST-based shell command parsing, safety classification,
// and an approval queue system for HIGH-risk commands.
package commands

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/example/local-ai-gateway/internal/types"
)

// ExpiryLogger defines the logging interface for expiry operations.
type ExpiryLogger interface {
	Debug(msg string, args ...any)
	Info(msg string, args ...any)
	Warn(msg string, args ...any)
	Error(msg string, args ...any)
}

// ExpiryRepository defines the persistence operations needed for expiry sweep.
type ExpiryRepository interface {
	ExpirePendingCommandApprovals() error
	ListPendingCommandApprovals() ([]types.CommandApproval, error)
}

// ExpiryService handles automatic expiry of pending command approvals.
// It runs a background sweep that marks expired approvals as "expired".
type ExpiryService struct {
	repo   ExpiryRepository
	logger ExpiryLogger
	mu     sync.Mutex
	stopCh chan struct{}
}

// NewExpiryService creates a new ExpiryService with the given repository and logger.
func NewExpiryService(repo ExpiryRepository, logger ExpiryLogger) *ExpiryService {
	return &ExpiryService{
		repo:   repo,
		logger: logger,
		stopCh: make(chan struct{}),
	}
}

// SweepExpired marks all pending approvals that have passed their TTL as expired.
// It uses a single SQL UPDATE query for efficiency.
func (s *ExpiryService) SweepExpired(ctx context.Context) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Get count of pending approvals before sweep
	pending, err := s.repo.ListPendingCommandApprovals()
	if err != nil {
		return 0, err
	}

	// Perform the bulk expiry
	if err := s.repo.ExpirePendingCommandApprovals(); err != nil {
		return 0, err
	}

	// Get count after sweep
	after, err := s.repo.ListPendingCommandApprovals()
	if err != nil {
		return 0, err
	}

	expiredCount := len(pending) - len(after)
	if expiredCount > 0 {
		s.logger.Info("swept expired approvals",
			slog.Int("count", expiredCount),
			slog.Int("remaining", len(after)),
		)
	}

	return expiredCount, nil
}

// RunSweeper starts a background goroutine that periodically sweeps expired approvals.
// The interval determines how often the sweep runs. Use context cancellation to stop.
// The sweeper runs indefinitely until the context is cancelled or the stop channel is closed.
func (s *ExpiryService) RunSweeper(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 1 * time.Minute // Default to 1 minute
	}

	s.logger.Info("starting approval expiry sweeper",
		slog.Duration("interval", interval),
	)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			s.logger.Info("approval expiry sweeper stopped (context cancelled)")
			return
		case <-s.stopCh:
			s.logger.Info("approval expiry sweeper stopped (stop signal)")
			return
		case <-ticker.C:
			s.runSweep(ctx)
		}
	}
}

// RunSweeperWithStop is like RunSweeper but uses a stop channel for graceful shutdown.
// This is useful when you need to stop the sweeper from outside the context.
func (s *ExpiryService) RunSweeperWithStop(ctx context.Context, interval time.Duration, stopCh <-chan struct{}) {
	if interval <= 0 {
		interval = 1 * time.Minute
	}

	s.logger.Info("starting approval expiry sweeper with stop channel",
		slog.Duration("interval", interval),
	)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			s.logger.Info("approval expiry sweeper stopped (context cancelled)")
			return
		case <-stopCh:
			s.logger.Info("approval expiry sweeper stopped (stop signal)")
			return
		case <-ticker.C:
			s.runSweep(ctx)
		}
	}
}

// Stop signals the sweeper to stop. Safe to call multiple times.
func (s *ExpiryService) Stop() {
	select {
	case <-s.stopCh:
		// Already closed
	default:
		close(s.stopCh)
	}
}

// runSweep performs a single sweep cycle with error handling.
func (s *ExpiryService) runSweep(ctx context.Context) {
	const maxRetries = 3
	var lastErr error

	for attempt := 1; attempt <= maxRetries; attempt++ {
		count, err := s.SweepExpired(ctx)
		if err == nil {
			if count > 0 {
				s.logger.Debug("approval expiry sweep completed",
					slog.Int("expired_count", count),
					slog.Int("attempt", attempt),
				)
			}
			return
		}

		lastErr = err
		s.logger.Warn("approval expiry sweep failed",
			slog.Int("attempt", attempt),
			slog.Int("max_retries", maxRetries),
			slog.String("error", err.Error()),
		)

		// Back off before retry
		if attempt < maxRetries {
			time.Sleep(time.Duration(attempt) * time.Second)
		}
	}

	s.logger.Error("approval expiry sweep failed after all retries",
		slog.Int("max_retries", maxRetries),
		slog.String("last_error", lastErr.Error()),
	)
}

// SweepExpiredOnce is a convenience method for one-time sweep.
// Useful for testing or manual invocation.
func (s *ExpiryService) SweepExpiredOnce(ctx context.Context) (int, error) {
	return s.SweepExpired(ctx)
}
