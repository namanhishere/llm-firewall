package middleware

import (
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/example/local-ai-gateway/internal/api"
	api_error "github.com/example/local-ai-gateway/internal/errors"
)

// CtxKeyUserID is the request context key for the authenticated user ID.
// It is a typed string to avoid collisions with other packages using the same string value.
type contextKey string

const CtxKeyUserID contextKey = "user_id"

// windowCounters holds per-user request counters for one rate-limiting bucket.
// The entire window resets atomically when resetAt is reached.
type windowCounters struct {
	mu       sync.Mutex
	counters map[string]int // userID → request count in current window
	resetAt  time.Time
}

// RateLimiter is a sliding-window rate limiter that enforces per-user request limits.
// Limits are configured by named buckets (e.g., "requests_per_minute").
// All state is in-memory; persistence is deferred to a later task.
type RateLimiter struct {
	mu         sync.RWMutex
	windows    map[string]*windowCounters // bucket name → window
	limits     map[string]int             // bucket name → max requests per window
	windowSize time.Duration              // window duration (e.g., 1 minute)
}

// NewRateLimiter creates a RateLimiter with the given window size.
// Limits must be added via AddLimit before the middleware enforces them.
func NewRateLimiter(windowSize time.Duration) *RateLimiter {
	return &RateLimiter{
		windows:    make(map[string]*windowCounters),
		limits:     make(map[string]int),
		windowSize: windowSize,
	}
}

// AddLimit registers a named bucket with a maximum number of requests per window.
// It creates the underlying window counter and starts the clock on the first window.
func (rl *RateLimiter) AddLimit(bucket string, maxRequests int) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.limits[bucket] = maxRequests
	rl.windows[bucket] = &windowCounters{
		counters: make(map[string]int),
		resetAt:  time.Now().Add(rl.windowSize),
	}
}

// Middleware returns an http.Handler that rate-limits requests based on the
// "requests_per_minute" bucket. It extracts the user ID from the request context
// using CtxKeyUserID. Requests without a user ID pass through unthrottled.
//
// On success, the following headers are set:
//
//	X-RateLimit-Limit      — maximum requests per window
//	X-RateLimit-Remaining  — remaining requests in current window
//	X-RateLimit-Reset      — Unix timestamp when the window resets
//
// On rate limit exceeded (HTTP 429), Retry-After is also set.
func (rl *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Extract user ID from context. Missing or empty → skip rate limiting.
		userID, ok := r.Context().Value(CtxKeyUserID).(string)
		if !ok || userID == "" {
			next.ServeHTTP(w, r)
			return
		}

		bucket := "requests_per_minute"
		rl.mu.RLock()
		limit, hasLimit := rl.limits[bucket]
		win := rl.windows[bucket]
		rl.mu.RUnlock()

		// No limit configured for this bucket → pass through.
		if !hasLimit || limit <= 0 || win == nil {
			next.ServeHTTP(w, r)
			return
		}

		win.mu.Lock()
		now := time.Now()

		// Sliding window: if the current time is past resetAt, clear counters
		// and start a fresh window.
		if now.After(win.resetAt) {
			win.counters = make(map[string]int)
			win.resetAt = now.Add(rl.windowSize)
		}

		count := win.counters[userID]
		if count >= limit {
			// Rate limit exceeded.
			retryAfter := int(time.Until(win.resetAt).Seconds())
			if retryAfter < 1 {
				retryAfter = 1
			}
			resetUnix := win.resetAt.Unix()
			win.mu.Unlock()

			// Set rate limit headers on the 429 response.
			w.Header().Set("X-RateLimit-Limit", strconv.Itoa(limit))
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(resetUnix, 10))
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			api.WriteError(w, api_error.ErrRateLimited("rate limit exceeded", retryAfter))
			return
		}

		// Under limit — increment counter, set headers, and pass through.
		newCount := count + 1
		win.counters[userID] = newCount
		remaining := limit - newCount
		resetUnix := win.resetAt.Unix()
		win.mu.Unlock()

		w.Header().Set("X-RateLimit-Limit", strconv.Itoa(limit))
		w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(resetUnix, 10))

		next.ServeHTTP(w, r)
	})
}
