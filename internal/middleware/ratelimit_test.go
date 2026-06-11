package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"
)

// ---- RateLimiter: Under limit ----

func TestRateLimiter_UnderLimit(t *testing.T) {
	rl := NewRateLimiter(time.Minute)
	rl.AddLimit("requests_per_minute", 10)

	handler := rl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for i := 0; i < 10; i++ {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req = req.WithContext(context.WithValue(req.Context(), CtxKeyUserID, "user-1"))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("request %d: expected 200, got %d", i+1, rec.Code)
		}

		expectedRemaining := strconv.Itoa(10 - (i + 1))
		if got := rec.Header().Get("X-RateLimit-Remaining"); got != expectedRemaining {
			t.Errorf("request %d: X-RateLimit-Remaining = %s, want %s", i+1, got, expectedRemaining)
		}

		if got := rec.Header().Get("X-RateLimit-Limit"); got != "10" {
			t.Errorf("request %d: X-RateLimit-Limit = %s, want 10", i+1, got)
		}

		if got := rec.Header().Get("X-RateLimit-Reset"); got == "" {
			t.Errorf("request %d: X-RateLimit-Reset is empty", i+1)
		}
	}
}

// ---- RateLimiter: Exceeded ----

func TestRateLimiter_Exceeded(t *testing.T) {
	rl := NewRateLimiter(time.Minute)
	rl.AddLimit("requests_per_minute", 10)

	handler := rl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Send 10 requests to exhaust the limit.
	for i := 0; i < 10; i++ {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req = req.WithContext(context.WithValue(req.Context(), CtxKeyUserID, "user-1"))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
	}

	// 11th request must return 429.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(context.WithValue(req.Context(), CtxKeyUserID, "user-1"))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Errorf("11th request: expected 429, got %d", rec.Code)
	}

	if got := rec.Header().Get("Retry-After"); got == "" || got == "0" {
		t.Errorf("429 response: Retry-After missing or zero, got %q", got)
	}

	if got := rec.Header().Get("X-RateLimit-Remaining"); got != "0" {
		t.Errorf("429 response: X-RateLimit-Remaining = %s, want 0", got)
	}

	if got := rec.Header().Get("X-RateLimit-Limit"); got != "10" {
		t.Errorf("429 response: X-RateLimit-Limit = %s, want 10", got)
	}

	if got := rec.Header().Get("X-RateLimit-Reset"); got == "" {
		t.Error("429 response: X-RateLimit-Reset missing")
	}
}

// ---- RateLimiter: Window reset ----

func TestRateLimiter_WindowReset(t *testing.T) {
	windowSize := 100 * time.Millisecond
	rl := NewRateLimiter(windowSize)
	rl.AddLimit("requests_per_minute", 2)

	handler := rl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Exhaust the limit.
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req = req.WithContext(context.WithValue(req.Context(), CtxKeyUserID, "user-1"))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: expected 200, got %d", i+1, rec.Code)
		}
	}

	// Should be rate limited now.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(context.WithValue(req.Context(), CtxKeyUserID, "user-1"))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after limit, got %d", rec.Code)
	}

	// Wait for window to reset.
	time.Sleep(windowSize + 50*time.Millisecond)

	// Should be allowed again — counter resets to 0.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(context.WithValue(req.Context(), CtxKeyUserID, "user-1"))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("after reset: expected 200, got %d", rec.Code)
	}

	if got := rec.Header().Get("X-RateLimit-Remaining"); got != "1" {
		t.Errorf("after reset: X-RateLimit-Remaining = %s, want 1", got)
	}
}

// ---- RateLimiter: Different users independent ----

func TestRateLimiter_DifferentUsersIndependent(t *testing.T) {
	rl := NewRateLimiter(time.Minute)
	rl.AddLimit("requests_per_minute", 2)

	handler := rl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// User 1 exhausts limit.
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req = req.WithContext(context.WithValue(req.Context(), CtxKeyUserID, "user-1"))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("user-1 request %d: expected 200, got %d", i+1, rec.Code)
		}
	}

	// User 1 is rate limited.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(context.WithValue(req.Context(), CtxKeyUserID, "user-1"))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("user-1 3rd request: expected 429, got %d", rec.Code)
	}

	// User 2 is independent — gets their own counter starting at 0.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(context.WithValue(req.Context(), CtxKeyUserID, "user-2"))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("user-2: expected 200, got %d", rec.Code)
	}

	if got := rec.Header().Get("X-RateLimit-Remaining"); got != "1" {
		t.Errorf("user-2: X-RateLimit-Remaining = %s, want 1", got)
	}
}

// ---- RateLimiter: No user ID ----

func TestRateLimiter_NoUserID(t *testing.T) {
	rl := NewRateLimiter(time.Minute)
	rl.AddLimit("requests_per_minute", 1)

	handler := rl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// No user ID in context → pass through without rate limiting.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("no user ID: expected 200, got %d", rec.Code)
	}
}

// ---- RateLimiter: No limit configured ----

func TestRateLimiter_NoLimitConfigured(t *testing.T) {
	rl := NewRateLimiter(time.Minute)
	// No AddLimit call — no bucket configured.

	handler := rl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(context.WithValue(req.Context(), CtxKeyUserID, "user-1"))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("no limit configured: expected 200, got %d", rec.Code)
	}
}

// ---- RateLimiter: Concurrent requests don't corrupt counters ----

func TestRateLimiter_ConcurrentRequests(t *testing.T) {
	rl := NewRateLimiter(time.Minute)
	rl.AddLimit("requests_per_minute", 100)

	handler := rl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	var wg sync.WaitGroup
	numRequests := 100
	results := make(chan int, numRequests)

	for i := 0; i < numRequests; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req = req.WithContext(context.WithValue(req.Context(), CtxKeyUserID, "user-1"))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			results <- rec.Code
		}()
	}

	wg.Wait()
	close(results)

	passCount := 0
	limitedCount := 0
	for code := range results {
		switch code {
		case http.StatusOK:
			passCount++
		case http.StatusTooManyRequests:
			limitedCount++
		default:
			t.Errorf("unexpected status code: %d", code)
		}
	}

	if passCount != 100 {
		t.Errorf("expected 100 passes with limit=100, got %d passes and %d limited", passCount, limitedCount)
	}
}

// ---- Helper: context value type mismatch ----

func TestRateLimiter_ContextValueWrongType(t *testing.T) {
	rl := NewRateLimiter(time.Minute)
	rl.AddLimit("requests_per_minute", 1)

	handler := rl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Wrong type (int instead of string) → pass through.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(context.WithValue(req.Context(), CtxKeyUserID, 42))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("wrong context type: expected 200, got %d", rec.Code)
	}
}

// ---- Test: NewRateLimiter initializes maps ----

func TestNewRateLimiter_InitialState(t *testing.T) {
	rl := NewRateLimiter(30 * time.Second)
	if rl == nil {
		t.Fatal("NewRateLimiter returned nil")
	}
	if rl.windows == nil {
		t.Error("windows map is nil")
	}
	if rl.limits == nil {
		t.Error("limits map is nil")
	}
	if rl.windowSize != 30*time.Second {
		t.Errorf("windowSize = %v, want 30s", rl.windowSize)
	}
}

// ---- Test: AddLimit multiple buckets ----

func TestRateLimiter_AddLimit_MultipleBuckets(t *testing.T) {
	rl := NewRateLimiter(time.Minute)
	rl.AddLimit("requests_per_minute", 10)
	rl.AddLimit("token_usage_per_day", 1000)

	rl.mu.RLock()
	defer rl.mu.RUnlock()

	if rl.limits["requests_per_minute"] != 10 {
		t.Errorf("requests_per_minute limit = %d, want 10", rl.limits["requests_per_minute"])
	}
	if rl.limits["token_usage_per_day"] != 1000 {
		t.Errorf("token_usage_per_day limit = %d, want 1000", rl.limits["token_usage_per_day"])
	}
	if rl.windows["requests_per_minute"] == nil {
		t.Error("requests_per_minute window is nil")
	}
	if rl.windows["token_usage_per_day"] == nil {
		t.Error("token_usage_per_day window is nil")
	}
}

// ---- Test: Custom bucket name ----

func TestRateLimiter_CustomBucket(t *testing.T) {
	rl := NewRateLimiter(time.Minute)
	rl.AddLimit("custom_rpm", 1)

	handler := rl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// "custom_rpm" is not the default bucket — no limit applies.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(context.WithValue(req.Context(), CtxKeyUserID, "user-1"))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("custom bucket (not default): expected 200, got %d", rec.Code)
	}
}
