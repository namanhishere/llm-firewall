package middleware

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/local-ai-gateway/internal/types"
)

// --- Test helpers ---

// newMockServer creates an httptest server with the given status code, response body,
// and an optional request counter pointer.
func newMockServer(status int, body string, counter *int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if counter != nil {
			atomic.AddInt32(counter, 1)
		}
		w.WriteHeader(status)
		if body != "" {
			w.Write([]byte(body))
		}
	}))
}

// newTestProvider creates a types.Provider for testing.
func newTestProvider(name, baseURL string, priority int, enabled bool, models map[string]string) *types.Provider {
	return &types.Provider{
		Name:             name,
		BaseURL:          baseURL,
		Enabled:          enabled,
		ModelMapping:     models,
		FallbackPriority: priority,
	}
}

// newTestRouter creates a ProviderRouter with short TTLs for fast tests.
// SSRF egress checks are disabled by default for test mock servers.
func newTestRouter(providers []*types.Provider) *ProviderRouter {
	r := NewProviderRouter(providers, false)
	r.healthTTL = 100 * time.Millisecond
	r.circuitTTL = 200 * time.Millisecond
	return r
}

// newTestRouterWithEgress creates a ProviderRouter with SSRF egress checks enabled.
// Use this only for SSRF validation tests.
func newTestRouterWithEgress(providers []*types.Provider) *ProviderRouter {
	r := NewProviderRouter(providers, true)
	r.healthTTL = 100 * time.Millisecond
	r.circuitTTL = 200 * time.Millisecond
	return r
}

// ============================================================================
// Route tests
// ============================================================================

func TestProviderRoute_FindsCorrectProvider(t *testing.T) {
	ts1 := newMockServer(200, "", nil)
	defer ts1.Close()
	ts2 := newMockServer(200, "", nil)
	defer ts2.Close()

	p1 := newTestProvider("anthropic", ts1.URL, 1, true,
		map[string]string{"claude-sonnet-4-20250514": "claude-sonnet-4-20250514"})
	p2 := newTestProvider("openai", ts2.URL, 2, true,
		map[string]string{"gpt-4o": "gpt-4o"})

	router := newTestRouter([]*types.Provider{p1, p2})

	// Route "claude-sonnet-4-20250514" should return p1.
	got, err := router.Route("claude-sonnet-4-20250514")
	if err != nil {
		t.Fatalf("Route() error = %v", err)
	}
	if got.Name != "anthropic" {
		t.Fatalf("Route() = %s, want anthropic", got.Name)
	}

	// Route "gpt-4o" should return p2.
	got, err = router.Route("gpt-4o")
	if err != nil {
		t.Fatalf("Route() error = %v", err)
	}
	if got.Name != "openai" {
		t.Fatalf("Route() = %s, want openai", got.Name)
	}
}

func TestProviderRoute_ReturnsErrorForUnknownModel(t *testing.T) {
	ts := newMockServer(200, "", nil)
	defer ts.Close()

	p := newTestProvider("test", ts.URL, 1, true,
		map[string]string{"known-model": "known-model"})
	router := newTestRouter([]*types.Provider{p})

	_, err := router.Route("nonexistent-model")
	if err == nil {
		t.Fatal("Route() expected error for unknown model, got nil")
	}
}

func TestProviderRoute_DisabledProviderSkipped(t *testing.T) {
	ts1 := newMockServer(200, "", nil)
	defer ts1.Close()
	ts2 := newMockServer(200, "", nil)
	defer ts2.Close()

	p1 := newTestProvider("primary", ts1.URL, 1, false, // disabled
		map[string]string{"shared-model": "shared-model"})
	p2 := newTestProvider("fallback", ts2.URL, 2, true,
		map[string]string{"shared-model": "shared-model"})

	router := newTestRouter([]*types.Provider{p1, p2})

	got, err := router.Route("shared-model")
	if err != nil {
		t.Fatalf("Route() error = %v", err)
	}
	if got.Name != "fallback" {
		t.Fatalf("Route() = %s, want fallback (primary was disabled)", got.Name)
	}
}

func TestProviderRoute_PrimaryUnhealthyFallsBack(t *testing.T) {
	// Primary returns 503, fallback returns 200.
	var primaryReqs int32
	ts1 := newMockServer(503, "", &primaryReqs)
	defer ts1.Close()
	var fallbackReqs int32
	ts2 := newMockServer(200, "", &fallbackReqs)
	defer ts2.Close()

	p1 := newTestProvider("primary", ts1.URL, 1, true,
		map[string]string{"shared-model": "shared-model"})
	p2 := newTestProvider("fallback", ts2.URL, 2, true,
		map[string]string{"shared-model": "shared-model"})

	router := newTestRouter([]*types.Provider{p1, p2})

	got, err := router.Route("shared-model")
	if err != nil {
		t.Fatalf("Route() error = %v", err)
	}
	if got.Name != "fallback" {
		t.Fatalf("Route() = %s, want fallback (primary was unhealthy)", got.Name)
	}

	// Primary should have been health-checked (once).
	if atomic.LoadInt32(&primaryReqs) != 1 {
		t.Fatalf("primary request count = %d, want 1", primaryReqs)
	}
}

func TestProviderRoute_CircuitBreakerOpensAfter3Failures(t *testing.T) {
	// Primary returns 503 consistently.
	var primaryReqs int32
	ts1 := newMockServer(503, "", &primaryReqs)
	defer ts1.Close()
	ts2 := newMockServer(200, "", nil)
	defer ts2.Close()

	p1 := newTestProvider("primary", ts1.URL, 1, true,
		map[string]string{"circuit-test": "circuit-test"})
	p2 := newTestProvider("fallback", ts2.URL, 2, true,
		map[string]string{"circuit-test": "circuit-test"})

	router := newTestRouter([]*types.Provider{p1, p2})
	// Set short circuit TTL for fast test.
	router.circuitTTL = 100 * time.Millisecond
	router.healthTTL = 0 // Disable cache so each call triggers HTTP.

	// First 3 Route() calls should trigger health checks on primary (all failing).
	for i := 0; i < 3; i++ {
		got, err := router.Route("circuit-test")
		if err != nil {
			t.Fatalf("Route() call %d error = %v", i, err)
		}
		if got.Name != "fallback" {
			t.Fatalf("Route() call %d = %s, want fallback", i, got.Name)
		}
	}

	// After 3 failures, primary should be StateUnhealthy (circuit open).
	stats := router.GetLatencyStats()
	primaryStat := stats["primary"]
	if primaryStat.State != StateUnhealthy {
		t.Fatalf("primary state = %v, want StateUnhealthy", primaryStat.State)
	}
	if primaryStat.ConsecutiveFails < 3 {
		t.Fatalf("primary consecutive fails = %d, want >= 3", primaryStat.ConsecutiveFails)
	}

	// Now Route() should skip primary entirely (no additional health check).
	reqsBefore := atomic.LoadInt32(&primaryReqs)
	got, err := router.Route("circuit-test")
	if err != nil {
		t.Fatalf("Route() error = %v", err)
	}
	if got.Name != "fallback" {
		t.Fatalf("Route() = %s, want fallback", got.Name)
	}
	reqsAfter := atomic.LoadInt32(&primaryReqs)
	if reqsAfter != reqsBefore {
		t.Fatalf("circuit breaker should skip HTTP check, but primary req count went from %d to %d",
			reqsBefore, reqsAfter)
	}
}

func TestProviderRoute_CircuitBreakerResetsAfterCooldown(t *testing.T) {
	var primaryReqs int32
	ts1 := newMockServer(200, "", &primaryReqs) // Now healthy.
	defer ts1.Close()

	p1 := newTestProvider("primary", ts1.URL, 1, true,
		map[string]string{"retry-test": "retry-test"})

	router := newTestRouter([]*types.Provider{p1})
	router.circuitTTL = 50 * time.Millisecond
	router.healthTTL = 0

	// Manually set provider to Unhealthy with cooldown in the past.
	router.mu.Lock()
	router.stats["primary"] = &ProviderStats{
		State:    StateUnhealthy,
		LastCheck: time.Now().Add(-100 * time.Millisecond), // cooldown expired
		ConsecutiveFails: 3,
	}
	router.mu.Unlock()

	// Now Route should succeed because the cooldown is expired and the server is healthy.
	got, err := router.Route("retry-test")
	if err != nil {
		t.Fatalf("Route() error after cooldown = %v", err)
	}
	if got.Name != "primary" {
		t.Fatalf("Route() = %s, want primary", got.Name)
	}

	// After success, state should be back to Healthy.
	stats := router.GetLatencyStats()
	if stats["primary"].State != StateHealthy {
		t.Fatalf("primary state after recovery = %v, want StateHealthy", stats["primary"].State)
	}
	if stats["primary"].ConsecutiveFails != 0 {
		t.Fatalf("primary consecutive fails after recovery = %d, want 0", stats["primary"].ConsecutiveFails)
	}
}

func TestProviderRoute_NoHealthyProviderReturnsError(t *testing.T) {
	ts1 := newMockServer(503, "", nil)
	defer ts1.Close()
	ts2 := newMockServer(503, "", nil)
	defer ts2.Close()

	p1 := newTestProvider("p1", ts1.URL, 1, true,
		map[string]string{"no-healthy": "no-healthy"})
	p2 := newTestProvider("p2", ts2.URL, 2, true,
		map[string]string{"no-healthy": "no-healthy"})

	router := newTestRouter([]*types.Provider{p1, p2})
	router.healthTTL = 0

	_, err := router.Route("no-healthy")
	if err == nil {
		t.Fatal("Route() expected error when no healthy provider is available, got nil")
	}
}

// ============================================================================
// HealthCheck tests
// ============================================================================

func TestProviderHealthCheck_SuccessfulCheck(t *testing.T) {
	var reqCount int32
	ts := newMockServer(200, "", &reqCount)
	defer ts.Close()

	p := newTestProvider("healthy", ts.URL, 1, true, nil)
	router := newTestRouter([]*types.Provider{p})
	router.healthTTL = 0

	err := router.HealthCheck(p)
	if err != nil {
		t.Fatalf("HealthCheck() error = %v", err)
	}

	stats := router.GetLatencyStats()
	if stats["healthy"].State != StateHealthy {
		t.Fatalf("state = %v, want StateHealthy", stats["healthy"].State)
	}
	if stats["healthy"].ConsecutiveFails != 0 {
		t.Fatalf("consecutive fails = %d, want 0", stats["healthy"].ConsecutiveFails)
	}
	if atomic.LoadInt32(&reqCount) != 1 {
		t.Fatalf("request count = %d, want 1", reqCount)
	}
}

func TestProviderHealthCheck_CachesResult(t *testing.T) {
	var reqCount int32
	ts := newMockServer(200, "", &reqCount)
	defer ts.Close()

	p := newTestProvider("cached", ts.URL, 1, true, nil)
	router := newTestRouter([]*types.Provider{p})
	// Use a reasonably long TTL so cache is effective.
	router.healthTTL = 1 * time.Second

	// First check — should make HTTP request.
	err := router.HealthCheck(p)
	if err != nil {
		t.Fatalf("first HealthCheck() error = %v", err)
	}
	if atomic.LoadInt32(&reqCount) != 1 {
		t.Fatalf("after first check: request count = %d, want 1", reqCount)
	}

	// Second check immediately — should use cache (no HTTP request).
	err = router.HealthCheck(p)
	if err != nil {
		t.Fatalf("second HealthCheck() error = %v", err)
	}
	if atomic.LoadInt32(&reqCount) != 1 {
		t.Fatalf("after second check: request count = %d, want 1 (cached)", reqCount)
	}
}

func TestProviderHealthCheck_CacheExpiresAfterTTL(t *testing.T) {
	var reqCount int32
	ts := newMockServer(200, "", &reqCount)
	defer ts.Close()

	p := newTestProvider("expire", ts.URL, 1, true, nil)
	router := newTestRouter([]*types.Provider{p})
	router.healthTTL = 50 * time.Millisecond

	// First check.
	_ = router.HealthCheck(p)
	if atomic.LoadInt32(&reqCount) != 1 {
		t.Fatalf("after first check: request count = %d, want 1", reqCount)
	}

	// Wait for cache to expire.
	time.Sleep(100 * time.Millisecond)

	// Second check — cache expired, should make new HTTP request.
	_ = router.HealthCheck(p)
	if atomic.LoadInt32(&reqCount) != 2 {
		t.Fatalf("after cache expiry: request count = %d, want 2", reqCount)
	}
}

func TestProviderHealthCheck_Non2xxIsFailure(t *testing.T) {
	statuses := []int{301, 400, 404, 500, 502, 503}
	for _, status := range statuses {
		t.Run(fmt.Sprintf("status_%d", status), func(t *testing.T) {
			ts := newMockServer(status, "", nil)
			defer ts.Close()

			p := newTestProvider("fail", ts.URL, 1, true, nil)
			router := newTestRouter([]*types.Provider{p})
			router.healthTTL = 0

			err := router.HealthCheck(p)
			if err == nil {
				t.Fatalf("HealthCheck() for status %d expected error, got nil", status)
			}
		})
	}
}

func TestProviderHealthCheck_All2xxAreHealthy(t *testing.T) {
	statuses := []int{200, 201, 202, 204, 299}
	for _, status := range statuses {
		t.Run(fmt.Sprintf("status_%d", status), func(t *testing.T) {
			ts := newMockServer(status, "", nil)
			defer ts.Close()

			p := newTestProvider("healthy", ts.URL, 1, true, nil)
			router := newTestRouter([]*types.Provider{p})
			router.healthTTL = 0

			err := router.HealthCheck(p)
			if err != nil {
				t.Fatalf("HealthCheck() error = %v", err)
			}

			stats := router.GetLatencyStats()
			if stats["healthy"].State != StateHealthy {
				t.Fatalf("for status %d: state = %v, want StateHealthy", status, stats["healthy"].State)
			}
		})
	}
}

func TestProviderHealthCheck_NetworkErrorRecorded(t *testing.T) {
	// Use a non-existent server to trigger a connection error.
	p := newTestProvider("netfail", "http://127.0.0.1:1", 1, true, nil)
	router := newTestRouter([]*types.Provider{p})
	router.healthTTL = 0

	err := router.HealthCheck(p)
	if err == nil {
		t.Fatal("HealthCheck() expected network error, got nil")
	}

	stats := router.GetLatencyStats()
	if stats["netfail"].ConsecutiveFails != 1 {
		t.Fatalf("consecutive fails = %d, want 1", stats["netfail"].ConsecutiveFails)
	}
	if stats["netfail"].State != StateDegraded {
		t.Fatalf("state = %v, want StateDegraded", stats["netfail"].State)
	}
}

func TestProviderHealthCheck_InvalidURL(t *testing.T) {
	p := newTestProvider("badurl", "://invalid", 1, true, nil)
	router := newTestRouter([]*types.Provider{p})
	router.healthTTL = 0

	err := router.HealthCheck(p)
	if err == nil {
		t.Fatal("HealthCheck() expected error for invalid URL, got nil")
	}
}

func TestProviderHealthCheck_DegradedAfter1Failure_UnhealthyAfter3(t *testing.T) {
	var reqCount int32
	ts := newMockServer(503, "", &reqCount)
	defer ts.Close()

	p := newTestProvider("degrade", ts.URL, 1, true, nil)
	router := newTestRouter([]*types.Provider{p})
	router.healthTTL = 0
	router.circuitTTL = 100 * time.Millisecond

	// Failure 1 → Degraded.
	_ = router.HealthCheck(p)
	stats := router.GetLatencyStats()
	if stats["degrade"].State != StateDegraded {
		t.Fatalf("after 1 fail: state = %v, want StateDegraded", stats["degrade"].State)
	}
	if stats["degrade"].ConsecutiveFails != 1 {
		t.Fatalf("after 1 fail: consecutive fails = %d, want 1", stats["degrade"].ConsecutiveFails)
	}

	// Failure 2 → still Degraded.
	_ = router.HealthCheck(p)
	stats = router.GetLatencyStats()
	if stats["degrade"].State != StateDegraded {
		t.Fatalf("after 2 fails: state = %v, want StateDegraded", stats["degrade"].State)
	}
	if stats["degrade"].ConsecutiveFails != 2 {
		t.Fatalf("after 2 fails: consecutive fails = %d, want 2", stats["degrade"].ConsecutiveFails)
	}

	// Failure 3 → Unhealthy (circuit open).
	_ = router.HealthCheck(p)
	stats = router.GetLatencyStats()
	if stats["degrade"].State != StateUnhealthy {
		t.Fatalf("after 3 fails: state = %v, want StateUnhealthy", stats["degrade"].State)
	}
	if stats["degrade"].ConsecutiveFails != 3 {
		t.Fatalf("after 3 fails: consecutive fails = %d, want 3", stats["degrade"].ConsecutiveFails)
	}

	// Circuit open — no additional HTTP requests during cooldown.
	reqsBefore := atomic.LoadInt32(&reqCount)
	_ = router.HealthCheck(p)
	if atomic.LoadInt32(&reqCount) != reqsBefore {
		t.Fatal("circuit breaker open but HTTP request was still made")
	}
}

func TestProviderHealthCheck_UsesHEADMethod(t *testing.T) {
	var method string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method = r.Method
		w.WriteHeader(200)
	}))
	defer ts.Close()

	p := newTestProvider("headtest", ts.URL, 1, true, nil)
	router := newTestRouter([]*types.Provider{p})
	router.healthTTL = 0

	_ = router.HealthCheck(p)
	if method != http.MethodHead {
		t.Fatalf("health check method = %s, want %s", method, http.MethodHead)
	}
}

// ============================================================================
// Latency stats tests
// ============================================================================

func TestProviderStats_LatencyRecorded(t *testing.T) {
	ts := newMockServer(200, "", nil)
	defer ts.Close()

	p := newTestProvider("latency", ts.URL, 1, true, nil)
	router := newTestRouter([]*types.Provider{p})
	router.healthTTL = 0

	_ = router.HealthCheck(p)

	stats := router.GetLatencyStats()
	if stats["latency"].AvgLatency <= 0 {
		t.Fatal("AvgLatency should be > 0 after health check")
	}
	if stats["latency"].LastCheck.IsZero() {
		t.Fatal("LastCheck should be set after health check")
	}
}

func TestProviderStats_LatencyMovingAverageCappedAt10(t *testing.T) {
	ts := newMockServer(200, "", nil)
	defer ts.Close()

	p := newTestProvider("moving-avg", ts.URL, 1, true, nil)
	router := newTestRouter([]*types.Provider{p})
	router.healthTTL = 0

	// Record 15 samples by checking 15 times (cache disabled).
	for i := 0; i < 15; i++ {
		_ = router.HealthCheck(p)
	}

	// Verify only last 10 samples are used for the average.
	router.mu.RLock()
	samples := router.latencySamples["moving-avg"]
	router.mu.RUnlock()

	if len(samples) > 10 {
		t.Fatalf("latency samples count = %d, want <= 10", len(samples))
	}

	// AvgLatency should be computed.
	stats := router.GetLatencyStats()
	if stats["moving-avg"].AvgLatency <= 0 {
		t.Fatal("AvgLatency should be > 0")
	}
}

// ============================================================================
// UpdateProviders tests
// ============================================================================

func TestProviderRouter_UpdateProvidersAtomicallySwaps(t *testing.T) {
	ts1 := newMockServer(200, "", nil)
	defer ts1.Close()
	ts2 := newMockServer(200, "", nil)
	defer ts2.Close()

	p1 := newTestProvider("p1", ts1.URL, 1, true,
		map[string]string{"model-a": "model-a"})
	p2 := newTestProvider("p2", ts2.URL, 2, true,
		map[string]string{"model-b": "model-b"})

	router := newTestRouter([]*types.Provider{p1})

	// model-a maps to p1.
	got, _ := router.Route("model-a")
	if got.Name != "p1" {
		t.Fatalf("before update: Route(model-a) = %s, want p1", got.Name)
	}

	// model-b should not be found.
	_, err := router.Route("model-b")
	if err == nil {
		t.Fatal("model-b should not be found before update")
	}

	// Swap providers.
	router.UpdateProviders([]*types.Provider{p2})

	// model-a should no longer be found.
	_, err = router.Route("model-a")
	if err == nil {
		t.Fatal("model-a should not be found after update")
	}

	// model-b should now map to p2.
	got, err = router.Route("model-b")
	if err != nil {
		t.Fatalf("model-b should be found after update: %v", err)
	}
	if got.Name != "p2" {
		t.Fatalf("after update: Route(model-b) = %s, want p2", got.Name)
	}
}

func TestProviderRouter_UpdateProvidersPreservesStats(t *testing.T) {
	ts := newMockServer(200, "", nil)
	defer ts.Close()

	p := newTestProvider("persistent", ts.URL, 1, true,
		map[string]string{"m": "m"})
	router := newTestRouter([]*types.Provider{p})
	router.healthTTL = 0

	// Perform a health check to populate stats.
	_ = router.HealthCheck(p)
	statsBefore := router.GetLatencyStats()
	if statsBefore["persistent"].LastCheck.IsZero() {
		t.Fatal("LastCheck should be set before update")
	}

	// Update with same provider — stats should be preserved.
	router.UpdateProviders([]*types.Provider{p})
	statsAfter := router.GetLatencyStats()
	if statsAfter["persistent"].LastCheck.IsZero() {
		t.Fatal("LastCheck should be preserved after update")
	}
}

// ============================================================================
// DisableProvider tests
// ============================================================================

func TestProviderRouter_DisableProviderSkipsInRoute(t *testing.T) {
	ts1 := newMockServer(200, "", nil)
	defer ts1.Close()
	ts2 := newMockServer(200, "", nil)
	defer ts2.Close()

	p1 := newTestProvider("kill-me", ts1.URL, 1, true,
		map[string]string{"model": "model"})
	p2 := newTestProvider("survivor", ts2.URL, 2, true,
		map[string]string{"model": "model"})

	router := newTestRouter([]*types.Provider{p1, p2})

	// Before disabling: Route returns p1.
	got, _ := router.Route("model")
	if got.Name != "kill-me" {
		t.Fatalf("before disable: Route(model) = %s, want kill-me", got.Name)
	}

	// Disable p1.
	router.DisableProvider("kill-me")

	// After disabling: Route returns p2.
	got, err := router.Route("model")
	if err != nil {
		t.Fatalf("Route() after disable error = %v", err)
	}
	if got.Name != "survivor" {
		t.Fatalf("after disable: Route(model) = %s, want survivor", got.Name)
	}
}

func TestProviderRouter_DisableProvider_NonexistentNameNoOp(t *testing.T) {
	ts := newMockServer(200, "", nil)
	defer ts.Close()

	p := newTestProvider("real", ts.URL, 1, true,
		map[string]string{"m": "m"})
	router := newTestRouter([]*types.Provider{p})

	// Disabling a non-existent provider should not panic.
	router.DisableProvider("does-not-exist")

	// The real provider should still be routable.
	got, err := router.Route("m")
	if err != nil {
		t.Fatalf("Route() after disabling nonexistent provider error = %v", err)
	}
	if got.Name != "real" {
		t.Fatalf("Route() = %s, want real", got.Name)
	}
}

// ============================================================================
// GetLatencyStats tests
// ============================================================================

func TestProviderRouter_GetLatencyStatsReturnsCopy(t *testing.T) {
	ts := newMockServer(200, "", nil)
	defer ts.Close()

	p := newTestProvider("copy-test", ts.URL, 1, true, nil)
	router := newTestRouter([]*types.Provider{p})
	router.healthTTL = 0

	_ = router.HealthCheck(p)

	copy1 := router.GetLatencyStats()
	copy2 := router.GetLatencyStats()

	// Modify copy1 — should not affect copy2 or the router's internal state.
	copy1["copy-test"] = ProviderStats{State: StateUnhealthy}

	if copy2["copy-test"].State != StateHealthy {
		t.Fatal("modifying returned copy affected another returned copy")
	}
	if router.stats["copy-test"].State != StateHealthy {
		t.Fatal("modifying returned copy affected internal state")
	}
}

// ============================================================================
// Provider sorting tests
// ============================================================================

func TestProviderRouter_SortsByFallbackPriority(t *testing.T) {
	ts1 := newMockServer(200, "", nil)
	defer ts1.Close()
	ts2 := newMockServer(200, "", nil)
	defer ts2.Close()
	ts3 := newMockServer(200, "", nil)
	defer ts3.Close()

	p1 := newTestProvider("low", ts1.URL, 3, true, nil)
	p2 := newTestProvider("high", ts2.URL, 1, true, nil)
	p3 := newTestProvider("mid", ts3.URL, 2, true, nil)

	router := newTestRouter([]*types.Provider{p1, p2, p3}) // unsorted input

	router.mu.RLock()
	defer router.mu.RUnlock()

	if len(router.providers) != 3 {
		t.Fatalf("provider count = %d, want 3", len(router.providers))
	}
	if router.providers[0].Name != "high" {
		t.Fatalf("providers[0] = %s, want high", router.providers[0].Name)
	}
	if router.providers[1].Name != "mid" {
		t.Fatalf("providers[1] = %s, want mid", router.providers[1].Name)
	}
	if router.providers[2].Name != "low" {
		t.Fatalf("providers[2] = %s, want low", router.providers[2].Name)
	}
}

// ============================================================================
// RouteMiddleware tests
// ============================================================================

func TestProviderRouter_RouteMiddlewareAttachesProvider(t *testing.T) {
	ts := newMockServer(200, "", nil)
	defer ts.Close()

	p := newTestProvider("mw-test", ts.URL, 1, true,
		map[string]string{"claude-sonnet": "claude-sonnet"})

	router := newTestRouter([]*types.Provider{p})

	var capturedProvider *types.Provider
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prov, ok := GetProviderFromContext(r.Context())
		if !ok {
			t.Error("provider not found in context")
			return
		}
		capturedProvider = prov
		w.WriteHeader(200)
	})

	handler := router.RouteMiddleware(next)

	body := `{"model":"claude-sonnet","messages":[{"role":"user","content":"hello"}]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader([]byte(body)))
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if capturedProvider == nil {
		t.Fatal("capturedProvider is nil")
	}
	if capturedProvider.Name != "mw-test" {
		t.Fatalf("provider name = %s, want mw-test", capturedProvider.Name)
	}
}

func TestProviderRouter_RouteMiddleware_EmptyBodyPassesThrough(t *testing.T) {
	ts := newMockServer(200, "", nil)
	defer ts.Close()

	p := newTestProvider("empty-test", ts.URL, 1, true,
		map[string]string{"m": "m"})

	router := newTestRouter([]*types.Provider{p})

	nextCalled := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		// Body should be readable downstream.
		body, _ := io.ReadAll(r.Body)
		if len(body) != 0 {
			t.Fatalf("empty body expected, got %d bytes", len(body))
		}
		w.WriteHeader(200)
	})

	handler := router.RouteMiddleware(next)

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader([]byte{}))
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if !nextCalled {
		t.Fatal("next handler was not called for empty body")
	}
	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
}

func TestProviderRouter_RouteMiddleware_BodyWithoutModelPassesThrough(t *testing.T) {
	ts := newMockServer(200, "", nil)
	defer ts.Close()

	p := newTestProvider("no-model", ts.URL, 1, true,
		map[string]string{"m": "m"})

	router := newTestRouter([]*types.Provider{p})

	nextCalled := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(200)
	})

	handler := router.RouteMiddleware(next)

	body := `{"messages":[{"role":"user","content":"hello"}]}` // no "model" field
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader([]byte(body)))
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if !nextCalled {
		t.Fatal("next handler was not called for body without model")
	}
	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
}

func TestProviderRouter_RouteMiddleware_InvalidJSONPassesThrough(t *testing.T) {
	ts := newMockServer(200, "", nil)
	defer ts.Close()

	p := newTestProvider("badj", ts.URL, 1, true,
		map[string]string{"m": "m"})

	router := newTestRouter([]*types.Provider{p})

	nextCalled := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(200)
	})

	handler := router.RouteMiddleware(next)

	body := `not json`
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader([]byte(body)))
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if !nextCalled {
		t.Fatal("next handler was not called for invalid JSON")
	}
	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
}

func TestProviderRouter_RouteMiddleware_RoutingFailureReturns502(t *testing.T) {
	p := newTestProvider("none", "http://127.0.0.1:9", 1, true,
		map[string]string{})
	router := newTestRouter([]*types.Provider{p})

	nextCalled := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
	})

	handler := router.RouteMiddleware(next)

	body := `{"model":"unknown-model"}`
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader([]byte(body)))
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if nextCalled {
		t.Fatal("next handler should NOT be called on routing failure")
	}
	if rec.Code != 502 {
		t.Fatalf("status = %d, want 502", rec.Code)
	}

	// Verify JSON error response format.
	var errResp struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("failed to unmarshal error response: %v", err)
	}
	if errResp.Error.Code != "provider_unavailable" {
		t.Fatalf("error code = %s, want provider_unavailable", errResp.Error.Code)
	}
}

func TestProviderRouter_RouteMiddleware_BodyBufferedForDownstream(t *testing.T) {
	ts := newMockServer(200, "", nil)
	defer ts.Close()

	p := newTestProvider("buffer-test", ts.URL, 1, true,
		map[string]string{"gpt-4": "gpt-4"})

	router := newTestRouter([]*types.Provider{p})

	originalBody := `{"model":"gpt-4","temperature":0.7,"messages":[{"role":"user","content":"test"}]}`

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Downstream should be able to read the full body.
		bodyBytes, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("downstream body read error: %v", err)
			return
		}
		if string(bodyBytes) != originalBody {
			t.Fatalf("downstream body = %q, want %q", string(bodyBytes), originalBody)
		}
		w.WriteHeader(200)
	})

	handler := router.RouteMiddleware(next)

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader([]byte(originalBody)))
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)
}

// ============================================================================
// Concurrent access tests
// ============================================================================

func TestProviderRouter_ConcurrentRouteAndUpdate(t *testing.T) {
	ts := newMockServer(200, "", nil)
	defer ts.Close()

	p := newTestProvider("concurrent", ts.URL, 1, true,
		map[string]string{"m": "m"})
	router := newTestRouter([]*types.Provider{p})
	router.healthTTL = 1 * time.Second // long cache for concurrency safety.

	done := make(chan struct{})

	// Concurrent readers.
	for i := 0; i < 10; i++ {
		go func() {
			for {
				select {
				case <-done:
					return
				default:
					_, _ = router.Route("m")
					_ = router.GetLatencyStats()
				}
			}
		}()
	}

	// Concurrent writer.
	go func() {
		for i := 0; i < 50; i++ {
			// Create a fresh provider each iteration to avoid data races
			// with concurrent readers accessing p.Enabled.
			fresh := newTestProvider("concurrent", ts.URL, 1, true,
				map[string]string{"m": "m"})
			router.UpdateProviders([]*types.Provider{fresh})
			router.DisableProvider("concurrent")
		}
		close(done)
	}()

	<-done
}

// ============================================================================
// GetProviderFromContext tests
// ============================================================================

func TestGetProviderFromContext_Missing(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := req.Context()
	_, ok := GetProviderFromContext(ctx)
	if ok {
		t.Fatal("GetProviderFromContext should return false for empty context")
	}
}

func TestGetProviderFromContext_Found(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	p := &types.Provider{Name: "test"}
	ctx := context.WithValue(req.Context(), CtxKeyProvider, p)

	got, ok := GetProviderFromContext(ctx)
	if !ok {
		t.Fatal("GetProviderFromContext should return true")
	}
	if got.Name != "test" {
		t.Fatalf("provider name = %s, want test", got.Name)
	}
}

// ============================================================================
// ProviderState String tests
// ============================================================================

func TestProviderState_String(t *testing.T) {
	tests := []struct {
		state ProviderState
		want  string
	}{
		{StateHealthy, "healthy"},
		{StateDegraded, "degraded"},
		{StateUnhealthy, "unhealthy"},
		{ProviderState(99), "unknown"},
	}
	for _, tt := range tests {
		if got := tt.state.String(); got != tt.want {
			t.Errorf("ProviderState(%d).String() = %q, want %q", tt.state, got, tt.want)
		}
	}
}

// ============================================================================
// Edge case: empty provider list
// ============================================================================

func TestProviderRouter_EmptyProviders(t *testing.T) {
	router := NewProviderRouter(nil, false)
	if len(router.providers) != 0 {
		t.Fatal("expected empty providers")
	}
	if len(router.modelMap) != 0 {
		t.Fatal("expected empty modelMap")
	}
	if len(router.stats) != 0 {
		t.Fatal("expected empty stats")
	}

	_, err := router.Route("any-model")
	if err == nil {
		t.Fatal("Route() should error on empty provider list")
	}

	stats := router.GetLatencyStats()
	if len(stats) != 0 {
		t.Fatal("GetLatencyStats() should return empty map for empty providers")
	}
}

// ============================================================================
// Edge case: model maps to multiple providers (first by priority wins)
// ============================================================================

func TestProviderRouter_ModelMappedToMultipleProviders_PriorityWins(t *testing.T) {
	ts1 := newMockServer(200, "", nil)
	defer ts1.Close()
	ts2 := newMockServer(200, "", nil)
	defer ts2.Close()

	p1 := newTestProvider("secondary", ts1.URL, 3, true,
		map[string]string{"dupe": "dupe"})
	p2 := newTestProvider("primary", ts2.URL, 1, true,
		map[string]string{"dupe": "dupe"})

	router := newTestRouter([]*types.Provider{p1, p2})

	got, err := router.Route("dupe")
	if err != nil {
		t.Fatalf("Route() error = %v", err)
	}
 	if got.Name != "primary" {
  		t.Fatalf("Route() = %s, want primary (lowest fallback_priority)", got.Name)
  	}
}

// ============================================================================
// EgressTransport SSRF tests
// ============================================================================

func TestProviderRouter_UsesEgressTransport(t *testing.T) {
	ts := newMockServer(200, "", nil)
	defer ts.Close()

	p := newTestProvider("egress-test", ts.URL, 1, true, nil)
	router := newTestRouterWithEgress([]*types.Provider{p})

	if router.egressTP == nil {
		t.Fatal("ProviderRouter should have egressTP set")
	}
	if router.httpClient == nil {
		t.Fatal("ProviderRouter should have httpClient set")
	}
	if router.httpClient.Transport == nil {
		t.Fatal("httpClient should have Transport set to egressTP")
	}
}

func TestProviderRouter_HealthCheckBlocksPrivateIPs(t *testing.T) {
	p := newTestProvider("ssrf-test", "http://127.0.0.1:9999", 1, true, nil)
	router := newTestRouterWithEgress([]*types.Provider{p})
	router.healthTTL = 0

	err := router.HealthCheck(p)
	if err == nil {
		t.Fatal("HealthCheck should fail for private IP 127.0.0.1")
	}
}

func TestProviderRouter_HealthCheckBlocksLocalhost(t *testing.T) {
	p := newTestProvider("localhost-test", "http://localhost:9999", 1, true, nil)
	router := newTestRouterWithEgress([]*types.Provider{p})
	router.healthTTL = 0

	err := router.HealthCheck(p)
	if err == nil {
		t.Fatal("HealthCheck should fail for localhost")
	}
}

func TestProviderRouter_HealthCheckBlocksPrivateRange(t *testing.T) {
	p := newTestProvider("private-test", "http://192.168.1.1:9999", 1, true, nil)
	router := newTestRouterWithEgress([]*types.Provider{p})
	router.healthTTL = 0

	err := router.HealthCheck(p)
	if err == nil {
		t.Fatal("HealthCheck should fail for 192.168.x.x private range")
	}
}

func TestProviderRouter_HealthCheckBlocks10PrivateRange(t *testing.T) {
	p := newTestProvider("10-private-test", "http://10.0.0.1:9999", 1, true, nil)
	router := newTestRouterWithEgress([]*types.Provider{p})
	router.healthTTL = 0

	err := router.HealthCheck(p)
	if err == nil {
		t.Fatal("HealthCheck should fail for 10.x.x.x private range")
	}
}

func TestProviderRouter_HealthCheckBlocksMetadataEndpoint(t *testing.T) {
	p := newTestProvider("metadata-test", "http://169.254.169.254/latest/meta-data/", 1, true, nil)
	router := newTestRouterWithEgress([]*types.Provider{p})
	router.healthTTL = 0

	err := router.HealthCheck(p)
	if err == nil {
		t.Fatal("HealthCheck should fail for AWS metadata endpoint")
	}
}

func TestProviderRouter_HealthCheckBlocksDotLocal(t *testing.T) {
	p := newTestProvider("dotlocal-test", "http://printer.local/", 1, true, nil)
	router := newTestRouterWithEgress([]*types.Provider{p})
	router.healthTTL = 0

	err := router.HealthCheck(p)
	if err == nil {
		t.Fatal("HealthCheck should fail for .local mDNS hostname")
	}
}
