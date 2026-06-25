// Package middleware provides HTTP middleware components for the local AI gateway,
// including provider routing with health checks, circuit breaker, and fallback.
package middleware

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/example/local-ai-gateway/internal/api"
	api_error "github.com/example/local-ai-gateway/internal/errors"
	"github.com/example/local-ai-gateway/internal/types"
	"github.com/example/local-ai-gateway/internal/egress"
)

// --- Context key for provider ---

type ctxKeyProviderType struct{}

// CtxKeyProvider is the context key for the routed provider (*types.Provider).
var CtxKeyProvider ctxKeyProviderType

// --- Provider state enum ---

// ProviderState represents the health state of an upstream provider.
type ProviderState int

const (
	// StateHealthy indicates the provider is responding normally (0 consecutive failures).
	StateHealthy ProviderState = iota
	// StateDegraded indicates 1-2 consecutive health check failures.
	StateDegraded
	// StateUnhealthy indicates 3+ consecutive failures — circuit breaker is open.
	StateUnhealthy
)

// String returns a human-readable representation of the provider state.
func (s ProviderState) String() string {
	switch s {
	case StateHealthy:
		return "healthy"
	case StateDegraded:
		return "degraded"
	case StateUnhealthy:
		return "unhealthy"
	default:
		return "unknown"
	}
}

// --- Provider stats ---

// ProviderStats holds health-check metrics for a single provider.
type ProviderStats struct {
	AvgLatency       time.Duration `json:"avg_latency"`
	LastCheck        time.Time     `json:"last_check"`
	ConsecutiveFails int           `json:"consecutive_fails"`
	State            ProviderState `json:"state"`
}

// --- Provider router ---

// ProviderRouter matches model names to provider configs, performs health checks
// with a circuit breaker pattern, and handles fallback on failure.
type ProviderRouter struct {
	mu         sync.RWMutex
	providers  []*types.Provider            // sorted by fallback_priority ascending
	modelMap   map[string]*types.Provider   // model_name -> primary provider
	stats      map[string]*ProviderStats    // provider name -> stats
	healthTTL  time.Duration                // cache health status for 30s
	circuitTTL time.Duration                // circuit breaker cooldown 60s
	egressTP   *egress.EgressTransport     // guarded transport with SSRF checks
	httpClient *http.Client

	// Latency samples for moving average (last 10 checks).
	latencySamples map[string][]time.Duration
}

// NewProviderRouter creates a ProviderRouter from a provider list.
// Providers are sorted by fallback_priority (lower = higher priority).
// The modelMap is built such that for each model, the provider with the
// lowest fallback_priority that maps that model becomes the primary.
// All outbound HTTP requests (including health checks) go through EgressTransport
// with SSRF validation for DNS and redirect targets.
//
// If WithEgress is false, SSRF validation is bypassed (use only in tests).
func NewProviderRouter(providers []*types.Provider, WithEgress bool) *ProviderRouter {
	// Sort by fallback_priority ascending (lower number = higher priority).
	sorted := make([]*types.Provider, len(providers))
	copy(sorted, providers)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].FallbackPriority < sorted[j].FallbackPriority
	})

	modelMap := make(map[string]*types.Provider)
	for _, p := range sorted {
		for modelName := range p.ModelMapping {
			// First provider seen (lowest priority number) wins.
			if _, exists := modelMap[modelName]; !exists {
				modelMap[modelName] = p
			}
		}
	}

	stats := make(map[string]*ProviderStats, len(sorted))
	for _, p := range sorted {
		stats[p.Name] = &ProviderStats{
			State: StateHealthy,
		}
	}

	// Create guarded egress transport with SSRF validation
	var egressTP *egress.EgressTransport
	var httpClient *http.Client
	if WithEgress {
		egressTP = egress.NewEgressTransport(nil)
		httpClient = &http.Client{Transport: egressTP, Timeout: 10 * time.Second}
	} else {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}

	return &ProviderRouter{
		providers:      sorted,
		modelMap:       modelMap,
		stats:          stats,
		healthTTL:      30 * time.Second,
		circuitTTL:     60 * time.Second,
		egressTP:       egressTP,
		httpClient:     httpClient,
		latencySamples: make(map[string][]time.Duration),
	}
}

// Route resolves a model name to the first available provider. It checks
// the primary provider (from modelMap), then falls back through all
// providers sorted by fallback_priority.
//
// A provider is skipped if:
//   - It is disabled (Enabled == false)
//   - Its circuit breaker is open (StateUnhealthy within cooldown)
//   - Its health check fails
//
// Returns ErrProviderUnavailable if no healthy provider supports the model.
func (r *ProviderRouter) Route(model string) (*types.Provider, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	// Check primary provider first.
	primary := r.modelMap[model]
	if primary == nil {
		// No provider maps this model at all.
		return nil, api_error.ErrProviderUnavailable(
			fmt.Sprintf("no provider configured for model %q", model),
		)
	}

	// Try primary first.
	if r.isProviderAvailableLocked(primary) {
		return primary, nil
	}

	// Fallback: iterate all providers by fallback_priority, find one that
	// supports this model and is available.
	for _, p := range r.providers {
		if p == primary {
			continue // already tried
		}
		if _, supports := p.ModelMapping[model]; !supports {
			continue
		}
		if r.isProviderAvailableLocked(p) {
			return p, nil
		}
	}

	return nil, api_error.ErrProviderUnavailable(
		fmt.Sprintf("no healthy provider available for model %q", model),
	)
}

// isProviderAvailableLocked checks whether a provider is available for routing.
// Must be called with r.mu held (read-lock sufficient).
func (r *ProviderRouter) isProviderAvailableLocked(p *types.Provider) bool {
	if !p.Enabled {
		return false
	}
	return r.healthCheckLocked(p) == nil
}

// HealthCheck performs a health check against the provider's BaseURL.
// Results are cached for healthTTL (30s). Consecutive failures are tracked:
// 1-2 failures → StateDegraded, 3+ → StateUnhealthy with circuitTTL cooldown.
// During the cooldown period, no HTTP request is made and an error is returned
// immediately.
//
// Caller must hold at least a read-lock. This method acquires and releases
// a write-lock internally when updating stats.
func (r *ProviderRouter) HealthCheck(provider *types.Provider) error {
	r.mu.RLock()
	err := r.healthCheckLocked(provider)
	r.mu.RUnlock()
	return err
}

// healthCheckLocked performs the health check with r.mu held (read-lock sufficient
// for reads; internally acquires write-lock for writes when needed).
func (r *ProviderRouter) healthCheckLocked(provider *types.Provider) error {
	stat, ok := r.stats[provider.Name]
	if !ok {
		// Defensive: create stats entry if missing.
		stat = &ProviderStats{State: StateHealthy}
		r.stats[provider.Name] = stat
	}

	// Circuit breaker: if unhealthy and within cooldown, refuse immediately.
	if stat.State == StateUnhealthy {
		if time.Since(stat.LastCheck) < r.circuitTTL {
			return fmt.Errorf("provider %q circuit breaker open — cooldown until %s",
				provider.Name, stat.LastCheck.Add(r.circuitTTL).Format(time.RFC3339))
		}
	}

	// Cache: if within healthTTL and currently healthy, return cached result.
	if stat.State == StateHealthy && time.Since(stat.LastCheck) < r.healthTTL {
		return nil
	}

	// Need to make an actual HTTP request.
	// Release read-lock, acquire write-lock for the HTTP call + stats update.
	r.mu.RUnlock()
	r.mu.Lock()

	// Re-read stats after acquiring write-lock (may have been modified).
	stat = r.stats[provider.Name]
	if stat == nil {
		stat = &ProviderStats{State: StateHealthy}
		r.stats[provider.Name] = stat
	}

	// Double-check: another goroutine may have already performed a check.
	if stat.State == StateUnhealthy && time.Since(stat.LastCheck) < r.circuitTTL {
		r.mu.Unlock()
		r.mu.RLock()
		return fmt.Errorf("provider %q circuit breaker open", provider.Name)
	}
	if stat.State == StateHealthy && time.Since(stat.LastCheck) < r.healthTTL {
		r.mu.Unlock()
		r.mu.RLock()
		return nil
	}

	// Perform the actual health check.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, provider.BaseURL, nil)
	if err != nil {
		// Malformed URL — treat as permanent failure.
		r.recordFailureLocked(stat)
		r.mu.Unlock()
		r.mu.RLock()
		return fmt.Errorf("provider %q health check: invalid URL: %w", provider.Name, err)
	}

	resp, err := r.httpClient.Do(req)
	latency := time.Since(start)

	if err != nil {
		r.recordFailureLocked(stat)
		// Still record latency for debugging even on failures.
		stat.LastCheck = time.Now()
		r.recordLatencyLocked(provider.Name, latency)
		r.mu.Unlock()
		r.mu.RLock()
		return fmt.Errorf("provider %q health check failed: %w", provider.Name, err)
	}
	resp.Body.Close()

	// Any 2xx status is considered healthy.
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		r.recordSuccessLocked(stat, latency, provider.Name)
		r.mu.Unlock()
		r.mu.RLock()
		return nil
	}

	// Non-2xx response — treat as degraded/failure.
	r.recordFailureLocked(stat)
	stat.LastCheck = time.Now()
	r.recordLatencyLocked(provider.Name, latency)
	r.mu.Unlock()
	r.mu.RLock()
	return fmt.Errorf("provider %q health check returned status %d", provider.Name, resp.StatusCode)
}

// recordSuccessLocked resets consecutive failures to 0, sets StateHealthy,
// and records latency. Must be called with write-lock held.
func (r *ProviderRouter) recordSuccessLocked(stat *ProviderStats, latency time.Duration, name string) {
	stat.ConsecutiveFails = 0
	stat.State = StateHealthy
	stat.LastCheck = time.Now()
	r.recordLatencyLocked(name, latency)
}

// recordFailureLocked increments consecutive failures and updates state.
// Must be called with write-lock held.
func (r *ProviderRouter) recordFailureLocked(stat *ProviderStats) {
	stat.ConsecutiveFails++
	switch {
	case stat.ConsecutiveFails >= 3:
		stat.State = StateUnhealthy
		stat.LastCheck = time.Now() // Start cooldown timer.
	case stat.ConsecutiveFails >= 1:
		stat.State = StateDegraded
	}
}

// recordLatencyLocked records a latency sample and computes the moving average.
// Must be called with write-lock held.
func (r *ProviderRouter) recordLatencyLocked(name string, latency time.Duration) {
	samples := r.latencySamples[name]
	samples = append(samples, latency)

	// Keep at most the last 10 samples.
	if len(samples) > 10 {
		samples = samples[len(samples)-10:]
	}
	r.latencySamples[name] = samples

	// Compute average.
	var total time.Duration
	for _, s := range samples {
		total += s
	}
	stat := r.stats[name]
	if stat != nil {
		stat.AvgLatency = time.Duration(int64(total) / int64(len(samples)))
	}
}

// GetLatencyStats returns a copy of the provider stats for dashboards and monitoring.
func (r *ProviderRouter) GetLatencyStats() map[string]ProviderStats {
	r.mu.RLock()
	defer r.mu.RUnlock()

	result := make(map[string]ProviderStats, len(r.stats))
	for name, s := range r.stats {
		result[name] = ProviderStats{
			AvgLatency:       s.AvgLatency,
			LastCheck:        s.LastCheck,
			ConsecutiveFails: s.ConsecutiveFails,
			State:            s.State,
		}
	}
	return result
}

// UpdateProviders atomically swaps the provider list and rebuilds modelMap.
// Designed for hot-reload without service interruption.
func (r *ProviderRouter) UpdateProviders(providers []*types.Provider) {
	sorted := make([]*types.Provider, len(providers))
	copy(sorted, providers)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].FallbackPriority < sorted[j].FallbackPriority
	})

	modelMap := make(map[string]*types.Provider)
	for _, p := range sorted {
		for modelName := range p.ModelMapping {
			if _, exists := modelMap[modelName]; !exists {
				modelMap[modelName] = p
			}
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	// Preserve existing stats, add entries for new providers, remove stale entries.
	newStats := make(map[string]*ProviderStats, len(sorted))
	for _, p := range sorted {
		if existing, ok := r.stats[p.Name]; ok {
			newStats[p.Name] = existing
		} else {
			newStats[p.Name] = &ProviderStats{State: StateHealthy}
		}
	}
	// Clear latency samples for removed providers.
	for name := range r.latencySamples {
		if _, ok := newStats[name]; !ok {
			delete(r.latencySamples, name)
		}
	}

	r.providers = sorted
	r.modelMap = modelMap
	r.stats = newStats
}

// DisableProvider sets Enabled=false for the named provider as an emergency
// kill-switch. Subsequent Route calls will skip this provider.
func (r *ProviderRouter) DisableProvider(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, p := range r.providers {
		if p.Name == name {
			p.Enabled = false
			return
		}
	}
}

// GetProviderFromContext retrieves the routed provider from the request context.
func GetProviderFromContext(ctx context.Context) (*types.Provider, bool) {
	provider, ok := ctx.Value(CtxKeyProvider).(*types.Provider)
	return provider, ok
}

// --- Route middleware ---

// modelRequest extracts just the "model" field from an incoming JSON request body.
type modelRequest struct {
	Model string `json:"model"`
}

// RouteMiddleware is an HTTP middleware that extracts the "model" field from
// the request body, routes it to a healthy provider via Route(), and attaches
// the provider to the request context for downstream handlers.
//
// On routing failure, a 502 JSON error is returned via api_error.ErrProviderUnavailable.
func (r *ProviderRouter) RouteMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		// Read the entire body to extract the model field.
		bodyBytes, err := io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			api.WriteError(w, api_error.ErrInternalServer("failed to read request body"))
			return
		}

		// Replace the body so downstream handlers can read it.
		req.Body = io.NopCloser(bytes.NewReader(bodyBytes))

		// Extract the model name.
		var mr modelRequest
		if err := json.Unmarshal(bodyBytes, &mr); err != nil || mr.Model == "" {
			// If we can't extract a model, continue without routing.
			// The downstream handler may still work with a default.
			next.ServeHTTP(w, req)
			return
		}

		// Route to a healthy provider.
		provider, err := r.Route(mr.Model)
		if err != nil {
			api.WriteError(w, err)
			return
		}

		// Attach provider to context.
		ctx := context.WithValue(req.Context(), CtxKeyProvider, provider)
		next.ServeHTTP(w, req.WithContext(ctx))
	})
}
