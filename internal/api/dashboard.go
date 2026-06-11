package api

import (
	"net/http"
	"time"

	api_error "github.com/example/local-ai-gateway/internal/errors"
	"github.com/example/local-ai-gateway/internal/types"
)

// StatsRepository defines the data-access contract for dashboard analytics.
// Each method targets a specific aggregated metric or time series.
// The data layer is responsible for executing SQL queries (strftime grouping, etc.).
type StatsRepository interface {
	GetTotalRequests() (int64, error)
	GetTotalTokens() (int64, error)
	GetActiveUserCount(since time.Time) (int64, error)
	GetBlockedCommandCount(since time.Time) (int64, error)
	GetErrorRate(since time.Time) (float64, error)
	GetAvgLatency(since time.Time) (float64, error)
	GetRequestCountsByPeriod(period string) ([]types.TimeSeriesPoint, error)
	GetTokenUsageByPeriod(period string) ([]types.TimeSeriesPoint, error)
	GetProviderStats() ([]types.ProviderStat, error)
}

// DashboardHandler serves admin-only dashboard analytics endpoints.
// All endpoints require admin privileges verified via requireAdmin (uses contextkeys.IsAdmin).
type DashboardHandler struct {
	repo StatsRepository
}

// NewDashboardHandler creates a DashboardHandler backed by the given repository.
func NewDashboardHandler(repo StatsRepository) *DashboardHandler {
	return &DashboardHandler{repo: repo}
}

// HandleStats handles GET /api/admin/stats — returns aggregated overview metrics.
// Metrics include: total requests/tokens, active users (24h), blocked commands (24h),
// error rate (1h), and average latency (1h).
func (h *DashboardHandler) HandleStats(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}

	totalRequests, err := h.repo.GetTotalRequests()
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to get total requests"))
		return
	}

	totalTokens, err := h.repo.GetTotalTokens()
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to get total tokens"))
		return
	}

	now := time.Now().UTC()
	since24h := now.Add(-24 * time.Hour)
	since1h := now.Add(-1 * time.Hour)

	activeUsers, err := h.repo.GetActiveUserCount(since24h)
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to get active user count"))
		return
	}

	blockedCommands, err := h.repo.GetBlockedCommandCount(since24h)
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to get blocked command count"))
		return
	}

	errorRate, err := h.repo.GetErrorRate(since1h)
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to get error rate"))
		return
	}

	avgLatency, err := h.repo.GetAvgLatency(since1h)
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to get average latency"))
		return
	}

	resp := types.DashboardStats{
		TotalRequests:   totalRequests,
		TotalTokens:     totalTokens,
		ActiveUsers:     activeUsers,
		BlockedCommands: blockedCommands,
		ErrorRate:       errorRate,
		AvgLatencyMs:    avgLatency,
	}

	WriteJSON(w, http.StatusOK, resp)
}

// HandleRequests handles GET /api/admin/stats/requests?period=day|week|month
// Returns request counts time-bucketed by hour (day period) or by day (week/month).
func (h *DashboardHandler) HandleRequests(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}

	period := r.URL.Query().Get("period")
	if period == "" {
		period = "day"
	}

	if period != "day" && period != "week" && period != "month" {
		WriteError(w, api_error.ErrValidation("period must be one of: day, week, month"))
		return
	}

	points, err := h.repo.GetRequestCountsByPeriod(period)
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to get request counts"))
		return
	}

	if points == nil {
		points = []types.TimeSeriesPoint{}
	}

	WriteJSON(w, http.StatusOK, points)
}

// HandleTokens handles GET /api/admin/stats/tokens?period=day|week|month
// Returns token usage time-bucketed by hour (day period) or by day (week/month).
func (h *DashboardHandler) HandleTokens(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}

	period := r.URL.Query().Get("period")
	if period == "" {
		period = "day"
	}

	if period != "day" && period != "week" && period != "month" {
		WriteError(w, api_error.ErrValidation("period must be one of: day, week, month"))
		return
	}

	points, err := h.repo.GetTokenUsageByPeriod(period)
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to get token usage"))
		return
	}

	if points == nil {
		points = []types.TimeSeriesPoint{}
	}

	WriteJSON(w, http.StatusOK, points)
}

// HandleProviders handles GET /api/admin/stats/providers — returns per-provider
// latency, error rate, and request count for each known provider.
func (h *DashboardHandler) HandleProviders(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}

	stats, err := h.repo.GetProviderStats()
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to get provider stats"))
		return
	}

	if stats == nil {
		stats = []types.ProviderStat{}
	}

	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"provider_health": stats,
	})
}
