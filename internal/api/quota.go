// Package api provides HTTP handlers for the gateway API.
package api

import (
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	api_error "github.com/example/local-ai-gateway/internal/errors"
	"github.com/example/local-ai-gateway/internal/types"
)

// QuotaRepository defines the data-access contract for quota usage operations.
type QuotaRepository interface {
	// GetUserQuota returns all quota usage records (daily + monthly) for a user.
	GetUserQuota(userID int64) ([]types.QuotaUsage, error)
	// GetAllQuotas returns all quota usage records across all users.
	GetAllQuotas() ([]types.QuotaUsage, error)
	// ResetQuota resets the tokens_used and requests_count counters for the given user.
	ResetQuota(userID int64) error
}

// ResolveUserIDFunc resolves an internal user ID (string) to the database user ID (int64).
// In production this wraps a UserRepository lookup.
type ResolveUserIDFunc func(internalUserID string) (int64, error)

// QuotaHandler provides quota management endpoints for both users and admins.
type QuotaHandler struct {
	repo      QuotaRepository
	getUserCtx UserFromContext
	resolveID  ResolveUserIDFunc
}

// NewQuotaHandler creates a QuotaHandler with the given dependencies.
func NewQuotaHandler(repo QuotaRepository, userCtx UserFromContext, resolveID ResolveUserIDFunc) *QuotaHandler {
	return &QuotaHandler{repo: repo, getUserCtx: userCtx, resolveID: resolveID}
}

// ---- DTOs ----

// quotaPeriodUsage represents a single period's quota usage with limit and percentage.
type quotaPeriodUsage struct {
	Used    int64   `json:"used"`
	Limit   int64   `json:"limit"`
	Percent float64 `json:"percent"`
}

// myQuotaResponse is the JSON response for GET /api/me/quota.
type myQuotaResponse struct {
	Daily   quotaPeriodUsage `json:"daily"`
	Monthly quotaPeriodUsage `json:"monthly"`
	Period  quotaPeriodInfo  `json:"period"`
}

// quotaPeriodInfo carries the current period's start and end timestamps.
type quotaPeriodInfo struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

// adminQuotaItem enriches a QuotaUsage record with user identity for admin views.
type adminQuotaItem struct {
	UserID       int64  `json:"user_id"`
	PeriodType   string `json:"period_type"`
	PeriodStart  string `json:"period_start"`
	TokensUsed   int64  `json:"tokens_used"`
	RequestsCount int64 `json:"requests_count"`
}

// ---- Helpers ----

// calcPercent computes (used / limit) * 100, rounded to 1 decimal place.
// Returns 0.0 when limit is 0 (treated as unlimited). Clamps at 100.0%.
func calcPercent(used, limit int64) float64 {
	if limit <= 0 {
		return 0.0
	}
	pct := (float64(used) / float64(limit)) * 100.0
	if pct > 100.0 {
		pct = 100.0
	}
	return math.Round(pct*10) / 10
}

// extractQuotaUserID parses the last path segment as an int64 user ID.
// Handles paths like /api/admin/quotas/{id} and /api/admin/quotas/{id}/reset.
func extractQuotaUserID(path string) (int64, error) {
	path = strings.TrimRight(path, "/")
	parts := strings.Split(path, "/")
	// Find the segment after "quotas".
	for i, p := range parts {
		if p == "quotas" && i+1 < len(parts) {
			return strconv.ParseInt(parts[i+1], 10, 64)
		}
	}
	// Fallback: last segment (for paths like /api/admin/quotas/42).
	if len(parts) > 0 {
		last := parts[len(parts)-1]
		if last != "quotas" {
			return strconv.ParseInt(last, 10, 64)
		}
	}
	return 0, strconv.ErrSyntax
}

// findQuotaUsage returns the QuotaUsage for a specific period type from a slice.
// Returns nil if no record matches.
func findQuotaUsage(records []types.QuotaUsage, periodType string) *types.QuotaUsage {
	for i := range records {
		if records[i].PeriodType == periodType {
			return &records[i]
		}
	}
	return nil
}

// toAdminQuotaItems converts a slice of QuotaUsage to admin-friendly DTOs.
func toAdminQuotaItems(records []types.QuotaUsage) []adminQuotaItem {
	items := make([]adminQuotaItem, 0, len(records))
	for _, r := range records {
		items = append(items, adminQuotaItem{
			UserID:        r.UserID,
			PeriodType:    r.PeriodType,
			PeriodStart:   r.PeriodStart,
			TokensUsed:    r.TokensUsed,
			RequestsCount: r.RequestsCount,
		})
	}
	return items
}

// ---- Handler Methods ----

// HandleMyQuota handles GET /api/me/quota — returns the authenticated user's quota usage
// with daily/monthly percentages and current period boundaries.
func (h *QuotaHandler) HandleMyQuota(w http.ResponseWriter, r *http.Request) {
	// Extract user from context.
	userVal, ok := h.getUserCtx(r.Context())
	if !ok {
		WriteError(w, api_error.ErrUnauthorized("Authentication required"))
		return
	}
	u, ok := userVal.(*types.User)
	if !ok {
		WriteError(w, api_error.ErrUnauthorized("Invalid user type"))
		return
	}

	// Resolve the database user ID from the internal user identifier.
	userID, err := h.resolveID(u.InternalUserID)
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to resolve user identity: "+err.Error()))
		return
	}

	// Fetch quota usage records.
	records, err := h.repo.GetUserQuota(userID)
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to get quota: "+err.Error()))
		return
	}

	// Build response.
	dailyRec := findQuotaUsage(records, "daily")
	monthlyRec := findQuotaUsage(records, "monthly")

	resp := myQuotaResponse{
		Daily: quotaPeriodUsage{
			Used:    0,
			Limit:   u.DailyTokenQuota,
			Percent: 0.0,
		},
		Monthly: quotaPeriodUsage{
			Used:    0,
			Limit:   u.MonthlyTokenQuota,
			Percent: 0.0,
		},
	}

	if dailyRec != nil {
		resp.Daily.Used = dailyRec.TokensUsed
		resp.Daily.Percent = calcPercent(dailyRec.TokensUsed, u.DailyTokenQuota)
		resp.Period.Start = dailyRec.PeriodStart
		if dailyRec.PeriodStart != "" {
			if t, parseErr := time.Parse(time.RFC3339, dailyRec.PeriodStart); parseErr == nil {
				resp.Period.End = t.Add(24 * time.Hour).UTC().Format(time.RFC3339)
			}
		}
	}
	if monthlyRec != nil {
		resp.Monthly.Used = monthlyRec.TokensUsed
		resp.Monthly.Percent = calcPercent(monthlyRec.TokensUsed, u.MonthlyTokenQuota)
		// If daily didn't set period start, fall back to monthly.
		if resp.Period.Start == "" {
			resp.Period.Start = monthlyRec.PeriodStart
		}
	}

	WriteJSON(w, http.StatusOK, resp)
}

// HandleListQuotas handles GET /api/admin/quotas — returns all users' quota usage.
// Requires admin privileges.
func (h *QuotaHandler) HandleListQuotas(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}

	records, err := h.repo.GetAllQuotas()
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to list quotas: "+err.Error()))
		return
	}

	if records == nil {
		records = []types.QuotaUsage{}
	}

	WriteJSON(w, http.StatusOK, toAdminQuotaItems(records))
}

// HandleGetUserQuota handles GET /api/admin/quotas/{userId} — returns a single user's
// quota usage records. Requires admin privileges.
func (h *QuotaHandler) HandleGetUserQuota(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}

	userID, err := extractQuotaUserID(r.URL.Path)
	if err != nil {
		WriteError(w, api_error.ErrValidation("Invalid user ID in path"))
		return
	}

	records, err := h.repo.GetUserQuota(userID)
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to get user quota: "+err.Error()))
		return
	}

	if len(records) == 0 {
		WriteError(w, api_error.ErrNotFound("No quota records found for this user"))
		return
	}

	WriteJSON(w, http.StatusOK, toAdminQuotaItems(records))
}

// HandleResetQuota handles POST /api/admin/quotas/{userId}/reset — resets the period
// counters for a user. Requires admin privileges.
func (h *QuotaHandler) HandleResetQuota(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}

	userID, err := extractQuotaUserID(r.URL.Path)
	if err != nil {
		WriteError(w, api_error.ErrValidation("Invalid user ID in path"))
		return
	}

	if err := h.repo.ResetQuota(userID); err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to reset quota: "+err.Error()))
		return
	}

	WriteJSON(w, http.StatusOK, map[string]string{
		"status":  "reset",
		"message": "Quota counters reset successfully",
	})
}
