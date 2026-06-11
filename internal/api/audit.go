package api

import (
	"context"
	"net/http"
	"strconv"
	"time"

	api_error "github.com/example/local-ai-gateway/internal/errors"
	"github.com/example/local-ai-gateway/internal/types"
)

// IsAdminFunc is set by the wire layer (or middleware) to provide admin authorization
// checks without creating an import cycle. The default implementation denies all.
var IsAdminFunc = func(_ context.Context) bool { return false }

// AuditQuery encodes the query parameters for filtering and paginating audit logs.
type AuditQuery struct {
	Actor  string
	Action string
	Target string
	Since  *time.Time
	Until  *time.Time
	Limit  int
	Offset int
}

// AuditRepository defines the data-access interface for listing audit logs.
// ListAuditLogs returns the matching slice, the total count (before offset/limit),
// and any error. Results should be sorted newest-first.
type AuditRepository interface {
	ListAuditLogs(query AuditQuery) ([]types.AuditLog, int64, error)
}

// AuditHandler serves GET /api/admin/logs (admin-only).
type AuditHandler struct {
	repo AuditRepository
}

// NewAuditHandler creates an AuditHandler backed by the given repository.
func NewAuditHandler(repo AuditRepository) *AuditHandler {
	return &AuditHandler{repo: repo}
}

// HandleList responds to GET /api/admin/logs.
// It parses query parameters for filtering and pagination, delegates to the
// repository, and returns a PaginatedResponse.
func (h *AuditHandler) HandleList(w http.ResponseWriter, r *http.Request) {
	if !adminOnly(w, r) {
		return
	}

	q := r.URL.Query()

	query := AuditQuery{
		Actor:  q.Get("actor"),
		Action: q.Get("action"),
		Target: q.Get("target"),
	}

	// Parse since / until as RFC3339.
	if s := q.Get("since"); s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			WriteError(w, api_error.ErrValidation("invalid since date format, expected RFC3339"))
			return
		}
		query.Since = &t
	}
	if s := q.Get("until"); s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			WriteError(w, api_error.ErrValidation("invalid until date format, expected RFC3339"))
			return
		}
		query.Until = &t
	}

	// Parse limit (default 100, max 500).
	query.Limit = 100
	if ls := q.Get("limit"); ls != "" {
		n, err := strconv.Atoi(ls)
		if err != nil || n < 0 {
			WriteError(w, api_error.ErrValidation("invalid limit parameter"))
			return
		}
		query.Limit = n
		if query.Limit > 500 {
			query.Limit = 500
		}
	}

	// Parse offset (default 0).
	if os := q.Get("offset"); os != "" {
		n, err := strconv.Atoi(os)
		if err != nil || n < 0 {
			WriteError(w, api_error.ErrValidation("invalid offset parameter"))
			return
		}
		query.Offset = n
	}

	results, total, err := h.repo.ListAuditLogs(query)
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("failed to list audit logs"))
		return
	}

	// Transform audit logs to frontend format.
	logs := make([]map[string]interface{}, len(results))
	for i, v := range results {
		logs[i] = map[string]interface{}{
			"id":        v.ID,
			"timestamp": v.CreatedAt.Format(time.RFC3339),
			"actor":     v.Actor,
			"action":    v.Action,
			"target":    v.Target,
			"details":   v.Details,
		}
	}

	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"logs":   logs,
		"total":  total,
		"limit":  query.Limit,
		"offset": query.Offset,
	})
}

// adminOnly checks that the request context holds admin privileges via IsAdminFunc.
// On failure it writes a 403 JSON error and returns false.
func adminOnly(w http.ResponseWriter, r *http.Request) bool {
	if !IsAdminFunc(r.Context()) {
		WriteError(w, api_error.ErrForbidden("Admin access required"))
		return false
	}
	return true
}
