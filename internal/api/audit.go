package api

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/example/local-ai-gateway/internal/audit"
	api_error "github.com/example/local-ai-gateway/internal/errors"
	"github.com/example/local-ai-gateway/internal/types"
)

var IsAdminFunc = func(_ context.Context) bool { return false }

type AuditQuery struct {
	Actor  string
	Action string
	Target string
	Since  *time.Time
	Until  *time.Time
	Limit  int
	Offset int
}

type AuditRepository interface {
	ListAuditLogs(query AuditQuery) ([]types.AuditLog, int64, error)
}

type AuditChainRepository interface {
	ListAuditLogs(query AuditQuery) ([]types.AuditLog, int64, error)
}

type AuditHandler struct {
	repo AuditChainRepository
}

func NewAuditHandler(repo AuditChainRepository) *AuditHandler {
	return &AuditHandler{repo: repo}
}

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

	data := make([]interface{}, len(results))
	for i, v := range results {
		data[i] = map[string]interface{}{
			"id":        v.ID,
			"timestamp": v.CreatedAt.Format(time.RFC3339),
			"actor":     v.Actor,
			"action":    v.Action,
			"target":    v.Target,
			"details":   v.Details,
		}
	}

	WriteJSON(w, http.StatusOK, types.PaginatedResponse{
		Data:   data,
		Total:  int(total),
		Limit:  query.Limit,
		Offset: query.Offset,
	})
}

func (h *AuditHandler) HandleVerify(w http.ResponseWriter, r *http.Request) {
	if !adminOnly(w, r) {
		return
	}

	q := r.URL.Query()

	query := AuditQuery{
		Limit: 10000,
	}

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

	results, _, err := h.repo.ListAuditLogs(query)
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("failed to retrieve audit logs for verification"))
		return
	}

	result := audit.VerifyChain(results)

	WriteJSON(w, http.StatusOK, result)
}

func (h *AuditHandler) HandleExport(w http.ResponseWriter, r *http.Request) {
	if !adminOnly(w, r) {
		return
	}

	q := r.URL.Query()

	query := AuditQuery{
		Limit: 10000,
	}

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

	results, _, err := h.repo.ListAuditLogs(query)
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("failed to retrieve audit logs for export"))
		return
	}

	export := audit.ExportAuditLogs(results)

	WriteJSON(w, http.StatusOK, export)
}

func adminOnly(w http.ResponseWriter, r *http.Request) bool {
	if !IsAdminFunc(r.Context()) {
		WriteError(w, api_error.ErrForbidden("Admin access required"))
		return false
	}
	return true
}
