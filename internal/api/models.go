// Package api provides HTTP handler helpers, response writers, and the /v1/models handler
// for listing user-available models in Anthropic-compatible format.
package api

import (
	"context"
	"net/http"

	"github.com/example/local-ai-gateway/internal/types"
	api_error "github.com/example/local-ai-gateway/internal/errors"
)

// ModelLister is the interface for retrieving the list of models available to a user.
// The implementation is responsible for filtering by user access and provider enablement.
type ModelLister interface {
	GetModelsForUser(userID string) ([]types.ModelInfo, error)
}

// UserFromContext is a function type for extracting the authenticated user from a context.
// It matches the signature of middleware.GetUserFromContext to avoid an import cycle
// (middleware imports api for WriteError).
type UserFromContext func(ctx context.Context) (interface{}, bool)

// ModelsHandler handles GET /v1/models requests, returning models in an
// Anthropic/OpenAI-compatible format: {"data": [...], "object": "list"}.
type ModelsHandler struct {
	lister     ModelLister
	getUserCtx UserFromContext
}

// NewModelsHandler creates a ModelsHandler with the given ModelLister implementation
// and a function to extract users from the request context. The userCtx function
// should match middleware.GetUserFromContext.
func NewModelsHandler(lister ModelLister, userCtx UserFromContext) *ModelsHandler {
	return &ModelsHandler{lister: lister, getUserCtx: userCtx}
}

// ServeHTTP processes the GET /v1/models request. It extracts the authenticated user
// from the request context, resolves their allowed-model list through the injected
// ModelLister, and writes the result as JSON.
func (h *ModelsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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

	models, err := h.lister.GetModelsForUser(u.InternalUserID)
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to list models: "+err.Error()))
		return
	}

	if models == nil {
		models = make([]types.ModelInfo, 0)
	}

	resp := types.ModelsListResponse{
		Data:   models,
		Object: "list",
	}
	WriteJSON(w, http.StatusOK, resp)
}
