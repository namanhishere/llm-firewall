// Package api provides HTTP handlers for the gateway API.
package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/example/local-ai-gateway/internal/errors"
	"github.com/example/local-ai-gateway/internal/secrets"
)

// SecretManager is the interface for managing secret aliases.
// It decouples the HTTP handler from the concrete secrets.Manager implementation,
// enabling testability via mock injection.
type SecretManager interface {
	AddAlias(aliasName string, realKey []byte, pubKey string) error
	RemoveAlias(aliasName string) error
	RotateAlias(aliasName string, newKey []byte) error
	ListAliases() []secrets.AliasInfo
	Mask(alias string) string
}

// SecretsHandler handles admin-only CRUD operations for secret aliases.
// All handlers ensure that raw key values are never returned in API responses.
// The isAdmin function is injected at construction time to avoid a circular
// dependency between the api and middleware packages. In production, wire it
// to middleware.IsAdminFromContext via a small adapter.
type SecretsHandler struct {
	manager SecretManager
	isAdmin func(r *http.Request) bool
}

// NewSecretsHandler creates a SecretsHandler with the given SecretManager and
// admin check function. The isAdmin function should return true when the
// request context carries admin privileges (e.g. middleware.IsAdminFromContext).
func NewSecretsHandler(manager SecretManager, isAdmin func(r *http.Request) bool) *SecretsHandler {
	return &SecretsHandler{manager: manager, isAdmin: isAdmin}
}

// adminOnly checks that the request context carries admin privileges.
// Returns true if admin; writes 403 and returns false otherwise.
func (h *SecretsHandler) adminOnly(w http.ResponseWriter, r *http.Request) bool {
	if !h.isAdmin(r) {
		WriteError(w, errors.ErrForbidden("Admin access required"))
		return false
	}
	return true
}

// ---- Request types ----

type createSecretRequest struct {
	Alias     string `json:"alias"`
	Value     string `json:"value"`
	PublicKey string `json:"public_key"`
}

type rotateSecretRequest struct {
	Value string `json:"value"`
}

// ---- Handlers ----

// HandleCreate handles POST /api/admin/secrets - creates a new secret alias.
// Returns 201 with alias name and masked key on success.
func (h *SecretsHandler) HandleCreate(w http.ResponseWriter, r *http.Request) {
	if !h.adminOnly(w, r) {
		return
	}

	if h.manager == nil {
		WriteError(w, errors.ErrInternalServer("Secrets manager not configured"))
		return
	}

	var req createSecretRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, errors.ErrValidation("invalid request body"))
		return
	}

	req.Alias = strings.TrimSpace(req.Alias)
	req.Value = strings.TrimSpace(req.Value)
	req.PublicKey = strings.TrimSpace(req.PublicKey)

	if req.Alias == "" {
		WriteError(w, errors.ErrValidation("alias is required"))
		return
	}
	if req.Value == "" {
		WriteError(w, errors.ErrValidation("value is required"))
		return
	}
	if req.PublicKey == "" {
		WriteError(w, errors.ErrValidation("public_key is required"))
		return
	}

	if err := h.manager.AddAlias(req.Alias, []byte(req.Value), req.PublicKey); err != nil {
		if strings.Contains(err.Error(), "already exists") {
			WriteError(w, &errors.APIError{
				StatusCode: http.StatusConflict,
				Code:       "conflict",
				Message:    "alias already exists",
			})
			return
		}
		WriteError(w, err)
		return
	}

	masked := h.manager.Mask(req.Alias)
	WriteJSON(w, http.StatusCreated, map[string]string{
		"alias":   req.Alias,
		"masked":  masked,
		"message": "alias created",
	})
}

// HandleList handles GET /api/admin/secrets - lists all secret aliases.
// All values are masked; raw keys are never exposed.
func (h *SecretsHandler) HandleList(w http.ResponseWriter, r *http.Request) {
	if !h.adminOnly(w, r) {
		return
	}

	if h.manager == nil {
		WriteJSON(w, http.StatusOK, map[string]interface{}{
			"aliases": []interface{}{},
		})
		return
	}

	aliases := h.manager.ListAliases()
	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"aliases": aliases,
	})
}

// HandleRotate handles PUT /api/admin/secrets/{alias}/rotate - rotates an alias key.
// The alias name is extracted from the chi URL parameter.
func (h *SecretsHandler) HandleRotate(w http.ResponseWriter, r *http.Request) {
	if !h.adminOnly(w, r) {
		return
	}

	if h.manager == nil {
		WriteError(w, errors.ErrInternalServer("Secrets manager not configured"))
		return
	}

	aliasName := chi.URLParam(r, "alias")
	if aliasName == "" {
		WriteError(w, errors.ErrNotFound("alias not found"))
		return
	}

	var req rotateSecretRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, errors.ErrValidation("invalid request body"))
		return
	}

	req.Value = strings.TrimSpace(req.Value)
	if req.Value == "" {
		WriteError(w, errors.ErrValidation("value is required"))
		return
	}

	if err := h.manager.RotateAlias(aliasName, []byte(req.Value)); err != nil {
		if strings.Contains(err.Error(), "not found") {
			WriteError(w, errors.ErrNotFound("alias not found"))
			return
		}
		WriteError(w, err)
		return
	}

	masked := h.manager.Mask(aliasName)
	WriteJSON(w, http.StatusOK, map[string]string{
		"alias":   aliasName,
		"masked":  masked,
		"message": "alias rotated",
	})
}

// HandleDelete handles DELETE /api/admin/secrets/{alias} - removes a secret alias.
// The alias name is extracted from the chi URL parameter.
func (h *SecretsHandler) HandleDelete(w http.ResponseWriter, r *http.Request) {
	if !h.adminOnly(w, r) {
		return
	}

	if h.manager == nil {
		WriteError(w, errors.ErrInternalServer("Secrets manager not configured"))
		return
	}

	aliasName := chi.URLParam(r, "alias")
	if aliasName == "" {
		WriteError(w, errors.ErrNotFound("alias not found"))
		return
	}

	if err := h.manager.RemoveAlias(aliasName); err != nil {
		if strings.Contains(err.Error(), "not found") {
			WriteError(w, errors.ErrNotFound("alias not found"))
			return
		}
		WriteError(w, err)
		return
	}

	WriteJSON(w, http.StatusOK, map[string]string{
		"alias":   aliasName,
		"message": "alias removed",
	})
}
