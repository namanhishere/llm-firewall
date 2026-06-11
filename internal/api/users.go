// Package api provides HTTP handlers for the gateway API.
package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/example/local-ai-gateway/internal/auth"
	"github.com/example/local-ai-gateway/internal/contextkeys"
	api_error "github.com/example/local-ai-gateway/internal/errors"
	"github.com/example/local-ai-gateway/internal/types"
)

// UserRepository defines the data-access contract for user CRUD operations.
// Implementations live in the data layer and are injected at construction time.
type UserRepository interface {
	CreateUser(user *types.User) error
	GetUserByID(id int64) (*types.User, error)
	GetUserByUsername(username string) (*types.User, error)
	ListUsers() ([]*types.User, error)
	UpdateUser(user *types.User) error
	DeleteUser(id int64) error // soft delete (set enabled=false)
}

// UsersHandler provides admin-only CRUD endpoints for managing API users.
type UsersHandler struct {
	repo UserRepository
}

// NewUsersHandler creates a UsersHandler with the given repository.
func NewUsersHandler(repo UserRepository) *UsersHandler {
	return &UsersHandler{repo: repo}
}

// ---- Request / Response DTOs ----

type createUserRequest struct {
	Username              string   `json:"username"`
	AllowedProviders      []string `json:"allowed_providers"`
	AllowedModels         []string `json:"allowed_models"`
	DailyTokenQuota       int64    `json:"daily_token_quota"`
	MonthlyTokenQuota     int64    `json:"monthly_token_quota"`
	CommandPermissionLevel int      `json:"command_permission_level"`
}

type updateUserRequest struct {
	AllowedProviders       *[]string `json:"allowed_providers"`
	AllowedModels          *[]string `json:"allowed_models"`
	DailyTokenQuota        *int64    `json:"daily_token_quota"`
	MonthlyTokenQuota      *int64    `json:"monthly_token_quota"`
	CommandPermissionLevel *int      `json:"command_permission_level"`
	Enabled                *bool     `json:"enabled"`
}

type userResponse struct {
	ID                     int64    `json:"id"`
	Username               string   `json:"username"`
	InternalUserID         string   `json:"internal_user_id"`
	MaskedAPIToken         string   `json:"masked_api_token"`
	AllowedProviders       []string `json:"allowed_providers"`
	AllowedModels          []string `json:"allowed_models"`
	DailyTokenQuota        int64    `json:"daily_token_quota"`
	MonthlyTokenQuota      int64    `json:"monthly_token_quota"`
	CommandPermissionLevel int      `json:"command_permission_level"`
	Enabled                bool     `json:"enabled"`
	CreatedAt              string   `json:"created_at"`
	UpdatedAt              string   `json:"updated_at"`
}

type createUserResponse struct {
	User           userResponse `json:"user"`
	APIToken       string       `json:"api_token"`
	APITokenPrefix string       `json:"api_token_prefix"`
	Message        string       `json:"message"`
}

// ---- Helpers ----

// requireAdmin checks that the request context has admin privileges.
// Returns false and writes a 403 response if the caller is not an admin.
func requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	if !contextkeys.IsAdmin(r.Context()) {
		WriteError(w, api_error.ErrForbidden("Admin access required"))
		return false
	}
	return true
}

// maskToken masks a raw API token using the pattern first3 + **** + last4.
// Falls back to "****" if the token is too short.
func maskToken(token string) string {
	if len(token) <= 7 {
		return "****"
	}
	return token[:3] + "****" + token[len(token)-4:]
}

// maskTokenGeneric returns a generic masked token indicator for list/get
// when the raw token is no longer available (only the hash is stored).
func maskTokenGeneric() string {
	return "gw_************"
}

// generateInternalUserID creates a unique internal user identifier.
func generateInternalUserID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("api: failed to generate user ID: %w", err)
	}
	return "user_" + hex.EncodeToString(b), nil
}

// toUserResponse converts a types.User to a response-safe userResponse
// with the API token hash replaced by a masked token indicator.
func toUserResponse(user *types.User) userResponse {
	resp := userResponse{
		ID:                     user.ID,
		Username:               user.Username,
		InternalUserID:         user.InternalUserID,
		MaskedAPIToken:         maskTokenGeneric(),
		AllowedProviders:       user.AllowedProviders,
		AllowedModels:          user.AllowedModels,
		DailyTokenQuota:        user.DailyTokenQuota,
		MonthlyTokenQuota:      user.MonthlyTokenQuota,
		CommandPermissionLevel: user.CommandPermissionLevel,
		Enabled:                user.Enabled,
	}
	if !user.CreatedAt.IsZero() {
		resp.CreatedAt = user.CreatedAt.Format(time.RFC3339)
	}
	if !user.UpdatedAt.IsZero() {
		resp.UpdatedAt = user.UpdatedAt.Format(time.RFC3339)
	}
	return resp
}

// extractUserID parses the last segment of the URL path as an int64 user ID.
func extractUserID(path string) (int64, error) {
	path = strings.TrimRight(path, "/")
	parts := strings.Split(path, "/")
	if len(parts) == 0 {
		return 0, fmt.Errorf("missing user ID in path")
	}
	last := parts[len(parts)-1]
	return strconv.ParseInt(last, 10, 64)
}

// ---- Handler Methods ----

// HandleCreate handles POST /api/admin/users — creates a new API user.
// On success, the raw API token is returned once (never again).
func (h *UsersHandler) HandleCreate(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}

	var req createUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, api_error.ErrValidation("Invalid request body: "+err.Error()))
		return
	}

	// Validate required fields.
	if strings.TrimSpace(req.Username) == "" {
		WriteError(w, api_error.ErrValidation("Username is required"))
		return
	}
	if req.DailyTokenQuota < 0 {
		WriteError(w, api_error.ErrValidation("daily_token_quota must be >= 0"))
		return
	}
	if req.MonthlyTokenQuota < 0 {
		WriteError(w, api_error.ErrValidation("monthly_token_quota must be >= 0"))
		return
	}
	if req.CommandPermissionLevel < 0 || req.CommandPermissionLevel > 3 {
		WriteError(w, api_error.ErrValidation("command_permission_level must be 0-3"))
		return
	}

	// Check for duplicate username.
	existing, err := h.repo.GetUserByUsername(req.Username)
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to check username: "+err.Error()))
		return
	}
	if existing != nil {
		WriteError(w, &api_error.APIError{
			StatusCode: http.StatusConflict,
			Code:       "conflict",
			Message:    "Username already exists",
		})
		return
	}

	// Generate API token.
	token, hash, err := auth.GenerateAPIToken()
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to generate API token: "+err.Error()))
		return
	}

	// Generate internal user ID.
	internalID, err := generateInternalUserID()
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to generate internal user ID: "+err.Error()))
		return
	}

	now := time.Now().UTC()

	user := &types.User{
		Username:               req.Username,
		InternalUserID:         internalID,
		APITokenHash:           hash,
		AllowedProviders:       req.AllowedProviders,
		AllowedModels:          req.AllowedModels,
		DailyTokenQuota:        req.DailyTokenQuota,
		MonthlyTokenQuota:      req.MonthlyTokenQuota,
		CommandPermissionLevel: req.CommandPermissionLevel,
		Enabled:                true,
		CreatedAt:              now,
		UpdatedAt:              now,
	}

	if err := h.repo.CreateUser(user); err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to create user: "+err.Error()))
		return
	}

	resp := createUserResponse{
		User:           toUserResponse(user),
		APIToken:       token,
		APITokenPrefix: "gw_",
		Message:        "Store this token securely - it will not be shown again",
	}
	// Override masked token with the real masked token since we have the raw value.
	resp.User.MaskedAPIToken = maskToken(token)

	WriteJSON(w, http.StatusCreated, resp)
}

// HandleList handles GET /api/admin/users — lists all users with masked tokens.
func (h *UsersHandler) HandleList(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}

	users, err := h.repo.ListUsers()
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to list users: "+err.Error()))
		return
	}

	if users == nil {
		users = []*types.User{}
	}

	response := make([]userResponse, 0, len(users))
	for _, u := range users {
		response = append(response, toUserResponse(u))
	}

	WriteJSON(w, http.StatusOK, response)
}

// HandleGet handles GET /api/admin/users/{id} — returns a single user with masked token.
func (h *UsersHandler) HandleGet(w http.ResponseWriter, r *http.Request, id int64) {
	if !requireAdmin(w, r) {
		return
	}

	user, err := h.repo.GetUserByID(id)
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to get user: "+err.Error()))
		return
	}
	if user == nil {
		WriteError(w, api_error.ErrNotFound("User not found"))
		return
	}

	WriteJSON(w, http.StatusOK, toUserResponse(user))
}

// HandleUpdate handles PUT /api/admin/users/{id} — partially updates user fields.
func (h *UsersHandler) HandleUpdate(w http.ResponseWriter, r *http.Request, id int64) {
	if !requireAdmin(w, r) {
		return
	}

	existing, err := h.repo.GetUserByID(id)
	if err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to get user: "+err.Error()))
		return
	}
	if existing == nil {
		WriteError(w, api_error.ErrNotFound("User not found"))
		return
	}

	var req updateUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, api_error.ErrValidation("Invalid request body: "+err.Error()))
		return
	}

	// Apply only non-nil fields.
	if req.AllowedProviders != nil {
		existing.AllowedProviders = *req.AllowedProviders
	}
	if req.AllowedModels != nil {
		existing.AllowedModels = *req.AllowedModels
	}
	if req.DailyTokenQuota != nil {
		if *req.DailyTokenQuota < 0 {
			WriteError(w, api_error.ErrValidation("daily_token_quota must be >= 0"))
			return
		}
		existing.DailyTokenQuota = *req.DailyTokenQuota
	}
	if req.MonthlyTokenQuota != nil {
		if *req.MonthlyTokenQuota < 0 {
			WriteError(w, api_error.ErrValidation("monthly_token_quota must be >= 0"))
			return
		}
		existing.MonthlyTokenQuota = *req.MonthlyTokenQuota
	}
	if req.CommandPermissionLevel != nil {
		if *req.CommandPermissionLevel < 0 || *req.CommandPermissionLevel > 3 {
			WriteError(w, api_error.ErrValidation("command_permission_level must be 0-3"))
			return
		}
		existing.CommandPermissionLevel = *req.CommandPermissionLevel
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}

	existing.UpdatedAt = time.Now().UTC()

	if err := h.repo.UpdateUser(existing); err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to update user: "+err.Error()))
		return
	}

	WriteJSON(w, http.StatusOK, toUserResponse(existing))
}

// HandleDelete handles DELETE /api/admin/users/{id} — soft-deletes (disables) the user.
func (h *UsersHandler) HandleDelete(w http.ResponseWriter, r *http.Request, id int64) {
	if !requireAdmin(w, r) {
		return
	}

	if err := h.repo.DeleteUser(id); err != nil {
		WriteError(w, api_error.ErrInternalServer("Failed to delete user: "+err.Error()))
		return
	}

	WriteJSON(w, http.StatusOK, map[string]string{"status": "disabled"})
}
