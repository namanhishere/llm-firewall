// Package types defines domain structs, enums, and DTOs shared across all modules.
// This is a leaf package with no internal dependencies.
package types

import (
	"encoding/json"
	"time"
)

// --- Risk Levels ---

// RiskLevel constants represent the severity of a safety or content check.
const (
	RiskLow    = "LOW"
	RiskMedium = "MEDIUM"
	RiskHigh   = "HIGH"
	RiskBlock  = "BLOCK"
)

// --- Command Permission Levels ---

// CommandPermissionLevel constants define permission tiers for command execution.
const (
	PermLow    = 0
	PermMedium = 1
	PermHigh   = 2
	PermFull   = 3
)

// --- Domain Structs ---

// User represents a registered API consumer with quotas, permissions, and token authentication.
type User struct {
	ID                     int64     `json:"id"`
	Username               string    `json:"username"`
	InternalUserID         string    `json:"internal_user_id"`
	APITokenHash           string    `json:"-"`
	AllowedProviders       []string  `json:"allowed_providers"`
	AllowedModels          []string  `json:"allowed_models"`
	DailyTokenQuota        int64     `json:"daily_token_quota"`
	MonthlyTokenQuota      int64     `json:"monthly_token_quota"`
	CommandPermissionLevel int       `json:"command_permission_level"`
	Enabled                bool      `json:"enabled"`
	CreatedAt              time.Time `json:"created_at"`
	UpdatedAt              time.Time `json:"updated_at"`
}

// Provider represents an external AI provider (e.g., Anthropic) with routing and fallback configuration.
type Provider struct {
	ID               int64             `json:"id"`
	Name             string            `json:"name"`
	BaseURL          string            `json:"base_url"`
	ProtocolType     string            `json:"protocol_type"`
	SecretAlias      string            `json:"secret_alias"`
	Enabled          bool              `json:"enabled"`
	ModelMapping     map[string]string `json:"model_mapping"`
	TimeoutMs        int               `json:"timeout_ms"`
	RetryCount       int               `json:"retry_count"`
	FallbackPriority int               `json:"fallback_priority"`
	CreatedAt        time.Time         `json:"created_at"`
	UpdatedAt        time.Time         `json:"updated_at"`
}

// SecretAlias stores an encrypted secret with its associated Age public key for decryption.
// RotatedAt is a pointer to distinguish "never rotated" (nil) from a known timestamp.
type SecretAlias struct {
	ID             int64      `json:"id"`
	AliasName      string     `json:"alias_name"`
	EncryptedValue string     `json:"encrypted_value"`
	AgePublicKey   string     `json:"age_public_key"`
	Enabled        bool       `json:"enabled"`
	CreatedAt      time.Time  `json:"created_at"`
	RotatedAt      *time.Time `json:"rotated_at"`
}

// ModelMapping maps a logical model name to a provider-specific model name.
type ModelMapping struct {
	ID                int64  `json:"id"`
	ModelName         string `json:"model_name"`
	ProviderID        int64  `json:"provider_id"`
	ProviderModelName string `json:"provider_model_name"`
}

// RequestRecord logs an individual API proxy request with token usage and latency.
type RequestRecord struct {
	ID         int64     `json:"id"`
	UserID     int64     `json:"user_id"`
	ProviderID int64     `json:"provider_id"`
	Model      string    `json:"model"`
	TokensIn   int       `json:"tokens_in"`
	TokensOut  int       `json:"tokens_out"`
	LatencyMs  int       `json:"latency_ms"`
	Status     string    `json:"status"`
	ErrorMsg   string    `json:"error_msg"`
	CreatedAt  time.Time `json:"created_at"`
}

// CommandCheck records a security evaluation of a user-submitted command.
type CommandCheck struct {
	ID          int64     `json:"id"`
	UserID      int64     `json:"user_id"`
	CommandText string    `json:"command_text"`
	RiskLevel   string    `json:"risk_level"`
	Decision    string    `json:"decision"`
	Reason      string    `json:"reason"`
	CreatedAt   time.Time `json:"created_at"`
}

// CommandApproval records an administrator's approval or denial of a command check.
type CommandApproval struct {
	ID              int64      `json:"id"`
	CommandCheckID  int64     `json:"command_check_id"`
	Status          string    `json:"status"`
	ApprovedBy      string    `json:"approved_by,omitempty"`
	Source          string    `json:"source"`
	ToolName        string    `json:"tool_name"`
	RedactedPayload string    `json:"redacted_payload"`
	PolicyDecision  string    `json:"policy_decision"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	ResolvedAt      *time.Time `json:"resolved_at,omitempty"`
	DecisionReason  string    `json:"decision_reason"`
	CreatedAt       time.Time `json:"created_at"`
}

// AuditLog stores an immutable record of an action for compliance and traceability.
// Details uses json.RawMessage to defer parsing and retain exact JSON structure.
type AuditLog struct {
	ID           int64           `json:"id"`
	Actor        string          `json:"actor"`
	Action       string          `json:"action"`
	Target       string          `json:"target"`
	Details      json.RawMessage `json:"details"`
	PrevHash     string          `json:"prev_hash"`
	RecordHash   string          `json:"record_hash"`
	ChainVersion int64           `json:"chain_version"`
	RequestID    string          `json:"request_id"`
	ActorType    string          `json:"actor_type"`
	CreatedAt    time.Time       `json:"created_at"`
}

// QuotaUsage tracks token consumption for a user within a given period (day or month).
type QuotaUsage struct {
	ID            int64  `json:"id"`
	UserID        int64  `json:"user_id"`
	PeriodType    string `json:"period_type"`
	PeriodStart   string `json:"period_start"`
	TokensUsed    int64  `json:"tokens_used"`
	RequestsCount int64  `json:"requests_count"`
}

// SafetyEvent represents a safety-related incident (content block, prompt injection, etc.).
type SafetyEvent struct {
	ID              int64      `json:"id"`
	EventType       string     `json:"event_type"`
	Description     string     `json:"description"`
	UserID          int64      `json:"user_id"`
	Stage           string     `json:"stage"`
	Action          string     `json:"action"`
	MatchedPatterns []string   `json:"matched_patterns"`
	RedactedPreview string     `json:"redacted_preview"`
	CreatedAt       time.Time  `json:"created_at"`
}

// AdminUser represents an administrator account for the management API.
type AdminUser struct {
	ID                  int64      `json:"id"`
	Username            string     `json:"username"`
	PasswordHash        string     `json:"-"`
	MustChangePassword  bool       `json:"must_change_password"`
	FailedLoginCount    int        `json:"failed_login_count"`
	LockedUntil         *time.Time `json:"locked_until,omitempty"`
	LastLoginAt         *time.Time `json:"last_login_at,omitempty"`
	PasswordChangedAt   *time.Time `json:"password_changed_at,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
}

// IsLocked checks if the account is currently locked based on locked_until.
func (a *AdminUser) IsLocked() bool {
	if a.LockedUntil == nil {
		return false
	}
	return time.Now().Before(*a.LockedUntil)
}

// RemainingLockout returns the duration until lockout expires, or 0 if not locked.
func (a *AdminUser) RemainingLockout() time.Duration {
	if a.LockedUntil == nil {
		return 0
	}
	remaining := time.Until(*a.LockedUntil)
	if remaining < 0 {
		return 0
	}
	return remaining
}

// AdminSession represents an active admin authentication session.
type AdminSession struct {
	ID               string     `json:"id"`
	AdminUserID      int64      `json:"admin_user_id"`
	RefreshTokenHash string     `json:"-"`
	CsrfSecretHash   string     `json:"-"`
	ExpiresAt        time.Time  `json:"expires_at"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	LastSeenAt       *time.Time `json:"last_seen_at,omitempty"`
	ClientIP         string     `json:"client_ip"`
	UserAgent        string     `json:"user_agent"`
	CreatedAt        time.Time  `json:"created_at"`
}

// --- DTOs ---

// APIError is a standardized error response returned by the API.
type APIError struct {
	StatusCode int               `json:"status_code"`
	Code       string            `json:"code"`
	Message    string            `json:"message"`
	Details    map[string]string `json:"details"`
}

// PaginatedResponse wraps a slice of items with pagination metadata.
type PaginatedResponse struct {
	Data   []interface{} `json:"data"`
	Total  int           `json:"total"`
	Limit  int           `json:"limit"`
	Offset int           `json:"offset"`
}

// HealthResponse reports the overall health status of the service and its dependencies.
type HealthResponse struct {
	Status    string            `json:"status"`
	DB        string            `json:"db"`
	Providers map[string]string `json:"providers"`
}

// ModelsListResponse is the API response format for listing available models (OpenAI-compatible).
type ModelsListResponse struct {
	Data   []ModelInfo `json:"data"`
	Object string      `json:"object"`
}

// ModelInfo describes a single model in the list (OpenAI-compatible format).
type ModelInfo struct {
	ID      string `json:"id"`
	Object  string `json:"object"`
	Created int64  `json:"created"`
}

// LoginRequest is the payload for admin authentication.
type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// LoginResponse is the token returned after successful admin authentication.
type LoginResponse struct {
	Token               string    `json:"token"`
	ExpiresAt           time.Time `json:"expires_at"`
	MustChangePassword  bool      `json:"must_change_password"`
}

// PasswordChangeRequest is the payload for changing an admin password.
type PasswordChangeRequest struct {
	OldPassword string `json:"old_password"`
	NewPassword string `json:"new_password"`
}

// PasswordChangeResponse is returned after a successful password change.
type PasswordChangeResponse struct {
	Message string `json:"message"`
}

// --- Dashboard Stats ---

// DashboardStats is the aggregated overview returned by GET /api/admin/stats.
type DashboardStats struct {
	TotalRequests   int64   `json:"total_requests"`
	TotalTokens     int64   `json:"total_tokens"`
	ActiveUsers     int64   `json:"active_users"`
	BlockedCommands int64   `json:"blocked_commands"`
	ErrorRate       float64 `json:"error_rate"`
	AvgLatencyMs    float64 `json:"avg_latency_ms"`
}

// TimeSeriesPoint represents a single time bucket in a time-series response.
type TimeSeriesPoint struct {
	Timestamp string `json:"timestamp"`
	Count     int64  `json:"count"`
}

// ProviderStat contains per-provider aggregated metrics returned by GET /api/admin/stats/providers.
type ProviderStat struct {
	ProviderName string  `json:"provider_name"`
	AvgLatencyMs float64 `json:"avg_latency_ms"`
	ErrorRate    float64 `json:"error_rate"`
	RequestCount int64   `json:"request_count"`
}

type SessionInfo struct {
	SessionID string    `json:"session_id"`
	ExpiresAt time.Time `json:"expires_at"`
	CSRFToken string    `json:"csrf_token,omitempty"`
	ClientIP  string    `json:"client_ip"`
	UserAgent string    `json:"user_agent"`
	CreatedAt time.Time `json:"created_at"`
}

type SessionListResponse struct {
	Sessions []*AdminSession `json:"sessions"`
	Total    int             `json:"total"`
}

type RefreshResponse struct {
	ExpiresAt time.Time `json:"expires_at"`
}
