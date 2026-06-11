-- ==============================================================================
-- Users
-- ==============================================================================

-- name: CreateUser :exec
INSERT INTO users (username, internal_user_id, api_token_hash, allowed_providers, allowed_models, daily_token_quota, monthly_token_quota, command_permission_level, enabled)
VALUES (@username, @internal_user_id, @api_token_hash, @allowed_providers, @allowed_models, @daily_token_quota, @monthly_token_quota, @command_permission_level, @enabled);

-- name: GetUserByID :one
SELECT * FROM users WHERE id = @id;

-- name: GetUserByUsername :one
SELECT * FROM users WHERE username = @username;

-- name: GetUserByAPIToken :one
SELECT * FROM users WHERE api_token_hash = @api_token_hash;

-- name: ListUsers :many
SELECT * FROM users ORDER BY created_at DESC;

-- name: UpdateUser :exec
UPDATE users
SET username = @username,
    allowed_providers = @allowed_providers,
    allowed_models = @allowed_models,
    daily_token_quota = @daily_token_quota,
    monthly_token_quota = @monthly_token_quota,
    command_permission_level = @command_permission_level,
    enabled = @enabled,
    updated_at = datetime('now')
WHERE id = @id;

-- name: DeleteUser :exec
DELETE FROM users WHERE id = @id;

-- name: UpdateUserQuota :exec
UPDATE users
SET daily_token_quota = @daily_token_quota,
    monthly_token_quota = @monthly_token_quota,
    updated_at = datetime('now')
WHERE id = @id;

-- ==============================================================================
-- Providers
-- ==============================================================================

-- name: CreateProvider :exec
INSERT INTO providers (name, base_url, protocol_type, secret_alias, enabled, model_mapping, timeout_ms, retry_policy, fallback_priority)
VALUES (@name, @base_url, @protocol_type, @secret_alias, @enabled, @model_mapping, @timeout_ms, @retry_policy, @fallback_priority);

-- name: GetProviderByID :one
SELECT * FROM providers WHERE id = @id;

-- name: GetProviderByName :one
SELECT * FROM providers WHERE name = @name;

-- name: ListProviders :many
SELECT * FROM providers ORDER BY name ASC;

-- name: UpdateProvider :exec
UPDATE providers
SET name = @name,
    base_url = @base_url,
    protocol_type = @protocol_type,
    secret_alias = @secret_alias,
    enabled = @enabled,
    model_mapping = @model_mapping,
    timeout_ms = @timeout_ms,
    retry_policy = @retry_policy,
    fallback_priority = @fallback_priority,
    updated_at = datetime('now')
WHERE id = @id;

-- name: DeleteProvider :exec
DELETE FROM providers WHERE id = @id;

-- name: GetEnabledProviders :many
SELECT * FROM providers WHERE enabled = 1 ORDER BY fallback_priority ASC;

-- ==============================================================================
-- Secret Aliases
-- ==============================================================================

-- name: CreateSecretAlias :exec
INSERT INTO secret_aliases (alias_name, encrypted_value, age_public_key, enabled)
VALUES (@alias_name, @encrypted_value, @age_public_key, @enabled);

-- name: GetSecretAlias :one
SELECT * FROM secret_aliases WHERE id = @id;

-- name: GetSecretAliasByName :one
SELECT * FROM secret_aliases WHERE alias_name = @alias_name;

-- name: ListSecretAliases :many
SELECT * FROM secret_aliases ORDER BY alias_name ASC;

-- name: UpdateSecretAlias :exec
UPDATE secret_aliases
SET encrypted_value = @encrypted_value,
    age_public_key = @age_public_key,
    enabled = @enabled,
    rotated_at = datetime('now')
WHERE id = @id;

-- name: DisableSecretAlias :exec
UPDATE secret_aliases SET enabled = 0 WHERE id = @id;

-- ==============================================================================
-- Model Mappings
-- ==============================================================================

-- name: CreateModelMapping :exec
INSERT INTO model_mappings (model_name, provider_id, provider_model_name)
VALUES (@model_name, @provider_id, @provider_model_name);

-- name: GetModelMappingsByProvider :many
SELECT * FROM model_mappings WHERE provider_id = @provider_id;

-- name: GetModelMapping :one
SELECT * FROM model_mappings WHERE model_name = @model_name AND provider_id = @provider_id;

-- name: DeleteModelMapping :exec
DELETE FROM model_mappings WHERE id = @id;

-- ==============================================================================
-- Requests
-- ==============================================================================

-- name: InsertRequest :exec
INSERT INTO requests (user_id, provider_id, model, tokens_in, tokens_out, latency_ms, status, error_msg)
VALUES (@user_id, @provider_id, @model, @tokens_in, @tokens_out, @latency_ms, @status, @error_msg);

-- name: GetRequestByID :one
SELECT * FROM requests WHERE id = @id;

-- name: ListRequestsByUser :many
SELECT * FROM requests WHERE user_id = @user_id ORDER BY created_at DESC;

-- name: ListRequestsByTimeRange :many
SELECT * FROM requests WHERE created_at BETWEEN @start_time AND @end_time ORDER BY created_at DESC;

-- ==============================================================================
-- Command Checks
-- ==============================================================================

-- name: InsertCommandCheck :exec
INSERT INTO command_checks (user_id, command_text, risk_level, decision, reason)
VALUES (@user_id, @command_text, @risk_level, @decision, @reason);

-- name: GetCommandCheckByID :one
SELECT * FROM command_checks WHERE id = @id;

-- name: ListPendingCommandChecks :many
SELECT * FROM command_checks WHERE decision = 'pending' ORDER BY created_at ASC;

-- ==============================================================================
-- Command Approvals
-- ==============================================================================

-- name: InsertCommandApproval :exec
INSERT INTO command_approvals (command_check_id, status, approved_by)
VALUES (@command_check_id, @status, @approved_by);

-- name: GetCommandApprovalByCheckID :one
SELECT * FROM command_approvals WHERE command_check_id = @command_check_id;

-- name: UpdateCommandApproval :exec
UPDATE command_approvals SET status = @status, approved_by = @approved_by WHERE id = @id;

-- ==============================================================================
-- Audit Logs
-- ==============================================================================

-- name: InsertAuditLog :exec
INSERT INTO audit_logs (actor, action, target, details)
VALUES (@actor, @action, @target, @details);

-- name: ListAuditLogs :many
SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT @limit OFFSET @offset;

-- name: ListAuditLogsByAction :many
SELECT * FROM audit_logs WHERE action = @action ORDER BY created_at DESC LIMIT @limit OFFSET @offset;

-- ==============================================================================
-- Quota Usage
-- ==============================================================================

-- name: UpsertQuotaUsage :exec
INSERT OR REPLACE INTO quota_usage (id, user_id, period_type, period_start, tokens_used, requests_count)
VALUES (
    (SELECT id FROM quota_usage WHERE user_id = @user_id AND period_type = @period_type AND period_start = @period_start),
    @user_id, @period_type, @period_start, @tokens_used, @requests_count
);

-- name: GetQuotaUsage :one
SELECT * FROM quota_usage WHERE user_id = @user_id AND period_type = @period_type AND period_start = @period_start;

-- name: ResetPeriodQuota :exec
DELETE FROM quota_usage WHERE period_type = @period_type;

-- ==============================================================================
-- Safety Events
-- ==============================================================================

-- name: InsertSafetyEvent :exec
INSERT INTO safety_events (event_type, description, user_id)
VALUES (@event_type, @description, @user_id);

-- name: ListSafetyEvents :many
SELECT * FROM safety_events ORDER BY created_at DESC LIMIT @limit OFFSET @offset;

-- ==============================================================================
-- Admin Users
-- ==============================================================================

-- name: CreateAdminUser :exec
INSERT INTO admin_users (username, password_hash)
VALUES (@username, @password_hash);

-- name: GetAdminByUsername :one
SELECT * FROM admin_users WHERE username = @username;

-- ==============================================================================
-- Dashboard Stats
-- ==============================================================================

-- name: GetRequestCount :one
SELECT COUNT(*) AS count FROM requests;

-- name: GetTokenSum :one
SELECT COALESCE(SUM(tokens_in) + SUM(tokens_out), 0) AS total FROM requests;

-- name: GetActiveUserCount :one
SELECT COUNT(DISTINCT user_id) AS count FROM requests;

-- name: GetErrorRate :one
SELECT
    CASE
        WHEN COUNT(*) = 0 THEN 0.0
        ELSE CAST(SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END) AS REAL) / CAST(COUNT(*) AS REAL)
    END AS error_rate
FROM requests;

-- name: GetAvgLatency :one
SELECT COALESCE(AVG(latency_ms), 0.0) AS avg_latency_ms FROM requests;
