package db_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"

	sqlc "github.com/example/local-ai-gateway/internal/db/sqlc"
)

func setupTestDB(t *testing.T) (*sql.DB, *sqlc.Queries) {
	t.Helper()

	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("failed to open in-memory db: %v", err)
	}

	// Enable WAL and foreign keys
	if _, err := db.Exec("PRAGMA journal_mode = WAL"); err != nil {
		t.Fatalf("failed to set WAL mode: %v", err)
	}
	if _, err := db.Exec("PRAGMA foreign_keys = ON"); err != nil {
		t.Fatalf("failed to enable foreign keys: %v", err)
	}

	// Run schema
	schemaPath := filepath.Join("schema.sql")
	schema, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatalf("failed to read schema: %v", err)
	}
	if _, err := db.Exec(string(schema)); err != nil {
		t.Fatalf("failed to execute schema: %v", err)
	}

	return db, sqlc.New(db)
}

// ==============================================================================
// User Queries
// ==============================================================================

func TestUserCRUD(t *testing.T) {
	_, q := setupTestDB(t)
	ctx := context.Background()

	// CreateUser
	err := q.CreateUser(ctx, sqlc.CreateUserParams{
		Username:         "testuser",
		InternalUserID:   "usr_test123",
		ApiTokenHash:      "hash_test123",
		AllowedProviders: "[]",
		AllowedModels:    "[]",
		DailyTokenQuota:   10000,
		MonthlyTokenQuota: 300000,
		CommandPermissionLevel: 1,
		Enabled:          1,
	})
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	// GetUserByUsername
	user, err := q.GetUserByUsername(ctx, "testuser")
	if err != nil {
		t.Fatalf("GetUserByUsername failed: %v", err)
	}
	if user.Username != "testuser" {
		t.Errorf("expected username 'testuser', got '%s'", user.Username)
	}
	if user.ID != 1 {
		t.Errorf("expected id 1, got %d", user.ID)
	}

	// GetUserByID
	userByID, err := q.GetUserByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetUserByID failed: %v", err)
	}
	if userByID.Username != "testuser" {
		t.Errorf("expected username 'testuser', got '%s'", userByID.Username)
	}

	// GetUserByAPIToken
	userByToken, err := q.GetUserByAPIToken(ctx, "hash_test123")
	if err != nil {
		t.Fatalf("GetUserByAPIToken failed: %v", err)
	}
	if userByToken.ApiTokenHash != "hash_test123" {
		t.Errorf("token hash mismatch")
	}

	// ListUsers
	users, err := q.ListUsers(ctx)
	if err != nil {
		t.Fatalf("ListUsers failed: %v", err)
	}
	if len(users) != 1 {
		t.Errorf("expected 1 user, got %d", len(users))
	}

	// UpdateUser
	err = q.UpdateUser(ctx, sqlc.UpdateUserParams{
		ID:                     user.ID,
		Username:               "updateduser",
		AllowedProviders:       `["provider1"]`,
		AllowedModels:          `["model1"]`,
		DailyTokenQuota:        20000,
		MonthlyTokenQuota:      600000,
		CommandPermissionLevel: 2,
		Enabled:                1,
	})
	if err != nil {
		t.Fatalf("UpdateUser failed: %v", err)
	}

	updated, err := q.GetUserByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetUserByID after update failed: %v", err)
	}
	if updated.Username != "updateduser" {
		t.Errorf("expected username 'updateduser', got '%s'", updated.Username)
	}
	if updated.DailyTokenQuota != 20000 {
		t.Errorf("expected daily quota 20000, got %d", updated.DailyTokenQuota)
	}

	// UpdateUserQuota
	err = q.UpdateUserQuota(ctx, sqlc.UpdateUserQuotaParams{
		ID:                user.ID,
		DailyTokenQuota:   50000,
		MonthlyTokenQuota: 1000000,
	})
	if err != nil {
		t.Fatalf("UpdateUserQuota failed: %v", err)
	}

	quotaUser, err := q.GetUserByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetUserByID after quota update failed: %v", err)
	}
	if quotaUser.DailyTokenQuota != 50000 {
		t.Errorf("expected daily quota 50000, got %d", quotaUser.DailyTokenQuota)
	}
	if quotaUser.MonthlyTokenQuota != 1000000 {
		t.Errorf("expected monthly quota 1000000, got %d", quotaUser.MonthlyTokenQuota)
	}

	// DeleteUser
	err = q.DeleteUser(ctx, user.ID)
	if err != nil {
		t.Fatalf("DeleteUser failed: %v", err)
	}

	_, err = q.GetUserByID(ctx, user.ID)
	if err == nil {
		t.Error("expected error for deleted user, got nil")
	}
	if err != sql.ErrNoRows {
		t.Errorf("expected sql.ErrNoRows, got %v", err)
	}
}

// ==============================================================================
// Provider Queries
// ==============================================================================

func TestProviderCRUD(t *testing.T) {
	_, q := setupTestDB(t)
	ctx := context.Background()

	// CreateProvider
	err := q.CreateProvider(ctx, sqlc.CreateProviderParams{
		Name:             "test-provider",
		BaseUrl:          "https://api.anthropic.com",
		ProtocolType:     "anthropic",
		SecretAlias:      "main_anthropic",
		Enabled:          1,
		ModelMapping:     `{}`,
		TimeoutMs:        30000,
		RetryPolicy:      `{}`,
		FallbackPriority: 0,
	})
	if err != nil {
		t.Fatalf("CreateProvider failed: %v", err)
	}

	// GetProviderByID
	provider, err := q.GetProviderByID(ctx, 1)
	if err != nil {
		t.Fatalf("GetProviderByID failed: %v", err)
	}
	if provider.Name != "test-provider" {
		t.Errorf("expected name 'test-provider', got '%s'", provider.Name)
	}

	// GetProviderByName
	byName, err := q.GetProviderByName(ctx, "test-provider")
	if err != nil {
		t.Fatalf("GetProviderByName failed: %v", err)
	}
	if byName.BaseUrl != "https://api.anthropic.com" {
		t.Errorf("base_url mismatch")
	}

	// ListProviders
	providers, err := q.ListProviders(ctx)
	if err != nil {
		t.Fatalf("ListProviders failed: %v", err)
	}
	if len(providers) != 1 {
		t.Errorf("expected 1 provider, got %d", len(providers))
	}

	// GetEnabledProviders
	enabled, err := q.GetEnabledProviders(ctx)
	if err != nil {
		t.Fatalf("GetEnabledProviders failed: %v", err)
	}
	if len(enabled) != 1 {
		t.Errorf("expected 1 enabled provider, got %d", len(enabled))
	}

	// Create a disabled provider
	err = q.CreateProvider(ctx, sqlc.CreateProviderParams{
		Name:             "disabled-provider",
		BaseUrl:          "https://disabled.example.com",
		ProtocolType:     "anthropic",
		SecretAlias:      "disabled_key",
		Enabled:          0,
		ModelMapping:     `{}`,
		TimeoutMs:        30000,
		RetryPolicy:      `{}`,
		FallbackPriority: 1,
	})
	if err != nil {
		t.Fatalf("CreateProvider (disabled) failed: %v", err)
	}

	// GetEnabledProviders should still return only 1
	enabled, err = q.GetEnabledProviders(ctx)
	if err != nil {
		t.Fatalf("GetEnabledProviders after disabled failed: %v", err)
	}
	if len(enabled) != 1 {
		t.Errorf("expected 1 enabled provider, got %d", len(enabled))
	}

	// UpdateProvider
	err = q.UpdateProvider(ctx, sqlc.UpdateProviderParams{
		ID:               provider.ID,
		Name:             "updated-provider",
		BaseUrl:          "https://updated.example.com",
		ProtocolType:     "anthropic",
		SecretAlias:      "updated_alias",
		Enabled:          1,
		ModelMapping:     `{"us.anthropic.claude-3-5-sonnet": "claude-3-5-sonnet-20241022"}`,
		TimeoutMs:        60000,
		RetryPolicy:      `{"max_retries":3}`,
		FallbackPriority: 2,
	})
	if err != nil {
		t.Fatalf("UpdateProvider failed: %v", err)
	}

	updated, err := q.GetProviderByID(ctx, provider.ID)
	if err != nil {
		t.Fatalf("GetProviderByID after update failed: %v", err)
	}
	if updated.Name != "updated-provider" {
		t.Errorf("name not updated")
	}
	if updated.TimeoutMs != 60000 {
		t.Errorf("timeout not updated")
	}

	// DeleteProvider
	err = q.DeleteProvider(ctx, provider.ID)
	if err != nil {
		t.Fatalf("DeleteProvider failed: %v", err)
	}

	_, err = q.GetProviderByID(ctx, provider.ID)
	if err == nil {
		t.Error("expected error for deleted provider")
	}
}

// ==============================================================================
// Secret Alias Queries
// ==============================================================================

func TestSecretAliasCRUD(t *testing.T) {
	_, q := setupTestDB(t)
	ctx := context.Background()

	// CreateSecretAlias
	err := q.CreateSecretAlias(ctx, sqlc.CreateSecretAliasParams{
		AliasName:      "main_anthropic",
		EncryptedValue: "age-encrypted-value-base64==",
		AgePublicKey:   "age1abc123...",
		Enabled:        1,
	})
	if err != nil {
		t.Fatalf("CreateSecretAlias failed: %v", err)
	}

	// GetSecretAlias
	alias, err := q.GetSecretAlias(ctx, 1)
	if err != nil {
		t.Fatalf("GetSecretAlias failed: %v", err)
	}
	if alias.AliasName != "main_anthropic" {
		t.Errorf("alias name mismatch")
	}

	// GetSecretAliasByName
	byName, err := q.GetSecretAliasByName(ctx, "main_anthropic")
	if err != nil {
		t.Fatalf("GetSecretAliasByName failed: %v", err)
	}
	if byName.EncryptedValue != "age-encrypted-value-base64==" {
		t.Errorf("encrypted value mismatch")
	}

	// ListSecretAliases
	aliases, err := q.ListSecretAliases(ctx)
	if err != nil {
		t.Fatalf("ListSecretAliases failed: %v", err)
	}
	if len(aliases) != 1 {
		t.Errorf("expected 1 alias, got %d", len(aliases))
	}

	// UpdateSecretAlias
	err = q.UpdateSecretAlias(ctx, sqlc.UpdateSecretAliasParams{
		ID:             alias.ID,
		EncryptedValue: "new-encrypted-value==",
		AgePublicKey:   "age1xyz789...",
		Enabled:        1,
	})
	if err != nil {
		t.Fatalf("UpdateSecretAlias failed: %v", err)
	}

	updated, err := q.GetSecretAlias(ctx, alias.ID)
	if err != nil {
		t.Fatalf("GetSecretAlias after update failed: %v", err)
	}
	if updated.EncryptedValue != "new-encrypted-value==" {
		t.Errorf("encrypted value not updated")
	}

	// DisableSecretAlias
	err = q.DisableSecretAlias(ctx, alias.ID)
	if err != nil {
		t.Fatalf("DisableSecretAlias failed: %v", err)
	}

	disabled, err := q.GetSecretAlias(ctx, alias.ID)
	if err != nil {
		t.Fatalf("GetSecretAlias after disable failed: %v", err)
	}
	if disabled.Enabled != 0 {
		t.Errorf("expected enabled=0, got %d", disabled.Enabled)
	}
}

// ==============================================================================
// Request Queries
// ==============================================================================

func TestRequestQueries(t *testing.T) {
	_, q := setupTestDB(t)
	ctx := context.Background()

	// Need a user and provider first
	err := q.CreateUser(ctx, sqlc.CreateUserParams{
		Username: "requser", InternalUserID: "usr_req", ApiTokenHash: "hash_req",
		AllowedProviders: "[]", AllowedModels: "[]",
	})
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	err = q.CreateProvider(ctx, sqlc.CreateProviderParams{
		Name: "req-provider", BaseUrl: "https://api.test.com",
		ProtocolType: "anthropic", SecretAlias: "test_alias",
	})
	if err != nil {
		t.Fatalf("CreateProvider failed: %v", err)
	}

	// InsertRequest
	err = q.InsertRequest(ctx, sqlc.InsertRequestParams{
		UserID:     1,
		ProviderID: 1,
		Model:      "claude-3-5-sonnet",
		TokensIn:   150,
		TokensOut:  300,
		LatencyMs:  450,
		Status:     "success",
		ErrorMsg:   "",
	})
	if err != nil {
		t.Fatalf("InsertRequest failed: %v", err)
	}

	// GetRequestByID
	req, err := q.GetRequestByID(ctx, 1)
	if err != nil {
		t.Fatalf("GetRequestByID failed: %v", err)
	}
	if req.Model != "claude-3-5-sonnet" {
		t.Errorf("model mismatch")
	}
	if req.TokensIn != 150 {
		t.Errorf("tokens_in mismatch")
	}

	// ListRequestsByUser
	byUser, err := q.ListRequestsByUser(ctx, 1)
	if err != nil {
		t.Fatalf("ListRequestsByUser failed: %v", err)
	}
	if len(byUser) != 1 {
		t.Errorf("expected 1 request, got %d", len(byUser))
	}

	// ListRequestsByTimeRange
	byTime, err := q.ListRequestsByTimeRange(ctx, sqlc.ListRequestsByTimeRangeParams{
		StartTime: "2000-01-01",
		EndTime:   "2099-12-31",
	})
	if err != nil {
		t.Fatalf("ListRequestsByTimeRange failed: %v", err)
	}
	if len(byTime) != 1 {
		t.Errorf("expected 1 request in time range, got %d", len(byTime))
	}
}

// ==============================================================================
// Command Check Queries
// ==============================================================================

func TestCommandCheckQueries(t *testing.T) {
	_, q := setupTestDB(t)
	ctx := context.Background()

	// Need a user
	err := q.CreateUser(ctx, sqlc.CreateUserParams{
		Username: "cmduser", InternalUserID: "usr_cmd", ApiTokenHash: "hash_cmd",
		AllowedProviders: "[]", AllowedModels: "[]",
	})
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	// InsertCommandCheck
	err = q.InsertCommandCheck(ctx, sqlc.InsertCommandCheckParams{
		UserID:      1,
		CommandText: "rm -rf /",
		RiskLevel:   "HIGH",
		Decision:    "pending",
		Reason:      "dangerous command",
	})
	if err != nil {
		t.Fatalf("InsertCommandCheck failed: %v", err)
	}

	// GetCommandCheckByID
	check, err := q.GetCommandCheckByID(ctx, 1)
	if err != nil {
		t.Fatalf("GetCommandCheckByID failed: %v", err)
	}
	if check.RiskLevel != "HIGH" {
		t.Errorf("risk_level mismatch")
	}

	// ListPendingCommandChecks
	pending, err := q.ListPendingCommandChecks(ctx)
	if err != nil {
		t.Fatalf("ListPendingCommandChecks failed: %v", err)
	}
	if len(pending) != 1 {
		t.Errorf("expected 1 pending check, got %d", len(pending))
	}
	if pending[0].Decision != "pending" {
		t.Errorf("expected decision 'pending', got '%s'", pending[0].Decision)
	}

	// Insert another with non-pending decision
	err = q.InsertCommandCheck(ctx, sqlc.InsertCommandCheckParams{
		UserID:      1,
		CommandText: "ls -la",
		RiskLevel:   "LOW",
		Decision:    "approved",
		Reason:      "safe command",
	})
	if err != nil {
		t.Fatalf("InsertCommandCheck (approved) failed: %v", err)
	}

	pending, err = q.ListPendingCommandChecks(ctx)
	if err != nil {
		t.Fatalf("ListPendingCommandChecks after approved failed: %v", err)
	}
	if len(pending) != 1 {
		t.Errorf("expected 1 pending check, got %d", len(pending))
	}
}

// ==============================================================================
// Audit Log Queries
// ==============================================================================

func TestAuditLogQueries(t *testing.T) {
	_, q := setupTestDB(t)
	ctx := context.Background()

	// InsertAuditLog
	err := q.InsertAuditLog(ctx, sqlc.InsertAuditLogParams{
		Actor:   "admin",
		Action:  "user.created",
		Target:  "testuser",
		Details: `{"ip":"127.0.0.1"}`,
	})
	if err != nil {
		t.Fatalf("InsertAuditLog failed: %v", err)
	}

	err = q.InsertAuditLog(ctx, sqlc.InsertAuditLogParams{
		Actor:   "system",
		Action:  "provider.updated",
		Target:  "test-provider",
		Details: `{}`,
	})
	if err != nil {
		t.Fatalf("InsertAuditLog 2 failed: %v", err)
	}

	err = q.InsertAuditLog(ctx, sqlc.InsertAuditLogParams{
		Actor:   "admin",
		Action:  "user.created",
		Target:  "testuser2",
		Details: `{"ip":"10.0.0.1"}`,
	})
	if err != nil {
		t.Fatalf("InsertAuditLog 3 failed: %v", err)
	}

	// ListAuditLogs with pagination
	logs, err := q.ListAuditLogs(ctx, sqlc.ListAuditLogsParams{
		Limit:  10,
		Offset: 0,
	})
	if err != nil {
		t.Fatalf("ListAuditLogs failed: %v", err)
	}
	if len(logs) != 3 {
		t.Errorf("expected 3 logs, got %d", len(logs))
	}

	// Verify most recent first (DESC)
	if logs[0].Target != "testuser2" {
		t.Errorf("expected newest log first, got target='%s'", logs[0].Target)
	}

	// ListAuditLogs with limit
	logsLimited, err := q.ListAuditLogs(ctx, sqlc.ListAuditLogsParams{
		Limit:  2,
		Offset: 0,
	})
	if err != nil {
		t.Fatalf("ListAuditLogs with limit failed: %v", err)
	}
	if len(logsLimited) != 2 {
		t.Errorf("expected 2 logs, got %d", len(logsLimited))
	}

	// ListAuditLogs with offset
	logsOffset, err := q.ListAuditLogs(ctx, sqlc.ListAuditLogsParams{
		Limit:  10,
		Offset: 2,
	})
	if err != nil {
		t.Fatalf("ListAuditLogs with offset failed: %v", err)
	}
	if len(logsOffset) != 1 {
		t.Errorf("expected 1 log after offset, got %d", len(logsOffset))
	}

	// ListAuditLogsByAction
	byAction, err := q.ListAuditLogsByAction(ctx, sqlc.ListAuditLogsByActionParams{
		Action: "user.created",
		Limit:  10,
		Offset: 0,
	})
	if err != nil {
		t.Fatalf("ListAuditLogsByAction failed: %v", err)
	}
	if len(byAction) != 2 {
		t.Errorf("expected 2 'user.created' logs, got %d", len(byAction))
	}
}

// ==============================================================================
// Quota Usage Queries
// ==============================================================================

func TestQuotaUsageQueries(t *testing.T) {
	_, q := setupTestDB(t)
	ctx := context.Background()

	// Need a user
	err := q.CreateUser(ctx, sqlc.CreateUserParams{
		Username: "quotauser", InternalUserID: "usr_quota", ApiTokenHash: "hash_quota",
		AllowedProviders: "[]", AllowedModels: "[]",
	})
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	// UpsertQuotaUsage (initial insert)
	err = q.UpsertQuotaUsage(ctx, sqlc.UpsertQuotaUsageParams{
		UserID:        1,
		PeriodType:    "day",
		PeriodStart:   "2025-01-01",
		TokensUsed:    5000,
		RequestsCount: 10,
	})
	if err != nil {
		t.Fatalf("UpsertQuotaUsage failed: %v", err)
	}

	// GetQuotaUsage
	usage, err := q.GetQuotaUsage(ctx, sqlc.GetQuotaUsageParams{
		UserID:      1,
		PeriodType:  "day",
		PeriodStart: "2025-01-01",
	})
	if err != nil {
		t.Fatalf("GetQuotaUsage failed: %v", err)
	}
	if usage.TokensUsed != 5000 {
		t.Errorf("expected 5000 tokens, got %d", usage.TokensUsed)
	}
	if usage.RequestsCount != 10 {
		t.Errorf("expected 10 requests, got %d", usage.RequestsCount)
	}

	// UpsertQuotaUsage (update via REPLACE)
	err = q.UpsertQuotaUsage(ctx, sqlc.UpsertQuotaUsageParams{
		UserID:        1,
		PeriodType:    "day",
		PeriodStart:   "2025-01-01",
		TokensUsed:    8000,
		RequestsCount: 15,
	})
	if err != nil {
		t.Fatalf("UpsertQuotaUsage (update) failed: %v", err)
	}

	usage, err = q.GetQuotaUsage(ctx, sqlc.GetQuotaUsageParams{
		UserID:      1,
		PeriodType:  "day",
		PeriodStart: "2025-01-01",
	})
	if err != nil {
		t.Fatalf("GetQuotaUsage after update failed: %v", err)
	}
	if usage.TokensUsed != 8000 {
		t.Errorf("expected 8000 tokens after update, got %d", usage.TokensUsed)
	}

	// Add another period
	err = q.UpsertQuotaUsage(ctx, sqlc.UpsertQuotaUsageParams{
		UserID:        1,
		PeriodType:    "month",
		PeriodStart:   "2025-01",
		TokensUsed:    50000,
		RequestsCount: 100,
	})
	if err != nil {
		t.Fatalf("UpsertQuotaUsage (month) failed: %v", err)
	}

	// ResetPeriodQuota
	err = q.ResetPeriodQuota(ctx, "day")
	if err != nil {
		t.Fatalf("ResetPeriodQuota failed: %v", err)
	}

	// After reset, day period should be gone
	_, err = q.GetQuotaUsage(ctx, sqlc.GetQuotaUsageParams{
		UserID:      1,
		PeriodType:  "day",
		PeriodStart: "2025-01-01",
	})
	if err != sql.ErrNoRows {
		t.Errorf("expected ErrNoRows after reset, got %v", err)
	}

	// Month period should still exist
	monthUsage, err := q.GetQuotaUsage(ctx, sqlc.GetQuotaUsageParams{
		UserID:      1,
		PeriodType:  "month",
		PeriodStart: "2025-01",
	})
	if err != nil {
		t.Fatalf("GetQuotaUsage (month) after reset failed: %v", err)
	}
	if monthUsage.TokensUsed != 50000 {
		t.Errorf("month tokens should not be reset, got %d", monthUsage.TokensUsed)
	}
}

// ==============================================================================
// Dashboard Stats Queries
// ==============================================================================

func TestDashboardStats(t *testing.T) {
	_, q := setupTestDB(t)
	ctx := context.Background()

	// Need a user and provider
	err := q.CreateUser(ctx, sqlc.CreateUserParams{
		Username: "statsuser", InternalUserID: "usr_stats1", ApiTokenHash: "hash_stats1",
		AllowedProviders: "[]", AllowedModels: "[]",
	})
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	err = q.CreateUser(ctx, sqlc.CreateUserParams{
		Username: "statsuser2", InternalUserID: "usr_stats2", ApiTokenHash: "hash_stats2",
		AllowedProviders: "[]", AllowedModels: "[]",
	})
	if err != nil {
		t.Fatalf("CreateUser 2 failed: %v", err)
	}

	err = q.CreateProvider(ctx, sqlc.CreateProviderParams{
		Name: "stats-provider", BaseUrl: "https://api.test.com",
		ProtocolType: "anthropic", SecretAlias: "test_alias",
	})
	if err != nil {
		t.Fatalf("CreateProvider failed: %v", err)
	}

	// Insert some requests
	err = q.InsertRequest(ctx, sqlc.InsertRequestParams{
		UserID: 1, ProviderID: 1, Model: "claude-3-5-sonnet",
		TokensIn: 100, TokensOut: 200, LatencyMs: 300, Status: "success",
	})
	if err != nil {
		t.Fatalf("InsertRequest 1 failed: %v", err)
	}

	err = q.InsertRequest(ctx, sqlc.InsertRequestParams{
		UserID: 1, ProviderID: 1, Model: "claude-3-5-sonnet",
		TokensIn: 150, TokensOut: 250, LatencyMs: 500, Status: "success",
	})
	if err != nil {
		t.Fatalf("InsertRequest 2 failed: %v", err)
	}

	err = q.InsertRequest(ctx, sqlc.InsertRequestParams{
		UserID: 2, ProviderID: 1, Model: "claude-3-haiku",
		TokensIn: 50, TokensOut: 100, LatencyMs: 200, Status: "success",
	})
	if err != nil {
		t.Fatalf("InsertRequest 3 failed: %v", err)
	}

	err = q.InsertRequest(ctx, sqlc.InsertRequestParams{
		UserID: 1, ProviderID: 1, Model: "claude-3-5-sonnet",
		TokensIn: 10, TokensOut: 0, LatencyMs: 800, Status: "error",
		ErrorMsg: "timeout",
	})
	if err != nil {
		t.Fatalf("InsertRequest 4 failed: %v", err)
	}

	// GetRequestCount
	count, err := q.GetRequestCount(ctx)
	if err != nil {
		t.Fatalf("GetRequestCount failed: %v", err)
	}
	if count != 4 {
		t.Errorf("expected 4 requests, got %d", count)
	}

	// GetTokenSum
	totalTokensVal, err := q.GetTokenSum(ctx)
	if err != nil {
		t.Fatalf("GetTokenSum failed: %v", err)
	}
	totalTokens := totalTokensVal.(int64)
	// tokens_in: 100+150+50+10 = 310, tokens_out: 200+250+100+0 = 550, total = 860
	if totalTokens != 860 {
		t.Errorf("expected 860 tokens, got %d", totalTokens)
	}

	// GetActiveUserCount — unique user_ids in requests
	activeUsers, err := q.GetActiveUserCount(ctx)
	if err != nil {
		t.Fatalf("GetActiveUserCount failed: %v", err)
	}
	if activeUsers != 2 {
		t.Errorf("expected 2 active users, got %d", activeUsers)
	}

	// GetErrorRate — 1 error out of 4 requests = 0.25
	errorRateVal, err := q.GetErrorRate(ctx)
	if err != nil {
		t.Fatalf("GetErrorRate failed: %v", err)
	}
	errorRate := errorRateVal.(float64)
	if errorRate < 0.24 || errorRate > 0.26 {
		t.Errorf("expected error rate ~0.25, got %f", errorRate)
	}

	// GetAvgLatency — (300+500+200+800) / 4 = 450
	avgLatencyVal, err := q.GetAvgLatency(ctx)
	if err != nil {
		t.Fatalf("GetAvgLatency failed: %v", err)
	}
	avgLatency := avgLatencyVal.(float64)
	if avgLatency < 440 || avgLatency > 460 {
		t.Errorf("expected avg latency ~450, got %f", avgLatency)
	}
}

// ==============================================================================
// Admin User Queries
// ==============================================================================

func TestAdminUserQueries(t *testing.T) {
	_, q := setupTestDB(t)
	ctx := context.Background()

	// CreateAdminUser
	err := q.CreateAdminUser(ctx, sqlc.CreateAdminUserParams{
		Username:     "admin",
		PasswordHash: "$2a$12$abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNO",
	})
	if err != nil {
		t.Fatalf("CreateAdminUser failed: %v", err)
	}

	// GetAdminByUsername
	admin, err := q.GetAdminByUsername(ctx, "admin")
	if err != nil {
		t.Fatalf("GetAdminByUsername failed: %v", err)
	}
	if admin.Username != "admin" {
		t.Errorf("expected username 'admin', got '%s'", admin.Username)
	}
	if admin.ID != 1 {
		t.Errorf("expected id 1, got %d", admin.ID)
	}

	// Non-existent user
	_, err = q.GetAdminByUsername(ctx, "nonexistent")
	if err != sql.ErrNoRows {
		t.Errorf("expected ErrNoRows for nonexistent admin, got %v", err)
	}
}

// ==============================================================================
// Edge Cases
// ==============================================================================

func TestDashboardStatsEmpty(t *testing.T) {
	_, q := setupTestDB(t)
	ctx := context.Background()

	// All stats should work on empty DB
	count, err := q.GetRequestCount(ctx)
	if err != nil {
		t.Fatalf("GetRequestCount failed: %v", err)
	}
	if count != 0 {
		t.Errorf("expected 0 on empty DB, got %d", count)
	}

	total, err := q.GetTokenSum(ctx)
	if err != nil {
		t.Fatalf("GetTokenSum failed: %v", err)
	}
	if total.(int64) != 0 {
		t.Errorf("expected 0 tokens on empty DB, got %v", total)
	}

	errorRateVal, err := q.GetErrorRate(ctx)
	if err != nil {
		t.Fatalf("GetErrorRate failed: %v", err)
	}
	if errorRateVal.(float64) != 0.0 {
		t.Errorf("expected 0.0 error rate on empty DB, got %v", errorRateVal)
	}

	avgLatencyVal, err := q.GetAvgLatency(ctx)
	if err != nil {
		t.Fatalf("GetAvgLatency failed: %v", err)
	}
	if avgLatencyVal.(float64) != 0.0 {
		t.Errorf("expected 0.0 avg latency on empty DB, got %v", avgLatencyVal)
	}
}

func TestModelMappingQueries(t *testing.T) {
	_, q := setupTestDB(t)
	ctx := context.Background()

	// Need a provider
	err := q.CreateProvider(ctx, sqlc.CreateProviderParams{
		Name: "model-provider", BaseUrl: "https://api.test.com",
		ProtocolType: "anthropic", SecretAlias: "model_alias",
	})
	if err != nil {
		t.Fatalf("CreateProvider failed: %v", err)
	}

	// CreateModelMapping
	err = q.CreateModelMapping(ctx, sqlc.CreateModelMappingParams{
		ModelName:         "claude-sonnet",
		ProviderID:        1,
		ProviderModelName: "us.anthropic.claude-3-5-sonnet-20241022-v2:0",
	})
	if err != nil {
		t.Fatalf("CreateModelMapping failed: %v", err)
	}

	err = q.CreateModelMapping(ctx, sqlc.CreateModelMappingParams{
		ModelName:         "claude-haiku",
		ProviderID:        1,
		ProviderModelName: "us.anthropic.claude-3-5-haiku-20241022-v1:0",
	})
	if err != nil {
		t.Fatalf("CreateModelMapping 2 failed: %v", err)
	}

	// GetModelMappingsByProvider
	mappings, err := q.GetModelMappingsByProvider(ctx, 1)
	if err != nil {
		t.Fatalf("GetModelMappingsByProvider failed: %v", err)
	}
	if len(mappings) != 2 {
		t.Errorf("expected 2 mappings, got %d", len(mappings))
	}

	// GetModelMapping
	mapping, err := q.GetModelMapping(ctx, sqlc.GetModelMappingParams{
		ModelName:  "claude-sonnet",
		ProviderID: 1,
	})
	if err != nil {
		t.Fatalf("GetModelMapping failed: %v", err)
	}
	if mapping.ProviderModelName != "us.anthropic.claude-3-5-sonnet-20241022-v2:0" {
		t.Errorf("provider model name mismatch")
	}

	// DeleteModelMapping
	err = q.DeleteModelMapping(ctx, 1)
	if err != nil {
		t.Fatalf("DeleteModelMapping failed: %v", err)
	}

	mappings, err = q.GetModelMappingsByProvider(ctx, 1)
	if err != nil {
		t.Fatalf("GetModelMappingsByProvider after delete failed: %v", err)
	}
	if len(mappings) != 1 {
		t.Errorf("expected 1 mapping after delete, got %d", len(mappings))
	}
}

func TestSafetyEventQueries(t *testing.T) {
	_, q := setupTestDB(t)
	ctx := context.Background()

	// Need a user
	err := q.CreateUser(ctx, sqlc.CreateUserParams{
		Username: "safetyuser", InternalUserID: "usr_safety", ApiTokenHash: "hash_safety",
		AllowedProviders: "[]", AllowedModels: "[]",
	})
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	// InsertSafetyEvents
	err = q.InsertSafetyEvent(ctx, sqlc.InsertSafetyEventParams{
		EventType:   "prompt_injection",
		Description: "Detected attempted prompt injection",
		UserID:      1,
	})
	if err != nil {
		t.Fatalf("InsertSafetyEvent failed: %v", err)
	}

	err = q.InsertSafetyEvent(ctx, sqlc.InsertSafetyEventParams{
		EventType:   "secret_leak",
		Description: "API key found in response",
		UserID:      1,
	})
	if err != nil {
		t.Fatalf("InsertSafetyEvent 2 failed: %v", err)
	}

	// ListSafetyEvents
	events, err := q.ListSafetyEvents(ctx, sqlc.ListSafetyEventsParams{
		Limit:  10,
		Offset: 0,
	})
	if err != nil {
		t.Fatalf("ListSafetyEvents failed: %v", err)
	}
	if len(events) != 2 {
		t.Errorf("expected 2 safety events, got %d", len(events))
	}
	foundTypes := map[string]bool{}
	for _, e := range events {
		foundTypes[e.EventType] = true
	}
	if !foundTypes["prompt_injection"] || !foundTypes["secret_leak"] {
		t.Errorf("expected both event types, got %v", foundTypes)
	}
}

func TestCommandApprovalQueries(t *testing.T) {
	_, q := setupTestDB(t)
	ctx := context.Background()

	// Need a user
	err := q.CreateUser(ctx, sqlc.CreateUserParams{
		Username: "approvaluser", InternalUserID: "usr_approval", ApiTokenHash: "hash_approval",
		AllowedProviders: "[]", AllowedModels: "[]",
	})
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	// Need a command check
	err = q.InsertCommandCheck(ctx, sqlc.InsertCommandCheckParams{
		UserID:      1,
		CommandText: "sudo rm -rf /",
		RiskLevel:   "BLOCK",
		Decision:    "pending",
		Reason:      "blocked command",
	})
	if err != nil {
		t.Fatalf("InsertCommandCheck failed: %v", err)
	}

	// InsertCommandApproval
	err = q.InsertCommandApproval(ctx, sqlc.InsertCommandApprovalParams{
		CommandCheckID: 1,
		Status:         "pending",
		ApprovedBy:     sql.NullString{},
	})
	if err != nil {
		t.Fatalf("InsertCommandApproval failed: %v", err)
	}

	// GetCommandApprovalByCheckID
	approval, err := q.GetCommandApprovalByCheckID(ctx, 1)
	if err != nil {
		t.Fatalf("GetCommandApprovalByCheckID failed: %v", err)
	}
	if approval.Status != "pending" {
		t.Errorf("expected status 'pending', got '%s'", approval.Status)
	}

	// UpdateCommandApproval
	err = q.UpdateCommandApproval(ctx, sqlc.UpdateCommandApprovalParams{
		ID:         1,
		Status:     "approved",
		ApprovedBy: sql.NullString{String: "admin", Valid: true},
	})
	if err != nil {
		t.Fatalf("UpdateCommandApproval failed: %v", err)
	}

	approval, err = q.GetCommandApprovalByCheckID(ctx, 1)
	if err != nil {
		t.Fatalf("GetCommandApprovalByCheckID after update failed: %v", err)
	}
	if approval.Status != "approved" {
		t.Errorf("expected status 'approved', got '%s'", approval.Status)
	}
	if approval.ApprovedBy.String != "admin" {
		t.Errorf("expected approved_by 'admin', got '%s'", approval.ApprovedBy.String)
	}
}
