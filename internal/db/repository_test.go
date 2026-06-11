package db_test

import (
	"database/sql"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/example/local-ai-gateway/internal/api"
	"github.com/example/local-ai-gateway/internal/db"
	"github.com/example/local-ai-gateway/internal/types"
)

// setupTestRepo opens an in-memory SQLite database, runs goose migrations,
// and returns a Repository ready for testing.
func setupTestRepo(t *testing.T) *db.Repository {
	t.Helper()

	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("failed to open in-memory db: %v", err)
	}

	// Enable WAL mode before creating Repository (WAL must be set before verification).
	if _, err := database.Exec("PRAGMA journal_mode=WAL"); err != nil {
		t.Fatalf("failed to set WAL mode: %v", err)
	}
	if _, err := database.Exec("PRAGMA foreign_keys=ON"); err != nil {
		t.Fatalf("failed to enable foreign keys: %v", err)
	}

	// Run migrations programmatically.
	if err := db.RunMigrations(database, "migrations"); err != nil {
		t.Fatalf("failed to run migrations: %v", err)
	}

	repo, err := db.NewRepository(database)
	if err != nil {
		t.Fatalf("failed to create repository: %v", err)
	}
	return repo
}

// ==============================================================================
// UserRepository tests
// ==============================================================================

func TestRepository_UserCRUD(t *testing.T) {
	repo := setupTestRepo(t)
	defer repo.Close()

	// ---- Create ----
	user := &types.User{
		Username:               "testuser",
		InternalUserID:         "usr_test123",
		APITokenHash:           "hash_test123",
		AllowedProviders:       []string{"anthropic", "openai"},
		AllowedModels:          []string{"claude-3-5-sonnet"},
		DailyTokenQuota:        10000,
		MonthlyTokenQuota:      300000,
		CommandPermissionLevel: 1,
		Enabled:                true,
		CreatedAt:              time.Now().UTC(),
		UpdatedAt:              time.Now().UTC(),
	}
	if err := repo.CreateUser(user); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	// ---- GetUserByUsername ----
	fetched, err := repo.GetUserByUsername("testuser")
	if err != nil {
		t.Fatalf("GetUserByUsername failed: %v", err)
	}
	if fetched == nil {
		t.Fatal("GetUserByUsername returned nil")
	}
	if fetched.Username != "testuser" {
		t.Errorf("expected username 'testuser', got '%s'", fetched.Username)
	}
	if fetched.InternalUserID != "usr_test123" {
		t.Errorf("expected internal_user_id 'usr_test123', got '%s'", fetched.InternalUserID)
	}
	if len(fetched.AllowedProviders) != 2 {
		t.Errorf("expected 2 allowed providers, got %d", len(fetched.AllowedProviders))
	}
	if fetched.DailyTokenQuota != 10000 {
		t.Errorf("expected daily quota 10000, got %d", fetched.DailyTokenQuota)
	}
	if !fetched.Enabled {
		t.Error("expected user to be enabled")
	}

	// ---- GetUserByID ----
	fetchedByID, err := repo.GetUserByID(1)
	if err != nil {
		t.Fatalf("GetUserByID failed: %v", err)
	}
	if fetchedByID == nil {
		t.Fatal("GetUserByID returned nil")
	}
	if fetchedByID.Username != "testuser" {
		t.Errorf("expected username 'testuser', got '%s'", fetchedByID.Username)
	}

	// GetUserByID for non-existent returns nil
	notFound, err := repo.GetUserByID(999)
	if err != nil {
		t.Fatalf("GetUserByID for missing: %v", err)
	}
	if notFound != nil {
		t.Error("expected nil for missing user")
	}

	// GetUserByUsername for non-existent returns nil
	notFoundByName, err := repo.GetUserByUsername("nonexistent")
	if err != nil {
		t.Fatalf("GetUserByUsername for missing: %v", err)
	}
	if notFoundByName != nil {
		t.Error("expected nil for missing user by username")
	}

	// ---- ListUsers ----
	users, err := repo.ListUsers()
	if err != nil {
		t.Fatalf("ListUsers failed: %v", err)
	}
	if len(users) != 1 {
		t.Errorf("expected 1 user, got %d", len(users))
	}
	if users[0].Username != "testuser" {
		t.Errorf("expected username 'testuser', got '%s'", users[0].Username)
	}

	// ---- UpdateUser ----
	user.AllowedProviders = []string{"anthropic"}
	user.AllowedModels = []string{"claude-3-5-sonnet", "claude-3-haiku"}
	user.DailyTokenQuota = 20000
	user.MonthlyTokenQuota = 600000
	user.CommandPermissionLevel = 2
	user.Enabled = true
	user.UpdatedAt = time.Now().UTC()

	if err := repo.UpdateUser(user); err != nil {
		t.Fatalf("UpdateUser failed: %v", err)
	}

	// Verify update
	updated, err := repo.GetUserByUsername("testuser")
	if err != nil {
		t.Fatalf("GetUserByUsername after update: %v", err)
	}
	if updated == nil {
		t.Fatal("updated user is nil")
	}
	if updated.DailyTokenQuota != 20000 {
		t.Errorf("expected daily quota 20000, got %d", updated.DailyTokenQuota)
	}
	if updated.MonthlyTokenQuota != 600000 {
		t.Errorf("expected monthly quota 600000, got %d", updated.MonthlyTokenQuota)
	}
	if updated.CommandPermissionLevel != 2 {
		t.Errorf("expected permission level 2, got %d", updated.CommandPermissionLevel)
	}
	if len(updated.AllowedProviders) != 1 {
		t.Errorf("expected 1 allowed provider, got %d", len(updated.AllowedProviders))
	}
	if len(updated.AllowedModels) != 2 {
		t.Errorf("expected 2 allowed models, got %d", len(updated.AllowedModels))
	}

	// Update non-existent user
	badUser := &types.User{InternalUserID: "nonexistent", Username: "nobody"}
	if err := repo.UpdateUser(badUser); err == nil {
		t.Error("expected error for update on non-existent user")
	}

	// ---- DeleteUser (soft-delete) ----
	if err := repo.DeleteUser(1); err != nil {
		t.Fatalf("DeleteUser failed: %v", err)
	}

	// Verify soft-delete: user still exists but is disabled
	disabled, err := repo.GetUserByID(1)
	if err != nil {
		t.Fatalf("GetUserByID after delete: %v", err)
	}
	if disabled == nil {
		t.Fatal("user should still exist after soft-delete")
	}
	if disabled.Enabled {
		t.Error("user should be disabled after soft-delete")
	}

	// Delete non-existent user
	if err := repo.DeleteUser(999); err == nil {
		t.Error("expected error for delete on non-existent user")
	}
}

func TestRepository_UserListEmpty(t *testing.T) {
	repo := setupTestRepo(t)
	defer repo.Close()

	users, err := repo.ListUsers()
	if err != nil {
		t.Fatalf("ListUsers on empty DB: %v", err)
	}
	if len(users) != 0 {
		t.Errorf("expected 0 users, got %d", len(users))
	}
}

// ==============================================================================
// ProviderRepository tests
// ==============================================================================

func TestRepository_ProviderCRUD(t *testing.T) {
	repo := setupTestRepo(t)
	defer repo.Close()

	// ---- Create ----
	provider := &types.Provider{
		Name:             "test-provider",
		BaseURL:          "https://api.anthropic.com",
		ProtocolType:     "anthropic",
		SecretAlias:      "main_anthropic",
		Enabled:          true,
		ModelMapping:     map[string]string{"claude-sonnet": "us.anthropic.claude-3-5-sonnet"},
		TimeoutMs:        30000,
		RetryCount:       3,
		FallbackPriority: 0,
		CreatedAt:        time.Now().UTC(),
		UpdatedAt:        time.Now().UTC(),
	}
	if err := repo.CreateProvider(provider); err != nil {
		t.Fatalf("CreateProvider failed: %v", err)
	}
	if provider.ID != 1 {
		t.Errorf("expected ID 1 after create, got %d", provider.ID)
	}

	// ---- GetProviderByID ----
	fetched, err := repo.GetProviderByID(1)
	if err != nil {
		t.Fatalf("GetProviderByID failed: %v", err)
	}
	if fetched == nil {
		t.Fatal("GetProviderByID returned nil")
	}
	if fetched.Name != "test-provider" {
		t.Errorf("expected name 'test-provider', got '%s'", fetched.Name)
	}
	if fetched.RetryCount != 3 {
		t.Errorf("expected retry_count 3, got %d", fetched.RetryCount)
	}
	if !fetched.Enabled {
		t.Error("expected provider to be enabled")
	}

	// GetProviderByID for non-existent
	notFound, err := repo.GetProviderByID(999)
	if err != nil {
		t.Fatalf("GetProviderByID for missing: %v", err)
	}
	if notFound != nil {
		t.Error("expected nil for missing provider")
	}

	// ---- GetProviderByName ----
	byName, err := repo.GetProviderByName("test-provider")
	if err != nil {
		t.Fatalf("GetProviderByName failed: %v", err)
	}
	if byName == nil {
		t.Fatal("GetProviderByName returned nil")
	}
	if byName.BaseURL != "https://api.anthropic.com" {
		t.Errorf("base_url mismatch")
	}

	notFoundByName, err := repo.GetProviderByName("nonexistent")
	if err != nil {
		t.Fatalf("GetProviderByName for missing: %v", err)
	}
	if notFoundByName != nil {
		t.Error("expected nil for missing provider by name")
	}

	// ---- ListProviders ----
	providers, err := repo.ListProviders()
	if err != nil {
		t.Fatalf("ListProviders failed: %v", err)
	}
	if len(providers) != 1 {
		t.Errorf("expected 1 provider, got %d", len(providers))
	}

	// ---- UpdateProvider ----
	provider.Name = "updated-provider"
	provider.BaseURL = "https://updated.example.com"
	provider.RetryCount = 5
	provider.FallbackPriority = 2
	provider.Enabled = true
	provider.ModelMapping = map[string]string{"new-model": "provider-model-v2"}
	provider.UpdatedAt = time.Now().UTC()

	if err := repo.UpdateProvider(provider); err != nil {
		t.Fatalf("UpdateProvider failed: %v", err)
	}

	updated, err := repo.GetProviderByID(1)
	if err != nil {
		t.Fatalf("GetProviderByID after update: %v", err)
	}
	if updated == nil {
		t.Fatal("updated provider is nil")
	}
	if updated.Name != "updated-provider" {
		t.Errorf("name not updated")
	}
	if updated.RetryCount != 5 {
		t.Errorf("retry_count not updated: got %d", updated.RetryCount)
	}
	if updated.FallbackPriority != 2 {
		t.Errorf("fallback_priority not updated")
	}

	// Update non-existent provider
	badProvider := &types.Provider{ID: 999}
	if err := repo.UpdateProvider(badProvider); err == nil {
		t.Error("expected error for update on non-existent provider")
	}

	// ---- DeleteProvider (soft-delete) ----
	if err := repo.DeleteProvider(1); err != nil {
		t.Fatalf("DeleteProvider failed: %v", err)
	}

	disabled, err := repo.GetProviderByID(1)
	if err != nil {
		t.Fatalf("GetProviderByID after delete: %v", err)
	}
	if disabled == nil {
		t.Fatal("provider should still exist after soft-delete")
	}
	if disabled.Enabled {
		t.Error("provider should be disabled after soft-delete")
	}

	// List should include disabled providers
	all, err := repo.ListProviders()
	if err != nil {
		t.Fatalf("ListProviders after delete: %v", err)
	}
	if len(all) != 1 {
		t.Errorf("expected 1 provider in list (includes disabled), got %d", len(all))
	}
}

func TestRepository_ProviderEmptyList(t *testing.T) {
	repo := setupTestRepo(t)
	defer repo.Close()

	providers, err := repo.ListProviders()
	if err != nil {
		t.Fatalf("ListProviders on empty DB: %v", err)
	}
	if len(providers) != 0 {
		t.Errorf("expected 0 providers, got %d", len(providers))
	}
}

// ==============================================================================
// QuotaRepository tests
// ==============================================================================

func TestRepository_QuotaCRUD(t *testing.T) {
	repo := setupTestRepo(t)
	defer repo.Close()

	// Need a user first
	user := &types.User{
		Username:       "quotauser",
		InternalUserID: "usr_quota",
		APITokenHash:   "hash_quota",
		CreatedAt:      time.Now().UTC(),
		UpdatedAt:      time.Now().UTC(),
	}
	if err := repo.CreateUser(user); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	// Insert quota records via raw SQL (no quota create method in Repository)
	db := repo.DB()
	_, err := db.Exec(`INSERT INTO quota_usage (user_id, period_type, period_start, tokens_used, requests_count)
		VALUES (1, 'daily', '2025-01-01', 5000, 10)`)
	if err != nil {
		t.Fatalf("insert quota daily: %v", err)
	}
	_, err = db.Exec(`INSERT INTO quota_usage (user_id, period_type, period_start, tokens_used, requests_count)
		VALUES (1, 'monthly', '2025-01', 50000, 100)`)
	if err != nil {
		t.Fatalf("insert quota monthly: %v", err)
	}

	// ---- GetUserQuota ----
	quotas, err := repo.GetUserQuota(1)
	if err != nil {
		t.Fatalf("GetUserQuota failed: %v", err)
	}
	if len(quotas) != 2 {
		t.Errorf("expected 2 quota records, got %d", len(quotas))
	}

	// Verify daily record
	var dailyFound, monthlyFound bool
	for _, q := range quotas {
		switch q.PeriodType {
		case "daily":
			dailyFound = true
			if q.TokensUsed != 5000 {
				t.Errorf("expected daily tokens 5000, got %d", q.TokensUsed)
			}
		case "monthly":
			monthlyFound = true
			if q.TokensUsed != 50000 {
				t.Errorf("expected monthly tokens 50000, got %d", q.TokensUsed)
			}
		}
	}
	if !dailyFound {
		t.Error("daily quota record not found")
	}
	if !monthlyFound {
		t.Error("monthly quota record not found")
	}

	// GetUserQuota for user with no records
	emptyQuotas, err := repo.GetUserQuota(999)
	if err != nil {
		t.Fatalf("GetUserQuota for empty: %v", err)
	}
	if len(emptyQuotas) != 0 {
		t.Errorf("expected 0 records, got %d", len(emptyQuotas))
	}

	// ---- GetAllQuotas ----
	all, err := repo.GetAllQuotas()
	if err != nil {
		t.Fatalf("GetAllQuotas failed: %v", err)
	}
	if len(all) != 2 {
		t.Errorf("expected 2 total quota records, got %d", len(all))
	}

	// ---- ResetQuota ----
	if err := repo.ResetQuota(1); err != nil {
		t.Fatalf("ResetQuota failed: %v", err)
	}

	afterReset, err := repo.GetUserQuota(1)
	if err != nil {
		t.Fatalf("GetUserQuota after reset: %v", err)
	}
	if len(afterReset) != 0 {
		t.Errorf("expected 0 records after reset, got %d", len(afterReset))
	}

	// Reset for non-existent user should succeed (DELETE is idempotent)
	if err := repo.ResetQuota(999); err != nil {
		t.Errorf("ResetQuota for non-existent user should not error: %v", err)
	}
}

// ==============================================================================
// AuditRepository tests
// ==============================================================================

func TestRepository_AuditLogs(t *testing.T) {
	repo := setupTestRepo(t)
	defer repo.Close()

	// Insert audit logs via raw SQL
	db := repo.DB()
	entries := []struct{ actor, action, target, details string }{
		{"admin", "user.created", "testuser1", `{"ip":"127.0.0.1"}`},
		{"admin", "provider.updated", "test-provider", `{"field":"timeout_ms"}`},
		{"system", "user.created", "testuser2", `{"ip":"10.0.0.1"}`},
	}
	for _, e := range entries {
		_, err := db.Exec(
			`INSERT INTO audit_logs (actor, action, target, details) VALUES (?, ?, ?, ?)`,
			e.actor, e.action, e.target, e.details)
		if err != nil {
			t.Fatalf("insert audit log: %v", err)
		}
	}

	// ---- ListAuditLogs without filters ----
	logs, total, err := repo.ListAuditLogs(api.AuditQuery{Limit: 10, Offset: 0})
	if err != nil {
		t.Fatalf("ListAuditLogs failed: %v", err)
	}
	if total != 3 {
		t.Errorf("expected total 3, got %d", total)
	}
	if len(logs) != 3 {
		t.Errorf("expected 3 logs, got %d", len(logs))
	}
	// Verify newest-first ordering
	if logs[0].Target != "testuser2" {
		t.Errorf("expected newest 'testuser2' first, got '%s'", logs[0].Target)
	}

	// ---- ListAuditLogs with pagination ----
	logsPage, totalPage, err := repo.ListAuditLogs(api.AuditQuery{Limit: 2, Offset: 0})
	if err != nil {
		t.Fatalf("ListAuditLogs with limit: %v", err)
	}
	if totalPage != 3 {
		t.Errorf("total should be 3 regardless of limit, got %d", totalPage)
	}
	if len(logsPage) != 2 {
		t.Errorf("expected 2 logs with limit=2, got %d", len(logsPage))
	}

	logsOffset, totalOff, err := repo.ListAuditLogs(api.AuditQuery{Limit: 10, Offset: 2})
	if err != nil {
		t.Fatalf("ListAuditLogs with offset: %v", err)
	}
	if totalOff != 3 {
		t.Errorf("total should be 3, got %d", totalOff)
	}
	if len(logsOffset) != 1 {
		t.Errorf("expected 1 log after offset=2, got %d", len(logsOffset))
	}

	// ---- ListAuditLogs with action filter ----
	logsByAction, totalByAction, err := repo.ListAuditLogs(api.AuditQuery{
		Action: "user.created",
		Limit:  10,
	})
	if err != nil {
		t.Fatalf("ListAuditLogs by action: %v", err)
	}
	if totalByAction != 2 {
		t.Errorf("expected 2 'user.created' logs, got %d", totalByAction)
	}
	if len(logsByAction) != 2 {
		t.Errorf("expected 2 results, got %d", len(logsByAction))
	}

	// ---- ListAuditLogs with actor filter ----
	logsByActor, totalByActor, err := repo.ListAuditLogs(api.AuditQuery{
		Actor: "system",
		Limit: 10,
	})
	if err != nil {
		t.Fatalf("ListAuditLogs by actor: %v", err)
	}
	if totalByActor != 1 {
		t.Errorf("expected 1 'system' log, got %d", totalByActor)
	}
	if len(logsByActor) != 1 {
		t.Errorf("expected 1 result, got %d", len(logsByActor))
	}

	// ---- ListAuditLogs with zero limit (defaults to 100) ----
	logsZero, _, err := repo.ListAuditLogs(api.AuditQuery{Limit: 0})
	if err != nil {
		t.Fatalf("ListAuditLogs with zero limit: %v", err)
	}
	if len(logsZero) != 3 {
		t.Errorf("expected 3 logs with zero limit (defaults to 100), got %d", len(logsZero))
	}

	// ---- Empty list ----
	// Reset and verify
	db.Exec("DELETE FROM audit_logs")
	logsEmpty, totalEmpty, err := repo.ListAuditLogs(api.AuditQuery{Limit: 10})
	if err != nil {
		t.Fatalf("ListAuditLogs on empty: %v", err)
	}
	if totalEmpty != 0 {
		t.Errorf("expected total 0, got %d", totalEmpty)
	}
	if len(logsEmpty) != 0 {
		t.Errorf("expected 0 logs, got %d", len(logsEmpty))
	}
}

// ==============================================================================
// StatsRepository tests
// ==============================================================================

func TestRepository_StatsBasic(t *testing.T) {
	repo := setupTestRepo(t)
	defer repo.Close()

	// Need a user and provider for request data
	db := repo.DB()
	db.Exec(`INSERT INTO users (username, internal_user_id, api_token_hash)
		VALUES ('statsuser1', 'usr_stats1', 'hash1')`)
	db.Exec(`INSERT INTO users (username, internal_user_id, api_token_hash)
		VALUES ('statsuser2', 'usr_stats2', 'hash2')`)
	db.Exec(`INSERT INTO providers (name, base_url, protocol_type, secret_alias)
		VALUES ('provider-a', 'https://a.example.com', 'anthropic', 'alias_a')`)
	db.Exec(`INSERT INTO providers (name, base_url, protocol_type, secret_alias)
		VALUES ('provider-b', 'https://b.example.com', 'openai', 'alias_b')`)

	// Insert requests: 3 success, 1 error from user 1; 2 successes from user 2
	now := time.Now().UTC().Format("2006-01-02 15:04:05")
	db.Exec(`INSERT INTO requests (user_id, provider_id, model, tokens_in, tokens_out, latency_ms, status, created_at)
		VALUES (1, 1, 'claude-sonnet', 100, 200, 300, 'success', ?)`, now)
	db.Exec(`INSERT INTO requests (user_id, provider_id, model, tokens_in, tokens_out, latency_ms, status, created_at)
		VALUES (1, 1, 'claude-sonnet', 150, 250, 500, 'success', ?)`, now)
	db.Exec(`INSERT INTO requests (user_id, provider_id, model, tokens_in, tokens_out, latency_ms, status, created_at)
		VALUES (2, 2, 'gpt-4', 50, 100, 200, 'success', ?)`, now)
	db.Exec(`INSERT INTO requests (user_id, provider_id, model, tokens_in, tokens_out, latency_ms, status, created_at)
		VALUES (1, 1, 'claude-sonnet', 10, 0, 800, 'error', ?)`, now)
	db.Exec(`INSERT INTO requests (user_id, provider_id, model, tokens_in, tokens_out, latency_ms, status, created_at)
		VALUES (2, 1, 'claude-haiku', 30, 70, 150, 'success', ?)`, now)

	// ---- GetTotalRequests ----
	total, err := repo.GetTotalRequests()
	if err != nil {
		t.Fatalf("GetTotalRequests: %v", err)
	}
	if total != 5 {
		t.Errorf("expected 5 requests, got %d", total)
	}

	// ---- GetTotalTokens ----
	tokens, err := repo.GetTotalTokens()
	if err != nil {
		t.Fatalf("GetTotalTokens: %v", err)
	}
	// 100+200 + 150+250 + 50+100 + 10+0 + 30+70 = 960
	expectedTokens := int64(960)
	if tokens != expectedTokens {
		t.Errorf("expected %d tokens, got %d", expectedTokens, tokens)
	}

	// ---- GetActiveUserCount (all time) ----
	active, err := repo.GetActiveUserCount(time.Time{})
	if err != nil {
		t.Fatalf("GetActiveUserCount: %v", err)
	}
	if active != 2 {
		t.Errorf("expected 2 active users, got %d", active)
	}

	// ---- GetActiveUserCount (since future) ----
	activeFuture, err := repo.GetActiveUserCount(time.Now().UTC().Add(time.Hour))
	if err != nil {
		t.Fatalf("GetActiveUserCount future: %v", err)
	}
	if activeFuture != 0 {
		t.Errorf("expected 0 active users since future, got %d", activeFuture)
	}

	// ---- GetErrorRate (all time) ----
	errRate, err := repo.GetErrorRate(time.Time{})
	if err != nil {
		t.Fatalf("GetErrorRate: %v", err)
	}
	// 1 error out of 5 = 0.2
	if errRate < 0.19 || errRate > 0.21 {
		t.Errorf("expected error rate ~0.2, got %f", errRate)
	}

	// ---- GetAvgLatency (all time) ----
	avgLat, err := repo.GetAvgLatency(time.Time{})
	if err != nil {
		t.Fatalf("GetAvgLatency: %v", err)
	}
	// (300+500+200+800+150)/5 = 390
	if avgLat < 380 || avgLat > 400 {
		t.Errorf("expected avg latency ~390, got %f", avgLat)
	}

	// ---- GetBlockedCommandCount ----
	blocked, err := repo.GetBlockedCommandCount(time.Time{})
	if err != nil {
		t.Fatalf("GetBlockedCommandCount: %v", err)
	}
	if blocked != 0 {
		t.Errorf("expected 0 blocked commands, got %d", blocked)
	}

	// Insert a blocked command
	db.Exec(`INSERT INTO users (username, internal_user_id, api_token_hash)
		VALUES ('cmduser', 'usr_cmd', 'hash_cmd')`)
	db.Exec(`INSERT INTO command_checks (user_id, command_text, risk_level, decision, reason, created_at)
		VALUES (3, 'rm -rf /', 'BLOCK', 'block', 'dangerous command', ?)`, now)

	blockedAfterInsert, err := repo.GetBlockedCommandCount(time.Time{})
	if err != nil {
		t.Fatalf("GetBlockedCommandCount after insert: %v", err)
	}
	if blockedAfterInsert != 1 {
		t.Errorf("expected 1 blocked command, got %d", blockedAfterInsert)
	}
}

func TestRepository_StatsEmpty(t *testing.T) {
	repo := setupTestRepo(t)
	defer repo.Close()

	// All stats should return 0 on empty DB
	total, err := repo.GetTotalRequests()
	if err != nil {
		t.Fatalf("GetTotalRequests: %v", err)
	}
	if total != 0 {
		t.Errorf("expected 0 on empty DB, got %d", total)
	}

	tokens, err := repo.GetTotalTokens()
	if err != nil {
		t.Fatalf("GetTotalTokens: %v", err)
	}
	if tokens != 0 {
		t.Errorf("expected 0 tokens on empty DB, got %d", tokens)
	}

	active, err := repo.GetActiveUserCount(time.Time{})
	if err != nil {
		t.Fatalf("GetActiveUserCount: %v", err)
	}
	if active != 0 {
		t.Errorf("expected 0 active users, got %d", active)
	}

	errRate, err := repo.GetErrorRate(time.Time{})
	if err != nil {
		t.Fatalf("GetErrorRate: %v", err)
	}
	if errRate != 0.0 {
		t.Errorf("expected 0.0 error rate, got %f", errRate)
	}

	avgLat, err := repo.GetAvgLatency(time.Time{})
	if err != nil {
		t.Fatalf("GetAvgLatency: %v", err)
	}
	if avgLat != 0.0 {
		t.Errorf("expected 0.0 avg latency, got %f", avgLat)
	}
}

func TestRepository_StatsTimeSeries(t *testing.T) {
	repo := setupTestRepo(t)
	defer repo.Close()

	db := repo.DB()
	db.Exec(`INSERT INTO users (username, internal_user_id, api_token_hash)
		VALUES ('tsuser', 'usr_ts', 'hash_ts')`)
	db.Exec(`INSERT INTO providers (name, base_url, protocol_type, secret_alias)
		VALUES ('ts-provider', 'https://ts.example.com', 'anthropic', 'alias_ts')`)

	now := time.Now().UTC()
	db.Exec(`INSERT INTO requests (user_id, provider_id, model, tokens_in, tokens_out, latency_ms, status, created_at)
		VALUES (1, 1, 'claude-sonnet', 100, 200, 300, 'success', ?)`,
		now.Add(-1*time.Hour).Format("2006-01-02 15:04:05"))
	db.Exec(`INSERT INTO requests (user_id, provider_id, model, tokens_in, tokens_out, latency_ms, status, created_at)
		VALUES (1, 1, 'claude-haiku', 50, 100, 200, 'success', ?)`,
		now.Add(-30*time.Minute).Format("2006-01-02 15:04:05"))

	// ---- GetRequestCountsByPeriod ----
	points, err := repo.GetRequestCountsByPeriod("day")
	if err != nil {
		t.Fatalf("GetRequestCountsByPeriod day: %v", err)
	}
	// Should have at least some buckets
	if len(points) == 0 {
		t.Error("expected at least one time-series point for day period")
	}

	totalCount := int64(0)
	for _, p := range points {
		totalCount += p.Count
	}
	if totalCount != 2 {
		t.Errorf("expected total count 2, got %d", totalCount)
	}

	// ---- GetTokenUsageByPeriod ----
	tokenPoints, err := repo.GetTokenUsageByPeriod("day")
	if err != nil {
		t.Fatalf("GetTokenUsageByPeriod day: %v", err)
	}
	totalTokens := int64(0)
	for _, p := range tokenPoints {
		totalTokens += p.Count
	}
	expectedTokens := int64((100 + 200) + (50 + 100))
	if totalTokens != expectedTokens {
		t.Errorf("expected total tokens %d, got %d", expectedTokens, totalTokens)
	}

	// Invalid period
	_, err = repo.GetRequestCountsByPeriod("invalid")
	if err == nil {
		t.Error("expected error for invalid period")
	}

	// Empty returns (no data for week/month)
	weekPoints, err := repo.GetRequestCountsByPeriod("week")
	if err != nil {
		t.Fatalf("GetRequestCountsByPeriod week: %v", err)
	}
	if weekPoints == nil {
		t.Error("expected non-nil slice for empty week")
	}
}

func TestRepository_StatsProviderStats(t *testing.T) {
	repo := setupTestRepo(t)
	defer repo.Close()

	db := repo.DB()
	db.Exec(`INSERT INTO users (username, internal_user_id, api_token_hash)
		VALUES ('psuser', 'usr_ps', 'hash_ps')`)
	db.Exec(`INSERT INTO providers (name, base_url, protocol_type, secret_alias)
		VALUES ('provider-a', 'https://a.example.com', 'anthropic', 'alias_a')`)
	db.Exec(`INSERT INTO providers (name, base_url, protocol_type, secret_alias)
		VALUES ('provider-b', 'https://b.example.com', 'openai', 'alias_b')`)

	now := time.Now().UTC().Format("2006-01-02 15:04:05")
	db.Exec(`INSERT INTO requests (user_id, provider_id, model, tokens_in, tokens_out, latency_ms, status, created_at)
		VALUES (1, 1, 'claude-sonnet', 100, 200, 300, 'success', ?)`, now)
	db.Exec(`INSERT INTO requests (user_id, provider_id, model, tokens_in, tokens_out, latency_ms, status, created_at)
		VALUES (1, 1, 'claude-sonnet', 150, 250, 500, 'success', ?)`, now)
	db.Exec(`INSERT INTO requests (user_id, provider_id, model, tokens_in, tokens_out, latency_ms, status, created_at)
		VALUES (1, 2, 'gpt-4', 50, 100, 200, 'success', ?)`, now)

	stats, err := repo.GetProviderStats()
	if err != nil {
		t.Fatalf("GetProviderStats: %v", err)
	}
	if len(stats) != 2 {
		t.Errorf("expected 2 providers in stats, got %d", len(stats))
	}

	// Provider A should have 2 requests, Provider B should have 1
	var statA, statB *types.ProviderStat
	for i := range stats {
		switch stats[i].ProviderName {
		case "provider-a":
			statA = &stats[i]
		case "provider-b":
			statB = &stats[i]
		}
	}
	if statA == nil || statB == nil {
		t.Fatal("expected both providers in stats")
	}
	if statA.RequestCount != 2 {
		t.Errorf("expected provider-a request count 2, got %d", statA.RequestCount)
	}
	if statB.RequestCount != 1 {
		t.Errorf("expected provider-b request count 1, got %d", statB.RequestCount)
	}
	// Provider A avg latency = (300+500)/2 = 400
	if statA.AvgLatencyMs < 390 || statA.AvgLatencyMs > 410 {
		t.Errorf("expected provider-a avg latency ~400, got %f", statA.AvgLatencyMs)
	}
}

// ==============================================================================
// Transaction tests
// ==============================================================================

func TestRepository_WithTx(t *testing.T) {
	repo := setupTestRepo(t)
	defer repo.Close()

	// Need a user first
	user := &types.User{
		Username:       "txuser",
		InternalUserID: "usr_tx",
		APITokenHash:   "hash_tx",
		CreatedAt:      time.Now().UTC(),
		UpdatedAt:      time.Now().UTC(),
	}
	if err := repo.CreateUser(user); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	db := repo.DB()
	tx, err := db.Begin()
	if err != nil {
		t.Fatalf("Begin transaction: %v", err)
	}

	txRepo := repo.WithTx(tx)

	// Update within transaction
	user.DailyTokenQuota = 50000
	if err := txRepo.UpdateUser(user); err != nil {
		tx.Rollback()
		t.Fatalf("UpdateUser in tx: %v", err)
	}

	// Read within same transaction — should see the update
	updated, err := txRepo.GetUserByUsername("txuser")
	if err != nil {
		tx.Rollback()
		t.Fatalf("GetUserByUsername in tx: %v", err)
	}
	if updated == nil || updated.DailyTokenQuota != 50000 {
		tx.Rollback()
		t.Fatalf("Transaction didn't see its own write: got %v", updated)
	}

	// Rollback
	if err := tx.Rollback(); err != nil {
		t.Fatalf("Rollback: %v", err)
	}

	// After rollback, the update should not be visible
	afterRollback, err := repo.GetUserByUsername("txuser")
	if err != nil {
		t.Fatalf("GetUserByUsername after rollback: %v", err)
	}
	if afterRollback.DailyTokenQuota == 50000 {
		t.Error("update should not be visible after rollback")
	}
}

func TestRepository_WithTx_Commit(t *testing.T) {
	repo := setupTestRepo(t)
	defer repo.Close()

	user := &types.User{
		Username:       "txcommituser",
		InternalUserID: "usr_txcommit",
		APITokenHash:   "hash_txcommit",
		CreatedAt:      time.Now().UTC(),
		UpdatedAt:      time.Now().UTC(),
	}
	if err := repo.CreateUser(user); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	db := repo.DB()
	tx, err := db.Begin()
	if err != nil {
		t.Fatalf("Begin transaction: %v", err)
	}

	txRepo := repo.WithTx(tx)
	user.DailyTokenQuota = 99999
	if err := txRepo.UpdateUser(user); err != nil {
		tx.Rollback()
		t.Fatalf("UpdateUser in tx: %v", err)
	}

	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	// After commit, the update should be visible
	afterCommit, err := repo.GetUserByUsername("txcommituser")
	if err != nil {
		t.Fatalf("GetUserByUsername after commit: %v", err)
	}
	if afterCommit == nil || afterCommit.DailyTokenQuota != 99999 {
		t.Errorf("expected daily quota 99999 after commit, got %d",
			afterCommit.DailyTokenQuota)
	}
}

// ==============================================================================
// Connection pool and WAL verification tests
// ==============================================================================

func TestRepository_ConnectionPoolSettings(t *testing.T) {
	repo := setupTestRepo(t)
	defer repo.Close()

	db := repo.DB()
	stats := db.Stats()

	// MaxOpenConns should be exactly 1
	if stats.MaxOpenConnections != 1 {
		t.Errorf("expected MaxOpenConns=1, got %d", stats.MaxOpenConnections)
	}
}

func TestRepository_WALModeVerification(t *testing.T) {
	repo := setupTestRepo(t)
	defer repo.Close()

	// Verify journal mode via PRAGMA. In-memory databases always report "memory".
	// File-backed databases should report "wal".
	var mode string
	if err := repo.DB().QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil {
		t.Fatalf("PRAGMA journal_mode: %v", err)
	}
	if mode != "wal" && mode != "memory" {
		t.Errorf("expected journal_mode=wal or memory, got %s", mode)
	}
}

func TestRepository_ForeignKeysEnabled(t *testing.T) {
	repo := setupTestRepo(t)
	defer repo.Close()

	var fkEnabled int
	if err := repo.DB().QueryRow("PRAGMA foreign_keys").Scan(&fkEnabled); err != nil {
		t.Fatalf("PRAGMA foreign_keys: %v", err)
	}
	if fkEnabled != 1 {
		t.Errorf("expected foreign_keys=1, got %d", fkEnabled)
	}
}

func TestRepository_Close(t *testing.T) {
	repo := setupTestRepo(t)

	if err := repo.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// After close, DB operations should fail
	if _, err := repo.GetTotalRequests(); err == nil {
		t.Error("expected error after Close")
	}
}

// ==============================================================================
// WAL mode failure test
// ==============================================================================

func TestRepository_NewRepository_WALRequired(t *testing.T) {
	// Use a file-backed database (not :memory:) so that journal_mode can be
	// something other than "memory". In-memory SQLite databases always report
	// "memory" regardless of PRAGMA journal_mode settings.
	t.Parallel()
	tmpDir := t.TempDir()
	database, err := sql.Open("sqlite", "file:"+tmpDir+"/test.db")
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer database.Close()

	// Run migrations first (they set WAL mode internally).
	if err := db.RunMigrations(database, "migrations"); err != nil {
		t.Fatalf("failed to run migrations: %v", err)
	}

	// Override to DELETE mode AFTER migrations.
	if _, err := database.Exec("PRAGMA journal_mode=DELETE"); err != nil {
		t.Fatalf("failed to set DELETE mode: %v", err)
	}
	if _, err := database.Exec("PRAGMA foreign_keys=ON"); err != nil {
		t.Fatalf("failed to enable foreign keys: %v", err)
	}

	_, err = db.NewRepository(database)
	if err == nil {
		t.Error("expected error when WAL mode is not active")
	}
}

func TestRepository_NewRepository_WALSuccess(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("failed to open in-memory db: %v", err)
	}
	defer database.Close()

	if _, err := database.Exec("PRAGMA journal_mode=WAL"); err != nil {
		t.Fatalf("failed to set WAL mode: %v", err)
	}
	if _, err := database.Exec("PRAGMA foreign_keys=ON"); err != nil {
		t.Fatalf("failed to enable foreign keys: %v", err)
	}
	if err := db.RunMigrations(database, "migrations"); err != nil {
		t.Fatalf("failed to run migrations: %v", err)
	}

	repo, err := db.NewRepository(database)
	if err != nil {
		t.Fatalf("NewRepository should succeed with WAL mode: %v", err)
	}
	if repo == nil {
		t.Fatal("expected non-nil repo")
	}
}
