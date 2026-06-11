// Package db provides the concrete data-access layer backed by SQLite.
// The Repository struct ties together sqlc-generated queries and raw SQL,
// implementing all repository interfaces defined in the api package.
package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/example/local-ai-gateway/internal/api"
	"github.com/example/local-ai-gateway/internal/db/sqlc"
	"github.com/example/local-ai-gateway/internal/types"
)

// sqlExecutor abstracts *sql.DB and *sql.Tx for raw SQL operations.
// Both types implement these three methods, allowing the Repository
// to transparently operate within a transaction when WithTx is used.
type sqlExecutor interface {
	ExecContext(ctx context.Context, query string, args ...interface{}) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...interface{}) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...interface{}) *sql.Row
}

// compile-time check: *sql.DB and *sql.Tx both satisfy sqlExecutor.
var _ sqlExecutor = (*sql.DB)(nil)
var _ sqlExecutor = (*sql.Tx)(nil)

// Repository is the concrete data-access layer implementing all repository
// interfaces defined in the api package (UserRepository, ProviderRepository,
// QuotaRepository, AuditRepository, StatsRepository).
//
// It uses a hybrid strategy:
//   - sqlc-generated queries for tables where the schema matches (users, requests, etc.)
//   - Raw SQL where sqlc schema differs from goose migrations (providers: retry_policy vs retry_count)
//   - Raw SQL for complex filtered/paginated queries (audit logs, dashboard stats)
type Repository struct {
	db      *sql.DB      // underlying connection (for Close, pool config)
	exec    sqlExecutor  // current executor (*sql.DB or *sql.Tx)
	queries *sqlc.Queries // sqlc-generated query methods
}

// NewRepository creates a Repository backed by the given database connection.
// It configures SQLite-appropriate connection pool settings and verifies that
// WAL journal mode is active.
func NewRepository(database *sql.DB) (*Repository, error) {
	// SQLite is single-writer; limit to 1 open connection.
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	database.SetConnMaxLifetime(0) // no timeout for embedded SQLite

	// Verify WAL mode is active (should have been set by RunMigrations).
	// In-memory databases always report "memory" — accept either.
	var journalMode string
	if err := database.QueryRow("PRAGMA journal_mode").Scan(&journalMode); err != nil {
		return nil, fmt.Errorf("db: failed to query journal_mode: %w", err)
	}
	if journalMode != "wal" && journalMode != "memory" {
		return nil, fmt.Errorf("db: expected journal_mode=wal or memory, got %s", journalMode)
	}

	// Enable foreign key enforcement (defense-in-depth; RunMigrations also sets this).
	if _, err := database.Exec("PRAGMA foreign_keys=ON"); err != nil {
		return nil, fmt.Errorf("db: failed to enable foreign keys: %w", err)
	}

	return &Repository{
		db:      database,
		exec:    database,
		queries: sqlc.New(database),
	}, nil
}

// WithTx returns a new Repository that operates within the given transaction.
// All operations using the returned Repository will execute within the transaction.
// The original Repository retains its connection to the underlying *sql.DB.
func (r *Repository) WithTx(tx *sql.Tx) *Repository {
	return &Repository{
		db:      r.db,
		exec:    tx,
		queries: r.queries.WithTx(tx),
	}
}

// DB returns the underlying database connection.
func (r *Repository) DB() *sql.DB {
	return r.db
}

// Close closes the underlying database connection.
func (r *Repository) Close() error {
	return r.db.Close()
}

// ==============================================================================
// Auth middleware interfaces (UserStore)
// ==============================================================================

// GetUserByAPITokenHash looks up a user by their hashed API token.
// Returns nil, nil if no user is found for the given hash.
func (r *Repository) GetUserByAPITokenHash(hash string) (*types.User, error) {
	row, err := r.queries.GetUserByAPIToken(context.Background(), hash)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("db: GetUserByAPITokenHash: %w", err)
	}
	return userFromSQLC(&row)
}

// GetAdminUserByUsername looks up an admin user by username.
// Returns nil, nil if no admin user is found.
func (r *Repository) GetAdminUserByUsername(username string) (*types.AdminUser, error) {
	row, err := r.queries.GetAdminByUsername(context.Background(), username)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("db: GetAdminUserByUsername: %w", err)
	}
	createdAt, _ := time.Parse("2006-01-02 15:04:05", row.CreatedAt)
	return &types.AdminUser{
		ID:           row.ID,
		Username:     row.Username,
		PasswordHash: row.PasswordHash,
		CreatedAt:    createdAt,
	}, nil
}

// ==============================================================================
// ModelLister interface
// ==============================================================================

// GetModelsForUser returns the list of models available to the given user.
// It scans all enabled providers, collects unique model names from their
// model_mapping JSON, filters by the user's allowed_models (when non-empty),
// and returns them as ModelInfo DTOs.
func (r *Repository) GetModelsForUser(userID string) ([]types.ModelInfo, error) {
	// Look up the user to get allowed_models.
	user, err := r.GetUserByUsername(userID)
	if err != nil {
		return nil, fmt.Errorf("db: GetModelsForUser: %w", err)
	}
	if user == nil {
		return nil, fmt.Errorf("db: user %q not found", userID)
	}

	// Collect all unique model names from enabled providers.
	rows, err := r.exec.QueryContext(context.Background(),
		`SELECT model_mapping FROM providers WHERE enabled = 1`)
	if err != nil {
		return nil, fmt.Errorf("db: GetModelsForUser query providers: %w", err)
	}
	defer rows.Close()

	seen := make(map[string]bool)
	for rows.Next() {
		var mappingJSON string
		if err := rows.Scan(&mappingJSON); err != nil {
			return nil, fmt.Errorf("db: GetModelsForUser scan: %w", err)
		}
		if mappingJSON == "" {
			continue
		}
		var mapping map[string]string
		if err := json.Unmarshal([]byte(mappingJSON), &mapping); err != nil {
			continue
		}
		// model names are the keys of the mapping
		for modelName := range mapping {
			seen[modelName] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("db: GetModelsForUser rows: %w", err)
	}

	// Build allowed set for fast lookup.
	allowedSet := make(map[string]bool, len(user.AllowedModels))
	for _, m := range user.AllowedModels {
		allowedSet[m] = true
	}
	hasRestrictions := len(allowedSet) > 0

	// Build result, filtering by allowed models when restrictions exist.
	var models []types.ModelInfo
	for modelName := range seen {
		if hasRestrictions && !allowedSet[modelName] {
			continue
		}
		models = append(models, types.ModelInfo{
			ID:      modelName,
			Object:  "model",
			Created: 1700000000, // static sentinel for Anthropic compatibility
		})
	}
	if models == nil {
		models = make([]types.ModelInfo, 0)
	}
	return models, nil
}

// ==============================================================================
// AuditStore interface
// ==============================================================================

// InsertAuditLog writes an audit log entry via the sqlc-generated query.
func (r *Repository) InsertAuditLog(entry *types.AuditLog) error {
	detailsStr := string(entry.Details)
	if detailsStr == "" {
		detailsStr = "{}"
	}
	return r.queries.InsertAuditLog(context.Background(), sqlc.InsertAuditLogParams{
		Actor:   entry.Actor,
		Action:  entry.Action,
		Target:  entry.Target,
		Details: detailsStr,
	})
}

// ==============================================================================
// QuotaStore interface (quota/tracker.go)
// ==============================================================================

// GetUserLimits returns the daily and monthly token quotas for a user.
func (r *Repository) GetUserLimits(userID int64) (int64, int64, error) {
	user, err := r.GetUserByID(userID)
	if err != nil {
		return 0, 0, fmt.Errorf("db: GetUserLimits: %w", err)
	}
	if user == nil {
		return 0, 0, fmt.Errorf("db: GetUserLimits: user %d not found", userID)
	}
	return user.DailyTokenQuota, user.MonthlyTokenQuota, nil
}

// GetQuotaByPeriod returns the quota usage record for a user and period type
// matching the current period (today for "daily", this month for "monthly").
// Returns an error with sql.ErrNoRows semantics when no record exists.
func (r *Repository) GetQuotaByPeriod(userID int64, periodType string) (*types.QuotaUsage, error) {
	now := time.Now().UTC()
	var periodStart string
	switch periodType {
	case "daily":
		periodStart = time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
	case "monthly":
		periodStart = time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
	default:
		return nil, fmt.Errorf("db: GetQuotaByPeriod: unknown period type %q", periodType)
	}

	row, err := r.queries.GetQuotaUsage(context.Background(), sqlc.GetQuotaUsageParams{
		UserID:      userID,
		PeriodType:  periodType,
		PeriodStart: periodStart,
	})
	if err != nil {
		return nil, err // sql.ErrNoRows propagates to caller
	}
	return &types.QuotaUsage{
		ID:            row.ID,
		UserID:        row.UserID,
		PeriodType:    row.PeriodType,
		PeriodStart:   row.PeriodStart,
		TokensUsed:    row.TokensUsed,
		RequestsCount: row.RequestsCount,
	}, nil
}

// UpsertQuotaUsage inserts or replaces a quota usage record.
func (r *Repository) UpsertQuotaUsage(usage *types.QuotaUsage) error {
	return r.queries.UpsertQuotaUsage(context.Background(), sqlc.UpsertQuotaUsageParams{
		UserID:        usage.UserID,
		PeriodType:    usage.PeriodType,
		PeriodStart:   usage.PeriodStart,
		TokensUsed:    usage.TokensUsed,
		RequestsCount: usage.RequestsCount,
	})
}

// ==============================================================================
// UserRepository implementation
// ==============================================================================

// CreateUser inserts a new user. AllowedProviders and AllowedModels slices
// are JSON-serialized for storage in TEXT columns.
func (r *Repository) CreateUser(user *types.User) error {
	providersJSON, err := json.Marshal(user.AllowedProviders)
	if err != nil {
		return fmt.Errorf("db: marshal allowed_providers: %w", err)
	}
	modelsJSON, err := json.Marshal(user.AllowedModels)
	if err != nil {
		return fmt.Errorf("db: marshal allowed_models: %w", err)
	}

	enabled := int64(0)
	if user.Enabled {
		enabled = 1
	}

	result, err := r.exec.ExecContext(context.Background(),
		`INSERT INTO users (username, internal_user_id, api_token_hash,
		 allowed_providers, allowed_models, daily_token_quota,
		 monthly_token_quota, command_permission_level, enabled)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		user.Username,
		user.InternalUserID,
		user.APITokenHash,
		string(providersJSON),
		string(modelsJSON),
		user.DailyTokenQuota,
		user.MonthlyTokenQuota,
		int64(user.CommandPermissionLevel),
		enabled,
	)
	if err != nil {
		return fmt.Errorf("db: CreateUser: %w", err)
	}
	id, _ := result.LastInsertId()
	user.ID = id
	return nil
}

// GetUserByID retrieves a user by auto-increment ID. Returns nil, nil if not found.
func (r *Repository) GetUserByID(id int64) (*types.User, error) {
	row, err := r.queries.GetUserByID(context.Background(), id)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("db: GetUserByID: %w", err)
	}
	return userFromSQLC(&row)
}

// GetUserByUsername retrieves a user by username. Returns nil, nil if not found.
func (r *Repository) GetUserByUsername(username string) (*types.User, error) {
	row, err := r.queries.GetUserByUsername(context.Background(), username)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("db: GetUserByUsername: %w", err)
	}
	return userFromSQLC(&row)
}

// ListUsers returns all users ordered by created_at DESC.
func (r *Repository) ListUsers() ([]*types.User, error) {
	rows, err := r.queries.ListUsers(context.Background())
	if err != nil {
		return nil, fmt.Errorf("db: ListUsers: %w", err)
	}
	users := make([]*types.User, 0, len(rows))
	for i := range rows {
		u, err := userFromSQLC(&rows[i])
		if err != nil {
			return nil, fmt.Errorf("db: ListUsers: %w", err)
		}
		users = append(users, u)
	}
	return users, nil
}

// UpdateUser updates fields for the user identified by InternalUserID.
// Uses raw SQL because the sqlc-generated UpdateUser uses auto-increment ID,
// which is not available on types.User.
func (r *Repository) UpdateUser(user *types.User) error {
	providersJSON, err := json.Marshal(user.AllowedProviders)
	if err != nil {
		return fmt.Errorf("db: marshal allowed_providers: %w", err)
	}
	modelsJSON, err := json.Marshal(user.AllowedModels)
	if err != nil {
		return fmt.Errorf("db: marshal allowed_models: %w", err)
	}

	enabled := int64(0)
	if user.Enabled {
		enabled = 1
	}

	result, err := r.exec.ExecContext(context.Background(),
		`UPDATE users SET
		 username = ?, allowed_providers = ?, allowed_models = ?,
		 daily_token_quota = ?, monthly_token_quota = ?,
		 command_permission_level = ?, enabled = ?,
		 updated_at = datetime('now')
		 WHERE internal_user_id = ?`,
		user.Username,
		string(providersJSON),
		string(modelsJSON),
		user.DailyTokenQuota,
		user.MonthlyTokenQuota,
		int64(user.CommandPermissionLevel),
		enabled,
		user.InternalUserID,
	)
	if err != nil {
		return fmt.Errorf("db: UpdateUser: %w", err)
	}
	n, _ := result.RowsAffected()
	if n == 0 {
		return fmt.Errorf("db: UpdateUser: user %q not found", user.InternalUserID)
	}
	return nil
}

// DeleteUser soft-deletes (disables) the user with the given auto-increment ID.
func (r *Repository) DeleteUser(id int64) error {
	result, err := r.exec.ExecContext(context.Background(),
		`UPDATE users SET enabled = 0, updated_at = datetime('now') WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("db: DeleteUser: %w", err)
	}
	n, _ := result.RowsAffected()
	if n == 0 {
		return fmt.Errorf("db: DeleteUser: user %d not found", id)
	}
	return nil
}

// ==============================================================================
// ProviderRepository implementation
//
// NOTE: All provider methods use raw SQL because the sqlc-generated queries
// reference a "retry_policy" TEXT column that does not exist in the actual
// goose-migration schema. The goose migration (002_providers.sql) creates
// "retry_count INTEGER" instead. Task 4's schema.sql was used for sqlc
// generation but the goose migrations are the authoritative schema.
// ==============================================================================

// CreateProvider inserts a new provider. ModelMapping is JSON-serialized.
func (r *Repository) CreateProvider(provider *types.Provider) error {
	mappingJSON, err := json.Marshal(provider.ModelMapping)
	if err != nil {
		return fmt.Errorf("db: marshal model_mapping: %w", err)
	}

	enabled := int64(0)
	if provider.Enabled {
		enabled = 1
	}

	result, err := r.exec.ExecContext(context.Background(),
		`INSERT INTO providers (name, base_url, protocol_type, secret_alias,
		 enabled, model_mapping, timeout_ms, retry_count, fallback_priority,
		 created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		provider.Name,
		provider.BaseURL,
		provider.ProtocolType,
		provider.SecretAlias,
		enabled,
		string(mappingJSON),
		int64(provider.TimeoutMs),
		int64(provider.RetryCount),
		int64(provider.FallbackPriority),
		provider.CreatedAt.Format("2006-01-02 15:04:05"),
		provider.UpdatedAt.Format("2006-01-02 15:04:05"),
	)
	if err != nil {
		return fmt.Errorf("db: CreateProvider: %w", err)
	}
	id, _ := result.LastInsertId()
	provider.ID = id
	return nil
}

// GetProviderByID retrieves a provider by auto-increment ID. Returns nil, nil if not found.
func (r *Repository) GetProviderByID(id int64) (*types.Provider, error) {
	row := r.exec.QueryRowContext(context.Background(),
		`SELECT id, name, base_url, protocol_type, secret_alias, enabled,
		 model_mapping, timeout_ms, retry_count, fallback_priority,
		 created_at, updated_at
		 FROM providers WHERE id = ?`, id)
	return scanProvider(row)
}

// GetProviderByName retrieves a provider by name. Returns nil, nil if not found.
func (r *Repository) GetProviderByName(name string) (*types.Provider, error) {
	row := r.exec.QueryRowContext(context.Background(),
		`SELECT id, name, base_url, protocol_type, secret_alias, enabled,
		 model_mapping, timeout_ms, retry_count, fallback_priority,
		 created_at, updated_at
		 FROM providers WHERE name = ?`, name)
	return scanProvider(row)
}

// ListProviders returns all providers ordered by name ASC.
func (r *Repository) ListProviders() ([]*types.Provider, error) {
	rows, err := r.exec.QueryContext(context.Background(),
		`SELECT id, name, base_url, protocol_type, secret_alias, enabled,
		 model_mapping, timeout_ms, retry_count, fallback_priority,
		 created_at, updated_at
		 FROM providers ORDER BY name ASC`)
	if err != nil {
		return nil, fmt.Errorf("db: ListProviders: %w", err)
	}
	defer rows.Close()
	return scanProviders(rows)
}

// UpdateProvider updates fields for the provider identified by its ID.
func (r *Repository) UpdateProvider(provider *types.Provider) error {
	mappingJSON, err := json.Marshal(provider.ModelMapping)
	if err != nil {
		return fmt.Errorf("db: marshal model_mapping: %w", err)
	}

	enabled := int64(0)
	if provider.Enabled {
		enabled = 1
	}

	result, err := r.exec.ExecContext(context.Background(),
		`UPDATE providers SET
		 name = ?, base_url = ?, protocol_type = ?, secret_alias = ?,
		 enabled = ?, model_mapping = ?, timeout_ms = ?, retry_count = ?,
		 fallback_priority = ?, updated_at = datetime('now')
		 WHERE id = ?`,
		provider.Name,
		provider.BaseURL,
		provider.ProtocolType,
		provider.SecretAlias,
		enabled,
		string(mappingJSON),
		int64(provider.TimeoutMs),
		int64(provider.RetryCount),
		int64(provider.FallbackPriority),
		provider.ID,
	)
	if err != nil {
		return fmt.Errorf("db: UpdateProvider: %w", err)
	}
	n, _ := result.RowsAffected()
	if n == 0 {
		return fmt.Errorf("db: UpdateProvider: provider %d not found", provider.ID)
	}
	return nil
}

// DeleteProvider soft-deletes (disables) the provider with the given ID.
func (r *Repository) DeleteProvider(id int64) error {
	result, err := r.exec.ExecContext(context.Background(),
		`UPDATE providers SET enabled = 0, updated_at = datetime('now') WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("db: DeleteProvider: %w", err)
	}
	n, _ := result.RowsAffected()
	if n == 0 {
		return fmt.Errorf("db: DeleteProvider: provider %d not found", id)
	}
	return nil
}

// ==============================================================================
// QuotaRepository implementation
// ==============================================================================

// GetUserQuota returns all quota usage records for the given user ID.
func (r *Repository) GetUserQuota(userID int64) ([]types.QuotaUsage, error) {
	rows, err := r.exec.QueryContext(context.Background(),
		`SELECT id, user_id, period_type, period_start, tokens_used, requests_count
		 FROM quota_usage WHERE user_id = ?`, userID)
	if err != nil {
		return nil, fmt.Errorf("db: GetUserQuota: %w", err)
	}
	defer rows.Close()

	var results []types.QuotaUsage
	for rows.Next() {
		var q types.QuotaUsage
		if err := rows.Scan(&q.ID, &q.UserID, &q.PeriodType, &q.PeriodStart,
			&q.TokensUsed, &q.RequestsCount); err != nil {
			return nil, fmt.Errorf("db: GetUserQuota scan: %w", err)
		}
		results = append(results, q)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("db: GetUserQuota rows: %w", err)
	}
	return results, nil
}

// GetAllQuotas returns all quota usage records across all users.
func (r *Repository) GetAllQuotas() ([]types.QuotaUsage, error) {
	rows, err := r.exec.QueryContext(context.Background(),
		`SELECT id, user_id, period_type, period_start, tokens_used, requests_count
		 FROM quota_usage ORDER BY user_id, period_type`)
	if err != nil {
		return nil, fmt.Errorf("db: GetAllQuotas: %w", err)
	}
	defer rows.Close()

	var results []types.QuotaUsage
	for rows.Next() {
		var q types.QuotaUsage
		if err := rows.Scan(&q.ID, &q.UserID, &q.PeriodType, &q.PeriodStart,
			&q.TokensUsed, &q.RequestsCount); err != nil {
			return nil, fmt.Errorf("db: GetAllQuotas scan: %w", err)
		}
		results = append(results, q)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("db: GetAllQuotas rows: %w", err)
	}
	return results, nil
}

// ResetQuota resets the quota counters for the given user by deleting their records.
func (r *Repository) ResetQuota(userID int64) error {
	_, err := r.exec.ExecContext(context.Background(),
		`DELETE FROM quota_usage WHERE user_id = ?`, userID)
	if err != nil {
		return fmt.Errorf("db: ResetQuota: %w", err)
	}
	return nil
}

// ==============================================================================
// AuditRepository implementation
// ==============================================================================

// ListAuditLogs returns audit log entries matching the query, ordered newest-first.
// It returns the total count (before offset/limit) for pagination.
func (r *Repository) ListAuditLogs(query api.AuditQuery) ([]types.AuditLog, int64, error) {
	ctx := context.Background()

	// Build WHERE clause dynamically from non-empty filter fields.
	var conditions []string
	var args []interface{}

	if query.Actor != "" {
		conditions = append(conditions, "actor = ?")
		args = append(args, query.Actor)
	}
	if query.Action != "" {
		conditions = append(conditions, "action = ?")
		args = append(args, query.Action)
	}
	if query.Target != "" {
		conditions = append(conditions, "target = ?")
		args = append(args, query.Target)
	}
	if query.Since != nil {
		conditions = append(conditions, "created_at >= ?")
		args = append(args, query.Since.Format("2006-01-02 15:04:05"))
	}
	if query.Until != nil {
		conditions = append(conditions, "created_at <= ?")
		args = append(args, query.Until.Format("2006-01-02 15:04:05"))
	}

	whereClause := ""
	if len(conditions) > 0 {
		whereClause = "WHERE " + strings.Join(conditions, " AND ")
	}

	// Count total matching rows (before pagination).
	countQuery := "SELECT COUNT(*) FROM audit_logs " + whereClause
	var total int64
	if err := r.exec.QueryRowContext(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("db: ListAuditLogs count: %w", err)
	}

	// Fetch page.
	limit := int64(query.Limit)
	if limit <= 0 {
		limit = 100
	}
	offset := int64(query.Offset)
	if offset < 0 {
		offset = 0
	}

	dataQuery := fmt.Sprintf(
		`SELECT id, actor, action, target, details, created_at
		 FROM audit_logs %s ORDER BY created_at DESC LIMIT ? OFFSET ?`,
		whereClause,
	)
	dataArgs := append(args, limit, offset)

	rows, err := r.exec.QueryContext(ctx, dataQuery, dataArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("db: ListAuditLogs query: %w", err)
	}
	defer rows.Close()

	var results []types.AuditLog
	for rows.Next() {
		var a types.AuditLog
		var detailsStr, createdAtStr string
		if err := rows.Scan(&a.ID, &a.Actor, &a.Action, &a.Target,
			&detailsStr, &createdAtStr); err != nil {
			return nil, 0, fmt.Errorf("db: ListAuditLogs scan: %w", err)
		}
		a.Details = json.RawMessage(detailsStr)
		if t, err := time.Parse("2006-01-02 15:04:05", createdAtStr); err == nil {
			a.CreatedAt = t
		}
		results = append(results, a)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("db: ListAuditLogs rows: %w", err)
	}

	return results, total, nil
}

// ==============================================================================
// StatsRepository implementation
// ==============================================================================

// GetTotalRequests returns the total number of proxied requests.
func (r *Repository) GetTotalRequests() (int64, error) {
	count, err := r.queries.GetRequestCount(context.Background())
	if err != nil {
		return 0, fmt.Errorf("db: GetTotalRequests: %w", err)
	}
	return count, nil
}

// GetTotalTokens returns the sum of all tokens_in + tokens_out across all requests.
func (r *Repository) GetTotalTokens() (int64, error) {
	// sqlc returns interface{} because SQLite SUM can be NULL or int64.
	val, err := r.queries.GetTokenSum(context.Background())
	if err != nil {
		return 0, fmt.Errorf("db: GetTotalTokens: %w", err)
	}
	switch v := val.(type) {
	case int64:
		return v, nil
	case float64:
		return int64(v), nil
	case nil:
		return 0, nil
	default:
		return 0, fmt.Errorf("db: GetTotalTokens: unexpected type %T", val)
	}
}

// GetActiveUserCount returns the count of distinct users with requests since the given time.
func (r *Repository) GetActiveUserCount(since time.Time) (int64, error) {
	var count int64
	err := r.exec.QueryRowContext(context.Background(),
		`SELECT COUNT(DISTINCT user_id) FROM requests WHERE created_at >= ?`,
		since.Format("2006-01-02 15:04:05"),
	).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("db: GetActiveUserCount: %w", err)
	}
	return count, nil
}

// GetBlockedCommandCount returns the count of blocked commands since the given time.
func (r *Repository) GetBlockedCommandCount(since time.Time) (int64, error) {
	var count int64
	err := r.exec.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM command_checks
		 WHERE decision = 'block' AND created_at >= ?`,
		since.Format("2006-01-02 15:04:05"),
	).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("db: GetBlockedCommandCount: %w", err)
	}
	return count, nil
}

// GetErrorRate returns the error rate (0.0-1.0) for requests since the given time.
func (r *Repository) GetErrorRate(since time.Time) (float64, error) {
	var errorRate float64
	err := r.exec.QueryRowContext(context.Background(),
		`SELECT CASE
		 WHEN COUNT(*) = 0 THEN 0.0
		 ELSE CAST(SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END) AS REAL) / CAST(COUNT(*) AS REAL)
		 END
		 FROM requests WHERE created_at >= ?`,
		since.Format("2006-01-02 15:04:05"),
	).Scan(&errorRate)
	if err != nil {
		return 0, fmt.Errorf("db: GetErrorRate: %w", err)
	}
	return errorRate, nil
}

// GetAvgLatency returns the average latency in milliseconds for requests since the given time.
func (r *Repository) GetAvgLatency(since time.Time) (float64, error) {
	var avgLatency float64
	err := r.exec.QueryRowContext(context.Background(),
		`SELECT COALESCE(AVG(latency_ms), 0.0) FROM requests WHERE created_at >= ?`,
		since.Format("2006-01-02 15:04:05"),
	).Scan(&avgLatency)
	if err != nil {
		return 0, fmt.Errorf("db: GetAvgLatency: %w", err)
	}
	return avgLatency, nil
}

// GetRequestCountsByPeriod returns time-bucketed request counts.
// period="day" buckets by hour (last 24h), "week"/"month" bucket by day.
func (r *Repository) GetRequestCountsByPeriod(period string) ([]types.TimeSeriesPoint, error) {
	ctx := context.Background()

	var groupFormat, sinceTime string
	switch period {
	case "day":
		groupFormat = "%Y-%m-%d %H:00"
		sinceTime = time.Now().UTC().Add(-24 * time.Hour).Format("2006-01-02 15:04:05")
	case "week":
		groupFormat = "%Y-%m-%d"
		sinceTime = time.Now().UTC().Add(-7 * 24 * time.Hour).Format("2006-01-02 15:04:05")
	case "month":
		groupFormat = "%Y-%m-%d"
		sinceTime = time.Now().UTC().Add(-30 * 24 * time.Hour).Format("2006-01-02 15:04:05")
	default:
		return nil, fmt.Errorf("db: GetRequestCountsByPeriod: unknown period %q", period)
	}

	query := fmt.Sprintf(
		`SELECT strftime('%s', created_at) AS bucket, COUNT(*) AS count
		 FROM requests WHERE created_at >= ?
		 GROUP BY bucket ORDER BY bucket ASC`, groupFormat)

	rows, err := r.exec.QueryContext(ctx, query, sinceTime)
	if err != nil {
		return nil, fmt.Errorf("db: GetRequestCountsByPeriod: %w", err)
	}
	defer rows.Close()

	var points []types.TimeSeriesPoint
	for rows.Next() {
		var p types.TimeSeriesPoint
		if err := rows.Scan(&p.Timestamp, &p.Count); err != nil {
			return nil, fmt.Errorf("db: GetRequestCountsByPeriod scan: %w", err)
		}
		points = append(points, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("db: GetRequestCountsByPeriod rows: %w", err)
	}
	if points == nil {
		points = []types.TimeSeriesPoint{}
	}
	return points, nil
}

// GetTokenUsageByPeriod returns time-bucketed token usage (tokens_in + tokens_out).
// period="day" buckets by hour (last 24h), "week"/"month" bucket by day.
func (r *Repository) GetTokenUsageByPeriod(period string) ([]types.TimeSeriesPoint, error) {
	ctx := context.Background()

	var groupFormat, sinceTime string
	switch period {
	case "day":
		groupFormat = "%Y-%m-%d %H:00"
		sinceTime = time.Now().UTC().Add(-24 * time.Hour).Format("2006-01-02 15:04:05")
	case "week":
		groupFormat = "%Y-%m-%d"
		sinceTime = time.Now().UTC().Add(-7 * 24 * time.Hour).Format("2006-01-02 15:04:05")
	case "month":
		groupFormat = "%Y-%m-%d"
		sinceTime = time.Now().UTC().Add(-30 * 24 * time.Hour).Format("2006-01-02 15:04:05")
	default:
		return nil, fmt.Errorf("db: GetTokenUsageByPeriod: unknown period %q", period)
	}

	query := fmt.Sprintf(
		`SELECT strftime('%s', created_at) AS bucket,
		 COALESCE(SUM(tokens_in) + SUM(tokens_out), 0) AS count
		 FROM requests WHERE created_at >= ?
		 GROUP BY bucket ORDER BY bucket ASC`, groupFormat)

	rows, err := r.exec.QueryContext(ctx, query, sinceTime)
	if err != nil {
		return nil, fmt.Errorf("db: GetTokenUsageByPeriod: %w", err)
	}
	defer rows.Close()

	var points []types.TimeSeriesPoint
	for rows.Next() {
		var p types.TimeSeriesPoint
		if err := rows.Scan(&p.Timestamp, &p.Count); err != nil {
			return nil, fmt.Errorf("db: GetTokenUsageByPeriod scan: %w", err)
		}
		points = append(points, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("db: GetTokenUsageByPeriod rows: %w", err)
	}
	if points == nil {
		points = []types.TimeSeriesPoint{}
	}
	return points, nil
}

// GetProviderStats returns per-provider aggregated metrics (avg latency, error rate, request count).
func (r *Repository) GetProviderStats() ([]types.ProviderStat, error) {
	rows, err := r.exec.QueryContext(context.Background(),
		`SELECT
		 p.name AS provider_name,
		 COALESCE(AVG(req.latency_ms), 0.0) AS avg_latency_ms,
		 CASE WHEN COUNT(req.id) = 0 THEN 0.0
		 ELSE CAST(SUM(CASE WHEN req.status = 'error' THEN 1 ELSE 0 END) AS REAL)
		 / CAST(COUNT(req.id) AS REAL) END AS error_rate,
		 COUNT(req.id) AS request_count
		 FROM providers p
		 LEFT JOIN requests req ON req.provider_id = p.id
		 GROUP BY p.id, p.name
		 ORDER BY p.name ASC`)
	if err != nil {
		return nil, fmt.Errorf("db: GetProviderStats: %w", err)
	}
	defer rows.Close()

	var stats []types.ProviderStat
	for rows.Next() {
		var s types.ProviderStat
		if err := rows.Scan(&s.ProviderName, &s.AvgLatencyMs, &s.ErrorRate, &s.RequestCount); err != nil {
			return nil, fmt.Errorf("db: GetProviderStats scan: %w", err)
		}
		stats = append(stats, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("db: GetProviderStats rows: %w", err)
	}
	if stats == nil {
		stats = []types.ProviderStat{}
	}
	return stats, nil
}

// ==============================================================================
// Internal helpers — type mapping between sqlc/DB and domain types
// ==============================================================================

// userFromSQLC converts a sqlc.User (DB row) to a *types.User (domain).
func userFromSQLC(row *sqlc.User) (*types.User, error) {
	var allowedProviders []string
	if row.AllowedProviders != "" {
		if err := json.Unmarshal([]byte(row.AllowedProviders), &allowedProviders); err != nil {
			return nil, fmt.Errorf("db: unmarshal allowed_providers: %w", err)
		}
	}
	if allowedProviders == nil {
		allowedProviders = []string{}
	}

	var allowedModels []string
	if row.AllowedModels != "" {
		if err := json.Unmarshal([]byte(row.AllowedModels), &allowedModels); err != nil {
			return nil, fmt.Errorf("db: unmarshal allowed_models: %w", err)
		}
	}
	if allowedModels == nil {
		allowedModels = []string{}
	}

	createdAt, _ := time.Parse("2006-01-02 15:04:05", row.CreatedAt)
	updatedAt, _ := time.Parse("2006-01-02 15:04:05", row.UpdatedAt)

	return &types.User{
		ID:                     row.ID,
		Username:               row.Username,
		InternalUserID:         row.InternalUserID,
		APITokenHash:           row.ApiTokenHash,
		AllowedProviders:       allowedProviders,
		AllowedModels:          allowedModels,
		DailyTokenQuota:        row.DailyTokenQuota,
		MonthlyTokenQuota:      row.MonthlyTokenQuota,
		CommandPermissionLevel: int(row.CommandPermissionLevel),
		Enabled:                row.Enabled != 0,
		CreatedAt:              createdAt,
		UpdatedAt:              updatedAt,
	}, nil
}

// scanProvider scans a single provider row and returns a *types.Provider.
// Returns nil, nil if no row was found (sql.ErrNoRows).
func scanProvider(row interface{ Scan(...interface{}) error }) (*types.Provider, error) {
	var (
		id               int64
		name             string
		baseURL          string
		protocolType     string
		secretAlias      string
		enabled          int64
		modelMappingJSON string
		timeoutMs        int64
		retryCount       int64
		fallbackPriority int64
		createdAtStr     string
		updatedAtStr     string
	)

	if err := row.Scan(&id, &name, &baseURL, &protocolType, &secretAlias,
		&enabled, &modelMappingJSON, &timeoutMs, &retryCount,
		&fallbackPriority, &createdAtStr, &updatedAtStr); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("db: scan provider: %w", err)
	}

	var modelMapping map[string]string
	if modelMappingJSON != "" {
		if err := json.Unmarshal([]byte(modelMappingJSON), &modelMapping); err != nil {
			return nil, fmt.Errorf("db: unmarshal model_mapping: %w", err)
		}
	}
	if modelMapping == nil {
		modelMapping = make(map[string]string)
	}

	createdAt, _ := time.Parse("2006-01-02 15:04:05", createdAtStr)
	updatedAt, _ := time.Parse("2006-01-02 15:04:05", updatedAtStr)

	return &types.Provider{
		ID:               id,
		Name:             name,
		BaseURL:          baseURL,
		ProtocolType:     protocolType,
		SecretAlias:      secretAlias,
		Enabled:          enabled != 0,
		ModelMapping:     modelMapping,
		TimeoutMs:        int(timeoutMs),
		RetryCount:       int(retryCount),
		FallbackPriority: int(fallbackPriority),
		CreatedAt:        createdAt,
		UpdatedAt:        updatedAt,
	}, nil
}

// scanProviders scans multiple provider rows.
func scanProviders(rows *sql.Rows) ([]*types.Provider, error) {
	var providers []*types.Provider
	for rows.Next() {
		p, err := scanProvider(rows)
		if err != nil {
			return nil, err
		}
		providers = append(providers, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("db: scan providers rows: %w", err)
	}
	return providers, nil
}
