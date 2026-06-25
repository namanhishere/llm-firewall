package db

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestRunMigrationsUpAndDown(t *testing.T) {
	// Use a temp file so WAL mode can be verified (in-memory DBs always report "memory")
	dbPath := filepath.Join(t.TempDir(), "test.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer db.Close()

	// Run all migrations up
	if err := RunMigrations(db, "migrations"); err != nil {
		t.Fatalf("RunMigrations up: %v", err)
	}

	// Verify 12 tables exist
	expectedTables := []string{
		"users",
		"providers",
		"secret_aliases",
		"model_mappings",
		"requests",
		"command_checks",
		"command_approvals",
		"audit_logs",
		"quota_usage",
		"safety_events",
		"admin_users",
		"admin_sessions",
	}

	for _, table := range expectedTables {
		var count int
		err := db.QueryRow(
			"SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?",
			table,
		).Scan(&count)
		if err != nil {
			t.Fatalf("checking table %s: %v", table, err)
		}
		if count != 1 {
			t.Errorf("table %s not found (count=%d)", table, count)
		}
	}

	// Verify WAL mode is active
	var journalMode string
	if err := db.QueryRow("PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatalf("checking journal_mode: %v", err)
	}
	if journalMode != "wal" {
		t.Errorf("journal_mode = %q, want %q", journalMode, "wal")
	}

	// Verify indexes exist
	expectedIndexes := []string{
		"idx_requests_user_created",
		"idx_command_checks_user_created",
		"idx_audit_logs_created",
		"idx_quota_usage_user_period",
	}

	for _, idx := range expectedIndexes {
		var count int
		err := db.QueryRow(
			"SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?",
			idx,
		).Scan(&count)
		if err != nil {
			t.Fatalf("checking index %s: %v", idx, err)
		}
		if count != 1 {
			t.Errorf("index %s not found (count=%d)", idx, count)
		}
	}

	// Roll all migrations down
	if err := RunMigrationsDown(db, "migrations"); err != nil {
		t.Fatalf("RunMigrations down: %v", err)
	}

	// Verify 0 user tables remain
	for _, table := range expectedTables {
		var count int
		err := db.QueryRow(
			"SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?",
			table,
		).Scan(&count)
		if err != nil {
			t.Fatalf("checking table %s after down: %v", table, err)
		}
		if count != 0 {
			t.Errorf("table %s still exists after down (count=%d)", table, count)
		}
	}

	// Re-run migrations up (idempotency check)
	if err := RunMigrations(db, "migrations"); err != nil {
		t.Fatalf("RunMigrations up (second pass): %v", err)
	}

	// Verify all 12 tables exist again
	for _, table := range expectedTables {
		var count int
		err := db.QueryRow(
			"SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?",
			table,
		).Scan(&count)
		if err != nil {
			t.Fatalf("checking table %s after re-up: %v", table, err)
		}
		if count != 1 {
			t.Errorf("table %s not found after re-up (count=%d)", table, count)
		}
	}
}

func TestRunMigrationsWALMode(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "wal_test.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer db.Close()

	if err := RunMigrations(db, "migrations"); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}

	var journalMode string
	if err := db.QueryRow("PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatalf("checking journal_mode: %v", err)
	}
	if journalMode != "wal" {
		t.Errorf("journal_mode = %q, want %q after RunMigrations", journalMode, "wal")
	}
}

func TestRunMigrationsForeignKeys(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "fk_test.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("failed to open in-memory db: %v", err)
	}
	defer db.Close()

	if err := RunMigrations(db, "migrations"); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}

	var fkEnabled int
	if err := db.QueryRow("PRAGMA foreign_keys").Scan(&fkEnabled); err != nil {
		t.Fatalf("checking foreign_keys: %v", err)
	}
	if fkEnabled != 1 {
		t.Errorf("foreign_keys = %d, want 1", fkEnabled)
	}
}

func TestAdminUsersMigrationBackwardCompatible(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "admin_compat_test.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer db.Close()

	// Run all migrations up
	if err := RunMigrations(db, "migrations"); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}

	// Insert an admin user using only the original columns (simulating legacy install)
	result, err := db.Exec(
		"INSERT INTO admin_users (username, password_hash) VALUES ('legacy_admin', '$2a$10$legacyhash')",
	)
	if err != nil {
		t.Fatalf("failed to insert legacy admin: %v", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		t.Fatalf("failed to get last insert id: %v", err)
	}

	// Verify all new columns exist and have safe defaults
	var mustChangePwd, failedLoginCount int64
	var lockedUntil, lastLoginAt, passwordChangedAt sql.NullString
	err = db.QueryRow(
		"SELECT must_change_password, failed_login_count, locked_until, last_login_at, password_changed_at FROM admin_users WHERE id = ?",
		id,
	).Scan(&mustChangePwd, &failedLoginCount, &lockedUntil, &lastLoginAt, &passwordChangedAt)
	if err != nil {
		t.Fatalf("failed to read admin user columns: %v", err)
	}

	// Verify safe defaults: 0 for counters, NULL for timestamps
	if mustChangePwd != 0 {
		t.Errorf("must_change_password = %d, want 0", mustChangePwd)
	}
	if failedLoginCount != 0 {
		t.Errorf("failed_login_count = %d, want 0", failedLoginCount)
	}
	if lockedUntil.Valid {
		t.Errorf("locked_until should be NULL for legacy row, got %q", lockedUntil.String)
	}
	if lastLoginAt.Valid {
		t.Errorf("last_login_at should be NULL for legacy row, got %q", lastLoginAt.String)
	}
	if passwordChangedAt.Valid {
		t.Errorf("password_changed_at should be NULL for legacy row, got %q", passwordChangedAt.String)
	}

	// Verify existing columns still work
	var username, passwordHash string
	err = db.QueryRow("SELECT username, password_hash FROM admin_users WHERE id = ?", id).Scan(&username, &passwordHash)
	if err != nil {
		t.Fatalf("failed to read legacy columns: %v", err)
	}
	if username != "legacy_admin" {
		t.Errorf("username = %q, want %q", username, "legacy_admin")
	}
	if passwordHash != "$2a$10$legacyhash" {
		t.Errorf("password_hash = %q, want %q", passwordHash, "$2a$10$legacyhash")
	}
}

func TestAdminSessionsTableCreated(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "admin_sessions_test.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer db.Close()

	if err := RunMigrations(db, "migrations"); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}

	// Verify table exists
	var count int
	err = db.QueryRow(
		"SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='admin_sessions'",
	).Scan(&count)
	if err != nil {
		t.Fatalf("checking admin_sessions table: %v", err)
	}
	if count != 1 {
		t.Errorf("admin_sessions table not found (count=%d)", count)
	}

	// Verify expected columns exist
	var cols []string
	rows, err := db.Query("PRAGMA table_info(admin_sessions)")
	if err != nil {
		t.Fatalf("PRAGMA table_info admin_sessions: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk, dflt_value interface{}
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &pk, &dflt_value); err != nil {
			t.Fatalf("scanning column: %v", err)
		}
		cols = append(cols, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows error: %v", err)
	}

	expectedCols := []string{
		"id",
		"admin_user_id",
		"refresh_token_hash",
		"csrf_secret_hash",
		"expires_at",
		"revoked_at",
		"last_seen_at",
		"client_ip",
		"user_agent",
		"created_at",
	}
	for _, ec := range expectedCols {
		found := false
		for _, c := range cols {
			if c == ec {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected column %q not found in admin_sessions", ec)
		}
	}

	// Verify FK to admin_users works
	_, err = db.Exec("INSERT INTO admin_users (username, password_hash) VALUES ('testuser', 'hash')")
	if err != nil {
		t.Fatalf("insert into admin_users failed: %v", err)
	}

	// Insert a session referencing the admin user
	_, err = db.Exec(`
		INSERT INTO admin_sessions
			(id, admin_user_id, refresh_token_hash, csrf_secret_hash, expires_at, client_ip, user_agent)
		VALUES
			('sess-abc123', 1, 'sha256-refresh', 'sha256-csrf', '2025-12-31T23:59:59Z', '127.0.0.1', 'TestAgent/1.0')
	`)
	if err != nil {
		t.Fatalf("insert into admin_sessions failed: %v", err)
	}

	// Verify session can be read back
	var sessID, ip, ua string
	err = db.QueryRow("SELECT id, client_ip, user_agent FROM admin_sessions WHERE id = 'sess-abc123'").
		Scan(&sessID, &ip, &ua)
	if err != nil {
		t.Fatalf("select from admin_sessions failed: %v", err)
	}
	if sessID != "sess-abc123" {
		t.Errorf("session id = %q, want %q", sessID, "sess-abc123")
	}
	if ip != "127.0.0.1" {
		t.Errorf("client_ip = %q, want %q", ip, "127.0.0.1")
	}
	if ua != "TestAgent/1.0" {
		t.Errorf("user_agent = %q, want %q", ua, "TestAgent/1.0")
	}

	// Verify indexes exist
	expectedIndexes := []string{
		"idx_admin_sessions_user_id",
		"idx_admin_sessions_refresh_hash",
		"idx_admin_sessions_expires",
	}
	for _, idx := range expectedIndexes {
		var idxCount int
		err := db.QueryRow(
			"SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?",
			idx,
		).Scan(&idxCount)
		if err != nil {
			t.Fatalf("checking index %s: %v", idx, err)
		}
		if idxCount != 1 {
			t.Errorf("index %s not found (count=%d)", idx, idxCount)
		}
	}
}

func TestSecurityLifecycleMigrations(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "security_lifecycle_test.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer db.Close()

	if err := RunMigrations(db, "migrations"); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}

	// ── safety_events enrichment (migration 014) ──────────────────────────────
	safetyCols := make(map[string]bool)
	rows, err := db.Query("PRAGMA table_info(safety_events)")
	if err != nil {
		t.Fatalf("PRAGMA table_info(safety_events): %v", err)
	}
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk, dflt_value interface{}
		rows.Scan(&cid, &name, &ctype, &notnull, &pk, &dflt_value)
		safetyCols[name] = true
	}
	rows.Close()

	missing014 := []string{"stage", "action", "matched_patterns", "redacted_preview"}
	for _, col := range missing014 {
		if !safetyCols[col] {
			t.Errorf("safety_events missing column: %s", col)
		}
	}

	_, err = db.Exec(
		`INSERT INTO safety_events (event_type, description, user_id, stage, action, matched_patterns, redacted_preview)
     VALUES ('command_blocked', 'test event', NULL, 'pre_request', 'block', '["env_access"]', 'echo $SECRET')`,
	)
	if err != nil {
		t.Fatalf("insert into safety_events failed: %v", err)
	}

	var stage, action, matched, preview string
	err = db.QueryRow(
		`SELECT stage, action, matched_patterns, redacted_preview FROM safety_events WHERE event_type = 'command_blocked'`,
	).Scan(&stage, &action, &matched, &preview)
	if err != nil {
		t.Fatalf("select safety_events enriched columns: %v", err)
	}
	if stage != "pre_request" {
		t.Errorf("stage = %q, want %q", stage, "pre_request")
	}
	if action != "block" {
		t.Errorf("action = %q, want %q", action, "block")
	}

	// ── command_approvals lifecycle (migration 015) ───────────────────────────
	approvalCols := make(map[string]bool)
	rows, err = db.Query("PRAGMA table_info(command_approvals)")
	if err != nil {
		t.Fatalf("PRAGMA table_info(command_approvals): %v", err)
	}
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk, dflt_value interface{}
		rows.Scan(&cid, &name, &ctype, &notnull, &pk, &dflt_value)
		approvalCols[name] = true
	}
	rows.Close()

	missing015 := []string{"source", "tool_name", "redacted_payload", "policy_decision", "decision_reason"}
	for _, col := range missing015 {
		if !approvalCols[col] {
			t.Errorf("command_approvals missing column: %s", col)
		}
	}

	_, err = db.Exec(`INSERT INTO users (username, internal_user_id, api_token_hash) VALUES ('testuser', 'test-internal', 'testhash')`)
	if err != nil {
		t.Fatalf("insert into users: %v", err)
	}
	_, err = db.Exec(`INSERT INTO command_checks (user_id, command_text) VALUES (1, 'echo test')`)
	if err != nil {
		t.Fatalf("insert into command_checks: %v", err)
	}
	_, err = db.Exec(`INSERT INTO command_approvals (command_check_id) VALUES (1)`)
	if err != nil {
		t.Fatalf("insert into command_approvals: %v", err)
	}

	var expiresAt, resolvedAt *string
	err = db.QueryRow("SELECT expires_at, resolved_at FROM command_approvals LIMIT 1").Scan(&expiresAt, &resolvedAt)
	if err != nil {
		t.Fatalf("select nullable approval columns: %v", err)
	}
	if expiresAt != nil {
		t.Errorf("expires_at should be NULL for old row, got %v", *expiresAt)
	}
	if resolvedAt != nil {
		t.Errorf("resolved_at should be NULL for old row, got %v", *resolvedAt)
	}

	// ── audit_logs chain fields (migration 016) ───────────────────────────────
	auditCols := make(map[string]bool)
	rows, err = db.Query("PRAGMA table_info(audit_logs)")
	if err != nil {
		t.Fatalf("PRAGMA table_info(audit_logs): %v", err)
	}
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk, dflt_value interface{}
		rows.Scan(&cid, &name, &ctype, &notnull, &pk, &dflt_value)
		auditCols[name] = true
	}
	rows.Close()

	missing016 := []string{"prev_hash", "record_hash", "chain_version", "request_id", "actor_type"}
	for _, col := range missing016 {
		if !auditCols[col] {
			t.Errorf("audit_logs missing column: %s", col)
		}
	}

	_, err = db.Exec(
		`INSERT INTO audit_logs (actor, action, target, details, prev_hash, record_hash, chain_version, request_id, actor_type)
     VALUES ('admin', 'user_create', 'users/1', '{}', 'abc123', 'def456', 1, 'req-001', 'admin')`,
	)
	if err != nil {
		t.Fatalf("insert into audit_logs with chain fields: %v", err)
	}

	var prevHash, recordHash string
	var chainVersion int
	err = db.QueryRow("SELECT prev_hash, record_hash, chain_version FROM audit_logs WHERE request_id = 'req-001'").
		Scan(&prevHash, &recordHash, &chainVersion)
	if err != nil {
		t.Fatalf("select audit chain columns: %v", err)
	}
	if prevHash != "abc123" {
		t.Errorf("prev_hash = %q, want %q", prevHash, "abc123")
	}
	if recordHash != "def456" {
		t.Errorf("record_hash = %q, want %q", recordHash, "def456")
	}
	if chainVersion != 1 {
		t.Errorf("chain_version = %d, want %d", chainVersion, 1)
	}

	// Pre-chain rows remain readable with empty-string defaults
	_, err = db.Exec(
		`INSERT INTO audit_logs (actor, action, target, details)
     VALUES ('system', 'startup', '', '{}')`,
	)
	if err != nil {
		t.Fatalf("insert pre-chain audit log: %v", err)
	}
	var prevHashOld, recordHashOld string
	var chainVersionOld int
	err = db.QueryRow("SELECT prev_hash, record_hash, chain_version FROM audit_logs WHERE action = 'startup'").
		Scan(&prevHashOld, &recordHashOld, &chainVersionOld)
	if err != nil {
		t.Fatalf("select pre-chain row chain fields: %v", err)
	}
	if prevHashOld != "" {
		t.Errorf("pre-chain prev_hash should be empty string, got %q", prevHashOld)
	}
	if chainVersionOld != 1 {
		t.Errorf("pre-chain chain_version should be 1, got %d", chainVersionOld)
	}

	// ── Index verification ─────────────────────────────────────────────────────
	expectedIndexes := []string{
		"idx_safety_events_stage",
		"idx_safety_events_type_stage",
		"idx_safety_events_created_stage",
		"idx_command_approvals_status_pending",
		"idx_command_approvals_expires_at",
		"idx_command_approvals_status_created",
		"idx_command_approvals_command_check",
		"idx_audit_logs_chain_version",
		"idx_audit_logs_request_id",
		"idx_audit_logs_record_hash",
		"idx_audit_logs_created_chain",
	}
	for _, idx := range expectedIndexes {
		var count int
		err := db.QueryRow(
			"SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?",
			idx,
		).Scan(&count)
		if err != nil {
			t.Fatalf("checking index %s: %v", idx, err)
		}
		if count != 1 {
			t.Errorf("index %s not found (count=%d)", idx, count)
		}
	}
}
