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

	// Verify 11 tables exist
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

	// Verify all 11 tables exist again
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
