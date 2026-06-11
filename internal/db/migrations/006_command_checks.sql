-- +goose Up
CREATE TABLE command_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    command_text TEXT NOT NULL,
    risk_level TEXT NOT NULL DEFAULT 'unknown',
    decision TEXT NOT NULL DEFAULT 'pending',
    reason TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX idx_command_checks_user_created ON command_checks(user_id, created_at);

-- +goose Down
DROP INDEX IF EXISTS idx_command_checks_user_created;
DROP TABLE IF EXISTS command_checks;
