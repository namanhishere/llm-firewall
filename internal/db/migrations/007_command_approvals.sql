-- +goose Up
CREATE TABLE command_approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    command_check_id INTEGER NOT NULL REFERENCES command_checks(id),
    status TEXT NOT NULL DEFAULT 'pending',
    approved_by TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- +goose Down
DROP TABLE IF EXISTS command_approvals;
