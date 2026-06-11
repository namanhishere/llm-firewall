-- +goose Up
CREATE TABLE secret_aliases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alias_name TEXT UNIQUE NOT NULL,
    encrypted_value TEXT NOT NULL,
    age_public_key TEXT NOT NULL DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    rotated_at TEXT
);

-- +goose Down
DROP TABLE IF EXISTS secret_aliases;
