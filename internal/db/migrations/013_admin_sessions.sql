-- +goose Up
CREATE TABLE admin_sessions (
    id                  TEXT    PRIMARY KEY,
    admin_user_id      INTEGER NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
    refresh_token_hash TEXT    NOT NULL,
    csrf_secret_hash   TEXT    NOT NULL,
    expires_at         TEXT    NOT NULL,
    revoked_at         TEXT,
    last_seen_at       TEXT,
    client_ip          TEXT    NOT NULL DEFAULT '',
    user_agent          TEXT    NOT NULL DEFAULT '',
    created_at         TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX idx_admin_sessions_user_id ON admin_sessions(admin_user_id);
CREATE INDEX idx_admin_sessions_refresh_hash ON admin_sessions(refresh_token_hash);
CREATE INDEX idx_admin_sessions_expires ON admin_sessions(expires_at);

-- +goose Down
DROP INDEX IF EXISTS idx_admin_sessions_expires;
DROP INDEX IF EXISTS idx_admin_sessions_refresh_hash;
DROP INDEX IF EXISTS idx_admin_sessions_user_id;
DROP TABLE IF EXISTS admin_sessions;
