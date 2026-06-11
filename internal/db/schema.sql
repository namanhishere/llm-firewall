CREATE TABLE users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT    NOT NULL UNIQUE,
    internal_user_id TEXT   NOT NULL UNIQUE,
    api_token_hash  TEXT    NOT NULL UNIQUE,
    allowed_providers TEXT   NOT NULL DEFAULT '[]',
    allowed_models   TEXT   NOT NULL DEFAULT '[]',
    daily_token_quota   INTEGER NOT NULL DEFAULT 0,
    monthly_token_quota INTEGER NOT NULL DEFAULT 0,
    command_permission_level INTEGER NOT NULL DEFAULT 0,
    enabled         INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT    NOT NULL DEFAULT (datetime('now')),
    updated_at      TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE providers (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    name            TEXT    NOT NULL UNIQUE,
    base_url        TEXT    NOT NULL,
    protocol_type   TEXT    NOT NULL DEFAULT 'anthropic',
    secret_alias    TEXT    NOT NULL,
    enabled         INTEGER NOT NULL DEFAULT 1,
    model_mapping   TEXT    NOT NULL DEFAULT '{}',
    timeout_ms      INTEGER NOT NULL DEFAULT 30000,
    retry_policy    TEXT    NOT NULL DEFAULT '{}',
    fallback_priority INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT    NOT NULL DEFAULT (datetime('now')),
    updated_at      TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE secret_aliases (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    alias_name      TEXT    NOT NULL UNIQUE,
    encrypted_value TEXT    NOT NULL,
    age_public_key  TEXT    NOT NULL DEFAULT '',
    enabled         INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT    NOT NULL DEFAULT (datetime('now')),
    rotated_at      TEXT
);

CREATE TABLE model_mappings (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    model_name          TEXT NOT NULL,
    provider_id         INTEGER NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
    provider_model_name TEXT NOT NULL
);

CREATE TABLE requests (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id),
    provider_id INTEGER NOT NULL REFERENCES providers(id),
    model       TEXT    NOT NULL DEFAULT '',
    tokens_in   INTEGER NOT NULL DEFAULT 0,
    tokens_out  INTEGER NOT NULL DEFAULT 0,
    latency_ms  INTEGER NOT NULL DEFAULT 0,
    status      TEXT    NOT NULL DEFAULT 'pending',
    error_msg   TEXT    NOT NULL DEFAULT '',
    created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE command_checks (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id),
    command_text TEXT    NOT NULL,
    risk_level   TEXT    NOT NULL DEFAULT 'LOW',
    decision     TEXT    NOT NULL DEFAULT 'pending',
    reason       TEXT    NOT NULL DEFAULT '',
    created_at   TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE command_approvals (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    command_check_id  INTEGER NOT NULL REFERENCES command_checks(id) ON DELETE CASCADE,
    status            TEXT    NOT NULL DEFAULT 'pending',
    approved_by       TEXT,
    created_at        TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE audit_logs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    actor      TEXT    NOT NULL DEFAULT '',
    action     TEXT    NOT NULL DEFAULT '',
    target     TEXT    NOT NULL DEFAULT '',
    details    TEXT    NOT NULL DEFAULT '{}',
    created_at TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE quota_usage (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id),
    period_type   TEXT    NOT NULL,
    period_start  TEXT    NOT NULL,
    tokens_used   INTEGER NOT NULL DEFAULT 0,
    requests_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE safety_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type  TEXT    NOT NULL DEFAULT '',
    description TEXT    NOT NULL DEFAULT '',
    user_id     INTEGER NOT NULL REFERENCES users(id),
    created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE admin_users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    created_at    TEXT    NOT NULL DEFAULT (datetime('now'))
);

-- Indexes
CREATE INDEX idx_requests_user_id_created ON requests(user_id, created_at);
CREATE INDEX idx_requests_created_at ON requests(created_at);
CREATE INDEX idx_audit_logs_created_at ON audit_logs(created_at);
CREATE INDEX idx_audit_logs_action ON audit_logs(action);
CREATE INDEX idx_quota_usage_user_period ON quota_usage(user_id, period_type, period_start);
