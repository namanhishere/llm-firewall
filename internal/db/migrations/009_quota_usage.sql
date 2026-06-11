-- +goose Up
CREATE TABLE quota_usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    period_type TEXT NOT NULL DEFAULT 'daily',
    period_start TEXT NOT NULL DEFAULT (datetime('now')),
    tokens_used INTEGER NOT NULL DEFAULT 0,
    requests_count INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX idx_quota_usage_user_period ON quota_usage(user_id, period_type, period_start);

-- +goose Down
DROP INDEX IF EXISTS idx_quota_usage_user_period;
DROP TABLE IF EXISTS quota_usage;
