-- +goose Up
ALTER TABLE admin_users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0;
ALTER TABLE admin_users ADD COLUMN failed_login_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE admin_users ADD COLUMN locked_until TEXT;
ALTER TABLE admin_users ADD COLUMN last_login_at TEXT;
ALTER TABLE admin_users ADD COLUMN password_changed_at TEXT;

-- +goose Down
ALTER TABLE admin_users DROP COLUMN password_changed_at;
ALTER TABLE admin_users DROP COLUMN last_login_at;
ALTER TABLE admin_users DROP COLUMN locked_until;
ALTER TABLE admin_users DROP COLUMN failed_login_count;
ALTER TABLE admin_users DROP COLUMN must_change_password;
