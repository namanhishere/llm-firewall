-- +goose Up
-- Phase 0: Add approval lifecycle metadata for TTL, resolution, and policy context.

ALTER TABLE command_approvals ADD COLUMN source TEXT NOT NULL DEFAULT '';
ALTER TABLE command_approvals ADD COLUMN tool_name TEXT NOT NULL DEFAULT '';
ALTER TABLE command_approvals ADD COLUMN redacted_payload TEXT NOT NULL DEFAULT '';
ALTER TABLE command_approvals ADD COLUMN policy_decision TEXT NOT NULL DEFAULT '';
ALTER TABLE command_approvals ADD COLUMN expires_at TEXT;
ALTER TABLE command_approvals ADD COLUMN resolved_at TEXT;
ALTER TABLE command_approvals ADD COLUMN decision_reason TEXT NOT NULL DEFAULT '';

CREATE INDEX idx_command_approvals_status_pending ON command_approvals(status) WHERE status = 'pending';
CREATE INDEX idx_command_approvals_expires_at ON command_approvals(expires_at) WHERE expires_at IS NOT NULL;
CREATE INDEX idx_command_approvals_status_created ON command_approvals(status, created_at);
CREATE INDEX idx_command_approvals_command_check ON command_approvals(command_check_id);

-- +goose Down
DROP INDEX IF EXISTS idx_command_approvals_command_check;
DROP INDEX IF EXISTS idx_command_approvals_status_created;
DROP INDEX IF EXISTS idx_command_approvals_expires_at;
DROP INDEX IF EXISTS idx_command_approvals_status_pending;
ALTER TABLE command_approvals DROP COLUMN decision_reason;
ALTER TABLE command_approvals DROP COLUMN resolved_at;
ALTER TABLE command_approvals DROP COLUMN expires_at;
ALTER TABLE command_approvals DROP COLUMN policy_decision;
ALTER TABLE command_approvals DROP COLUMN redacted_payload;
ALTER TABLE command_approvals DROP COLUMN tool_name;
ALTER TABLE command_approvals DROP COLUMN source;
