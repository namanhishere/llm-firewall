-- +goose Up
-- Phase 0: Add audit hash chain fields for tamper-evident logging.
-- Pre-chain rows (before this migration) have NULL chain fields; compatibility is explicit.

ALTER TABLE audit_logs ADD COLUMN prev_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_logs ADD COLUMN record_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_logs ADD COLUMN chain_version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE audit_logs ADD COLUMN request_id TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_logs ADD COLUMN actor_type TEXT NOT NULL DEFAULT '';

CREATE INDEX idx_audit_logs_chain_version ON audit_logs(chain_version);
CREATE INDEX idx_audit_logs_request_id ON audit_logs(request_id) WHERE request_id != '';
CREATE INDEX idx_audit_logs_record_hash ON audit_logs(record_hash) WHERE record_hash != '';
CREATE INDEX idx_audit_logs_created_chain ON audit_logs(created_at, chain_version);

-- +goose Down
DROP INDEX IF EXISTS idx_audit_logs_created_chain;
DROP INDEX IF EXISTS idx_audit_logs_record_hash;
DROP INDEX IF EXISTS idx_audit_logs_request_id;
DROP INDEX IF EXISTS idx_audit_logs_chain_version;
ALTER TABLE audit_logs DROP COLUMN actor_type;
ALTER TABLE audit_logs DROP COLUMN request_id;
ALTER TABLE audit_logs DROP COLUMN chain_version;
ALTER TABLE audit_logs DROP COLUMN record_hash;
ALTER TABLE audit_logs DROP COLUMN prev_hash;
