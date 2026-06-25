-- +goose Up
-- Phase 0: Add richer security event details for audit and investigation.

ALTER TABLE safety_events ADD COLUMN stage TEXT NOT NULL DEFAULT '';
ALTER TABLE safety_events ADD COLUMN action TEXT NOT NULL DEFAULT '';
ALTER TABLE safety_events ADD COLUMN matched_patterns TEXT NOT NULL DEFAULT '[]';
ALTER TABLE safety_events ADD COLUMN redacted_preview TEXT NOT NULL DEFAULT '';

CREATE INDEX idx_safety_events_stage ON safety_events(stage);
CREATE INDEX idx_safety_events_type_stage ON safety_events(event_type, stage);
CREATE INDEX idx_safety_events_created_stage ON safety_events(created_at, stage);

-- +goose Down
DROP INDEX IF EXISTS idx_safety_events_created_stage;
DROP INDEX IF EXISTS idx_safety_events_type_stage;
DROP INDEX IF EXISTS idx_safety_events_stage;
ALTER TABLE safety_events DROP COLUMN redacted_preview;
ALTER TABLE safety_events DROP COLUMN matched_patterns;
ALTER TABLE safety_events DROP COLUMN action;
ALTER TABLE safety_events DROP COLUMN stage;
