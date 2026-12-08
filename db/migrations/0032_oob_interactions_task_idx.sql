-- Add non-partial task_id + received_at index on oob_interactions for
-- full-history polling and task ON DELETE CASCADE scans.
CREATE INDEX IF NOT EXISTS idx_oob_interactions_task_received
    ON oob_interactions (task_id, received_at DESC, id DESC);
