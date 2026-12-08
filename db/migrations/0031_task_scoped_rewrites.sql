-- Autonomous Offensive Traffic Suite (Wave 3): task-scoped rewrite rules and
-- tampering hooks with lifecycle attribution and expiration.
-- Existing global rows retain task_id IS NULL and created_by = 'user'.
ALTER TABLE traffic_rewrite_rules
    ADD COLUMN IF NOT EXISTS task_id BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    ADD COLUMN IF NOT EXISTS created_by TEXT NOT NULL DEFAULT 'user',
    ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;

ALTER TABLE traffic_tamper_hooks
    ADD COLUMN IF NOT EXISTS task_id BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    ADD COLUMN IF NOT EXISTS created_by TEXT NOT NULL DEFAULT 'user',
    ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_traffic_rewrite_rules_task
    ON traffic_rewrite_rules (task_id)
    WHERE task_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_traffic_tamper_hooks_task
    ON traffic_tamper_hooks (task_id)
    WHERE task_id IS NOT NULL;
