-- Indexed structural deduplication key for findings (A34).
ALTER TABLE findings ADD COLUMN IF NOT EXISTS dedup_key TEXT;
CREATE INDEX IF NOT EXISTS idx_findings_task_dedup_key
    ON findings(task_id, dedup_key)
    WHERE dedup_key IS NOT NULL;
