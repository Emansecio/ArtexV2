-- Native verification pipeline (Phase A): expand retest verdicts, track auto vs manual mode, and persist deterministic oracle output.
ALTER TABLE finding_retests ADD COLUMN IF NOT EXISTS mode TEXT NOT NULL DEFAULT 'manual';
ALTER TABLE finding_retests ADD COLUMN IF NOT EXISTS oracle_result JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE finding_retests DROP CONSTRAINT IF EXISTS finding_retests_verdict_check;
ALTER TABLE finding_retests ADD CONSTRAINT finding_retests_verdict_check
    CHECK (verdict IN ('','reproduced','fixed','inconclusive','false_positive','duplicate','needs_review'));
ALTER TABLE findings ADD COLUMN IF NOT EXISTS oracle_result JSONB NOT NULL DEFAULT '{}'::jsonb;
