-- Verification pipeline metrics events for GET /api/tasks/{id}/outcome.
-- Tracks deterministic oracle verdicts, S1 proof-gate downgrades,
-- selective consensus rounds, and auto_verify duration/token spend.
CREATE TABLE IF NOT EXISTS verification_pipeline_events (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    finding_id    BIGINT REFERENCES findings(id) ON DELETE CASCADE,
    stage         TEXT NOT NULL,
    oracle_name   TEXT NOT NULL DEFAULT '',
    vuln_class    TEXT NOT NULL DEFAULT '',
    verdict       TEXT NOT NULL DEFAULT '',
    reason        TEXT NOT NULL DEFAULT '',
    duration_ms   BIGINT NOT NULL DEFAULT 0,
    input_tokens  INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_verif_pipeline_events_task_stage
    ON verification_pipeline_events(task_id, stage, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_verif_pipeline_events_finding
    ON verification_pipeline_events(finding_id);
