-- Native passive MITM intelligence (Phase B1): persist deduplicated passive signals per task.
CREATE TABLE IF NOT EXISTS passive_signals (
    id               BIGSERIAL PRIMARY KEY,
    task_id          BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    rule_id          TEXT NOT NULL,
    category         TEXT NOT NULL,
    severity         TEXT NOT NULL CHECK (severity IN ('info','low','medium','high')),
    host             TEXT NOT NULL,
    method           TEXT NOT NULL DEFAULT '',
    url_template     TEXT NOT NULL DEFAULT '',
    title            TEXT NOT NULL,
    detail           TEXT NOT NULL DEFAULT '',
    evidence_preview TEXT NOT NULL DEFAULT '',
    exchange_id      TEXT NOT NULL DEFAULT '',
    metadata         JSONB NOT NULL DEFAULT '{}'::jsonb,
    hit_count        INTEGER NOT NULL DEFAULT 1,
    first_seen_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_passive_signals_dedup
    ON passive_signals(task_id, rule_id, host, method, url_template);
CREATE INDEX IF NOT EXISTS idx_passive_signals_task_sev
    ON passive_signals(task_id, severity, last_seen_at DESC);
