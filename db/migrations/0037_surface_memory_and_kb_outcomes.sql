-- Cross-task advisory surface memory (single-company scoped, 7-day TTL) and
-- PostgreSQL-backed SecRAG KB outcome attribution telemetry (U22).
-- kb_outcomes is always written to PostgreSQL and never mutates read-only kb.sqlite.
CREATE TABLE IF NOT EXISTS company_surface_memory (
    id           BIGSERIAL PRIMARY KEY,
    company_id   BIGINT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    task_id      BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    host         TEXT NOT NULL,
    endpoint     TEXT NOT NULL,
    method       TEXT NOT NULL DEFAULT 'GET',
    auth_role    TEXT NOT NULL DEFAULT 'anonymous',
    summary      TEXT NOT NULL DEFAULT '',
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(company_id, host, endpoint, method, auth_role)
);
CREATE INDEX IF NOT EXISTS idx_company_surface_memory_company_ttl
    ON company_surface_memory(company_id, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_company_surface_memory_last_seen
    ON company_surface_memory(last_seen_at);

CREATE TABLE IF NOT EXISTS kb_outcomes (
    id                  BIGSERIAL PRIMARY KEY,
    kb_doc_id           TEXT NOT NULL,
    section_id          TEXT NOT NULL DEFAULT '',
    task_id             BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    intent_id           BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    finding_id          BIGINT REFERENCES findings(id) ON DELETE CASCADE,
    verification_status TEXT NOT NULL DEFAULT 'unverified',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_kb_outcomes_doc_section
    ON kb_outcomes(kb_doc_id, section_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_kb_outcomes_task
    ON kb_outcomes(task_id, created_at DESC)
    WHERE task_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_kb_outcomes_finding
    ON kb_outcomes(finding_id)
    WHERE finding_id IS NOT NULL;
