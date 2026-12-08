-- Autonomous Offensive Traffic Suite (Wave 2): out-of-band (OAST/Interactsh)
-- correlation tracking and encrypted callback interaction storage.
CREATE TABLE IF NOT EXISTS oob_correlations (
    id                BIGSERIAL PRIMARY KEY,
    task_id           BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    intent_id         BIGINT,
    corr_id           TEXT NOT NULL,
    fqdn              TEXT NOT NULL,
    origin_traffic_id TEXT NOT NULL DEFAULT '',
    param             TEXT NOT NULL DEFAULT '',
    vuln_class        TEXT NOT NULL DEFAULT '',
    tag               TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, corr_id)
);

CREATE TABLE IF NOT EXISTS oob_interactions (
    id              BIGSERIAL PRIMARY KEY,
    task_id         BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    corr_id         TEXT NOT NULL,
    protocol        TEXT NOT NULL, -- dns | http | smtp
    remote_addr     TEXT NOT NULL DEFAULT '',
    raw_request_enc TEXT NOT NULL DEFAULT '', -- sealSecret("oob_interactions.raw_request_enc", raw)
    summary         TEXT NOT NULL DEFAULT '',
    received_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    consumed_at     TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_oob_interactions_unconsumed
    ON oob_interactions (task_id, received_at DESC)
    WHERE consumed_at IS NULL;
