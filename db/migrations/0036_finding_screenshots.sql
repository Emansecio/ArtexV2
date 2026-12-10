-- Finding screenshot evidence bindings (U19.4).
-- Screenshots are stored as content-addressed SHA-256 blobs under the evidence
-- directory and serve strictly as untrusted complementary visual evidence
-- (never replacing S1 machine-verified HTTP/traffic proof).
CREATE TABLE IF NOT EXISTS finding_screenshot_bindings (
    id          BIGSERIAL PRIMARY KEY,
    finding_id  BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    blob_sha256 TEXT NOT NULL,
    byte_size   BIGINT NOT NULL CHECK (byte_size > 0),
    mime_type   TEXT NOT NULL DEFAULT 'image/png',
    caption     TEXT NOT NULL DEFAULT '',
    metadata    JSONB NOT NULL DEFAULT '{}'::jsonb,
    position    INTEGER NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(finding_id, blob_sha256)
);
CREATE INDEX IF NOT EXISTS idx_finding_screenshots_finding
    ON finding_screenshot_bindings(finding_id, position, id);
CREATE INDEX IF NOT EXISTS idx_finding_screenshots_sha256
    ON finding_screenshot_bindings(blob_sha256);
