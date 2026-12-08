-- Autonomous Offensive Traffic Suite (Wave 2): task-scoped authentication
-- session profiles with encrypted cookies, headers, and refresh recipes.
CREATE TABLE IF NOT EXISTS task_auth_profiles (
    id                 BIGSERIAL PRIMARY KEY,
    task_id            BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    name               TEXT NOT NULL,
    role               TEXT NOT NULL DEFAULT 'user', -- unauth | user | staff | admin | service
    domain             TEXT NOT NULL DEFAULT '',
    cookies_enc        TEXT NOT NULL DEFAULT '',     -- sealSecret("task_auth_profiles.cookies_enc", json)
    headers_enc        TEXT NOT NULL DEFAULT '',     -- sealSecret("task_auth_profiles.headers_enc", json)
    validity_oracle    JSONB NOT NULL DEFAULT '{}'::jsonb,
    refresh_recipe_enc TEXT NOT NULL DEFAULT '',     -- sealSecret("task_auth_profiles.refresh_recipe_enc", json)
    status             TEXT NOT NULL DEFAULT 'unverified', -- unverified | valid | stale | refreshing | failed
    last_verified_at   TIMESTAMPTZ,
    expires_at         TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, name)
);

CREATE INDEX IF NOT EXISTS idx_task_auth_profiles_task
    ON task_auth_profiles (task_id, status);
