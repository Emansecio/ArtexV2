-- Per-task parallel worker override (0 = inherit global setting, >= 1 = unrestricted),
-- per-role LLM profile overrides (planner/worker/mainagent), and persisted in-flight
-- chat turns so interrupted turns auto-resume immediately on app restart.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS max_workers       INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS role_llm_profiles JSONB   NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE IF NOT EXISTS pending_chat_turns (
    scope_key  TEXT PRIMARY KEY,
    task_id    BIGINT,
    main_seg   INTEGER NOT NULL DEFAULT 0,
    conv_id    BIGINT,
    agent_msg  TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
