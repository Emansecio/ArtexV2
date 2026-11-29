-- Consolidate legacy direct Anthropic OAuth profiles onto Claude Code CLI (claude-cli)
-- and purge stale direct Anthropic OAuth credentials.
UPDATE llm_profiles
SET format = 'claude-cli',
    base_url = ''
WHERE format = 'anthropic-oauth';

DELETE FROM oauth_credentials
WHERE provider = 'anthropic';
