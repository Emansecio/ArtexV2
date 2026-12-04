-- Persist MCP tool annotations (readOnlyHint, idempotentHint, destructiveHint)
-- and server initialize instructions so UI and operators can inspect tool
-- schemas and safety metadata without spawning live MCP connections.
ALTER TABLE mcp_tools_cache ADD COLUMN IF NOT EXISTS annotations JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE mcp_servers ADD COLUMN IF NOT EXISTS instructions TEXT NOT NULL DEFAULT '';
