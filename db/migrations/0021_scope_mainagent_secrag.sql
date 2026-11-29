-- Remove default secrag MCP and cybersec-kb skill visibility from mainagent.
-- mainagent only observes the exploration graph and relays operator steering;
-- keeping security reference schemas scoped to planner/worker/pentest/auto/retester
-- avoids inflating conversational turns and reduces false-positive classifier hits.
DELETE FROM agent_visibility
WHERE resource_kind = 'mcp'
  AND agent_id IN (SELECT id FROM agents WHERE key = 'mainagent')
  AND resource_id IN (SELECT id FROM mcp_servers WHERE name = 'secrag');

DELETE FROM agent_skill_visibility
WHERE skill_name = 'cybersec-kb'
  AND agent_id IN (SELECT id FROM agents WHERE key = 'mainagent');
