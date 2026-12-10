package db

import (
	"encoding/json"
	"fmt"
	"strings"
)

const (
	secragMCPName            = "secrag"
	secragMCPCommand         = "secrag-mcp"
	secragMCPSeedSetting     = "secrag_mcp_seed_v1"
	secragMCPDataDirSeedV2   = "secrag_mcp_seed_v2"
	secragMCPAutoVisSeedV2   = "secrag_mcp_auto_vis_v1"
	secragMCPRetesterVisSeed = "secrag_mcp_retester_vis_v1"
	retesterBuiltinVisSeedV2 = "retester_builtin_vis_v2"
)

// secragDefaultAgents are the built-in agent roles that receive direct visibility
// to the local security reference knowledge base (secrag MCP) on first seed.
// mainagent is intentionally excluded: it only observes the task graph and steers
// the planner/workers for the operator, so loading security KB schemas on every
// conversational turn adds unnecessary prompt bloat and false-positive risk.
var secragDefaultAgents = []string{
	"planner",
	"worker",
	"auto",
	"pentest",
	"retester",
}

// seedSecragMCP registers the built-in local cybersecurity RAG MCP server once
// (disabled by default — matching browser MCP so test runs and hosts without a
// populated KB do not spawn Python processes unexpectedly) and grants initial
// visibility to the core reasoning/execution agents.
// Gated by secrag_mcp_seed_v1 so later operator edits (enable/disable, args,
// visibility) in /system/mcp or /system/agents are never overwritten on restart.
func (d *DB) seedSecragMCP() error {
	if v, _, _ := d.GetSetting(secragMCPSeedSetting); v != "done" {
		if _, err := d.Exec(`
INSERT INTO mcp_servers(name, transport, command, args, env, enabled)
VALUES ($1, 'stdio', $2, '[]', '{}', false)
ON CONFLICT (name) DO NOTHING`,
			secragMCPName, secragMCPCommand); err != nil {
			return fmt.Errorf("seed secrag mcp: %w", err)
		}

		var mcpID int64
		if err := d.QueryRow(`SELECT id FROM mcp_servers WHERE name=$1`, secragMCPName).Scan(&mcpID); err != nil {
			return fmt.Errorf("lookup secrag mcp id: %w", err)
		}

		for _, key := range secragDefaultAgents {
			if _, err := d.Exec(`
INSERT INTO agent_visibility(agent_id, resource_kind, resource_id, mcp_tool_name, enabled)
SELECT id, 'mcp', $2, '', true FROM agents WHERE key=$1
ON CONFLICT (agent_id, resource_kind, resource_id, mcp_tool_name) DO NOTHING`,
				key, mcpID); err != nil {
				return fmt.Errorf("secrag visibility agent %s: %w", key, err)
			}
		}

		d.InvalidateMCPCache()
		if err := d.SetSetting(secragMCPSeedSetting, "done"); err != nil {
			return err
		}
		if err := d.SetSetting(secragMCPAutoVisSeedV2, "done"); err != nil {
			return err
		}
		return d.SeedRetesterDefaultVisibility()
	}

	// One-shot additive visibility grant for the 'auto' agent on existing DBs
	// seeded before 'auto' was added to secragDefaultAgents. ON CONFLICT DO NOTHING
	// preserves any explicit operator toggle-off.
	if v, _, _ := d.GetSetting(secragMCPAutoVisSeedV2); v != "done" {
		var mcpID int64
		if err := d.QueryRow(`SELECT id FROM mcp_servers WHERE name=$1`, secragMCPName).Scan(&mcpID); err == nil {
			if _, err := d.Exec(`
INSERT INTO agent_visibility(agent_id, resource_kind, resource_id, mcp_tool_name, enabled)
SELECT id, 'mcp', $1, '', true FROM agents WHERE key='auto'
ON CONFLICT (agent_id, resource_kind, resource_id, mcp_tool_name) DO NOTHING`,
				mcpID); err != nil {
				return fmt.Errorf("secrag visibility agent auto: %w", err)
			}
			d.InvalidateMCPCache()
		}
		if err := d.SetSetting(secragMCPAutoVisSeedV2, "done"); err != nil {
			return err
		}
	}
	return d.SeedRetesterDefaultVisibility()
}

// SeedRetesterDefaultVisibility grants default secrag MCP and cybersec-kb skill
// visibility to the 'retester' agent once it exists. Because 'retester' is
// created during server.New() (after db.Open() runs seedBuiltins), calling this
// both on retester creation and during startup ensures fresh and existing DBs
// alike receive the defaults while preserving any explicit operator opt-outs.
func (d *DB) SeedRetesterDefaultVisibility() error {
	var retesterID int64
	if err := d.QueryRow(`SELECT id FROM agents WHERE key=$1`, FindingRetestAgentKey).Scan(&retesterID); err != nil {
		// Retester has not been seeded yet; keep the flags unset so we run once it exists.
		return nil
	}
	if v, _, _ := d.GetSetting(secragMCPRetesterVisSeed); v != "done" {
		var mcpID int64
		if err := d.QueryRow(`SELECT id FROM mcp_servers WHERE name=$1`, secragMCPName).Scan(&mcpID); err == nil {
			if _, err := d.Exec(`
INSERT INTO agent_visibility(agent_id, resource_kind, resource_id, mcp_tool_name, enabled)
VALUES ($1, 'mcp', $2, '', true)
ON CONFLICT (agent_id, resource_kind, resource_id, mcp_tool_name) DO NOTHING`,
				retesterID, mcpID); err != nil {
				return fmt.Errorf("secrag visibility agent retester: %w", err)
			}
			d.InvalidateMCPCache()
		}
		if _, err := d.Exec(`
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
VALUES ($1, 'cybersec-kb', true)
ON CONFLICT (agent_id, skill_name) DO NOTHING`, retesterID); err != nil {
			return fmt.Errorf("cybersec-kb skill visibility agent retester: %w", err)
		}
		if err := d.SetSetting(secragMCPRetesterVisSeed, "done"); err != nil {
			return err
		}
	}
	if v, _, _ := d.GetSetting(retesterBuiltinVisSeedV2); v != "done" {
		var browserID int64
		if err := d.QueryRow(`SELECT id FROM mcp_servers WHERE name=$1`, browserMCPName).Scan(&browserID); err == nil {
			if _, err := d.Exec(`
INSERT INTO agent_visibility(agent_id, resource_kind, resource_id, mcp_tool_name, enabled)
VALUES ($1, 'mcp', $2, '', true)
ON CONFLICT (agent_id, resource_kind, resource_id, mcp_tool_name) DO NOTHING`,
				retesterID, browserID); err != nil {
				return fmt.Errorf("browser visibility agent retester: %w", err)
			}
			d.InvalidateMCPCache()
		}
		if err := d.seedBuiltinSkillVisibility(); err != nil {
			return err
		}
		return d.SetSetting(retesterBuiltinVisSeedV2, "done")
	}
	return nil
}

// EnsureSecragMCPDataDir populates --data-dir on the built-in secrag MCP row once
// when args is still empty ('[]'), aligning MCP reads with server-side playbook exports
// without overwriting operator customizations.
func (d *DB) EnsureSecragMCPDataDir(dataDir string) error {
	dataDir = strings.TrimSpace(dataDir)
	if dataDir == "" {
		return nil
	}
	if v, _, _ := d.GetSetting(secragMCPDataDirSeedV2); v == "done" {
		return nil
	}
	argsJSON, err := json.Marshal([]string{"--data-dir", dataDir})
	if err != nil {
		return err
	}
	res, err := d.Exec(`
UPDATE mcp_servers
   SET args = $2::jsonb, updated_at = now()
 WHERE name = $1 AND (args IS NULL OR args = '[]'::jsonb OR args = '""'::jsonb)`,
		secragMCPName, string(argsJSON))
	if err != nil {
		return fmt.Errorf("update secrag mcp data-dir: %w", err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		d.InvalidateMCPCache()
	}
	return d.SetSetting(secragMCPDataDirSeedV2, "done")
}

// SecragPreflightStatus summarizes local DB configuration and agent visibility
// for the built-in secrag MCP server.
type SecragPreflightStatus struct {
	Present      bool
	Enabled      bool
	VisibleRoles []string
	MissingRoles []string
	HealedRoles  []string
}

var secragRequiredRoles = []string{"planner", "worker", "pentest", "retester"}

// CheckSecragPreflight inspects the secrag MCP server row and required agent
// visibility in PostgreSQL (local-only, no subprocess/network). When
// healMissingVisibility is true and secrag is already enabled, missing visibility
// rows for built-in core roles are restored with ON CONFLICT DO NOTHING (never
// overriding an explicit operator toggle-off row with enabled=false, and never
// force-enabling a disabled secrag server).
func (d *DB) CheckSecragPreflight(healMissingVisibility bool) SecragPreflightStatus {
	var st SecragPreflightStatus
	if d == nil {
		return st
	}
	var mcpID int64
	if err := d.QueryRow(`SELECT id, enabled FROM mcp_servers WHERE name=$1`, secragMCPName).Scan(&mcpID, &st.Enabled); err != nil {
		return st
	}
	st.Present = true

	// Map existing agent IDs and visibility state for required roles.
	for _, role := range secragRequiredRoles {
		var agentID int64
		if err := d.QueryRow(`SELECT id FROM agents WHERE key=$1`, role).Scan(&agentID); err != nil {
			continue
		}
		var visEnabled bool
		err := d.QueryRow(`SELECT enabled FROM agent_visibility WHERE agent_id=$1 AND resource_kind='mcp' AND resource_id=$2 AND mcp_tool_name=''`, agentID, mcpID).Scan(&visEnabled)
		if err == nil && visEnabled {
			st.VisibleRoles = append(st.VisibleRoles, role)
			continue
		}
		// Only auto-heal when no explicit row exists (missing row), never when an operator saved enabled=false.
		if err != nil && healMissingVisibility && st.Enabled {
			if _, ierr := d.Exec(`
INSERT INTO agent_visibility(agent_id, resource_kind, resource_id, mcp_tool_name, enabled)
VALUES ($1, 'mcp', $2, '', true)
ON CONFLICT (agent_id, resource_kind, resource_id, mcp_tool_name) DO NOTHING`, agentID, mcpID); ierr == nil {
				st.HealedRoles = append(st.HealedRoles, role)
				st.VisibleRoles = append(st.VisibleRoles, role)
				continue
			}
		}
		st.MissingRoles = append(st.MissingRoles, role)
	}
	if len(st.HealedRoles) > 0 {
		d.InvalidateMCPCache()
	}
	return st
}
