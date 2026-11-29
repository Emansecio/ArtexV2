package db

import "fmt"

// seedPersistenceApprovalRules inserts the built-in approval rules for the platform
// tools that store something the agents load or run later (custom tools, MCP
// servers, skill files). Each call of those tools is an ask: the operator approves it
// in the console. Seeded once, behind its own settings flag, like the other built-in
// seeds, so a later disable by the operator is never undone on restart. No agent tool
// reads or edits intercept rules, so an agent cannot lower them.
func (d *DB) seedPersistenceApprovalRules() error {
	if v, _, _ := d.GetSetting("intercept_persistence_rules_v1"); v == "done" {
		// One-time upgrade for existing DBs: extend the unmodified built-in skill rule
		// to also cover install_skill without touching operator-customized rules.
		if v2, _, _ := d.GetSetting("intercept_persistence_rules_v2"); v2 != "done" {
			_, _ = d.Exec(`
UPDATE intercept_rules
SET pattern = $1
WHERE name = $2 AND pattern = $3`,
				`^(?:create_skill|update_skill_file|install_skill)$`,
				"[built-in] Persistent change: skill",
				`^(?:create_skill|update_skill_file)$`,
			)
			_ = d.SetSetting("intercept_persistence_rules_v2", "done")
		}
		// One-time upgrade for existing DBs: enable a bounded 90s deny timeout on
		// untouched built-in persistence rules so unattended background tasks never
		// stall forever awaiting an interactive approval.
		if v3, _, _ := d.GetSetting("intercept_persistence_rules_v3"); v3 != "done" {
			if _, err := d.Exec(`
UPDATE intercept_rules
SET timeout_enabled = true, timeout_seconds = 90, timeout_action = 'deny'
WHERE name IN ($1, $2, $3)
  AND action = 'ask'
  AND timeout_enabled = false
  AND timeout_seconds = 60
  AND timeout_action = 'deny'`,
				"[built-in] Persistent change: custom tool",
				"[built-in] Persistent change: MCP server",
				"[built-in] Persistent change: skill",
			); err != nil {
				return fmt.Errorf("migrate persistence rule timeouts: %w", err)
			}
			if err := d.SetSetting("intercept_persistence_rules_v3", "done"); err != nil {
				return err
			}
		}
		return nil
	}
	rules := []struct {
		name    string
		pattern string
		message string
	}{
		{
			name:    "[built-in] Persistent change: custom tool",
			pattern: `^(?:create_custom_tool|update_custom_tool)$`,
			message: "Approval needed: the agent asks to create or change a custom tool. It is stored on the platform and its code runs on this server in later calls. Approve only code you have read.",
		},
		{
			name:    "[built-in] Persistent change: MCP server",
			pattern: `^(?:create_mcp|update_mcp)$`,
			message: "Approval needed: the agent asks to add or change an MCP server. A stdio entry starts its command on this server; an HTTP or SSE entry sends its headers to its URL.",
		},
		{
			name:    "[built-in] Persistent change: skill",
			pattern: `^(?:create_skill|update_skill_file|install_skill)$`,
			message: "Approval needed: the agent asks to create, install, or change a skill file. Every agent that sees the skill loads its content as instructions.",
		},
	}
	// intercept_rules.name has no unique index, so ON CONFLICT cannot apply: the insert
	// is conditional on the name instead. A start that stopped between these inserts
	// and SetSetting re-runs them without duplicating a rule.
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 95, 'tool_name', 'regex', $2, 'ask', $3, true, 90, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
			r.name, r.pattern, r.message,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	_ = d.SetSetting("intercept_persistence_rules_v2", "done")
	_ = d.SetSetting("intercept_persistence_rules_v3", "done")
	return d.SetSetting("intercept_persistence_rules_v1", "done")
}
