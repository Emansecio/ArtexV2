package db

import "testing"

// A start that stopped after the rule inserts and before the settings flag runs the
// seed again on the next start: it must succeed and must not duplicate a rule.
func TestSeedPersistenceApprovalRulesIsIdempotent(t *testing.T) {
	d := openTargetDB(t) // Open already ran the seed once
	names := []string{
		"[built-in] Persistent change: custom tool",
		"[built-in] Persistent change: MCP server",
		"[built-in] Persistent change: skill",
	}
	for range 2 {
		if _, err := d.Exec(`DELETE FROM settings WHERE key = 'intercept_persistence_rules_v1'`); err != nil {
			t.Fatal(err)
		}
		if err := d.seedPersistenceApprovalRules(); err != nil {
			t.Fatalf("seed re-run failed: %v", err)
		}
	}
	for _, name := range names {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name = $1`, name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("%q: %d rows, want 1", name, n)
		}
	}
	if v, _, _ := d.GetSetting("intercept_persistence_rules_v1"); v != "done" {
		t.Errorf("settings flag = %q, want done", v)
	}
}

func TestSeedPersistenceApprovalRulesEnablesTimeoutV3(t *testing.T) {
	d := openTargetDB(t)

	// Simulate an older DB where v1/v2 ran with timeout_enabled=false, 60s, deny,
	// while the operator explicitly customized the skill rule to timeout_seconds=120.
	if _, err := d.Exec(`
UPDATE intercept_rules
SET timeout_enabled = false, timeout_seconds = 60, timeout_action = 'deny'
WHERE name IN ($1, $2)`,
		"[built-in] Persistent change: custom tool",
		"[built-in] Persistent change: MCP server",
	); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`
UPDATE intercept_rules
SET timeout_enabled = false, timeout_seconds = 120, timeout_action = 'deny'
WHERE name = $1`,
		"[built-in] Persistent change: skill",
	); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key = 'intercept_persistence_rules_v3'`); err != nil {
		t.Fatal(err)
	}
	if err := d.seedPersistenceApprovalRules(); err != nil {
		t.Fatalf("v3 migration failed: %v", err)
	}

	for _, name := range []string{
		"[built-in] Persistent change: custom tool",
		"[built-in] Persistent change: MCP server",
	} {
		var enabled bool
		var secs int
		var action string
		if err := d.QueryRow(`SELECT timeout_enabled, timeout_seconds, timeout_action FROM intercept_rules WHERE name = $1`, name).Scan(&enabled, &secs, &action); err != nil {
			t.Fatalf("query %q: %v", name, err)
		}
		if !enabled || secs != 90 || action != "deny" {
			t.Errorf("%q = (%v, %d, %q), want (true, 90, deny)", name, enabled, secs, action)
		}
	}

	// Operator-customized rule must remain untouched.
	var enabled bool
	var secs int
	if err := d.QueryRow(`SELECT timeout_enabled, timeout_seconds FROM intercept_rules WHERE name = $1`, "[built-in] Persistent change: skill").Scan(&enabled, &secs); err != nil {
		t.Fatal(err)
	}
	if enabled || secs != 120 {
		t.Errorf("operator-customized skill rule was overwritten: (%v, %d), want (false, 120)", enabled, secs)
	}
	if v3, _, _ := d.GetSetting("intercept_persistence_rules_v3"); v3 != "done" {
		t.Errorf("intercept_persistence_rules_v3 = %q, want done", v3)
	}
}
