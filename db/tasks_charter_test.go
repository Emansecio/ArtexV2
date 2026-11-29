package db

import (
	"testing"
)

func TestUpdateAndReadTaskEngagementCharter(t *testing.T) {
	dsn := scratchDSN(t, "charter")
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer d.Close()

	task, err := d.CreateTask("Acme HackerOne program", "Audit api.acme.test", nil, 0, 600)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if task.EngagementCharter != nil {
		t.Fatalf("new task should start with nil charter, got %+v", task.EngagementCharter)
	}

	in := EngagementCharter{
		Program:            "Acme BBP",
		AuthorizationBasis: "Authorized HackerOne program",
		InScope:            []string{"api.acme.test", "API.ACME.TEST"},
		OutOfScope:         []string{"status.acme.test"},
		TestingBounds:      []string{"Read-only on production"},
		Objectives:         []string{"Verify auth controls"},
	}
	if err := d.UpdateTaskEngagementCharter(task.ID, in); err != nil {
		t.Fatalf("UpdateTaskEngagementCharter: %v", err)
	}

	got, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatalf("GetTask: %v", err)
	}
	if got == nil || got.EngagementCharter == nil {
		t.Fatalf("expected persisted charter on GetTask, got %+v", got)
	}
	if got.EngagementCharter.Program != "Acme BBP" || len(got.EngagementCharter.InScope) != 1 || got.EngagementCharter.InScope[0] != "api.acme.test" {
		t.Fatalf("unexpected persisted charter: %+v", got.EngagementCharter)
	}

	// Verify ListTasks also scans engagement_charter cleanly.
	list, err := d.ListTasks()
	if err != nil {
		t.Fatalf("ListTasks: %v", err)
	}
	if len(list) != 1 || list[0].EngagementCharter == nil || list[0].EngagementCharter.Program != "Acme BBP" {
		t.Fatalf("ListTasks charter mismatch: %+v", list)
	}

	// Verify least-privilege interactive_shell defaults on fresh DB: worker/pentest ON, planner/mainagent/auto OFF.
	for key, want := range map[string]bool{
		"worker":    true,
		"pentest":   true,
		"planner":   false,
		"mainagent": false,
		"auto":      false,
		"goals":     false,
	} {
		a, err := d.GetAgentByKey(key)
		if err != nil || a == nil {
			t.Fatalf("GetAgentByKey(%s): %v", key, err)
		}
		if a.InteractiveShell != want {
			t.Errorf("agent %q interactive_shell = %v, want %v", key, a.InteractiveShell, want)
		}
	}
}

func TestExistingDBRunsInteractiveShellV2MigrationAndRespectsUserOverride(t *testing.T) {
	dsn := scratchDSN(t, "ishell_v2")
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("Open initial: %v", err)
	}
	// Simulate an existing v1 database: old builtins digest, v1 done, v2 absent,
	// and planner/mainagent/auto still carrying interactive_shell=true.
	if _, err := d.Exec(`UPDATE agents SET interactive_shell=true WHERE key IN ('planner','worker','mainagent','auto')`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key = 'interactive_shell_default_v2'`); err != nil {
		t.Fatal(err)
	}
	if err := d.SetSetting("__builtins_sha256", "legacy-v1-digest"); err != nil {
		t.Fatal(err)
	}
	d.Close()

	// Reopening must run seedBuiltins() because builtinsDigest changed, turning off
	// non-executor roles while keeping worker and pentest on.
	d2, err := Open(dsn)
	if err != nil {
		t.Fatalf("Open upgrade: %v", err)
	}
	for key, want := range map[string]bool{
		"worker": true, "pentest": true, "planner": false, "mainagent": false, "auto": false,
	} {
		a, err := d2.GetAgentByKey(key)
		if err != nil || a == nil {
			t.Fatalf("GetAgentByKey(%s): %v", key, err)
		}
		if a.InteractiveShell != want {
			t.Errorf("after v2 migration: agent %q interactive_shell = %v, want %v", key, a.InteractiveShell, want)
		}
	}
	// Manual user toggle back ON for planner must survive future restarts.
	if err := d2.SetAgentInteractiveShell("planner", true); err != nil {
		t.Fatal(err)
	}
	d2.Close()

	d3, err := Open(dsn)
	if err != nil {
		t.Fatalf("Open post-toggle: %v", err)
	}
	defer d3.Close()
	pl, err := d3.GetAgentByKey("planner")
	if err != nil || pl == nil || !pl.InteractiveShell {
		t.Fatalf("manual planner interactive_shell toggle did not survive restart: %+v, err=%v", pl, err)
	}
}
