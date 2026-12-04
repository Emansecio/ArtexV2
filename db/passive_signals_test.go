package db

import (
	"fmt"
	"testing"
)

func TestPassiveSignalsUpsertDedupRollupAndCascade(t *testing.T) {
	d := openTestPG(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("passive-signals-test", "verify passive signals persistence", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTaskCascadePrepared(task.ID, true, true, true, nil) })

	// 1. Info/low signals must NOT bump graphVer.
	gv0 := d.GraphVersion()
	ins, err := d.UpsertPassiveSignalsBatch([]PassiveSignal{
		{TaskID: task.ID, RuleID: "info_tech", Category: "tech", Severity: "info", Host: "api.example", Method: "GET", URLTemplate: "/", Title: "Server nginx"},
	})
	if err != nil || ins != 1 {
		t.Fatalf("insert info signal: ins=%d err=%v", ins, err)
	}
	if d.GraphVersion() != gv0 {
		t.Fatalf("info signal unexpectedly bumped graphVer: %d -> %d", gv0, d.GraphVersion())
	}

	// 2. Duplicate medium signal updates hit_count, does not duplicate row.
	gv1 := d.GraphVersion()
	if ins, err := d.UpsertPassiveSignalsBatch([]PassiveSignal{
		{TaskID: task.ID, RuleID: "cors_reflection", Category: "cors", Severity: "medium", Host: "api.example", Method: "GET", URLTemplate: "/v1/a", Title: "CORS", EvidencePreview: "Origin -> ACAO"},
		{TaskID: task.ID, RuleID: "cors_reflection", Category: "cors", Severity: "high", Host: "api.example", Method: "GET", URLTemplate: "/v1/a", Title: "CORS", EvidencePreview: "Origin -> ACAO + ACAC"},
	}); err != nil || ins != 1 {
		t.Fatalf("dedup+promote insert: ins=%d err=%v", ins, err)
	}
	if d.GraphVersion() <= gv1 {
		t.Fatalf("medium/high signal did not bump graphVer")
	}

	// 3. Exceeding maxPassiveSignalsPerRuleHost (5) collapses into systemic '*' rollup.
	var batch []PassiveSignal
	for i := 1; i <= 7; i++ {
		batch = append(batch, PassiveSignal{
			TaskID:      task.ID,
			RuleID:      "jwt_missing_exp",
			Category:    "jwt",
			Severity:    "medium",
			Host:        "api.example",
			Method:      "GET",
			URLTemplate: fmt.Sprintf("/v1/r%d", i),
			Title:       "JWT without exp",
		})
	}
	ins2, err := d.UpsertPassiveSignalsBatch(batch)
	if err != nil {
		t.Fatalf("rollup batch: %v", err)
	}
	// 5 concrete + 1 rollup '*' = 6 rows max.
	if ins2 != 6 {
		t.Fatalf("rollup inserted = %d, want 6 (5 concrete + 1 systemic '*')", ins2)
	}

	medPlus, err := d.ListTaskPassiveSignals(task.ID, "medium", 20)
	if err != nil {
		t.Fatal(err)
	}
	// Must exclude the 'info' signal and rank 'high' first.
	if len(medPlus) != 7 || medPlus[0].Severity != "high" || medPlus[0].HitCount != 2 {
		t.Fatalf("unexpected ListTaskPassiveSignals result: %+v", medPlus)
	}
	var rollupHit int
	for _, s := range medPlus {
		if s.URLTemplate == "*" {
			rollupHit = s.HitCount
		}
	}
	if rollupHit != 2 {
		t.Fatalf("rollup hit_count = %d, want 2 (items 6 and 7)", rollupHit)
	}

	// 4. Deleting the task cascades passive_signals cleanly.
	if _, err := d.DeleteTaskCascadePrepared(task.ID, true, true, true, nil); err != nil {
		t.Fatal(err)
	}
	after, err := d.ListTaskPassiveSignals(task.ID, "info", 20)
	if err != nil || len(after) != 0 {
		t.Fatalf("after task delete: len=%d err=%v", len(after), err)
	}
}
