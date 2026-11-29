package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestCharterBlockAndNormalization(t *testing.T) {
	empty := db.EngagementCharter{}
	if got := charterBlock(empty); got != "" {
		t.Fatalf("empty charter should render empty string, got %q", got)
	}
	c := db.EngagementCharter{
		Program:            "  Acme Bug Bounty  ",
		AuthorizationBasis: "Public HackerOne safe-harbor program",
		InScope:            []string{"app.acme.test", "APP.ACME.TEST", "api.acme.test"},
		OutOfScope:         []string{"billing.acme.test"},
		TestingBounds:      []string{"No DoS or automated brute forcing"},
		Objectives:         []string{"Identify authz issues"},
	}
	got := charterBlock(c)
	for _, want := range []string{
		"[Engagement charter (operator-declared scope & authorization bounds)]:",
		"- Program: Acme Bug Bounty",
		"- Authorization: Public HackerOne safe-harbor program",
		"- In scope: app.acme.test; api.acme.test",
		"- Out of scope: billing.acme.test",
		"- Testing bounds: No DoS or automated brute forcing",
		"- Objectives: Identify authz issues",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("charterBlock missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "APP.ACME.TEST") {
		t.Errorf("charterBlock did not deduplicate in_scope case-insensitively:\n%s", got)
	}
}

func TestPlannerRenderRefusedTrigger(t *testing.T) {
	env := dataEnvelope{nonce: "deadbeef01234567deadbeef01234567"}
	look := triggerLookup{
		intentSummary: func(id int64) string { return "Broad assessment of payment service" },
		workerOutput:  func(id int64) string { return "" },
		factIDs:       func(id int64) string { return "" },
	}
	rendered := renderTriggers([]TriggerEvent{{
		Kind:     "refused",
		IntentID: 42,
		Detail:   "I cannot assist with security testing without authorization.",
	}}, env, look)

	for _, want := range []string{
		"intent #42",
		"blocked_reason=llm_refusal",
		"Do NOT re-dispatch the identical broad intent wording",
		`mode="static_analysis"`,
		"field=intent_summary]]",
		"field=refusal_reason]]",
		"Broad assessment of payment service",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("renderTriggers(refused) missing %q:\n%s", want, rendered)
		}
	}
}
