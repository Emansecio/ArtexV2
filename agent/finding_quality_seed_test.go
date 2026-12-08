package agent

import "strings"
import "testing"

// The finding quality gates (attacker-goal proof standard, measured impact,
// proof basis, bounded testing) must stay in the executor agents' default
// seeds. Methodology adapted from VulnHunter (Apache-2.0) and
// bug-bounty-hunting-prompts (MIT).
func TestPromptSeedsCarryFindingQualityGates(t *testing.T) {
	for name, tmpl := range BuiltinPromptSeeds() {
		switch name {
		case "worker", "pentest":
			for _, marker := range []string{
				"attacker's goal achieved end to end",
				"a number with its denominator",
				"State the proof basis",
				"at most three non-owned objects",
			} {
				if !strings.Contains(tmpl, marker) {
					t.Errorf("%s seed missing quality-gate marker %q", name, marker)
				}
			}
		}
	}
	for _, marker := range []string{
		"## Measured impact",
		"denominator",
		"claim, not a measurement",
		"Evidence hygiene & redaction",
		"Pre-close triage sanity",
	} {
		if !strings.Contains(ReporterDefaultPrompt, marker) {
			t.Errorf("reporter prompt missing marker %q", marker)
		}
	}
	for _, marker := range []string{
		"anti-false-positive triage gate",
		"Live step-by-step reproducibility",
		"Impact & scope exclusions",
		"In-scope root cause",
		"Realistic attacker preconditions",
	} {
		if !strings.Contains(AutoVerifierPrompt, marker) {
			t.Errorf("auto-verifier prompt missing triage-gate marker %q", marker)
		}
	}
}
