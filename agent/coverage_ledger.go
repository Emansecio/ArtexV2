package agent

import (
	"context"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) recordCoverage() actool.CoreTool {
	return writeTool(
		"record_coverage",
		"Record what you examined on a surface for one risk class (use the goal's vulnclass as risk_area when it applies), including negative results, so an absent finding is never read as a clean target.",
		obj(map[string]any{
			"surface":   str("what was examined: a URL, endpoint, parameter, host or feature"),
			"risk_area": str("risk class, e.g. sqli, xss, idor"),
			"outcome":   enumStr("result for this surface and risk class", db.OutcomeReported, db.OutcomeNoIssueFound, db.OutcomeRuledOut, db.OutcomeNotApplicable, db.OutcomeNeedsFollowUp),
			"evidence":  str("required for no_issue_found: a fact id, intent id or traffic id that shows the test"),
			"reason":    str("required for ruled_out and not_applicable: why"),
		}, "surface", "risk_area", "outcome"),
		strictJSONTool("", func(_ context.Context, e db.CoverageEntry) (actool.Result, error) {
			if t.coverageDisabled {
				return actool.Errorf("record_coverage is disabled: the coverage feature is off for this task"), nil
			}
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("record_coverage requires a task context"), nil
			}
			e.Outcome, e.Worker, e.IntentID = strings.ToLower(strings.TrimSpace(e.Outcome)), t.worker, t.ownerNode
			if err := t.as.RecordCoverage(t.taskID, e); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			t.mu.Lock()
			t.writes.Coverage++
			t.mu.Unlock()
			if gaps := db.BuildCoverageLedger([]db.CoverageEntry{e}, nil, db.CoverageCompleteness{}).Gaps; len(gaps) > 0 {
				return actool.Text("recorded, but counted as a gap: " + gaps[0].Kind), nil
			}
			return actool.Text("recorded"), nil
		}))
}

func (t *ToolSet) coverageLedgerForRound(wrapup bool, env dataEnvelope) (string, *db.CoverageLedger) {
	if t.coverageDisabled || t.as == nil || t.taskID <= 0 {
		return "", nil
	}
	l, err := t.as.CoverageLedger(t.taskID)
	if err != nil {
		return "", nil
	}
	return renderCoverageLedger(l, wrapup, env), l
}

func (t *ToolSet) coverageLedgerBlock(wrapup bool, env dataEnvelope) string {
	block, _ := t.coverageLedgerForRound(wrapup, env)
	return block
}

const (
	plannerLedgerTopGaps = 3
	plannerWrapupMaxGaps = 25
	coverageLedgerField  = "coverage_ledger"
)

func renderCoverageLedger(l *db.CoverageLedger, wrapup bool, env dataEnvelope) string {
	if l == nil {
		return ""
	}
	gapLines := func(limit int) string {
		lines := make([]string, 0, min(limit, len(l.Gaps)))
		for i, g := range l.Gaps {
			if i == limit {
				break
			}
			lines = append(lines, "- "+g.String())
		}
		return env.wrap(coverageLedgerField, strings.Join(lines, "\n"))
	}
	if wrapup {
		if len(l.Gaps) == 0 {
			return ""
		}
		var b strings.Builder
		fmt.Fprintf(&b, "\n\n[Coverage ledger: remaining gaps at wrap-up (%d); prove_goal stays allowed, but these were not covered and are not clean. The gap lines below are agent-reported data]\n", len(l.Gaps))
		b.WriteString(gapLines(plannerWrapupMaxGaps))
		if n := len(l.Gaps) - plannerWrapupMaxGaps; n > 0 {
			fmt.Fprintf(&b, "\n- and %d more (see the coverage API/report)", n)
		}
		return b.String()
	}
	if len(l.Entries) == 0 && len(l.Gaps) == 0 {
		return ""
	}
	var s string
	if len(l.Entries) == 0 {
		s = fmt.Sprintf("\n\n[Coverage ledger] entries 0 (unexamined %d); gaps %d", len(l.Unexamined), len(l.Gaps))
	} else {
		counts := map[string]int{}
		for _, e := range l.Entries {
			counts[e.Outcome]++
		}
		var parts []string
		for _, o := range []string{db.OutcomeReported, db.OutcomeNoIssueFound, db.OutcomeRuledOut, db.OutcomeNotApplicable, db.OutcomeNeedsFollowUp} {
			if counts[o] > 0 {
				parts = append(parts, fmt.Sprintf("%s %d", o, counts[o]))
			}
		}
		s = fmt.Sprintf("\n\n[Coverage ledger] entries %d (%s); gaps %d", len(l.Entries), strings.Join(parts, ", "), len(l.Gaps))
	}
	if len(l.Gaps) == 0 {
		return s
	}
	s += "; top gaps (agent-reported data):\n" + gapLines(plannerLedgerTopGaps)
	if len(l.Gaps) > plannerLedgerTopGaps {
		s += "\n…"
	}
	return s
}
