package db

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestBuildCoverageLedgerGaps(t *testing.T) {
	e := func(surface, risk, outcome, evidence, reason string) CoverageEntry {
		return CoverageEntry{Surface: surface, RiskArea: risk, Outcome: outcome, Evidence: evidence, Reason: reason}
	}
	cases := []struct {
		name       string
		entries    []CoverageEntry
		mandatory  []string
		want       []string // CoverageGap.String()
		unexamined []string
	}{
		{"mandatory class with no entry is unexamined, never clean", nil, []string{"SQLi"},
			[]string{"unrecorded_risk_class sqli"}, []string{"sqli"}},
		{"needs_follow_up is a gap", []CoverageEntry{e("/login", "idor", OutcomeNeedsFollowUp, "", "")}, nil,
			[]string{"needs_follow_up /login idor"}, nil},
		{"no_issue_found without evidence is a gap", []CoverageEntry{e("/q", "sqli", OutcomeNoIssueFound, " ", "")}, []string{"sqli"},
			[]string{"missing_evidence /q sqli"}, nil},
		{"no_issue_found with evidence closes the class", []CoverageEntry{e("/q", "sqli", OutcomeNoIssueFound, "fact 12", "")}, []string{"SQLi "},
			nil, nil},
		{"ruled_out without reason is a gap", []CoverageEntry{e("/a", "xss", OutcomeRuledOut, "", "")}, nil,
			[]string{"missing_reason /a xss"}, nil},
		{"not_applicable without reason is a gap", []CoverageEntry{e("/a", "ssrf", OutcomeNotApplicable, "", "")}, nil,
			[]string{"missing_reason /a ssrf"}, nil},
		{"all three sources, unrecorded first", []CoverageEntry{e("/b", "xss", OutcomeNeedsFollowUp, "", ""), e("/c", "rce", OutcomeNoIssueFound, "", "")}, []string{"xss", "idor"},
			[]string{"unrecorded_risk_class idor", "needs_follow_up /b xss", "missing_evidence /c rce"}, []string{"idor"}},
		{"no goals and no entries: no obligation, no gap", nil, nil, nil, nil},
		{"reported closes the class", []CoverageEntry{e("/r", "sqli", OutcomeReported, "", "")}, []string{"sqli"}, nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := BuildCoverageLedger(c.entries, c.mandatory, CoverageCompleteness{})
			got := []string{}
			for _, g := range l.Gaps {
				got = append(got, g.String())
			}
			if c.want == nil {
				c.want = []string{}
			}
			if c.unexamined == nil {
				c.unexamined = []string{}
			}
			if !reflect.DeepEqual(got, c.want) || !reflect.DeepEqual(l.Unexamined, c.unexamined) {
				t.Fatalf("gaps=%v unexamined=%v, want %v %v", got, l.Unexamined, c.want, c.unexamined)
			}
		})
	}
}

func TestCoverageCompletenessFor(t *testing.T) {
	cases := []struct {
		status               string
		paused, budget, past bool
		state                string
	}{
		{"done", false, false, false, "complete"},
		{"timeout", false, false, true, "timeout"},
		{"done", false, false, true, "timeout"}, // goals met on the final timeout round
		{"timeout", false, true, false, "budget"},
		{"done", false, true, false, "budget"}, // budget wrap-up that met the goals
		{"failed", false, false, false, "aborted"},
		{"running", true, false, false, "paused"},
		{"running", false, false, false, "in_progress"},
	}
	for _, c := range cases {
		got := CoverageCompletenessFor(c.status, c.paused, c.budget, c.past)
		if got.State != c.state || got.Complete != (c.state == "complete") || got.Caveat == "" {
			t.Errorf("%+v: got %+v", c, got)
		}
	}
}

// The GET coverage document carries entries, gaps and completeness at top level.
func TestCoverageJSONCarriesLedger(t *testing.T) {
	l := BuildCoverageLedger(nil, []string{"sqli"}, CoverageCompletenessFor("timeout", false, false, true))
	b, _ := json.Marshal(&Coverage{Enabled: true, ByType: []CoverageByType{}, CoverageLedger: l})
	var m map[string]json.RawMessage
	_ = json.Unmarshal(b, &m)
	for _, k := range []string{"entries", "gaps", "unexamined", "completeness", "by_type"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("missing %q in %s", k, b)
		}
	}
	if !strings.Contains(string(m["gaps"]), "unrecorded_risk_class") {
		t.Fatalf("gaps=%s", m["gaps"])
	}
}

// PG: upsert keeps one current row per (task, surface, risk_area) and appends history;
// the loaded ledger reads goal vulnclass and the budget end marker.
func TestRecordCoverageUpsertHistory(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	// Registered FIRST so it runs LAST, after the row cleanup below.
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTaskWithOptions("coverage ledger", "g", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	as := d.Assets()
	store := d.Exploration(task.ExplorationID)
	for _, vc := range []string{"SQLi", "XSS"} {
		if _, err := store.AddGoal(map[string]any{"text": "g " + vc, "vulnclass": vc}, "test"); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range []CoverageEntry{
		{Surface: "/q", RiskArea: "SQLi", Outcome: OutcomeNeedsFollowUp},
		{Surface: "/q", RiskArea: "sqli", Outcome: OutcomeNoIssueFound, Evidence: "fact 7"},
	} {
		if err := as.RecordCoverage(task.ID, e); err != nil {
			t.Fatal(err)
		}
	}
	if err := as.RecordCoverage(task.ID, CoverageEntry{Surface: "/q", RiskArea: "x", Outcome: "clean"}); err == nil {
		t.Fatal("invalid outcome accepted")
	}
	var current, history int
	_ = d.QueryRow(`SELECT count(*) FROM coverage_ledger WHERE task_id=$1`, task.ID).Scan(&current)
	_ = d.QueryRow(`SELECT count(*) FROM coverage_ledger_history WHERE task_id=$1`, task.ID).Scan(&history)
	if current != 1 || history != 2 {
		t.Fatalf("current=%d history=%d, want 1 and 2", current, history)
	}
	l, err := as.CoverageLedger(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Entries) != 1 || l.Entries[0].Outcome != OutcomeNoIssueFound || len(l.Gaps) != 1 || l.Gaps[0].String() != "unrecorded_risk_class xss" {
		t.Fatalf("ledger=%+v", l)
	}
	if l.Completeness.State != "in_progress" {
		t.Fatalf("completeness=%+v", l.Completeness)
	}
	if won, err := d.SetTerminalStatusGuarded(task.ID, "done", EndReasonBudget); err != nil || !won {
		t.Fatalf("settle won=%v err=%v", won, err)
	}
	if l, _ = as.CoverageLedger(task.ID); l.Completeness.Complete || l.Completeness.State != "budget" {
		t.Fatalf("completeness after budget=%+v", l.Completeness)
	}
}

// PG: the budget end reason belongs to one run. Budget wrap-up, then a revive,
// later planner/worker activity (even one carrying the old activity marker) and
// a normal done: the task is complete, not budget.
func TestCoverageCompletenessBudgetThenReviveDone(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	// Registered FIRST so it runs LAST, after the row cleanup below.
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTaskWithOptions("coverage revive", "g", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	as, store := d.Assets(), d.Exploration(task.ExplorationID)
	state := func() string {
		t.Helper()
		l, err := as.CoverageLedger(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		return l.Completeness.State
	}
	if won, err := d.SetTerminalStatusGuarded(task.ID, "timeout", EndReasonBudget); err != nil || !won {
		t.Fatalf("budget settle won=%v err=%v", won, err)
	}
	if s := state(); s != "budget" {
		t.Fatalf("after budget settle: %s", s)
	}
	if won, _ := d.SetTerminalStatusGuarded(task.ID, "done", ""); won { // a losing writer stores nothing
		t.Fatal("guard overwritten")
	}
	if s := state(); s != "budget" {
		t.Fatalf("after losing writer: %s", s)
	}
	if err := d.SetStatus(task.ID, "running"); err != nil { // revive
		t.Fatal(err)
	}
	for _, w := range []string{"planner", "worker-1", "system"} {
		if _, err := store.AppendActivity(Activity{Worker: w, Kind: "text", Metadata: json.RawMessage(`{"end_reason":"budget"}`)}); err != nil {
			t.Fatal(err)
		}
	}
	if s := state(); s != "in_progress" {
		t.Fatalf("revived run: %s", s)
	}
	if won, err := d.SetTerminalStatusGuarded(task.ID, "done", ""); err != nil || !won {
		t.Fatalf("done won=%v err=%v", won, err)
	}
	if s := state(); s != "complete" {
		t.Fatalf("revived run ended normally: %s, want complete", s)
	}
	// ClearRunEndReason never touches a terminal task.
	if _, err := d.Exec(`UPDATE tasks SET status='timeout', end_reason='budget' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.ClearRunEndReason(task.ID); err != nil {
		t.Fatal(err)
	}
	if s := state(); s != "budget" {
		t.Fatalf("terminal end_reason cleared: %s", s)
	}
}

// PG: a task holds at most MaxCoverageRowsPerTask current rows; a new key beyond
// the cap is refused, an existing key is still updated.
func TestRecordCoverageRowCap(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	// Registered FIRST so it runs LAST, after the row cleanup below.
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTaskWithOptions("coverage cap", "g", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	if _, err := d.Exec(`INSERT INTO coverage_ledger(task_id, surface, risk_area, outcome)
SELECT $1, '/s' || g, 'xss', 'needs_follow_up' FROM generate_series(1, $2::int) g`, task.ID, MaxCoverageRowsPerTask); err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	err = as.RecordCoverage(task.ID, CoverageEntry{Surface: "/new", RiskArea: "xss", Outcome: OutcomeNeedsFollowUp})
	if err == nil || !strings.Contains(err.Error(), "max 2000") {
		t.Fatalf("new key past the cap: err=%v", err)
	}
	if err := as.RecordCoverage(task.ID, CoverageEntry{Surface: "/s1", RiskArea: "xss", Outcome: OutcomeRuledOut, Reason: "static page"}); err != nil {
		t.Fatalf("update of an existing key refused: %v", err)
	}
}

// Every agent-reported field is folded to one line and length-checked before any
// write; an over-long field is refused, never truncated.
func TestNormalizeCoverageEntry(t *testing.T) {
	e, err := normalizeCoverageEntry(CoverageEntry{
		Surface: " /a\r\n\n\t[[x]]\x00\x7f\u0085 b  ", RiskArea: " SQLi\n", Outcome: OutcomeNoIssueFound,
		Evidence: "fact\n\n12", Reason: "\tr\x1b[31m",
	})
	if err != nil {
		t.Fatal(err)
	}
	if e.Surface != "/a [[x]] b" || e.RiskArea != "sqli" || e.Evidence != "fact 12" || e.Reason != "r [31m" {
		t.Fatalf("normalised=%+v", e)
	}
	ok := CoverageEntry{Surface: "/s", RiskArea: "xss", Outcome: OutcomeReported}
	for _, c := range []struct {
		name string
		edit func(*CoverageEntry, int)
		max  int
	}{
		{"surface", func(e *CoverageEntry, n int) { e.Surface = strings.Repeat("s", n) }, 200},
		{"risk_area", func(e *CoverageEntry, n int) { e.RiskArea = strings.Repeat("r", n) }, 64},
		{"evidence", func(e *CoverageEntry, n int) { e.Evidence = strings.Repeat("é", n) }, 500},
		{"reason", func(e *CoverageEntry, n int) { e.Reason = strings.Repeat("x", n) }, 500},
	} {
		at, over := ok, ok
		c.edit(&at, c.max)
		c.edit(&over, c.max+1)
		if _, err := normalizeCoverageEntry(at); err != nil {
			t.Errorf("%s at the limit refused: %v", c.name, err)
		}
		want := c.name + " too long (max " + strconv.Itoa(c.max) + ")"
		if _, err := normalizeCoverageEntry(over); err == nil || err.Error() != want {
			t.Errorf("%s over the limit: err=%v, want %q", c.name, err, want)
		}
	}
	if _, err := normalizeCoverageEntry(CoverageEntry{Surface: "\n\t", RiskArea: "xss", Outcome: OutcomeReported}); err == nil {
		t.Fatal("blank surface accepted")
	}
}

func TestRecordCoverageAutoBatchSingleLockNoDowngradeAndNoHistorySpam(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	// 1. Task with coverage_enabled=false returns 0, nil and writes nothing.
	disabledTask, err := d.CreateTaskWithOptions("coverage disabled", "g", TaskCreateOptions{CoverageEnabled: boolPtr(false)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "disabled task", d.DeleteTask(disabledTask.ID)) })
	as := d.Assets()
	gv0 := d.GraphVersion()
	n, err := as.RecordCoverageAutoBatch(disabledTask.ID, []CoverageEntry{
		{Surface: "/login", RiskArea: "sqli", Outcome: OutcomeReported, Evidence: "ev1", Reason: "r1"},
	})
	if err != nil || n != 0 {
		t.Fatalf("disabled task: n=%d err=%v, want 0 nil", n, err)
	}
	if cnt, _ := as.CoverageEntryCount(disabledTask.ID); cnt != 0 {
		t.Fatalf("disabled task wrote %d rows", cnt)
	}
	if d.GraphVersion() != gv0 {
		t.Fatalf("disabled task bumped GraphVersion: %d -> %d", gv0, d.GraphVersion())
	}

	// 2. Enabled task: batch insert bumps GraphVersion once.
	task, err := d.CreateTaskWithOptions("coverage batch", "g", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	gv1 := d.GraphVersion()
	changed, err := as.RecordCoverageAutoBatch(task.ID, []CoverageEntry{
		{Surface: "/login", RiskArea: "SQLi", Outcome: OutcomeReported, Evidence: "ev-sqli", Reason: "oracle proven", Worker: "auto"},
		{Surface: "/search", RiskArea: "XSS", Outcome: OutcomeNoIssueFound, Evidence: "fuzz 25 payloads", Reason: "no reflection", Worker: "auto"},
		{Surface: "/admin", RiskArea: "IDOR", Outcome: OutcomeNeedsFollowUp, Evidence: "403", Reason: "needs auth", Worker: "auto"},
	})
	if err != nil || changed != 3 {
		t.Fatalf("initial batch: changed=%d err=%v, want 3 nil", changed, err)
	}
	if d.GraphVersion() != gv1+1 {
		t.Fatalf("expected single GraphVersion bump: %d -> %d", gv1, d.GraphVersion())
	}

	var histCount int
	_ = d.QueryRow(`SELECT count(*) FROM coverage_ledger_history WHERE task_id=$1`, task.ID).Scan(&histCount)
	if histCount != 3 {
		t.Fatalf("initial history=%d, want 3", histCount)
	}

	// 3. Re-submitting identical (outcome, evidence, reason) produces 0 changes, no history spam, no GraphVersion bump.
	gv2 := d.GraphVersion()
	changed, err = as.RecordCoverageAutoBatch(task.ID, []CoverageEntry{
		{Surface: "/login", RiskArea: "sqli", Outcome: OutcomeReported, Evidence: "ev-sqli", Reason: "oracle proven", Worker: "w2"},
		{Surface: "/search", RiskArea: "xss", Outcome: OutcomeNoIssueFound, Evidence: "fuzz 25 payloads", Reason: "no reflection", Worker: "w2"},
	})
	if err != nil || changed != 0 {
		t.Fatalf("idempotent batch: changed=%d err=%v, want 0 nil", changed, err)
	}
	if d.GraphVersion() != gv2 {
		t.Fatalf("idempotent batch bumped GraphVersion: %d -> %d", gv2, d.GraphVersion())
	}
	_ = d.QueryRow(`SELECT count(*) FROM coverage_ledger_history WHERE task_id=$1`, task.ID).Scan(&histCount)
	if histCount != 3 {
		t.Fatalf("idempotent batch wrote history: %d, want 3", histCount)
	}

	// 4. Downgrades are strictly rejected (reported > ruled_out/not_applicable > no_issue_found > needs_follow_up).
	changed, err = as.RecordCoverageAutoBatch(task.ID, []CoverageEntry{
		{Surface: "/login", RiskArea: "sqli", Outcome: OutcomeRuledOut, Evidence: "new", Reason: "downgrade"},
		{Surface: "/login", RiskArea: "sqli", Outcome: OutcomeNoIssueFound, Evidence: "new", Reason: "downgrade"},
		{Surface: "/search", RiskArea: "xss", Outcome: OutcomeNeedsFollowUp, Evidence: "new", Reason: "downgrade"},
	})
	if err != nil || changed != 0 {
		t.Fatalf("downgrade batch: changed=%d err=%v, want 0 nil", changed, err)
	}

	// 5. Upgrades succeed within the same batch (needs_follow_up -> ruled_out -> reported).
	changed, err = as.RecordCoverageAutoBatch(task.ID, []CoverageEntry{
		{Surface: "/admin", RiskArea: "idor", Outcome: OutcomeRuledOut, Evidence: "retest", Reason: "enforced"},
		{Surface: "/admin", RiskArea: "idor", Outcome: OutcomeReported, Evidence: "poc", Reason: "bypass found"},
	})
	if err != nil || changed != 2 {
		t.Fatalf("upgrade batch: changed=%d err=%v, want 2 nil", changed, err)
	}
	l, err := as.CoverageLedger(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	outcomes := map[string]string{}
	for _, e := range l.Entries {
		outcomes[e.Surface+"|"+e.RiskArea] = e.Outcome
	}
	if outcomes["/login|sqli"] != OutcomeReported || outcomes["/search|xss"] != OutcomeNoIssueFound || outcomes["/admin|idor"] != OutcomeReported {
		t.Fatalf("unexpected outcomes after precedence checks: %+v", outcomes)
	}

	// 6. Rows beyond MaxCoverageRowsPerTask are gracefully ignored while existing keys still update.
	fillCount := MaxCoverageRowsPerTask - len(l.Entries)
	if _, err := d.Exec(`INSERT INTO coverage_ledger(task_id, surface, risk_area, outcome)
SELECT $1, '/fill-' || g, 'xss', 'needs_follow_up' FROM generate_series(1, $2::int) g`, task.ID, fillCount); err != nil {
		t.Fatal(err)
	}
	changed, err = as.RecordCoverageAutoBatch(task.ID, []CoverageEntry{
		{Surface: "/overflow-ignored", RiskArea: "xss", Outcome: OutcomeNoIssueFound, Evidence: "ev", Reason: "r"},
		{Surface: "/fill-1", RiskArea: "xss", Outcome: OutcomeRuledOut, Evidence: "ev", Reason: "static"},
	})
	if err != nil || changed != 1 {
		t.Fatalf("cap batch: changed=%d err=%v, want 1 nil", changed, err)
	}
	if cnt, _ := as.CoverageEntryCount(task.ID); cnt != MaxCoverageRowsPerTask {
		t.Fatalf("row count=%d, want %d", cnt, MaxCoverageRowsPerTask)
	}
}

func boolPtr(b bool) *bool { return &b }

func TestDeriveMandatoryRiskClassesFromSurface(t *testing.T) {
	if got := DeriveMandatoryRiskClassesFromSurface(nil, nil, false); got != nil {
		t.Fatalf("empty surface: got %v, want nil", got)
	}
	assets := []SurfaceRiskInput{
		{Type: "endpoint", URL: "https://app.example.test/api/users/42", Method: "GET", HasAuth: true},
		{Type: "endpoint", URL: "https://app.example.test/upload", Method: "POST", ParamNames: []string{"file"}, ParamTypes: []string{"multipart"}},
		{Type: "endpoint", URL: "https://app.example.test/login?next=/home", Method: "GET"},
		{Type: "service", URL: "https://app.example.test/graphql", Technologies: []string{"GraphQL"}},
	}
	signals := []PassiveSignal{
		{RuleID: "cors_credentialed_origin_reflection", Category: "cors", Severity: "high", Title: "Credentialed CORS reflection"},
	}
	got := DeriveMandatoryRiskClassesFromSurface(assets, signals, false)
	want := []string{"bfla", "cors", "graphql_authz", "idor", "lfi", "open_redirect", "rce"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("derived=%v, want %v", got, want)
	}
}

func TestCoverageLedgerUnionsDerivedMandatoryRiskClassesPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTaskWithOptions("derived mandatory coverage", "generic security audit", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupErr(t, "task", d.DeleteTask(task.ID))
		_, _ = d.Exec(`DELETE FROM assets WHERE domain='derived-cov.invalid' OR root_domain='derived-cov.invalid'`)
	})

	as := d.Assets()
	store := d.Exploration(task.ExplorationID)
	// Explicit goal vulnclass: sqli.
	if _, err := store.AddGoal(map[string]any{"text": "audit app", "vulnclass": "sqli"}, "test"); err != nil {
		t.Fatal(err)
	}
	// Discovered target surface: GraphQL service, auth ID endpoint, upload endpoint, redirect param, and CORS passive signal.
	if _, err := as.UpsertHTTPService(UpsertHTTPServiceReq{
		URL:          "https://derived-cov.invalid/graphql",
		Technologies: []string{"GraphQL"},
		TaskID:       task.ID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := as.UpsertEndpoint(UpsertEndpointReq{
		URL:    "https://derived-cov.invalid/api/v1/orders/1234",
		Method: "GET",
		TaskID: task.ID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := as.UpsertEndpoint(UpsertEndpointReq{
		URL:    "https://derived-cov.invalid/files/upload",
		Method: "POST",
		Params: []map[string]any{{"location": "form", "name": "attachment", "type": "file"}},
		TaskID: task.ID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := as.UpsertEndpoint(UpsertEndpointReq{
		URL:    "https://derived-cov.invalid/auth/callback?redirect_uri=https://derived-cov.invalid/",
		Method: "GET",
		TaskID: task.ID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertPassiveSignalsBatch([]PassiveSignal{{
		TaskID: task.ID, RuleID: "cors_credentialed_origin_reflection", Category: "cors",
		Severity: "high", Host: "derived-cov.invalid", Method: "GET", URLTemplate: "/api/profile",
		Title: "Credentialed CORS reflects untrusted origin",
	}}); err != nil {
		t.Fatal(err)
	}

	derived, err := as.DeriveMandatoryRiskClasses(task.ID)
	if err != nil {
		t.Fatalf("DeriveMandatoryRiskClasses: %v", err)
	}
	wantDerived := []string{"bfla", "cors", "graphql_authz", "idor", "lfi", "open_redirect", "rce"}
	if !reflect.DeepEqual(derived, wantDerived) {
		t.Fatalf("derived=%v, want %v", derived, wantDerived)
	}

	// CoverageLedger must union goal.vulnclass ("sqli") with derived classes.
	l, err := as.CoverageLedger(task.ID)
	if err != nil {
		t.Fatalf("CoverageLedger: %v", err)
	}
	wantUnexamined := []string{"bfla", "cors", "graphql_authz", "idor", "lfi", "open_redirect", "rce", "sqli"}
	if !reflect.DeepEqual(l.Unexamined, wantUnexamined) {
		t.Fatalf("unexamined=%v, want %v", l.Unexamined, wantUnexamined)
	}
	if len(l.Gaps) != len(wantUnexamined) {
		t.Fatalf("gaps=%v, want %d unrecorded gaps", l.Gaps, len(wantUnexamined))
	}
}
