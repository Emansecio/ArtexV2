package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	OutcomeReported      = "reported"
	OutcomeNoIssueFound  = "no_issue_found"
	OutcomeRuledOut      = "ruled_out"
	OutcomeNotApplicable = "not_applicable"
	OutcomeNeedsFollowUp = "needs_follow_up"

	GapNeedsFollowUp       = "needs_follow_up"
	GapUnrecordedRiskClass = "unrecorded_risk_class"
	GapMissingEvidence     = "missing_evidence"
	GapMissingReason       = "missing_reason"

	EndReasonBudget         = "budget"
	EndReasonNoResult       = "no_result"
	EndReasonNoResultPaused = "no_result_paused"

	maxCoverageSurface     = 200
	maxCoverageRiskArea    = 64
	maxCoverageEvidence    = 500
	maxCoverageReason      = 500
	MaxCoverageRowsPerTask = 2000
)

// ValidCoverageOutcome reports whether o is one of the five ledger outcomes.
func ValidCoverageOutcome(o string) bool {
	switch o {
	case OutcomeReported, OutcomeNoIssueFound, OutcomeRuledOut, OutcomeNotApplicable, OutcomeNeedsFollowUp:
		return true
	}
	return false
}

// CoverageEntry is one agent_reported row: surface + risk_area + outcome + evidence + reason.
type CoverageEntry struct {
	Surface   string    `json:"surface"`
	RiskArea  string    `json:"risk_area"`
	Outcome   string    `json:"outcome"`
	Evidence  string    `json:"evidence"`
	Reason    string    `json:"reason"`
	Worker    string    `json:"worker,omitempty"`
	IntentID  int64     `json:"intent_id,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// CoverageGap is one open item: a follow-up, an unrecorded mandatory class, or missing evidence/reason.
type CoverageGap struct {
	Kind     string `json:"kind"`
	Surface  string `json:"surface,omitempty"`
	RiskArea string `json:"risk_area"`
}

func (g CoverageGap) String() string {
	if g.Surface == "" {
		return g.Kind + " " + g.RiskArea
	}
	return g.Kind + " " + g.Surface + " " + g.RiskArea
}

// CoverageCompleteness reports whether the run ended as a complete scan.
type CoverageCompleteness struct {
	Complete bool   `json:"complete"`
	State    string `json:"state"`
	Caveat   string `json:"caveat"`
}

// CoverageLedger is the ledger document of one task.
type CoverageLedger struct {
	Entries         []CoverageEntry       `json:"entries"`
	Gaps            []CoverageGap         `json:"gaps"`
	Unexamined      []string              `json:"unexamined"`
	FindingsByClass map[string]int        `json:"findings_by_class"`
	Completeness    *CoverageCompleteness `json:"completeness"`
}

func normRiskArea(s string) string { return strings.ToLower(NormalizeCoverageField(s)) }

// NormalizeCoverageField folds a ledger field to one trimmed line without control chars.
func NormalizeCoverageField(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

func normalizeCoverageEntry(e CoverageEntry) (CoverageEntry, error) {
	e.Surface, e.RiskArea = NormalizeCoverageField(e.Surface), normRiskArea(e.RiskArea)
	e.Evidence, e.Reason = NormalizeCoverageField(e.Evidence), NormalizeCoverageField(e.Reason)
	if e.Surface == "" || e.RiskArea == "" {
		return e, fmt.Errorf("task, surface and risk_area are required")
	}
	if !ValidCoverageOutcome(e.Outcome) {
		return e, fmt.Errorf("outcome must be one of reported, no_issue_found, ruled_out, not_applicable, needs_follow_up")
	}
	for _, f := range []struct {
		name, v string
		max     int
	}{{"surface", e.Surface, maxCoverageSurface}, {"risk_area", e.RiskArea, maxCoverageRiskArea},
		{"evidence", e.Evidence, maxCoverageEvidence}, {"reason", e.Reason, maxCoverageReason}} {
		if utf8.RuneCountInString(f.v) > f.max {
			return e, fmt.Errorf("%s too long (max %d)", f.name, f.max)
		}
	}
	return e, nil
}

// RecordCoverage upserts (task, surface, risk_area) and appends history in one transaction.
func (s *AssetStore) RecordCoverage(taskID int64, e CoverageEntry) error {
	if taskID <= 0 {
		return fmt.Errorf("task, surface and risk_area are required")
	}
	e, err := normalizeCoverageEntry(e)
	if err != nil {
		return err
	}
	if err := withTx(s.db, func(tx *sql.Tx) error {
		// Serialize writers per task so the row cap holds under concurrency.
		if err := execIgnore(tx, `SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE`, taskID); err != nil {
			return err
		}
		var exists bool
		var current int
		if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM coverage_ledger WHERE task_id=$1 AND surface=$2 AND risk_area=$3),
  (SELECT COUNT(*) FROM coverage_ledger WHERE task_id=$1)`, taskID, e.Surface, e.RiskArea).Scan(&exists, &current); err != nil {
			return err
		}
		if !exists && current >= MaxCoverageRowsPerTask {
			return fmt.Errorf("coverage ledger full for this task (max %d entries): update an existing surface and risk_area instead", MaxCoverageRowsPerTask)
		}
		args := []any{taskID, e.Surface, e.RiskArea, e.Outcome, e.Evidence, e.Reason, e.Worker, nullID(e.IntentID)}
		if err := execIgnore(tx, `INSERT INTO coverage_ledger_history(task_id, surface, risk_area, outcome, evidence, reason, worker, intent_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, args...); err != nil {
			return err
		}
		return execIgnore(tx, `INSERT INTO coverage_ledger(task_id, surface, risk_area, outcome, evidence, reason, worker, intent_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (task_id, surface, risk_area) DO UPDATE SET outcome=EXCLUDED.outcome, evidence=EXCLUDED.evidence,
  reason=EXCLUDED.reason, worker=EXCLUDED.worker, intent_id=EXCLUDED.intent_id, updated_at=now()`, args...)
	}); err != nil {
		return err
	}
	s.db.BumpGraphVersion()
	return nil
}

func coverageOutcomePrecedence(outcome string) int {
	switch outcome {
	case OutcomeReported:
		return 4
	case OutcomeRuledOut, OutcomeNotApplicable:
		return 3
	case OutcomeNoIssueFound:
		return 2
	case OutcomeNeedsFollowUp:
		return 1
	default:
		return 0
	}
}

// RecordCoverageAutoBatch atomically records automated coverage entries for a task
// in a single transaction, enforcing strict outcome precedence (never downgrading),
// skipping redundant history writes when (outcome, evidence, reason) is unchanged,
// ignoring new rows beyond MaxCoverageRowsPerTask, and bumping GraphVersion once
// only if at least one row changed.
func (s *AssetStore) RecordCoverageAutoBatch(taskID int64, entries []CoverageEntry) (int, error) {
	if taskID <= 0 || len(entries) == 0 {
		return 0, nil
	}
	normalized := make([]CoverageEntry, 0, len(entries))
	for _, raw := range entries {
		e, err := normalizeCoverageEntry(raw)
		if err != nil {
			return 0, err
		}
		normalized = append(normalized, e)
	}
	type coverageKey struct {
		surface  string
		riskArea string
	}
	type coverageState struct {
		outcome  string
		evidence string
		reason   string
	}
	changed := 0
	if err := withTx(s.db, func(tx *sql.Tx) error {
		var enabled bool
		err := tx.QueryRow(`SELECT COALESCE(coverage_enabled, true) FROM tasks WHERE id=$1 FOR UPDATE`, taskID).Scan(&enabled)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && !enabled) {
			return nil
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(`SELECT surface, risk_area, outcome, evidence, reason FROM coverage_ledger WHERE task_id=$1`, taskID)
		if err != nil {
			return err
		}
		existing := make(map[coverageKey]coverageState)
		for rows.Next() {
			var k coverageKey
			var st coverageState
			if scanErr := rows.Scan(&k.surface, &k.riskArea, &st.outcome, &st.evidence, &st.reason); scanErr != nil {
				_ = rows.Close()
				return scanErr
			}
			existing[k] = st
		}
		if rowsErr := rows.Err(); rowsErr != nil {
			_ = rows.Close()
			return rowsErr
		}
		if closeErr := rows.Close(); closeErr != nil {
			return closeErr
		}
		currentCount := len(existing)
		for _, e := range normalized {
			k := coverageKey{surface: e.Surface, riskArea: e.RiskArea}
			cur, exists := existing[k]
			if !exists {
				if currentCount >= MaxCoverageRowsPerTask {
					continue
				}
				currentCount++
			} else {
				if coverageOutcomePrecedence(e.Outcome) < coverageOutcomePrecedence(cur.outcome) {
					continue
				}
				if cur.outcome == e.Outcome && cur.evidence == e.Evidence && cur.reason == e.Reason {
					continue
				}
			}
			args := []any{taskID, e.Surface, e.RiskArea, e.Outcome, e.Evidence, e.Reason, e.Worker, nullID(e.IntentID)}
			if err := execIgnore(tx, `INSERT INTO coverage_ledger_history(task_id, surface, risk_area, outcome, evidence, reason, worker, intent_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, args...); err != nil {
				return err
			}
			if err := execIgnore(tx, `INSERT INTO coverage_ledger(task_id, surface, risk_area, outcome, evidence, reason, worker, intent_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (task_id, surface, risk_area) DO UPDATE SET outcome=EXCLUDED.outcome, evidence=EXCLUDED.evidence,
  reason=EXCLUDED.reason, worker=EXCLUDED.worker, intent_id=EXCLUDED.intent_id, updated_at=now()`, args...); err != nil {
				return err
			}
			existing[k] = coverageState{outcome: e.Outcome, evidence: e.Evidence, reason: e.Reason}
			changed++
		}
		return nil
	}); err != nil {
		return 0, err
	}
	if changed > 0 {
		s.db.BumpGraphVersion()
	}
	return changed, nil
}

func nullID(id int64) any {
	if id <= 0 {
		return nil
	}
	return id
}

// CoverageEntryCount returns the number of current ledger rows of a task.
func (s *AssetStore) CoverageEntryCount(taskID int64) (int, error) {
	return queryScalar[int](s.db, `SELECT COUNT(*) FROM coverage_ledger WHERE task_id=$1`, taskID)
}

// CoverageLedger loads the ledger document of a task.
func (s *AssetStore) CoverageLedger(taskID int64) (*CoverageLedger, error) {
	entries, err := querySlice(s.db, func(r rowScanner) (CoverageEntry, error) {
		var e CoverageEntry
		return e, r.Scan(&e.Surface, &e.RiskArea, &e.Outcome, &e.Evidence, &e.Reason, &e.Worker, &e.IntentID, &e.UpdatedAt)
	}, `SELECT surface, risk_area, outcome, evidence, reason, worker, COALESCE(intent_id,0), updated_at
FROM coverage_ledger WHERE task_id=$1 ORDER BY risk_area, surface`, taskID)
	if err != nil {
		return nil, err
	}
	classes, err := queryScalars[string](s.db, `SELECT DISTINCT lower(btrim(n.payload->>'vulnclass')) FROM exploration_nodes n
JOIN tasks t ON t.exploration_id=n.exploration_id
WHERE t.id=$1 AND n.kind='goal' AND COALESCE(btrim(n.payload->>'vulnclass'),'')<>'' ORDER BY 1`, taskID)
	if err != nil {
		return nil, err
	}
	byClass, err := queryMap[string, int](s.db, `SELECT lower(btrim(vulnclass)), COUNT(*) FROM findings WHERE task_id=$1 AND btrim(vulnclass)<>'' GROUP BY 1`, taskID)
	if err != nil {
		return nil, err
	}
	var status string
	var paused, budget, pastDeadline bool
	if err := s.db.QueryRow(`SELECT t.status, COALESCE(t.paused,false), t.end_reason=$2,
  COALESCE(t.deadline_at IS NOT NULL AND t.completed_at IS NOT NULL AND t.completed_at >= t.deadline_at, false)
FROM tasks t WHERE t.id=$1`, taskID, EndReasonBudget).Scan(&status, &paused, &budget, &pastDeadline); err != nil {
		return nil, err
	}
	derived, err := s.DeriveMandatoryRiskClasses(taskID)
	if err != nil {
		return nil, err
	}
	mandatory := make([]string, 0, len(classes)+len(derived))
	mandatory = append(mandatory, classes...)
	mandatory = append(mandatory, derived...)
	l := BuildCoverageLedger(entries, mandatory, CoverageCompletenessFor(status, paused, budget, pastDeadline))
	l.FindingsByClass = byClass
	return l, nil
}

// SurfaceRiskInput is a lightweight, secret-free projection of a discovered asset
// used to derive mandatory coverage risk classes for a task.
type SurfaceRiskInput struct {
	Type         string
	URL          string
	Method       string
	ServiceName  string
	PageTitle    string
	Technologies []string
	ParamNames   []string
	ParamTypes   []string
	HasAuth      bool
}

var (
	numericSegmentRE = regexp.MustCompile(`/(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:/|$)`)
	templateIDSegRE  = regexp.MustCompile(`(?i)/(?:\{[^}]*(?:id|uuid|user|account|order|invoice|org|tenant|slug)[^}]*\}|:[a-z0-9_]*id[a-z0-9_]*)(?:/|$)`)
)

// DeriveMandatoryRiskClasses inspects a task's discovered assets, passive signals,
// and auth session profiles to derive mandatory risk classes beyond explicit goal.vulnclass.
func (s *AssetStore) DeriveMandatoryRiskClasses(taskID int64) ([]string, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return nil, nil
	}
	assets, err := querySlice(s.db, func(r rowScanner) (SurfaceRiskInput, error) {
		var in SurfaceRiskInput
		var techsRaw, paramsRaw []byte
		if scanErr := r.Scan(&in.Type, &in.URL, &in.Method, &in.ServiceName, &in.PageTitle, &techsRaw, &paramsRaw, &in.HasAuth); scanErr != nil {
			return in, scanErr
		}
		if len(techsRaw) > 0 {
			_ = json.Unmarshal(techsRaw, &in.Technologies)
		}
		if len(paramsRaw) > 0 {
			var params []map[string]any
			if json.Unmarshal(paramsRaw, &params) == nil {
				for _, p := range params {
					if name, _ := p["name"].(string); strings.TrimSpace(name) != "" {
						in.ParamNames = append(in.ParamNames, name)
					}
					if typ, _ := p["type"].(string); strings.TrimSpace(typ) != "" {
						in.ParamTypes = append(in.ParamTypes, typ)
					}
					if loc, _ := p["location"].(string); strings.TrimSpace(loc) != "" {
						in.ParamTypes = append(in.ParamTypes, loc)
					}
				}
			}
		}
		return in, nil
	}, `SELECT COALESCE(type,''), COALESCE(url,''), COALESCE(method,''), COALESCE(service_name,''), COALESCE(page_title,''),
  to_jsonb(technologies), to_jsonb(params), COALESCE(array_length(auth, 1), 0) > 0
FROM assets
WHERE task_ids @> ARRAY[$1]::bigint[] AND type IN ('service','endpoint','app')
ORDER BY id DESC LIMIT 300`, taskID)
	if err != nil {
		return nil, err
	}

	signals, err := querySlice(s.db, func(r rowScanner) (PassiveSignal, error) {
		var ps PassiveSignal
		return ps, r.Scan(&ps.RuleID, &ps.Category, &ps.Severity, &ps.Host, &ps.Method, &ps.URLTemplate, &ps.Title)
	}, `SELECT rule_id, category, severity, host, method, url_template, title
FROM passive_signals
WHERE task_id=$1
ORDER BY last_seen_at DESC LIMIT 100`, taskID)
	if err != nil {
		return nil, err
	}

	hasAuthSessions, err := queryScalar[bool](s.db, `SELECT EXISTS(SELECT 1 FROM task_auth_profiles WHERE task_id=$1)`, taskID)
	if err != nil {
		return nil, err
	}

	return DeriveMandatoryRiskClassesFromSurface(assets, signals, hasAuthSessions), nil
}

// DeriveMandatoryRiskClassesFromSurface computes deterministic, deduplicated mandatory
// coverage risk classes from discovered assets, passive signals, and auth presence.
func DeriveMandatoryRiskClassesFromSurface(assets []SurfaceRiskInput, signals []PassiveSignal, hasAuthSessions bool) []string {
	if len(assets) == 0 && len(signals) == 0 {
		return nil
	}
	classes := map[string]bool{}
	add := func(c string) {
		if c = normRiskArea(c); c != "" {
			classes[c] = true
		}
	}

	inspectRoute := func(rawURL, method string, paramNames, paramTypes []string, hasAuth bool) {
		lowURL := strings.ToLower(strings.TrimSpace(rawURL))
		path := lowURL
		queryKeys := make([]string, 0, len(paramNames))
		for _, pn := range paramNames {
			if k := strings.ToLower(strings.TrimSpace(pn)); k != "" {
				queryKeys = append(queryKeys, k)
			}
		}
		if parsed, err := url.Parse(rawURL); err == nil {
			if parsed.Path != "" {
				path = strings.ToLower(parsed.Path)
			}
			for k := range parsed.Query() {
				if lk := strings.ToLower(strings.TrimSpace(k)); lk != "" {
					queryKeys = append(queryKeys, lk)
				}
			}
		}
		if hasGraphQLCue(path) {
			add("graphql_authz")
		}
		if hasIDRouteCue(path, queryKeys) && (hasAuth || hasAuthSessions || hasAuthRouteCue(path)) {
			add("idor")
			add("bfla")
		}
		if hasUploadOrFormCue(path, method, queryKeys, paramTypes) {
			add("lfi")
			add("rce")
		}
		if hasRedirectCue(path, queryKeys) {
			add("open_redirect")
		}
	}

	for _, a := range assets {
		if a.URL != "" {
			inspectRoute(a.URL, a.Method, a.ParamNames, a.ParamTypes, a.HasAuth)
		}
		for _, tech := range append(append([]string(nil), a.Technologies...), a.ServiceName, a.PageTitle) {
			if hasGraphQLCue(strings.ToLower(tech)) {
				add("graphql_authz")
			}
		}
	}

	for _, sig := range signals {
		cat := strings.ToLower(strings.TrimSpace(sig.Category))
		rule := strings.ToLower(strings.TrimSpace(sig.RuleID))
		title := strings.ToLower(strings.TrimSpace(sig.Title))
		combined := cat + " " + rule + " " + title
		if sig.URLTemplate != "" && sig.URLTemplate != "*" {
			inspectRoute(sig.URLTemplate, sig.Method, nil, nil, hasAuthSessions)
		}
		switch {
		case cat == "cors" || strings.Contains(rule, "cors") || strings.Contains(title, "cors"):
			add("cors")
		case strings.Contains(combined, "graphql"):
			add("graphql_authz")
		case strings.Contains(combined, "open_redirect") || strings.Contains(combined, "redirect"):
			add("open_redirect")
		case strings.Contains(combined, "idor") || strings.Contains(combined, "bola") || strings.Contains(combined, "bfla") || strings.Contains(combined, "authz"):
			add("idor")
			add("bfla")
		case strings.Contains(combined, "lfi") || strings.Contains(combined, "path_traversal") || strings.Contains(combined, "file_upload"):
			add("lfi")
			add("rce")
		case strings.Contains(combined, "rce") || strings.Contains(combined, "command_injection") || strings.Contains(combined, "ssti"):
			add("rce")
		case strings.Contains(combined, "sqli") || strings.Contains(combined, "sql_error") || strings.Contains(combined, "dbms"):
			add("sqli")
		case strings.Contains(combined, "xss"):
			add("xss")
		case strings.Contains(combined, "ssrf"):
			add("ssrf")
		case strings.Contains(combined, "csrf"):
			add("csrf")
		case strings.Contains(combined, "jwt"):
			add("jwt")
		}
	}

	if len(classes) == 0 {
		return nil
	}
	out := make([]string, 0, len(classes))
	for c := range classes {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

func hasGraphQLCue(s string) bool {
	return strings.Contains(s, "graphql") || strings.Contains(s, "/gql") || strings.Contains(s, "apollo") || strings.Contains(s, "hasura")
}

func hasAuthRouteCue(path string) bool {
	for _, kw := range []string{"/api/", "/admin", "/account", "/profile", "/dashboard", "/users/", "/orders/", "/invoices/", "/internal", "/manage", "/me"} {
		if strings.Contains(path, kw) {
			return true
		}
	}
	return false
}

func hasIDRouteCue(path string, params []string) bool {
	if templateIDSegRE.MatchString(path) || numericSegmentRE.MatchString(path) {
		return true
	}
	for _, p := range params {
		if p == "id" || strings.HasSuffix(p, "_id") || strings.HasSuffix(p, "id") && len(p) <= 16 && (strings.HasPrefix(p, "user") || strings.HasPrefix(p, "account") || strings.HasPrefix(p, "order") || strings.HasPrefix(p, "invoice") || strings.HasPrefix(p, "org") || strings.HasPrefix(p, "tenant") || strings.HasPrefix(p, "doc") || strings.HasPrefix(p, "item") || strings.HasPrefix(p, "project")) {
			return true
		}
		switch p {
		case "owner", "role", "tenant", "org", "member":
			return true
		}
	}
	return false
}

func hasUploadOrFormCue(path, method string, params, paramTypes []string) bool {
	for _, pt := range paramTypes {
		low := strings.ToLower(strings.TrimSpace(pt))
		if low == "file" || low == "multipart" || low == "form" || low == "formdata" {
			return true
		}
	}
	for _, kw := range []string{"/upload", "/import", "/export", "/download", "/file", "/files", "/attachment", "/avatar", "/media", "/template", "/include", "/form"} {
		if strings.Contains(path, kw) {
			return true
		}
	}
	for _, p := range params {
		switch p {
		case "file", "filename", "filepath", "upload", "attachment", "document", "template", "include", "path", "doc", "avatar":
			return true
		}
		if strings.Contains(p, "file") || strings.Contains(p, "upload") || strings.Contains(p, "path") {
			return true
		}
	}
	_ = method
	return false
}

func hasRedirectCue(path string, params []string) bool {
	for _, kw := range []string{"/redirect", "/redir", "/goto", "/out", "/forward", "/authorize", "/oauth/"} {
		if strings.Contains(path, kw) {
			return true
		}
	}
	for _, p := range params {
		switch p {
		case "redirect", "redirect_uri", "redirect_url", "return", "return_to", "return_url", "returnurl",
			"next", "continue", "goto", "dest", "destination", "callback_url", "forward", "redir", "rurl":
			return true
		}
	}
	return false
}

// BuildCoverageLedger derives open gaps and unexamined classes from entries and mandatory classes.
func BuildCoverageLedger(entries []CoverageEntry, mandatory []string, c CoverageCompleteness) *CoverageLedger {
	l := &CoverageLedger{Entries: nonNil(entries), Gaps: []CoverageGap{}, Unexamined: []string{}, FindingsByClass: map[string]int{}, Completeness: &c}
	seen := map[string]bool{}
	for _, e := range entries {
		seen[normRiskArea(e.RiskArea)] = true
		switch {
		case e.Outcome == OutcomeNeedsFollowUp:
			l.Gaps = append(l.Gaps, CoverageGap{GapNeedsFollowUp, e.Surface, e.RiskArea})
		case e.Outcome == OutcomeNoIssueFound && strings.TrimSpace(e.Evidence) == "":
			l.Gaps = append(l.Gaps, CoverageGap{GapMissingEvidence, e.Surface, e.RiskArea})
		case (e.Outcome == OutcomeRuledOut || e.Outcome == OutcomeNotApplicable) && strings.TrimSpace(e.Reason) == "":
			l.Gaps = append(l.Gaps, CoverageGap{GapMissingReason, e.Surface, e.RiskArea})
		}
	}
	classes := map[string]bool{}
	for _, m := range mandatory {
		if m = normRiskArea(m); m != "" && !seen[m] && !classes[m] {
			classes[m] = true
			l.Unexamined = append(l.Unexamined, m)
		}
	}
	sort.Strings(l.Unexamined)
	unrecorded := make([]CoverageGap, 0, len(l.Unexamined))
	for _, m := range l.Unexamined {
		unrecorded = append(unrecorded, CoverageGap{Kind: GapUnrecordedRiskClass, RiskArea: m})
	}
	l.Gaps = append(unrecorded, l.Gaps...)
	return l
}

// CoverageCompletenessFor maps a task's end state to completeness.
func CoverageCompletenessFor(status string, paused, budget, pastDeadline bool) CoverageCompleteness {
	state := "complete"
	switch {
	case budget:
		state = "budget"
	case status == "timeout" || (status == "done" && pastDeadline):
		state = "timeout"
	case status == "failed":
		state = "aborted"
	case paused || status == "paused":
		state = "paused"
	case status != "done":
		state = "in_progress"
	}
	if state == "complete" {
		return CoverageCompleteness{true, state, "Run ended normally. Classes listed as unexamined were not tested and are not clean."}
	}
	return CoverageCompleteness{false, state, "Incomplete scan (" + state + "): the absence of a finding does not mean the target is clean; unexamined classes and open gaps were not covered."}
}
