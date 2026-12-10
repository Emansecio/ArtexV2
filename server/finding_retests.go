package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) listActiveFindingRetests(w http.ResponseWriter, r *http.Request) {
	if pg := s.pg(w); pg != nil {
		items, err := pg.ListActiveFindingRetests(r.Context())
		writeJSONOrErr(w, 200, map[string]any{"retests": items}, err)
	}
}
func (s *Server) requireFinding(w http.ResponseWriter, pg *db.DB, id int64) bool {
	f, err := pg.GetFinding(id)
	return checkFound(w, f, err, "finding not found")
}
func (s *Server) listFindingRetests(w http.ResponseWriter, r *http.Request) {
	if pg, id, ok := s.pgAndID(w, r, "id", "bad finding id", true); ok && s.requireFinding(w, pg, id) {
		items, err := pg.ListFindingRetests(id)
		writeJSONOrErr(w, 200, map[string]any{"retests": items}, err)
	}
}

func (s *Server) startFindingRetest(w http.ResponseWriter, r *http.Request) {
	pg, id, ok := s.pgAndID(w, r, "id", "bad finding id", true)
	if !ok {
		return
	}
	var req struct {
		Notes string `json:"notes"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	req.Notes = strings.TrimSpace(req.Notes)
	if checkCond(w, 400, utf8.RuneCountInString(req.Notes) > 4000, "retest notes are limited to 4000 characters") || !s.requireFinding(w, pg, id) {
		return
	}
	a, err := pg.GetAgentByKey(db.FindingRetestAgentKey)
	if checkErr(w, err) || checkCond(w, 409, a == nil || !a.Enabled, "the vulnerability retest agent does not exist or is not enabled; configure retester under Agent management") {
		return
	}
	for _, key := range []string{"get_finding_retest_context", "record_finding_retest_result"} {
		t, err := pg.GetTool(key)
		if checkErr(w, err) || checkCond(w, 409, t == nil || !t.Enabled || !slices.Contains(t.Agents, a.Key), "enable and bind the tool for the retest agent: "+key) {
			return
		}
	}
	if checkCond(w, 503, s.resolveChatAgent(&db.Conversation{AgentKey: a.Key}) == nil, s.chatUnavailableReason()) || checkCond(w, 503, s.ctx.Err() != nil, "server is shutting down") {
		return
	}
	retest, conv, created, err := pg.CreateFindingRetest(r.Context(), id, req.Notes)
	if err != nil {
		writeMappedErr(w, err, 500, errRule{sql.ErrNoRows, 404, "finding not found"})
		return
	}
	code := http.StatusOK
	if created {
		code = http.StatusAccepted
		busyKey := s.convBusyKey(conv.ID)
		s.chatMu.Lock()
		ctx, cancel := s.registerConversationCancelLocked(conv.ID, busyKey)
		delete(s.deferredPendingTurns, "conv:"+strconv.FormatInt(conv.ID, 10))
		s.chatMu.Unlock()
		msg := retest.InitialMessage()
		s.launchConversationTurn(ctx, cancel, conv, msg, msg, busyKey)
	}
	writeJSON(w, code, map[string]any{"retest": retest, "created": created})
}

// Finding is derived from server-owned conversation context so tool args cannot redirect results.
func (s *Server) findingRetestTools() []actool.CoreTool {
	return []actool.CoreTool{
		roTool("get_finding_retest_context", "Read the vulnerability evidence snapshot, retest status, supplementary notes, and current task constraints associated with the current retest session. No parameters; only the current session can be read.",
			objSchema(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
				r, err := s.m.pg.FindingRetestForConversation(ctx, intercept.ConvIDFromContext(ctx))
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if r == nil {
					return actool.Errorf("the current session is not associated with a retest record; start a retest from the finding details"), nil
				}
				type siblingSummary struct {
					ID                 int64  `json:"id"`
					VulnClass          string `json:"vulnclass"`
					Name               string `json:"name"`
					Severity           string `json:"severity"`
					Status             string `json:"status"`
					VerificationStatus string `json:"verification_status"`
				}
				var constraints []db.Constraint
				var siblings []siblingSummary
				f, err := s.m.pg.GetFinding(r.FindingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if f != nil && f.TaskID != nil {
					tid := strconv.FormatInt(*f.TaskID, 10)
					if task, ok := s.m.Task(tid); ok {
						if constraints, err = task.Store.ListConstraints(); err != nil {
							return actool.Errorf(err.Error()), nil
						}
					}
					if list, _, lErr := s.m.pg.ListFindingsPage(db.FindingFilter{TaskID: tid}, 1, 30); lErr == nil {
						for _, sf := range list {
							if sf != nil && sf.ID != r.FindingID {
								siblings = append(siblings, siblingSummary{sf.ID, sf.VulnClass, sf.Name, sf.Severity, sf.Status, sf.VerificationStatus})
							}
						}
					}
				}
				priorRetests := []map[string]any{}
				if r.Mode != "auto_verify" {
					if history, hErr := s.m.pg.ListFindingRetests(r.FindingID); hErr == nil {
						for _, pr := range history {
							if pr.ID != r.ID {
								priorRetests = append(priorRetests, map[string]any{"id": pr.ID, "mode": pr.Mode, "status": pr.Status, "verdict": pr.Verdict, "summary": pr.Summary})
								if len(priorRetests) >= 5 {
									break
								}
							}
						}
					}
				}
				var repros []DeterministicReproducer
				if ft, ftErr := s.m.pg.GetFindingTraffic(ctx, r.FindingID); ftErr == nil && ft != nil && len(ft.Bindings) > 0 {
					repros = RenderFindingReproducers(s.evidenceStore(), ft.Bindings, 3)
				}
				return jsonResult(map[string]any{"retest": r, "current_constraints": constraints, "sibling_findings": siblings, "prior_retests": priorRetests, "reproducers": repros})
			}),
		wrTool("record_finding_retest_result", "Save the single conclusion for the current retest session; the original vulnerability evidence and report stay unchanged. When the session ends successfully with a fixed verdict, the system automatically sets the vulnerability status to Fixed; other verdicts keep the original status. Evidence from this actual check is required; when it cannot be confirmed, state the blocking reason.",
			objSchema(map[string]any{
				"verdict":                 map[string]any{"type": "string", "enum": []string{"reproduced", "fixed", "inconclusive", "false_positive", "duplicate", "needs_review"}},
				"summary":                 strParam("summary of this retest conclusion"),
				"evidence":                strParam("Markdown: actual steps, observations, comparisons, and basis for the conclusion of this run; if unconfirmable, list what was checked and the blocking reason"),
				"duplicate_of_finding_id": map[string]any{"type": "integer", "description": "optional ID of the existing finding duplicated by this finding when verdict is duplicate"},
				"proof_traffic_ids":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "traffic_id values captured during this session proving reproduction or fix (bound as verification traffic and checked by auto_verify)"},
				"control_traffic_id":      strParam("traffic_id of the benign/negative control request executed during this session (required for HTTP differential classes when traffic bindings exist)"),
				"evidence_quotes":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "verbatim quotes (>=8 chars) copied from the response body/headers of proof_traffic_ids (required for reproduced; validated when provided for fixed)"},
				"poe_level":               map[string]any{"type": "integer", "description": "Proof of Exploitation level (0-4, default 3 for reproduced)"},
				"block_source":            strParam("required for false_positive in auto_verify: source of the blocking check (e.g. handler, middleware, waf, framework_validation, auth_guard)"),
				"block_point":             strParam("required for false_positive in auto_verify: exact code location, header, or control response point blocking exploitation"),
				"block_why":               strParam("required for false_positive in auto_verify: why that check prevents exploitation"),
			}, "verdict", "summary", "evidence"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				var a struct {
					Verdict          string   `json:"verdict"`
					Summary          string   `json:"summary"`
					Evidence         string   `json:"evidence"`
					DuplicateOf      int64    `json:"duplicate_of_finding_id"`
					ProofTrafficIDs  []string `json:"proof_traffic_ids"`
					ControlTrafficID string   `json:"control_traffic_id"`
					EvidenceQuotes   []string `json:"evidence_quotes"`
					PoELevel         *int     `json:"poe_level"`
					BlockSource      string   `json:"block_source"`
					BlockPoint       string   `json:"block_point"`
					BlockWhy         string   `json:"block_why"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if a.PoELevel != nil && (*a.PoELevel < 0 || *a.PoELevel > 4) {
					return actool.Errorf(fmt.Sprintf("invalid poe_level %d (want 0-4)", *a.PoELevel)), nil
				}
				convID := intercept.ConvIDFromContext(ctx)
				summary := strings.TrimSpace(a.Summary)
				evidence := strings.TrimSpace(a.Evidence)
				if a.Verdict == "duplicate" && a.DuplicateOf > 0 && !strings.Contains(summary, fmt.Sprintf("#%d", a.DuplicateOf)) {
					summary = fmt.Sprintf("Duplicate of #%d: %s", a.DuplicateOf, summary)
				}
				effectiveVerdict, downgradedFrom, s1Note := s.enforceAutoVerifyProofGate(ctx, convID, a.Verdict, a.ProofTrafficIDs, a.ControlTrafficID, a.EvidenceQuotes, a.PoELevel, a.BlockSource, a.BlockPoint, a.BlockWhy)
				if downgradedFrom != "" {
					if r, rErr := s.m.pg.FindingRetestForConversation(ctx, convID); rErr == nil && r != nil {
						var tid int64
						var vcls string
						if f, fErr := s.m.pg.GetFinding(r.FindingID); fErr == nil && f != nil {
							if f.TaskID != nil {
								tid = *f.TaskID
							}
							vcls = firstNonEmpty(normalizeOracleClass(f.VulnClass, f.Name), strings.ToLower(strings.TrimSpace(f.VulnClass)))
						}
						_ = s.m.pg.RecordVerificationPipelineEvent(context.Background(), db.VerificationPipelineEvent{
							TaskID:    tid,
							FindingID: r.FindingID,
							Stage:     "s1_downgrade",
							VulnClass: vcls,
							Verdict:   downgradedFrom,
							Reason:    s1Note,
						})
					}
					if summary != "" {
						summary = fmt.Sprintf("[%s] %s", s1Note, summary)
					} else {
						summary = s1Note
					}
					noteLine := fmt.Sprintf("_Automated verification gate downgraded `%s` to `needs_review`: %s_", downgradedFrom, s1Note)
					if evidence != "" {
						evidence = evidence + "\n\n---\n" + noteLine
					} else {
						evidence = noteLine
					}
				}
				if err := s.m.pg.RecordFindingRetestResult(ctx, convID, effectiveVerdict, summary, evidence); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				resp := map[string]any{"saved": true, "verdict": effectiveVerdict}
				if downgradedFrom != "" {
					resp["downgraded_from"] = downgradedFrom
					resp["s1_note"] = s1Note
				}
				return jsonResult(resp)
			}),
	}
}

func isActiveRetestProbeTool(tool string) bool {
	name := strings.TrimSpace(tool)
	if name == "" {
		return false
	}
	if strings.HasPrefix(name, "mcp__secrag__") || strings.HasPrefix(name, "kb_") {
		return false
	}
	switch name {
	case "get_finding_retest_context", "record_finding_retest_result",
		"get_finding_traffic", "bind_finding_traffic", "update_finding_report",
		"traffic_search", "traffic_sitemap", "traffic_get", "traffic_blob", "traffic_messages", "traffic_rewrite_rule",
		"traffic_signals", "bounty_program_lookup", "Compress",
		"SearchExtraTools", "ExecuteExtraTool",
		"web_search", "Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep", "Skill", "AskUserQuestion", "TodoWrite",
		"sleep", "TaskOutput", "TaskStop", "TaskList",
		"list_task_findings", "get_task_node_detail", "get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces",
		"list_findings", "list_facts", "graph_overview", "node_detail", "expand_digest",
		"add_hint", "add_task_hint", "list_assets", "list_goals", "set_constraints":
		return false
	default:
		return true
	}
}

func isRetestEvidenceReadTool(tool string) bool {
	switch strings.TrimSpace(tool) {
	case "traffic_get", "traffic_blob", "get_finding_traffic", "Read":
		return true
	default:
		return false
	}
}

func (s *Server) recordRetestActiveProbe(convID int64, tool string) {
	if s == nil || convID <= 0 || !isActiveRetestProbeTool(tool) {
		return
	}
	s.retestProbeMu.Lock()
	if s.retestActiveProbes == nil {
		s.retestActiveProbes = map[int64]int{}
	}
	s.retestActiveProbes[convID]++
	s.retestProbeMu.Unlock()
}

func (s *Server) clearRetestActiveProbes(convID int64) {
	if s == nil || convID <= 0 {
		return
	}
	s.retestProbeMu.Lock()
	delete(s.retestActiveProbes, convID)
	s.retestProbeMu.Unlock()
}

func (s *Server) recordRetestEvidenceRead(convID int64, tool string) {
	if s == nil || convID <= 0 || !isRetestEvidenceReadTool(tool) {
		return
	}
	s.retestProbeMu.Lock()
	if s.retestEvidenceReads == nil {
		s.retestEvidenceReads = map[int64]int{}
	}
	s.retestEvidenceReads[convID]++
	s.retestProbeMu.Unlock()
}

func (s *Server) clearRetestEvidenceReads(convID int64) {
	if s == nil || convID <= 0 {
		return
	}
	s.retestProbeMu.Lock()
	delete(s.retestEvidenceReads, convID)
	s.retestProbeMu.Unlock()
}

func (s *Server) hasRetestActivityTool(ctx context.Context, convID int64, cached func() int, match func(string) bool) bool {
	if s == nil || convID <= 0 {
		return false
	}
	s.retestProbeMu.Lock()
	n := cached()
	s.retestProbeMu.Unlock()
	if n > 0 {
		return true
	}
	if s.m == nil || s.m.pg == nil {
		return false
	}
	rows, err := s.m.pg.QueryContext(ctx, `SELECT kind, COALESCE(tool_use_id,''), COALESCE(tool,''), COALESCE(detail,'') FROM conversation_activities WHERE conversation_id=$1 AND ((kind='tool_result' AND NOT is_error) OR (kind='tool_use' AND tool='ExecuteExtraTool')) ORDER BY id`, convID)
	if err != nil {
		return false
	}
	defer rows.Close()
	extraTools := map[string]string{}
	for rows.Next() {
		var kind, toolUseID, tool, detail string
		if rows.Scan(&kind, &toolUseID, &tool, &detail) != nil {
			continue
		}
		if kind == "tool_use" {
			var inner struct {
				ToolName string `json:"tool_name"`
			}
			if toolUseID != "" && json.Unmarshal([]byte(detail), &inner) == nil && inner.ToolName != "" {
				extraTools[toolUseID] = inner.ToolName
			}
			continue
		}
		if tool == "ExecuteExtraTool" && toolUseID != "" {
			if innerName, ok := extraTools[toolUseID]; ok {
				tool = innerName
			}
		}
		if match(tool) {
			return true
		}
	}
	return false
}

func (s *Server) hasRetestActiveProbe(ctx context.Context, convID int64) bool {
	return s.hasRetestActivityTool(ctx, convID, func() int { return s.retestActiveProbes[convID] }, isActiveRetestProbeTool)
}

func (s *Server) hasRetestEvidenceRead(ctx context.Context, convID int64) bool {
	return s.hasRetestActivityTool(ctx, convID, func() int { return s.retestEvidenceReads[convID] }, isRetestEvidenceReadTool)
}

var filePathEvidenceRE = regexp.MustCompile(`(?i)(?:file://[^\s]+|(?:^|[\s(` + "`" + `"'])(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+\.(?:go|py|js|jsx|mjs|cjs|ts|tsx|java|kt|rb|php|rs|c|cc|cpp|h|hpp|cs|swift|scala|sql|sh|yaml|yml|toml|json|xml|html|vue|svelte|jsp|asp|aspx)(?::\d+|#L\d+)?|(?:^|[\s(` + "`" + `"'])/[A-Za-z0-9_./-]+\.[A-Za-z0-9]{1,8}(?::\d+|#L\d+)?|[A-Za-z0-9_.-]+\.(?:go|py|js|ts|tsx|java|rb|php|rs|c|cpp|cs|sql|sh|yaml|yml):\d+)`)

func findingHasFileEvidence(f *db.DBFinding) bool {
	if f == nil {
		return false
	}
	for _, s := range []string{f.Evidence, f.Summary} {
		if s == "" {
			continue
		}
		cleaned := evidenceURLRE.ReplaceAllString(s, " ")
		if filePathEvidenceRE.MatchString(cleaned) {
			return true
		}
	}
	return false
}

func findingHasHTTPBinding(ft *db.FindingTraffic) bool {
	if ft == nil {
		return false
	}
	for _, b := range ft.Bindings {
		low := strings.ToLower(strings.TrimSpace(b.Snapshot.URL))
		if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
			return true
		}
	}
	return false
}

func isHTTPDifferentialOracleClass(cls string) bool {
	switch cls {
	case "sqli", "idor", "open_redirect", "xss", "cors", "lfi", "ssti", "crlf", "auth_bypass",
		"race_toctou", "csrf", "graphql_authz", "mass_assignment", "sensitive_exposure", "host_header":
		return true
	default:
		return false
	}
}

type controlExchangeSample struct {
	status int
	bb     boundBody
}

func (s *Server) readControlExchange(ctx context.Context, controlID string, startedAt *time.Time) (controlExchangeSample, error) {
	if s == nil || s.m == nil || s.m.Traffic() == nil {
		return controlExchangeSample{}, errors.New("traffic store unavailable")
	}
	var minCapturedSec int64
	if startedAt != nil {
		minCapturedSec = startedAt.Add(-5 * time.Second).Unix()
	}
	var out controlExchangeSample
	err := s.m.Traffic().ReadEvidence(ctx, []string{controlID}, func(ex traffic.EvidenceExchange) error {
		capSec := ex.TS
		if capSec > 1e12 {
			capSec /= 1000
		}
		if minCapturedSec > 0 && (ex.TS <= 0 || capSec < minCapturedSec) {
			return fmt.Errorf("control_traffic_id %q is stale or captured before this session", controlID)
		}
		raw, err := io.ReadAll(io.LimitReader(ex.Response, verificationReadCap+1))
		if err != nil {
			return fmt.Errorf("read control response: %w", err)
		}
		var bb boundBody
		if ex.RespHead != "" {
			bb.headText = normalizeEvidenceHeaders(ex.RespHead)
			bb.isHTML = hasHTMLContentType(ex.RespHead)
		}
		if len(raw) > verificationReadCap {
			bb.truncated = true
			raw = raw[:verificationReadCap]
		}
		raw, cut, err := decodeEvidenceBody(ex.RespHead, raw, verificationReadCap)
		if err != nil {
			return fmt.Errorf("decode control response: %w", err)
		}
		if cut {
			bb.truncated = true
		}
		if bb.truncated {
			for i := 0; i < utf8.UTFMax-1 && !utf8.Valid(raw) && len(raw) > 0; i++ {
				raw = raw[:len(raw)-1]
			}
		}
		if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
			bb.nonText = true
		} else {
			bb.text = normalizeEvidenceText(string(raw))
		}
		out = controlExchangeSample{status: ex.Status, bb: bb}
		return nil
	})
	return out, err
}

func (s *Server) controlDivergesFromProof(ctrl controlExchangeSample, proofSnaps []db.TrafficEvidenceSnapshot, quotes []string) bool {
	store := s.evidenceStore()
	var checkedQuotes []string
	for _, q := range quotes {
		if nq := normalizeEvidenceText(q); utf8.RuneCountInString(nq) >= verificationMinQuoteRunes {
			checkedQuotes = append(checkedQuotes, nq)
		}
	}
	for _, nq := range checkedQuotes {
		if !quoteInBodies(nq, []boundBody{ctrl.bb}) {
			return true
		}
	}
	for _, snap := range proofSnaps {
		if ctrl.status != snap.Status {
			return true
		}
		proofBB, err := readBoundResponse(store, snap)
		if err != nil {
			continue
		}
		if !ctrl.bb.nonText && !proofBB.nonText {
			normCtrl := normalizeEvidenceText(traffic.NormalizeDynamicNoise(ctrl.bb.text))
			normProof := normalizeEvidenceText(traffic.NormalizeDynamicNoise(proofBB.text))
			if normCtrl != normProof {
				return true
			}
		}
	}
	return false
}

func (s *Server) enforceAutoVerifyProofGate(ctx context.Context, convID int64, verdict string, proofIDs []string, controlID string, quotes []string, poePtr *int, blockSource, blockPoint, blockWhy string) (effectiveVerdict, downgradedFrom, note string) {
	if s == nil || s.m == nil || s.m.pg == nil || convID <= 0 {
		return verdict, "", ""
	}
	r, err := s.m.pg.FindingRetestForConversation(ctx, convID)
	if err != nil || r == nil || r.Mode != "auto_verify" {
		return verdict, "", ""
	}
	f, _ := s.m.pg.GetFinding(r.FindingID)
	preFT, _ := s.m.pg.GetFindingTraffic(ctx, r.FindingID)
	hasBoundTraffic := preFT != nil && len(preFT.Bindings) > 0
	hasHTTPBinding := findingHasHTTPBinding(preFT)
	hasFileEvidence := findingHasFileEvidence(f)

	switch verdict {
	case "reproduced":
		if !s.hasRetestActiveProbe(ctx, convID) {
			return "needs_review", verdict, "S1 gate: no live probe executed in this session"
		}
		cleanProofIDs := dedupNonEmptyIDs(proofIDs, 5)
		if s.m.Traffic() == nil || len(cleanProofIDs) == 0 {
			return "needs_review", verdict, "S1 gate: requires proof_traffic_ids and verbatim evidence_quotes from this session"
		}
		proofSet := make(map[string]bool, len(cleanProofIDs))
		for _, id := range cleanProofIDs {
			proofSet[id] = true
		}
		requireDiffCtrl := f != nil && isHTTPDifferentialOracleClass(normalizeOracleClass(f.VulnClass, f.Name)) && hasHTTPBinding
		cid := strings.TrimSpace(controlID)
		var ctrlSample controlExchangeSample
		if requireDiffCtrl {
			if cid == "" || proofSet[cid] {
				return "needs_review", verdict, "differential control gate: HTTP differential class requires a distinct fresh control_traffic_id"
			}
			var ctrlErr error
			ctrlSample, ctrlErr = s.readControlExchange(ctx, cid, r.StartedAt)
			if ctrlErr != nil {
				return "needs_review", verdict, "differential control gate: " + ctrlErr.Error()
			}
		}
		refs := make([]db.TrafficRef, 0, len(cleanProofIDs))
		for _, id := range cleanProofIDs {
			refs = append(refs, db.TrafficRef{TrafficID: id, Role: "verification", Note: fmt.Sprintf("auto_verify #%d proof", r.ID)})
		}
		bound, bErr := s.evidenceStore().Bind(ctx, r.FindingID, refs)
		if bErr != nil || bound == nil {
			errMsg := "unknown bind error"
			if bErr != nil {
				errMsg = bErr.Error()
			}
			return "needs_review", verdict, "S1 receipt check failed: bind proof traffic: " + errMsg
		}
		var freshSnaps []db.TrafficEvidenceSnapshot
		var minCapturedSec int64
		if r.StartedAt != nil {
			minCapturedSec = r.StartedAt.Add(-5 * time.Second).Unix()
		}
		for _, bd := range bound.Bindings {
			if !proofSet[bd.Snapshot.SourceTrafficID] {
				continue
			}
			if minCapturedSec > 0 {
				if bd.Snapshot.CapturedAt <= 0 {
					continue
				}
				capSec := bd.Snapshot.CapturedAt
				if capSec > 1e12 {
					capSec /= 1000
				}
				if capSec < minCapturedSec {
					continue
				}
			}
			freshSnaps = append(freshSnaps, bd.Snapshot)
		}
		if len(freshSnaps) == 0 {
			return "needs_review", verdict, "S1 receipt check failed: no fresh session proof snapshot matched proof_traffic_ids"
		}
		poe := 3
		if poePtr != nil {
			poe = *poePtr
		}
		st, s1Note := s.assessSnapshotsVerification(freshSnaps, poe, quotes)
		if st != db.VerificationVerified {
			return "needs_review", verdict, "S1 receipt check failed: " + s1Note
		}
		if requireDiffCtrl && !s.controlDivergesFromProof(ctrlSample, freshSnaps, quotes) {
			return "needs_review", verdict, "differential control gate: control_traffic_id response did not diverge from proof"
		}
		if cid != "" && !proofSet[cid] {
			_, _ = s.evidenceStore().Bind(ctx, r.FindingID, []db.TrafficRef{{TrafficID: cid, Role: "baseline", Note: fmt.Sprintf("auto_verify #%d control", r.ID)}})
		}
		return verdict, "", ""
	case "false_positive":
		if (hasBoundTraffic || hasFileEvidence) && !s.hasRetestEvidenceRead(ctx, convID) {
			return "needs_review", verdict, "read-before-judge gate: finding has bound traffic or file evidence that was not read before dismissing"
		}
		if !s.hasRetestActiveProbe(ctx, convID) {
			return "needs_review", verdict, "control gate: no live control probe executed in this session"
		}
		if strings.TrimSpace(blockSource) == "" || strings.TrimSpace(blockPoint) == "" || strings.TrimSpace(blockWhy) == "" {
			return "needs_review", verdict, "symmetric disproof gate: false_positive requires non-empty block_source, block_point, and block_why"
		}
		if cid := strings.TrimSpace(controlID); cid != "" && s.m.Traffic() != nil {
			if _, bErr := s.evidenceStore().Bind(ctx, r.FindingID, []db.TrafficRef{{TrafficID: cid, Role: "baseline", Note: fmt.Sprintf("auto_verify #%d control", r.ID)}}); bErr != nil {
				return "needs_review", verdict, "control traffic bind failed: " + bErr.Error()
			}
		}
		return verdict, "", ""
	case "fixed":
		if (hasBoundTraffic || hasFileEvidence) && !s.hasRetestEvidenceRead(ctx, convID) {
			return "needs_review", verdict, "read-before-judge gate: finding has bound traffic or file evidence that was not read before marking fixed"
		}
		if !s.hasRetestActiveProbe(ctx, convID) {
			return "needs_review", verdict, "fix verification gate: no live probe executed in this session"
		}
		cleanProofIDs := dedupNonEmptyIDs(proofIDs, 5)
		if s.m.Traffic() != nil && (hasBoundTraffic || len(cleanProofIDs) > 0) {
			if len(cleanProofIDs) == 0 {
				return "needs_review", verdict, "fix verification gate: requires fresh proof_traffic_ids from this session"
			}
			proofSet := make(map[string]bool, len(cleanProofIDs))
			refs := make([]db.TrafficRef, 0, len(cleanProofIDs))
			for _, id := range cleanProofIDs {
				proofSet[id] = true
				refs = append(refs, db.TrafficRef{TrafficID: id, Role: "verification", Note: fmt.Sprintf("auto_verify #%d fix proof", r.ID)})
			}
			bound, bErr := s.evidenceStore().Bind(ctx, r.FindingID, refs)
			if bErr != nil || bound == nil {
				errMsg := "unknown bind error"
				if bErr != nil {
					errMsg = bErr.Error()
				}
				return "needs_review", verdict, "fix verification gate: bind proof traffic: " + errMsg
			}
			var freshSnaps []db.TrafficEvidenceSnapshot
			var minCapturedSec int64
			if r.StartedAt != nil {
				minCapturedSec = r.StartedAt.Add(-5 * time.Second).Unix()
			}
			for _, bd := range bound.Bindings {
				if !proofSet[bd.Snapshot.SourceTrafficID] {
					continue
				}
				if minCapturedSec > 0 {
					if bd.Snapshot.CapturedAt <= 0 {
						continue
					}
					capSec := bd.Snapshot.CapturedAt
					if capSec > 1e12 {
						capSec /= 1000
					}
					if capSec < minCapturedSec {
						continue
					}
				}
				freshSnaps = append(freshSnaps, bd.Snapshot)
			}
			if len(freshSnaps) == 0 {
				return "needs_review", verdict, "fix verification gate: no fresh session proof snapshot matched proof_traffic_ids"
			}
			if ok, fixNote := s.assessFixedSnapshots(freshSnaps, quotes); !ok {
				return "needs_review", verdict, "fix verification gate: " + fixNote
			}
		}
		return verdict, "", ""
	default:
		return verdict, "", ""
	}
}

func dedupNonEmptyIDs(raw []string, limit int) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func (s *Server) seedFindingRetestSchema() {
	var schema any
	for _, t := range s.findingRetestTools() {
		if t.Name() == "record_finding_retest_result" {
			schema = t.InputSchema()
			break
		}
	}
	if schema == nil {
		return
	}
	raw, err := json.Marshal(schema)
	if err != nil {
		log.Printf("[retest] tool schema: %v", err)
		return
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return
	}
	var properties map[string]json.RawMessage
	if err := json.Unmarshal(obj["properties"], &properties); err != nil {
		return
	}
	updated := false
	for _, name := range []string{"proof_traffic_ids", "control_traffic_id", "evidence_quotes", "poe_level", "block_source", "block_point", "block_why"} {
		if len(properties[name]) == 0 {
			continue
		}
		res, err := s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties',$2::text],$3::jsonb,true),updated_at=now()
WHERE key=$1 AND system AND NOT(COALESCE(schema->'properties','{}'::jsonb) ? $2)`, "record_finding_retest_result", name, string(properties[name]))
		if err != nil {
			log.Printf("[retest] upgrade record_finding_retest_result.%s: %v", name, err)
		} else if n, _ := res.RowsAffected(); n > 0 {
			updated = true
		}
	}
	if updated {
		s.m.pg.InvalidateToolCache()
	}
}

func (s *Server) seedFindingRetester() error {
	bindings, _ := json.Marshal([]string{db.FindingRetestAgentKey})
	for _, t := range s.findingRetestTools() {
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	const flag = "finding_retester_seed_v1"
	tx, err := s.m.pg.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`SELECT pg_advisory_xact_lock(7337741010)`); err != nil {
		return err
	}
	var done string
	if err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, flag).Scan(&done); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if done == "true" {
		_ = tx.Rollback()
		s.ensureOOBReconciler()
		s.seedFindingRetestLimits()
		s.seedFindingRetestSchema()
		return s.m.pg.SeedRetesterDefaultVisibility()
	}
	var id int64
	if err = tx.QueryRow(`INSERT INTO agents(key,name,description,role,builtin,enabled,max_turns,run_seconds) VALUES ($1,'Vulnerability Retest','Started manually from finding details; reads the original evidence and saves an independent retest conclusion.','assistant',false,true,$2,$3) ON CONFLICT (key) DO NOTHING RETURNING id`, db.FindingRetestAgentKey, defaultAutoVerifyMaxTurns, defaultAutoVerifyRunSecs).Scan(&id); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if id > 0 {
		var pid int64
		if err = tx.QueryRow(`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by) VALUES ($1,1,$2,'built-in default','system') RETURNING id`, id, agent.RetesterDefaultPrompt).Scan(&pid); err != nil {
			return err
		}
		if _, err = tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, id); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`INSERT INTO settings(key,value) VALUES ($1,'true') ON CONFLICT(key) DO UPDATE SET value='true'`, flag); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.m.pg.InvalidateSettingCache(flag)
	s.ensureOOBReconciler()
	s.seedFindingRetestLimits()
	s.seedFindingRetestSchema()
	return s.m.pg.SeedRetesterDefaultVisibility()
}

// seedFindingRetestLimits applies the default auto_verify retester budget
// (max_turns=16, run_seconds=300) once to existing databases that still have
// the legacy uncapped defaults (0 / 1200), preserving operator overrides.
func (s *Server) seedFindingRetestLimits() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "finding_retester_limits_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	res, err := s.m.pg.Exec(`UPDATE agents
SET max_turns   = CASE WHEN max_turns = 0 THEN $2 ELSE max_turns END,
    run_seconds = CASE WHEN run_seconds = 1200 THEN $3 ELSE run_seconds END
WHERE key = $1`, db.FindingRetestAgentKey, defaultAutoVerifyMaxTurns, defaultAutoVerifyRunSecs)
	if err != nil {
		log.Printf("[retest] upgrade retester limits: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
	if n, _ := res.RowsAffected(); n > 0 {
		s.invalidateAgentCache(db.FindingRetestAgentKey)
	}
}

func (s *Server) retestFinishOptions(retestID int64) db.RetestFinishOptions {
	if s == nil || s.m == nil || s.m.pg == nil || retestID <= 0 {
		return db.RetestFinishOptions{}
	}
	var findingID int64
	var mode string
	if err := s.m.pg.QueryRow(`SELECT finding_id, COALESCE(mode,'manual') FROM finding_retests WHERE id=$1`, retestID).Scan(&findingID, &mode); err != nil || mode != "auto_verify" || findingID <= 0 {
		return db.RetestFinishOptions{}
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil || !strings.EqualFold(f.Severity, db.SeverityCritical) {
		return db.RetestFinishOptions{}
	}
	var oracle OracleResult
	if len(f.OracleResult) > 0 && json.Unmarshal(f.OracleResult, &oracle) == nil && oracle.Verdict == OracleProven {
		return db.RetestFinishOptions{}
	}
	ft, _ := s.m.pg.GetFindingTraffic(context.Background(), f.ID)
	requireDiffCtrl := isHTTPDifferentialOracleClass(normalizeOracleClass(f.VulnClass, f.Name)) && findingHasHTTPBinding(ft)
	if requireDiffCtrl {
		return db.RetestFinishOptions{}
	}
	if s.distinctVerifierModelFamilies(f) < 2 {
		return db.RetestFinishOptions{}
	}
	return db.RetestFinishOptions{RequireCriticalReproducedConsensus: true}
}

func (s *Server) finishRetest(id int64, status, reason string) {
	_ = s.finishRetestOutcome(id, status, reason)
}

func (s *Server) finishRetestOutcome(id int64, status, reason string) db.RetestFinishOutcome {
	opts := s.retestFinishOptions(id)
	out, err := s.m.pg.FinishFindingRetestWithOptions(id, status, reason, opts)
	if err != nil {
		log.Printf("[retest %d] finish: %v", id, err)
		return out
	}
	if out.NeedsConsensus && out.FindingID > 0 {
		s.launchConsensusVerificationRound(out.FindingID, out.ConsensusReason)
		return out
	}
	var promotedFinding *db.DBFinding
	if out.FindingID > 0 && out.FinalStatus == "completed" {
		if out.PromotedToVerified || out.Verdict == "false_positive" {
			if f, ferr := s.m.pg.GetFinding(out.FindingID); ferr == nil && f != nil {
				promotedFinding = f
				var bindings []db.FindingTrafficBinding
				if ft, ftErr := s.m.pg.GetFindingTraffic(context.Background(), f.ID); ftErr == nil && ft != nil {
					bindings = ft.Bindings
				}
				switch {
				case out.PromotedToVerified && f.VerificationStatus == db.VerificationVerified:
					s.recordFindingCoverageAuto(f, bindings, db.OutcomeReported, fmt.Sprintf("retest #%d %s", id, out.Verdict), f.VerificationNote, "retester")
					if f.TaskID != nil && *f.TaskID > 0 {
						s.extractTaskLessonsAsync(*f.TaskID)
					}
				case out.Verdict == "false_positive" && f.VerificationStatus == db.VerificationFalsePositive:
					reasonText := f.VerificationNote
					if strings.TrimSpace(reasonText) == "" {
						reasonText = fmt.Sprintf("retest #%d false_positive", id)
					}
					s.recordFindingCoverageAuto(f, bindings, db.OutcomeRuledOut, fmt.Sprintf("retest #%d false_positive", id), reasonText, "retester")
					if f.TaskID != nil && *f.TaskID > 0 {
						s.extractTaskLessonsAsync(*f.TaskID)
					}
				}
			}
		}
	}
	if out.PromotedToVerified && out.FindingID > 0 {
		s.triggerReporterForVerifiedFinding(out.FindingID)
		if promotedFinding == nil && s.m != nil && s.m.pg != nil {
			promotedFinding, _ = s.m.pg.GetFinding(out.FindingID)
		}
		s.notifyTaskFindingVerified(promotedFinding)
		if s.m != nil {
			s.m.wakeNotifier()
		}
	}
	return out
}

func (s *Server) launchConsensusVerificationRound(findingID int64, consensusReason string) {
	if s == nil || s.m == nil || s.m.pg == nil || findingID <= 0 {
		return
	}
	baseCtx := s.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	if baseCtx.Err() != nil {
		s.fallbackFindingNeedsReview(findingID, nil, "server shutting down before consensus verification")
		return
	}
	if reason := s.autoVerifyUnavailableReason(); reason != "" {
		s.fallbackFindingNeedsReview(findingID, nil, "consensus verifier unavailable: "+reason)
		return
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil {
		s.fallbackFindingNeedsReview(findingID, nil, "failed to load finding for consensus round")
		return
	}
	var tid int64
	if f.TaskID != nil {
		tid = *f.TaskID
	}
	_ = s.m.pg.RecordVerificationPipelineEvent(baseCtx, db.VerificationPipelineEvent{
		TaskID:    tid,
		FindingID: f.ID,
		Stage:     "consensus",
		VulnClass: firstNonEmpty(normalizeOracleClass(f.VulnClass, f.Name), strings.ToLower(strings.TrimSpace(f.VulnClass))),
		Verdict:   "round_2",
		Reason:    consensusReason,
	})
	var excludeIDs []int64
	if prior, perr := s.m.pg.ListFindingRetests(findingID); perr == nil {
		for _, rt := range prior {
			if rt != nil && rt.Mode == "auto_verify" && rt.ConversationID != nil && *rt.ConversationID > 0 {
				if conv, cerr := s.m.pg.GetConversation(*rt.ConversationID); cerr == nil && conv != nil && conv.LLMProfileID != nil && *conv.LLMProfileID > 0 {
					excludeIDs = append(excludeIDs, *conv.LLMProfileID)
				}
				break
			}
		}
	}
	var bindings []db.FindingTrafficBinding
	if ft, ferr := s.m.pg.GetFindingTraffic(baseCtx, f.ID); ferr == nil && ft != nil {
		bindings = ft.Bindings
	}
	var oracle OracleResult
	_ = json.Unmarshal(f.OracleResult, &oracle)
	if _, cErr := s.launchAutoVerifyConvExcluding(baseCtx, f, bindings, oracle, f.OracleResult, excludeIDs...); cErr != nil {
		s.fallbackFindingNeedsReview(findingID, nil, "failed to start consensus verification: "+cErr.Error())
	}
}
