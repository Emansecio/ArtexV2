package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
)

type serverFindingRecorder struct {
	s     *Server
	store *evidence.Store
}

func (r *serverFindingRecorder) Record(ctx context.Context, input db.RecordFindingInput, refs []db.TrafficRef) (*db.RecordedFinding, error) {
	rec, err := r.store.Record(ctx, input, refs)
	if err != nil {
		return nil, err
	}
	if r.s != nil && rec != nil && input.InitialVerificationStatus == db.VerificationCandidate {
		r.s.enqueueFindingVerification(rec.FindingID)
	}
	return rec, nil
}

func (s *Server) findingRecorder() agent.FindingRecorder {
	return &serverFindingRecorder{s: s, store: s.evidenceStore()}
}

func (s *Server) acquireVerifySlot(ctx context.Context) bool {
	s.verifySemOnce.Do(func() {
		if s.verifySem == nil {
			s.verifySem = make(chan struct{}, 3)
		}
	})
	select {
	case s.verifySem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *Server) enqueueFindingVerification(findingID int64) {
	if s == nil || s.m == nil || s.m.pg == nil || findingID <= 0 {
		return
	}
	baseCtx := s.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	go func() {
		if !s.acquireVerifySlot(baseCtx) {
			s.fallbackFindingNeedsReview(findingID, nil, "verification skipped during server shutdown")
			return
		}
		defer func() { <-s.verifySem }()
		s.verifyCandidateFinding(baseCtx, findingID)
	}()
}

func (s *Server) verifyCandidateFinding(ctx context.Context, findingID int64) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil {
		if err != nil {
			log.Printf("[verifier #%d] load finding: %v", findingID, err)
		}
		return
	}
	if f.VerificationStatus != db.VerificationCandidate {
		return
	}

	var bindings []db.FindingTrafficBinding
	if ft, ftErr := s.m.pg.GetFindingTraffic(ctx, findingID); ftErr == nil && ft != nil {
		bindings = ft.Bindings
	}
	res := s.runDeterministicOracle(ctx, f, bindings)
	oracleRaw := res.RawJSON()

	switch res.Verdict {
	case OracleProven:
		promoted, err := s.m.pg.ApplyFindingVerificationDecision(ctx, findingID, db.VerificationVerified, res.PoE, res.Summary, oracleRaw, "")
		if err != nil {
			log.Printf("[verifier #%d] promote verified: %v", findingID, err)
			return
		}
		if promoted {
			s.triggerReporterForVerifiedFinding(findingID)
			s.m.wakeNotifier()
		}
	case OracleDisproved:
		if _, err := s.m.pg.ApplyFindingVerificationDecision(ctx, findingID, db.VerificationFalsePositive, 0, res.Summary, oracleRaw, db.FindingFalsePositive); err != nil {
			log.Printf("[verifier #%d] mark false_positive: %v", findingID, err)
		}
	default:
		s.startAutoVerifyRun(ctx, f, bindings, res)
	}
}

func (s *Server) startAutoVerifyRun(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding, oracle OracleResult) {
	oracleRaw := oracle.RawJSON()
	if s.ctx != nil && s.ctx.Err() != nil {
		s.fallbackFindingNeedsReview(f.ID, oracleRaw, "server shutting down before blind verification; "+oracle.Summary)
		return
	}
	if reason := s.autoVerifyUnavailableReason(); reason != "" {
		s.fallbackFindingNeedsReview(f.ID, oracleRaw, reason+"; "+oracle.Summary)
		return
	}

	notes := buildBlindVerificationNotes(f, bindings, oracle)
	retest, conv, created, err := s.m.pg.CreateAutoVerificationRun(ctx, f.ID, oracleRaw, notes)
	if err != nil {
		log.Printf("[verifier #%d] CreateAutoVerificationRun: %v", f.ID, err)
		s.fallbackFindingNeedsReview(f.ID, oracleRaw, "auto-verify initialization failed; "+oracle.Summary)
		return
	}
	_, _ = s.m.pg.Exec(`UPDATE findings SET oracle_result=$2::jsonb WHERE id=$1`, f.ID, string(oracleRaw))

	if created && conv != nil && retest != nil {
		busyKey := s.convBusyKey(conv.ID)
		s.chatMu.Lock()
		turnCtx, cancel := s.registerConversationCancelLocked(conv.ID, busyKey)
		delete(s.deferredPendingTurns, "conv:"+strconv.FormatInt(conv.ID, 10))
		s.chatMu.Unlock()

		persistedMsg := retest.InitialMessage()
		runMsg := agent.AutoVerifierPrompt + "\n\n" + persistedMsg
		s.launchConversationTurn(turnCtx, cancel, conv, persistedMsg, runMsg, busyKey)
	}
}

func (s *Server) autoVerifyUnavailableReason() string {
	pg := s.m.pg
	if pg == nil {
		return "database unavailable"
	}
	a, err := pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil || a == nil || !a.Enabled {
		return "blind verifier unavailable (retester disabled)"
	}
	for _, key := range []string{"get_finding_retest_context", "record_finding_retest_result"} {
		t, err := pg.GetTool(key)
		if err != nil || t == nil || !t.Enabled || !slices.Contains(t.Agents, a.Key) {
			return "blind verifier tool unavailable (" + key + ")"
		}
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: a.Key}) == nil {
		return "blind verifier unavailable (no active LLM profile)"
	}
	return ""
}

func (s *Server) fallbackFindingNeedsReview(findingID int64, oracleRaw json.RawMessage, note string) {
	if s == nil || s.m == nil || s.m.pg == nil || findingID <= 0 {
		return
	}
	note = strings.TrimSpace(note)
	if note == "" {
		note = "deferred to manual review"
	}
	if _, err := s.m.pg.ApplyFindingVerificationDecision(context.Background(), findingID, db.VerificationNeedsReview, 0, note, oracleRaw, ""); err != nil {
		log.Printf("[verifier #%d] fallback needs_review: %v", findingID, err)
	}
}

func buildBlindVerificationNotes(f *db.DBFinding, bindings []db.FindingTrafficBinding, oracle OracleResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Blind verification snapshot (worker chain-of-thought stripped):\n")
	fmt.Fprintf(&b, "- Class: %s\n- Name: %s\n- Severity: %s\n", f.VulnClass, f.Name, f.Severity)
	if oracle.Oracle != "" {
		fmt.Fprintf(&b, "- Deterministic oracle (%s): %s (controls=%d, %dms) — %s\n", oracle.Oracle, oracle.Verdict, oracle.ControlsUsed, oracle.DurationMS, oracle.Summary)
		if oracle.AuthStale {
			fmt.Fprintf(&b, "- WARNING (AUTH STALE): The deterministic oracle detected an expired session or login redirect. Re-authenticate or obtain fresh session credentials before concluding false_positive.\n")
		}
		if d := strings.TrimSpace(oracle.Details); d != "" {
			if len(d) > 600 {
				d = d[:600] + "..."
			}
			fmt.Fprintf(&b, "- Oracle details: %s\n", d)
		}
	}
	if len(bindings) > 0 {
		fmt.Fprintf(&b, "- Bound HTTP traffic:\n")
		for _, bd := range bindings {
			fmt.Fprintf(&b, "  * [%s] %s %s (HTTP %d, Content-Type: %s)\n", bd.Role, bd.Snapshot.Method, bd.Snapshot.URL, bd.Snapshot.Status, bd.Snapshot.ContentType)
		}
	}
	if ce := strings.TrimSpace(f.Counterevidence); ce != "" {
		fmt.Fprintf(&b, "- Recorded counterevidence / caveats:\n%s\n", ce)
	}
	if cr := strings.TrimSpace(f.ConfidenceRationale); cr != "" {
		fmt.Fprintf(&b, "- Confidence rationale:\n%s\n", cr)
	}
	if ev := strings.TrimSpace(f.Evidence); ev != "" {
		if len(ev) > 4000 {
			ev = ev[:4000] + "..."
		}
		fmt.Fprintf(&b, "- Reproducer/Evidence:\n%s\n", ev)
	}
	return b.String()
}

// runManualFindingVerification runs a deterministic oracle check (and optionally
// launches an auto_verify blind verifier run when mode == "full") on any finding,
// enabling operators to re-verify needs_review, unverified, or stale findings.
func (s *Server) runManualFindingVerification(ctx context.Context, findingID int64, mode string) (*db.DBFinding, OracleResult, *db.FindingRetest, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, OracleResult{}, nil, fmt.Errorf("database unavailable")
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil {
		return nil, OracleResult{}, nil, err
	}
	if f == nil {
		return nil, OracleResult{}, nil, db.ErrFindingNotFound
	}
	var bindings []db.FindingTrafficBinding
	if ft, ftErr := s.m.pg.GetFindingTraffic(ctx, findingID); ftErr == nil && ft != nil {
		bindings = ft.Bindings
	}
	res := s.runDeterministicOracle(ctx, f, bindings)
	oracleRaw := res.RawJSON()

	var startedRetest *db.FindingRetest
	switch res.Verdict {
	case OracleProven:
		promoted, aErr := s.m.pg.ApplyFindingVerificationDecisionForce(ctx, findingID, db.VerificationVerified, res.PoE, res.Summary, oracleRaw, "")
		if aErr != nil {
			return nil, res, nil, aErr
		}
		if promoted {
			s.triggerReporterForVerifiedFinding(findingID)
			s.m.wakeNotifier()
		}
	case OracleDisproved:
		if _, aErr := s.m.pg.ApplyFindingVerificationDecisionForce(ctx, findingID, db.VerificationFalsePositive, 0, res.Summary, oracleRaw, db.FindingFalsePositive); aErr != nil {
			return nil, res, nil, aErr
		}
	default:
		if mode == "full" && s.autoVerifyUnavailableReason() == "" {
			notes := buildBlindVerificationNotes(f, bindings, res)
			retest, conv, created, cErr := s.m.pg.CreateAutoVerificationRun(ctx, f.ID, oracleRaw, notes)
			if cErr == nil && retest != nil {
				startedRetest = retest
				_, _ = s.m.pg.Exec(`UPDATE findings SET oracle_result=$2::jsonb WHERE id=$1`, f.ID, string(oracleRaw))
				if created && conv != nil {
					busyKey := s.convBusyKey(conv.ID)
					s.chatMu.Lock()
					turnCtx, cancel := s.registerConversationCancelLocked(conv.ID, busyKey)
					delete(s.deferredPendingTurns, "conv:"+strconv.FormatInt(conv.ID, 10))
					s.chatMu.Unlock()
					persistedMsg := retest.InitialMessage()
					runMsg := agent.AutoVerifierPrompt + "\n\n" + persistedMsg
					s.launchConversationTurn(turnCtx, cancel, conv, persistedMsg, runMsg, busyKey)
				}
			}
		} else {
			nextStatus := f.VerificationStatus
			if nextStatus == "" || nextStatus == db.VerificationCandidate || nextStatus == db.VerificationUnverified {
				nextStatus = db.VerificationNeedsReview
			}
			_, _ = s.m.pg.ApplyFindingVerificationDecisionForce(ctx, findingID, nextStatus, f.PoELevel, res.Summary, oracleRaw, "")
		}
	}
	updated, _ := s.m.pg.GetFinding(findingID)
	return updated, res, startedRetest, nil
}

// POST /api/exploration/findings/{id}/verify
func (s *Server) verifyFinding(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var req struct {
		Mode string `json:"mode"` // "oracle" (default) | "full"
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "oracle"
	}
	if mode != "oracle" && mode != "full" {
		writeErr(w, 400, "mode must be oracle or full")
		return
	}
	if !s.acquireVerifySlot(r.Context()) {
		writeErr(w, 503, "verification cancelled")
		return
	}
	defer func() { <-s.verifySem }()

	updated, res, retest, err := s.runManualFindingVerification(r.Context(), id, mode)
	if err != nil {
		if err == db.ErrFindingNotFound {
			writeErr(w, 404, "finding not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	resp := map[string]any{
		"oracle_result": res,
		"retest":        retest,
	}
	if updated != nil {
		resp["finding"] = findingFromDB(updated, s.resolveAssetIDs(updated.AssetIDs))
	}
	writeJSON(w, 200, resp)
}

// POST /api/exploration/findings/bulk-verify
func (s *Server) bulkVerifyFindings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs  []int64 `json:"ids"`
		Mode string  `json:"mode"` // "oracle" (default) | "full"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if len(req.IDs) == 0 {
		writeErr(w, 400, "ids must not be empty")
		return
	}
	if len(req.IDs) > 25 {
		req.IDs = req.IDs[:25]
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "oracle"
	}
	if mode != "oracle" && mode != "full" {
		writeErr(w, 400, "mode must be oracle or full")
		return
	}

	type bulkResult struct {
		FindingID          int64         `json:"finding_id"`
		VerificationStatus string        `json:"verification_status,omitempty"`
		OracleResult       *OracleResult `json:"oracle_result,omitempty"`
		Error              string        `json:"error,omitempty"`
	}
	results := make([]bulkResult, len(req.IDs))
	var wg sync.WaitGroup
	for i, fid := range req.IDs {
		wg.Add(1)
		go func(idx int, id int64) {
			defer wg.Done()
			if !s.acquireVerifySlot(r.Context()) {
				results[idx] = bulkResult{FindingID: id, Error: "cancelled"}
				return
			}
			defer func() { <-s.verifySem }()
			updated, res, _, err := s.runManualFindingVerification(r.Context(), id, mode)
			if err != nil {
				results[idx] = bulkResult{FindingID: id, Error: err.Error()}
				return
			}
			rCopy := res
			br := bulkResult{FindingID: id, OracleResult: &rCopy}
			if updated != nil {
				br.VerificationStatus = updated.VerificationStatus
			}
			results[idx] = br
		}(i, fid)
	}
	wg.Wait()
	writeJSON(w, 200, map[string]any{"results": results})
}

func (s *Server) triggerReporterForVerifiedFinding(findingID int64) {
	if s == nil || s.m == nil || s.m.pg == nil || findingID <= 0 {
		return
	}
	triggers, err := s.m.pg.ListTriggersFor("reporter")
	if err != nil {
		return
	}
	var match *db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnToolCall && containsFold(tr.ToolNames, "report_finding") {
			match = tr
			break
		}
	}
	if match == nil {
		return
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil || f.TaskID == nil || f.VerificationStatus != db.VerificationVerified {
		return
	}
	taskDesc, taskGoal := "", ""
	if t, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); ok {
		taskDesc, taskGoal = t.Description, t.Goal
	} else if dt, err := s.m.pg.GetTask(*f.TaskID); err == nil && dt != nil {
		taskDesc, taskGoal = dt.Description, dt.Goal
	}

	inputRaw, _ := json.Marshal(map[string]any{
		"vulnclass": f.VulnClass,
		"name":      f.Name,
		"severity":  f.Severity,
		"summary":   f.Summary,
		"evidence":  trunc(f.Evidence, 800),
	})
	outputPayload, _ := json.Marshal(map[string]any{
		"finding_id":          f.ID,
		"finding_node_id":     f.NodeID,
		"verification_status": f.VerificationStatus,
		"poe_level":           f.PoELevel,
		"oracle_result":       json.RawMessage(f.OracleResult),
	})
	msgCtx := fmt.Sprintf("\n\n[This run was triggered by a verified finding]\nTool: report_finding\nInput: %s\nOutput: finding recorded: %d\n%s",
		trunc(string(inputRaw), 1500), f.NodeID, trunc(string(outputPayload), 1500))
	s.StartTriggeredRun("reporter", fmt.Sprintf("Verified finding · task#%d · #%d", *f.TaskID, f.ID), match.ToolCallMessage+msgCtx, *f.TaskID, true, taskDesc, taskGoal)
}
