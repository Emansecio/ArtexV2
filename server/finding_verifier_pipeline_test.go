package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

func testReportFindingTool(t *testing.T, ts *db.ExplorationStore, taskID int64, rec agent.FindingRecorder) actool.CoreTool {
	t.Helper()
	pool := agent.NewToolSet(ts, "worker")
	pool.SetTaskID(taskID)
	if rec != nil {
		pool.SetFindingRecorder(rec)
	}
	tools, _, cleanup := agent.AugmentTools(context.Background(), "worker", pool.WorkerTools())
	t.Cleanup(cleanup)
	return workflowTool(t, tools, "report_finding")
}

func waitFindingNotCandidate(t *testing.T, pg *db.DB, findingID int64) *db.DBFinding {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		f, err := pg.GetFinding(findingID)
		if err != nil {
			t.Fatal(err)
		}
		if f != nil && f.VerificationStatus != db.VerificationCandidate {
			return f
		}
		time.Sleep(25 * time.Millisecond)
	}
	f, _ := pg.GetFinding(findingID)
	t.Fatalf("timed out waiting for finding #%d to leave candidate state (still %+v)", findingID, f)
	return nil
}

func TestFindingVerifierPipelineEndToEnd(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redir":
			http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
		case "/home":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("internal home"))
		case "/custom":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("opaque custom behavior"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	s, _, _ := trafficEvidenceServer(t)
	s.ctx = context.Background()
	s.oracleAllowLoopback = true
	pg := s.m.pg

	task, err := s.m.CreateTask("verifier pipeline test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM notification_events WHERE finding_id IN (SELECT id FROM findings WHERE task_id=$1)`, tid)
		_, _ = pg.DeleteFindingsByTask(tid)
		_, _ = pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		_ = pg.DeleteTask(tid)
	})

	tool := testReportFindingTool(t, task.Store, tid, s.findingRecorder())
	ctx := context.Background()

	// 1. Short/empty evidence without traffic_refs must be rejected.
	workflowCall(t, ctx, tool, map[string]any{
		"vulnclass": "XSS",
		"severity":  "high",
		"summary":   "missing evidence rejection",
		"evidence":  "too short",
	}, true)

	// 2. Deterministic disproved (same-origin redirect) -> candidate -> false_positive, 0 notifications.
	rawFP := workflowCall(t, ctx, tool, map[string]any{
		"vulnclass": "Open Redirect",
		"name":      "Same origin FP",
		"severity":  "medium",
		"summary":   "redirects to /home",
		"evidence":  fmt.Sprintf("GET %s/redir?next=/home stayed internal", srv.URL),
	}, false)
	var recFP db.RecordedFinding
	if err := json.Unmarshal([]byte(strings.SplitN(rawFP, "\n", 2)[1]), &recFP); err != nil {
		t.Fatal(err)
	}
	gotFP := waitFindingNotCandidate(t, pg, recFP.FindingID)
	if gotFP.VerificationStatus != db.VerificationFalsePositive || gotFP.Status != db.FindingFalsePositive {
		t.Fatalf("expected false_positive status, got verif=%q status=%q", gotFP.VerificationStatus, gotFP.Status)
	}
	var fpNotifs int
	if err := pg.QueryRow(`SELECT count(*) FROM notification_events WHERE kind='finding_created' AND finding_id=$1`, recFP.FindingID).Scan(&fpNotifs); err != nil {
		t.Fatal(err)
	}
	if fpNotifs != 0 {
		t.Fatalf("disproved finding emitted %d notifications, want 0", fpNotifs)
	}

	// 3. Deterministic proven (external redirect) -> candidate -> verified (PoE 3) + EventFindingCreated.
	rawTP := workflowCall(t, ctx, tool, map[string]any{
		"vulnclass": "Open Redirect",
		"name":      "External redirect TP",
		"severity":  "high",
		"summary":   "redirects off-origin",
		"evidence":  fmt.Sprintf("GET %s/redir?next=https://evil.example/pwn", srv.URL),
	}, false)
	var recTP db.RecordedFinding
	if err := json.Unmarshal([]byte(strings.SplitN(rawTP, "\n", 2)[1]), &recTP); err != nil {
		t.Fatal(err)
	}
	gotTP := waitFindingNotCandidate(t, pg, recTP.FindingID)
	if gotTP.VerificationStatus != db.VerificationVerified || gotTP.PoELevel != 3 {
		t.Fatalf("expected verified with PoE 3, got verif=%q poe=%d note=%q", gotTP.VerificationStatus, gotTP.PoELevel, gotTP.VerificationNote)
	}
	var tpNotifs int
	if err := pg.QueryRow(`SELECT count(*) FROM notification_events WHERE kind='finding_created' AND finding_id=$1`, recTP.FindingID).Scan(&tpNotifs); err != nil {
		t.Fatal(err)
	}
	if tpNotifs != 1 {
		t.Fatalf("verified finding emitted %d notifications, want 1", tpNotifs)
	}

	// 4. Class with no deterministic oracle & no active LLM -> falls back cleanly to needs_review (never stuck in candidate).
	rawNR := workflowCall(t, ctx, tool, map[string]any{
		"vulnclass": "Business Logic",
		"name":      "Custom workflow edge",
		"severity":  "medium",
		"summary":   "needs manual or LLM review",
		"evidence":  fmt.Sprintf("GET %s/custom returned 200 without deterministic oracle", srv.URL),
	}, false)
	var recNR db.RecordedFinding
	if err := json.Unmarshal([]byte(strings.SplitN(rawNR, "\n", 2)[1]), &recNR); err != nil {
		t.Fatal(err)
	}
	gotNR := waitFindingNotCandidate(t, pg, recNR.FindingID)
	if gotNR.VerificationStatus != db.VerificationNeedsReview {
		t.Fatalf("expected needs_review fallback, got %q", gotNR.VerificationStatus)
	}
}

func TestSchedulerSuppressesReporterWhileCandidate(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg

	task, err := s.m.CreateTask("scheduler candidate gate", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = pg.DeleteFindingsByTask(tid)
		_, _ = pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		_ = pg.DeleteTask(tid)
	})

	rec, err := task.Store.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID:                    tid,
		VulnClass:                 "XSS",
		Name:                      "Pending candidate",
		Severity:                  db.SeverityMedium,
		Summary:                   "candidate finding awaiting proof",
		Evidence:                  "GET /search?q=<script>alert(1)</script> reflected",
		InitialVerificationStatus: db.VerificationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}

	var last int64
	if err := pg.QueryRow(`SELECT COALESCE(max(id),0) FROM activity`).Scan(&last); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSchedState(schedKeyLastToolCall, fmt.Sprint(last)); err != nil {
		t.Fatal(err)
	}

	// Record a successful report_finding tool_result whose node is still verification_status='candidate'.
	actID, err := task.Store.AppendActivity(db.Activity{
		Kind:   "tool_result",
		Tool:   "report_finding",
		Detail: fmt.Sprintf("finding recorded: %d\n{\"finding_id\":%d}", rec.NodeID, rec.FindingID),
	})
	if err != nil {
		t.Fatal(err)
	}
	// nil sc.s ensures StartTriggeredRun would panic if reporter was NOT gated.
	sc := &Scheduler{pg: pg}
	sc.fireToolCalls([]*db.AgentTrigger{{OnToolCall: true, ToolNames: []string{"report_finding"}, AgentKey: "reporter"}})
	got, err := sc.getState(schedKeyLastToolCall)
	if err != nil || got != fmt.Sprint(actID) {
		t.Fatalf("expected watermark advance to %d without panic, got %q (err=%v)", actID, got, err)
	}
}

func TestTrafficBindReverifiesNeedsReviewAndCoalescesConcurrentBinds(t *testing.T) {
	var blockHome atomic.Bool
	homeGate := make(chan struct{})
	homeEntered := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/home":
			if blockHome.Load() {
				select {
				case <-homeEntered:
				default:
					close(homeEntered)
				}
				<-homeGate
			}
			http.Redirect(w, r, "/login", http.StatusFound)
		case "/login":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("please sign in"))
		case "/redir":
			http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	s, _, request := trafficEvidenceServer(t)
	s.ctx = context.Background()
	s.oracleAllowLoopback = true
	pg := s.m.pg

	task, err := s.m.CreateTask("bind reverify", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM notification_events WHERE finding_id IN (SELECT id FROM findings WHERE task_id=$1)`, tid)
		_, _ = pg.DeleteFindingsByTask(tid)
		_, _ = pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		_ = pg.DeleteTask(tid)
	})

	rec, err := s.findingRecorder().Record(context.Background(), db.RecordFindingInput{
		TaskID: tid, ExplorationID: task.ExpID, Worker: "w",
		VulnClass: "Open Redirect", Name: "Delayed traffic bind", Severity: "high",
		Summary: "redirects off-origin", Evidence: "no url in prose initially",
		InitialVerificationStatus: db.VerificationCandidate,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := waitFindingNotCandidate(t, pg, rec.FindingID)
	if got.VerificationStatus != db.VerificationNeedsReview {
		t.Fatalf("expected initial needs_review without proof URL, got %+v", got)
	}

	exHome, err := s.m.traffic.Replay(context.Background(), traffic.ReplayRequest{
		Method: http.MethodGet, URL: srv.URL + "/home", PreserveRawFraming: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	exRedir, err := s.m.traffic.Replay(context.Background(), traffic.ReplayRequest{
		Method: http.MethodGet, URL: srv.URL + "/redir?next=https://evil.example/pwn", PreserveRawFraming: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	blockHome.Store(true)

	// Wait for /home only after the replay seed above; reset gate cleanly by serving /redir while /home blocks.
	// Bind exRedir as supporting first (no re-verify), then bind exHome as proof (blocks in /home),
	// then promote exRedir's binding role to proof via PATCH while /home is in-flight to test coalesced rerun.
	wSup := request(http.MethodPost, fmt.Sprintf("/api/exploration/findings/%d/traffic", rec.FindingID),
		fmt.Sprintf(`{"traffic_refs":[{"traffic_id":%q,"role":"supporting"}]}`, exRedir.ExchangeID))
	if wSup.Code != 200 {
		t.Fatalf("bind supporting: %d %s", wSup.Code, wSup.Body.String())
	}
	var supResp struct {
		Version  int64 `json:"version"`
		Bindings []struct {
			ID string `json:"id"`
		} `json:"bindings"`
	}
	_ = json.Unmarshal(wSup.Body.Bytes(), &supResp)
	if len(supResp.Bindings) != 1 {
		t.Fatalf("expected 1 supporting binding, got %s", wSup.Body.String())
	}

	wProof := request(http.MethodPost, fmt.Sprintf("/api/exploration/findings/%d/traffic", rec.FindingID),
		fmt.Sprintf(`{"traffic_refs":[{"traffic_id":%q,"role":"proof"}]}`, exHome.ExchangeID))
	if wProof.Code != 200 {
		t.Fatalf("bind proof: %d %s", wProof.Code, wProof.Body.String())
	}
	// Note: exHome was recorded before bind, so first replay hits /home and blocks on homeGate.
	// Wait until /home is entered, then PATCH exRedir to role="verification" (queues coalesced rerun) and delete exHome binding!
	// Simpler: just delete exHome binding after /home enters, promote exRedir to proof, then release homeGate.
	var proofResp struct {
		Version  int64 `json:"version"`
		Bindings []struct {
			ID         string `json:"id"`
			Role       string `json:"role"`
			SnapshotID string `json:"snapshot_id"`
		} `json:"bindings"`
	}
	_ = json.Unmarshal(wProof.Body.Bytes(), &proofResp)
	var homeBindID string
	for _, b := range proofResp.Bindings {
		if b.Role == "proof" {
			homeBindID = b.ID
		}
	}
	select {
	case <-homeEntered:
	case <-time.After(3 * time.Second):
		close(homeGate)
		t.Fatal("timed out waiting for in-flight verification on /home")
	}
	wDel := request(http.MethodDelete, fmt.Sprintf("/api/exploration/findings/%d/traffic/%s", rec.FindingID, homeBindID),
		fmt.Sprintf(`{"version":%d}`, proofResp.Version))
	if wDel.Code != 200 {
		close(homeGate)
		t.Fatalf("delete home binding: %d %s", wDel.Code, wDel.Body.String())
	}
	var delResp struct {
		Version int64 `json:"version"`
	}
	_ = json.Unmarshal(wDel.Body.Bytes(), &delResp)
	wPatch := request(http.MethodPatch, fmt.Sprintf("/api/exploration/findings/%d/traffic/%s", rec.FindingID, supResp.Bindings[0].ID),
		fmt.Sprintf(`{"version":%d,"role":"proof"}`, delResp.Version))
	if wPatch.Code != 200 {
		close(homeGate)
		t.Fatalf("patch supporting->proof: %d %s", wPatch.Code, wPatch.Body.String())
	}
	close(homeGate)

	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		cur, _ := pg.GetFinding(rec.FindingID)
		if cur != nil && cur.VerificationStatus == db.VerificationVerified {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	final, _ := pg.GetFinding(rec.FindingID)
	if final.VerificationStatus != db.VerificationVerified || final.PoELevel != 3 {
		t.Fatalf("expected coalesced re-verification after PATCH to proof to promote to verified PoE 3, got %+v", final)
	}
}

func TestTrafficBindDoesNotOverwriteVerifiedOrManualTerminalFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("internal page"))
	}))
	defer srv.Close()

	s, _, request := trafficEvidenceServer(t)
	s.ctx = context.Background()
	s.oracleAllowLoopback = true
	pg := s.m.pg

	task, err := s.m.CreateTask("bind terminal guard", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = pg.DeleteFindingsByTask(tid)
		_, _ = pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		_ = pg.DeleteTask(tid)
	})

	rec, err := task.Store.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: tid, VulnClass: "Open Redirect", Name: "Already verified", Severity: "high",
		Summary: "verified manually", Evidence: "GET " + srv.URL + "/redir?next=/internal",
		InitialVerificationStatus: db.VerificationVerified,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = pg.SetFindingVerification(rec.FindingID, db.VerificationVerified, 3, "operator verified")

	ex, err := s.m.traffic.Replay(context.Background(), traffic.ReplayRequest{
		Method: http.MethodGet, URL: srv.URL + "/internal", PreserveRawFraming: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	w := request(http.MethodPost, fmt.Sprintf("/api/exploration/findings/%d/traffic", rec.FindingID),
		fmt.Sprintf(`{"traffic_refs":[{"traffic_id":%q,"role":"proof"}]}`, ex.ExchangeID))
	if w.Code != 200 {
		t.Fatalf("bind: %d %s", w.Code, w.Body.String())
	}
	time.Sleep(150 * time.Millisecond)
	after, _ := pg.GetFinding(rec.FindingID)
	if after.VerificationStatus != db.VerificationVerified || after.VerificationNote != "operator verified" {
		t.Fatalf("verified finding must never be overwritten on bind, got %+v", after)
	}
}

func TestAutoCoveragePopulatedFromAuthMatrixFuzzAndOracles(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/redir", "/redir-safe":
			http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
		case "/home":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("internal home"))
		case "/api/protected":
			if r.Header.Get("Authorization") != "Bearer admin-tok" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"forbidden"}`))
				return
			}
			_, _ = w.Write([]byte(`{"secret":"admin-only"}`))
		case "/search":
			_, _ = w.Write([]byte(`{"results":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	s, _, _ := trafficEvidenceServer(t)
	s.ctx = context.Background()
	s.oracleAllowLoopback = true
	pg := s.m.pg
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}

	task, err := s.m.CreateTask("auto coverage ledger", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM notification_events WHERE finding_id IN (SELECT id FROM findings WHERE task_id=$1)`, tid)
		_, _ = pg.DeleteFindingsByTask(tid)
		_, _ = pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		_ = pg.DeleteTask(tid)
	})

	// 1. Oracles: OracleProven -> reported, OracleDisproved -> ruled_out.
	tool := testReportFindingTool(t, task.Store, tid, s.findingRecorder())
	ctx := context.Background()
	rawTP := workflowCall(t, ctx, tool, map[string]any{
		"vulnclass": "Open Redirect",
		"name":      "External redirect TP",
		"severity":  "high",
		"summary":   "redirects off-origin",
		"evidence":  fmt.Sprintf("GET %s/redir?next=https://evil.example/pwn", srv.URL),
	}, false)
	var recTP db.RecordedFinding
	if err := json.Unmarshal([]byte(strings.SplitN(rawTP, "\n", 2)[1]), &recTP); err != nil {
		t.Fatal(err)
	}
	_ = waitFindingNotCandidate(t, pg, recTP.FindingID)

	rawFP := workflowCall(t, ctx, tool, map[string]any{
		"vulnclass": "Open Redirect",
		"name":      "Same origin FP",
		"severity":  "medium",
		"summary":   "redirects to /home",
		"evidence":  fmt.Sprintf("GET %s/redir-safe?next=/home stayed internal", srv.URL),
	}, false)
	var recFP db.RecordedFinding
	if err := json.Unmarshal([]byte(strings.SplitN(rawFP, "\n", 2)[1]), &recFP); err != nil {
		t.Fatal(err)
	}
	_ = waitFindingNotCandidate(t, pg, recFP.FindingID)

	// 2. Retest completion -> verified -> reported; false_positive -> ruled_out.
	recRT, err := task.Store.RecordFinding(ctx, db.RecordFindingInput{
		TaskID: tid, VulnClass: "XSS", Name: "Retest verified XSS", Severity: "high",
		Summary: "s", Evidence: fmt.Sprintf("GET %s/search?q=x", srv.URL), InitialVerificationStatus: db.VerificationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	rt, conv, created, err := pg.CreateAutoVerificationRun(ctx, recRT.FindingID, json.RawMessage(`{}`), "retest")
	if err != nil || !created {
		t.Fatalf("create retest: %v created=%v", err, created)
	}
	if _, err := pg.StartFindingRetest(ctx, rt.ID); err != nil {
		t.Fatal(err)
	}
	if err := pg.RecordFindingRetestResult(ctx, conv.ID, "reproduced", "confirmed XSS", "live repro"); err != nil {
		t.Fatal(err)
	}
	s.finishRetest(rt.ID, "completed", "")

	// 3. Auth matrix -> idor coverage entry.
	s.m.SetTrafficEnabled(true)
	s.m.sessions = newSessionManager(pg, s.m.traffic, nil)
	seedEx, err := s.m.traffic.Replay(ctx, traffic.ReplayRequest{
		Method:             http.MethodGet,
		URL:                srv.URL + "/api/protected",
		Headers:            []traffic.ReplayHeader{{Name: "Authorization", Value: "Bearer admin-tok"}},
		PreserveRawFraming: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []db.TaskAuthProfile{
		{TaskID: tid, Name: "admin", Role: "admin", Headers: map[string]string{"Authorization": "Bearer admin-tok"}, Status: "valid"},
		{TaskID: tid, Name: "user_b", Role: "user", Headers: map[string]string{"Authorization": "Bearer user-b-tok"}, Status: "valid"},
	} {
		if _, err := pg.UpsertTaskAuthProfile(p); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.RunAuthMatrix(ctx, tid, AuthMatrixSpec{
		RequestIDs:   []string{seedEx.ExchangeID},
		OwnerProfile: "admin",
		TestProfiles: []string{"user_b"},
	}); err != nil {
		t.Fatalf("RunAuthMatrix: %v", err)
	}

	// 4. Fuzz via HostTools (OnFuzzComplete hook) -> sqli coverage entry.
	fuzzBase, err := s.m.traffic.Replay(ctx, traffic.ReplayRequest{
		Method:             http.MethodGet,
		URL:                srv.URL + "/search?q=hello",
		PreserveRawFraming: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var fuzzTool actool.CoreTool
	for _, ht := range s.m.HostTools() {
		if ht.Name() == "traffic_fuzz" {
			fuzzTool = ht
			break
		}
	}
	if fuzzTool == nil {
		t.Fatal("expected traffic_fuzz in Manager.HostTools()")
	}
	fuzzCtx := agent.WithRunInfo(ctx, agent.RunInfo{TaskID: tid, IntentID: 1})
	fuzzIn, _ := json.Marshal(map[string]any{
		"from_id": fuzzBase.ExchangeID,
		"mode":    "sniper",
		"targets": []string{"query:q"},
		"payload_sets": []map[string]any{
			{"type": "preset", "preset": "sqli_fast"},
		},
	})
	fuzzRes, fuzzErr := fuzzTool.Call(fuzzCtx, fuzzIn, nil)
	if fuzzErr != nil || fuzzRes.IsError {
		t.Fatalf("traffic_fuzz failed: res=%s err=%v", fuzzRes.Flatten(), fuzzErr)
	}

	ledger, err := s.m.assets.CoverageLedger(tid)
	if err != nil {
		t.Fatal(err)
	}
	hasOutcome := func(risk, outcome string) bool {
		for _, e := range ledger.Entries {
			if e.RiskArea == risk && e.Outcome == outcome {
				return true
			}
		}
		return false
	}
	if !hasOutcome("open_redirect", db.OutcomeReported) {
		t.Fatalf("expected open_redirect reported in coverage ledger, got %+v", ledger.Entries)
	}
	if !hasOutcome("open_redirect", db.OutcomeRuledOut) {
		t.Fatalf("expected open_redirect ruled_out in coverage ledger, got %+v", ledger.Entries)
	}
	if !hasOutcome("xss", db.OutcomeReported) {
		t.Fatalf("expected xss reported from retest in coverage ledger, got %+v", ledger.Entries)
	}
	if !hasOutcome("idor", db.OutcomeNoIssueFound) {
		t.Fatalf("expected idor no_issue_found from RunAuthMatrix in coverage ledger, got %+v", ledger.Entries)
	}
	if !hasOutcome("sqli", db.OutcomeNoIssueFound) {
		t.Fatalf("expected sqli no_issue_found from OnFuzzComplete in coverage ledger, got %+v", ledger.Entries)
	}
}

func TestVerifyAndBulkVerifyHTTPContract(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redir":
			http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer srv.Close()

	s, _, request := trafficEvidenceServer(t)
	s.ctx = context.Background()
	s.oracleAllowLoopback = true
	pg := s.m.pg

	task, err := s.m.CreateTask("verify contract", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM notification_events WHERE finding_id IN (SELECT id FROM findings WHERE task_id=$1)`, tid)
		_, _ = pg.DeleteFindingsByTask(tid)
		_, _ = pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		_ = pg.DeleteTask(tid)
	})

	record := func(name, evidence string) int64 {
		rec, err := task.Store.RecordFinding(context.Background(), db.RecordFindingInput{
			TaskID: tid, Worker: "worker-1", VulnClass: "Open Redirect", Name: name,
			Severity: "high", Summary: name, Evidence: evidence,
		})
		if err != nil {
			t.Fatal(err)
		}
		return rec.FindingID
	}

	tpID := record("TP Redirect", fmt.Sprintf("GET %s/redir?next=https://evil.example/pwn", srv.URL))
	fpID := record("FP Redirect", fmt.Sprintf("GET %s/redir-fp?next=/internal", srv.URL))

	// 1. Single verify endpoint must return UI contract keys (oracle, retest_queued, mode, finding)
	// as well as backwards-compatible oracle_result.
	w := request(http.MethodPost, fmt.Sprintf("/api/exploration/findings/%d/verify", tpID), `{"mode":"oracle"}`)
	if w.Code != 200 {
		t.Fatalf("POST verify: %d %s", w.Code, w.Body.String())
	}
	var single struct {
		Finding *struct {
			VerificationStatus string `json:"verification_status"`
		} `json:"finding"`
		Oracle       *OracleResult `json:"oracle"`
		OracleResult *OracleResult `json:"oracle_result"`
		RetestQueued bool          `json:"retest_queued"`
		Mode         string        `json:"mode"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &single); err != nil {
		t.Fatal(err)
	}
	if single.Oracle == nil || single.Oracle.Verdict != OracleProven {
		t.Fatalf("single verify oracle = %+v, want verdict=%q", single.Oracle, OracleProven)
	}
	if single.OracleResult == nil || single.OracleResult.Verdict != OracleProven {
		t.Fatalf("single verify oracle_result = %+v, want verdict=%q", single.OracleResult, OracleProven)
	}
	if single.RetestQueued || single.Mode != "oracle" {
		t.Fatalf("single verify mode/retest_queued = (%q, %v), want (oracle, false)", single.Mode, single.RetestQueued)
	}
	if single.Finding == nil || single.Finding.VerificationStatus != db.VerificationVerified {
		t.Fatalf("single verify finding = %+v, want verified", single.Finding)
	}

	// 2. Bulk verify endpoint must return aggregated counters and UI-aligned result items.
	bulkBody := fmt.Sprintf(`{"ids":[%d,%d,999999999],"mode":"oracle"}`, tpID, fpID)
	bw := request(http.MethodPost, "/api/exploration/findings/bulk-verify", bulkBody)
	if bw.Code != 200 {
		t.Fatalf("POST bulk-verify: %d %s", bw.Code, bw.Body.String())
	}
	var bulk struct {
		Verified      int `json:"verified"`
		NeedsReview   int `json:"needs_review"`
		FalsePositive int `json:"false_positive"`
		Failed        int `json:"failed"`
		Results       []struct {
			ID                 int64         `json:"id"`
			FindingID          int64         `json:"finding_id"`
			OK                 bool          `json:"ok"`
			VerificationStatus string        `json:"verification_status"`
			Verdict            OracleVerdict `json:"verdict"`
			OracleResult       *OracleResult `json:"oracle_result"`
			Error              string        `json:"error"`
		} `json:"results"`
	}
	if err := json.Unmarshal(bw.Body.Bytes(), &bulk); err != nil {
		t.Fatal(err)
	}
	if bulk.Verified != 1 || bulk.FalsePositive != 1 || bulk.NeedsReview != 0 || bulk.Failed != 1 {
		t.Fatalf("bulk counters = {verified:%d needs_review:%d fp:%d failed:%d}, want {1, 0, 1, 1}",
			bulk.Verified, bulk.NeedsReview, bulk.FalsePositive, bulk.Failed)
	}
	if len(bulk.Results) != 3 {
		t.Fatalf("bulk results len = %d, want 3", len(bulk.Results))
	}
	if !bulk.Results[0].OK || bulk.Results[0].ID != tpID || bulk.Results[0].Verdict != OracleProven {
		t.Fatalf("bulk results[0] = %+v", bulk.Results[0])
	}
	if !bulk.Results[1].OK || bulk.Results[1].ID != fpID || bulk.Results[1].Verdict != OracleDisproved {
		t.Fatalf("bulk results[1] = %+v", bulk.Results[1])
	}
	if bulk.Results[2].OK || bulk.Results[2].ID != 999999999 || bulk.Results[2].Error == "" {
		t.Fatalf("bulk results[2] = %+v", bulk.Results[2])
	}
}
