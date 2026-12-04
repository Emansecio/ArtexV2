package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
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
