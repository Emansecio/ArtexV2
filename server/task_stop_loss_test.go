package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func doAuthedJSON(t *testing.T, s *Server, token, method, path, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func stopLossWaitUntil(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting: %s", msg)
}

func TestStopLossTimeTriggerSkipsFinalPlannerAndRescuesDuringDrain(t *testing.T) {
	skipWithoutDSN(t)
	s, _, _ := trafficEvidenceServer(t)
	m, pg := s.m, s.m.pg

	// Part A: Active-time trigger on TimeoutSeconds=0 skips runFinalPlannerRound,
	// preserves pause freeze, and blocks reviveTask once end_reason='no_result'.
	cfgStop := db.StopLossConfig{Seconds: 60, MinFindings: 1, Action: db.StopLossActionStop}
	taskA, err := m.CreateTaskWithOptions("sl-time-stop", "goal", db.TaskCreateOptions{StopLoss: &cfgStop})
	if err != nil {
		t.Fatal(err)
	}
	idA, _ := strconv.ParseInt(taskA.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM findings WHERE task_id=$1`, idA)
		_ = pg.DeleteTask(idA)
	})

	if err := m.ApplyTaskAdmission(taskA.ID, "created", "running", false, "bootstrap", false); err != nil {
		t.Fatal(err)
	}
	if _, err := m.StampTaskFirstRun(taskA.ID); err != nil {
		t.Fatal(err)
	}
	// Simulate 30s active, pause, then resume: active_run_seconds persists across pause and RunSegmentStartedAt clears while paused.
	if _, err := pg.Exec(`UPDATE tasks SET active_run_seconds=30, run_segment_started_at=now() WHERE id=$1`, idA); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyTaskPause(taskA.ID); err != nil {
		t.Fatal(err)
	}
	lcPaused := taskA.lifecycleSnapshot()
	if !lcPaused.Paused || lcPaused.RunSegmentStartedAt != 0 || lcPaused.ActiveRunSeconds < 30 {
		t.Fatalf("pause did not freeze clock: %+v", lcPaused)
	}
	if err := m.ApplyTaskAdmission(taskA.ID, "running", "running", false, "resume", false); err != nil {
		t.Fatal(err)
	}
	// Fast-forward active_run_seconds past 60s.
	if _, err := pg.Exec(`UPDATE tasks SET active_run_seconds=65, run_segment_started_at=now() WHERE id=$1`, idA); err != nil {
		t.Fatal(err)
	}
	taskA.updateLifecycle(func(st *taskLifecycleState) {
		st.ActiveRunSeconds = 65
		st.RunSegmentStartedAt = time.Now().Unix()
	})

	var plannerCalls atomic.Int32
	origResolve := s.engine.resolve
	s.engine.resolve = func(tk *Task) (*agent.Planner, *agent.Worker) {
		plannerCalls.Add(1)
		if origResolve != nil {
			return origResolve(tk)
		}
		return nil, nil
	}
	s.engine.deadlinePollOverride = 15 * time.Millisecond
	s.engine.stopLossDrainGraceOverride = 50 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.engine.startDeadlineCoordinator(ctx, taskA)

	stopLossWaitUntil(t, 3*time.Second, func() bool {
		return taskA.lifecycleSnapshot().Status == "timeout"
	}, "taskA should reach timeout via stop-loss")

	lcA := taskA.lifecycleSnapshot()
	if lcA.EndReason != db.EndReasonNoResult || lcA.StopLossTriggerMetric != "time" {
		t.Fatalf("unexpected taskA stop-loss state: status=%q end_reason=%q metric=%q", lcA.Status, lcA.EndReason, lcA.StopLossTriggerMetric)
	}
	if plannerCalls.Load() != 0 {
		t.Fatalf("expected 0 planner calls (runFinalPlannerRound skipped), got %d", plannerCalls.Load())
	}
	s.reviveTask(taskA)
	if st := taskA.lifecycleSnapshot().Status; st != "timeout" {
		t.Fatalf("reviveTask should not auto-reopen end_reason=no_result; status=%q", st)
	}

	// Part B: Mid-drain rescue when an in-flight worker writes a qualifying finding before drain finishes.
	taskB, err := m.CreateTaskWithOptions("sl-drain-rescue", "goal", db.TaskCreateOptions{StopLoss: &cfgStop})
	if err != nil {
		t.Fatal(err)
	}
	idB, _ := strconv.ParseInt(taskB.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM findings WHERE task_id=$1`, idB)
		_ = pg.DeleteTask(idB)
	})
	if err := m.ApplyTaskAdmission(taskB.ID, "created", "running", false, "bootstrap", false); err != nil {
		t.Fatal(err)
	}
	if !s.engine.beginTaskOperation(taskB.ID) {
		t.Fatal("failed to start in-flight op")
	}
	s.engine.stopLossDrainGraceOverride = 2 * time.Second
	done := make(chan bool, 1)
	go func() {
		done <- s.engine.evaluateAndEnforceStopLoss(ctx, taskB, "time")
	}()
	// Wait until settling flips true (after EvaluateTaskStopLossTx sees 0 findings and enters drain), then write finding and finish op.
	stopLossWaitUntil(t, 2*time.Second, func() bool {
		return s.engine.isSettling(taskB.ID)
	}, "taskB entering drain")
	if _, err := pg.AddFinding(idB, 0, "sqli", "SQLi", db.SeverityHigh, "sum", "ev", "w1", nil); err != nil {
		t.Fatal(err)
	}
	s.engine.decInflight(taskB.ID)

	var stopped bool
	select {
	case stopped = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("evaluateAndEnforceStopLoss hung")
	}
	if stopped {
		t.Fatal("expected mid-drain rescue to return stopped=false")
	}
	lcB := taskB.lifecycleSnapshot()
	if lcB.Status != "running" || lcB.EndReason != "" || lcB.StopLossCheckedAt == 0 {
		t.Fatalf("expected rescued running task with checked_at stamped: %+v", lcB)
	}
}

func TestStopLossTokenTriggerWithoutBudgetEnv(t *testing.T) {
	skipWithoutDSN(t)
	for _, k := range []string{"ARTEX_TASK_BUDGET_TOKENS", "ARTEX_TASK_BUDGET_TURNS", "ARTEX_INTENT_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_TURNS"} {
		t.Setenv(k, "")
	}
	s, _, _ := trafficEvidenceServer(t)
	m, pg := s.m, s.m.pg

	cfg := db.StopLossConfig{Tokens: 50000, MinFindings: 1, Action: db.StopLossActionStop}
	task, err := m.CreateTaskWithOptions("sl-token-stop", "goal", db.TaskCreateOptions{StopLoss: &cfg})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = pg.DeleteTask(id) })

	if err := m.ApplyTaskAdmission(task.ID, "created", "running", false, "bootstrap", false); err != nil {
		t.Fatal(err)
	}
	baseCtx := context.Background()
	if pctx := s.engine.budgetRoundCtx(baseCtx, task, false); pctx == baseCtx {
		t.Fatal("expected budgetRoundCtx to attach stop-loss usage sink even when ARTEX_*_BUDGET_* env vars are unset")
	}

	s.engine.deadlinePollOverride = 15 * time.Millisecond
	s.engine.stopLossDrainGraceOverride = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.engine.startDeadlineCoordinator(ctx, task)

	// Push live tokens over threshold without DB llm_usage writes.
	s.engine.recordStopLossTokens(task, llm.Usage{InputTokens: 32000, OutputTokens: 20000})

	stopLossWaitUntil(t, 3*time.Second, func() bool {
		return task.lifecycleSnapshot().Status == "timeout"
	}, "token stop-loss should halt task")

	lc := task.lifecycleSnapshot()
	if lc.EndReason != db.EndReasonNoResult || lc.StopLossTriggerMetric != "tokens" {
		t.Fatalf("unexpected token stop-loss result: %+v", lc)
	}
}

func TestStopLossPauseAndResumeRebasesWindow(t *testing.T) {
	skipWithoutDSN(t)
	s, _, _ := trafficEvidenceServer(t)
	m, pg := s.m, s.m.pg
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	cfg := db.StopLossConfig{Tokens: 50000, MinFindings: 1, Action: db.StopLossActionPause}
	task, err := m.CreateTaskWithOptions("sl-pause-resume", "goal", db.TaskCreateOptions{StopLoss: &cfg})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, task.ID)
		_ = pg.DeleteTask(id)
	})
	if err := m.ApplyTaskAdmission(task.ID, "created", "running", false, "bootstrap", false); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE tasks SET active_run_seconds=22 WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`INSERT INTO llm_usage(task_id, worker, model, profile_name, input_tokens, output_tokens) VALUES ($1,'worker','m','p',40000,15000)`, task.ID); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.engine.stopLossDrainGraceOverride = 50 * time.Millisecond
	if stopped := s.engine.evaluateAndEnforceStopLoss(ctx, task, "tokens"); stopped {
		t.Fatal("stop-loss pause must return stopped=false to keep deadlineCoordinator alive")
	}
	lc := task.lifecycleSnapshot()
	if !lc.Paused || lc.EndReason != db.EndReasonNoResultPaused {
		t.Fatalf("after stop-loss pause: paused=%v end_reason=%q", lc.Paused, lc.EndReason)
	}

	// Resume without disabling -> rebases active window and clears checkpoint/end_reason.
	code, out := doAuthedJSON(t, s, token, http.MethodPost, "/api/tasks/"+task.ID+"/stop-loss/resume", `{"disable":false}`)
	if code != 200 {
		t.Fatalf("resume failed %d: %v", code, out)
	}
	lc = task.lifecycleSnapshot()
	if lc.Paused || lc.EndReason != "" || lc.StopLossCheckedAt != 0 || lc.StopLossBaseSeconds < 22 || lc.StopLossBaseTokens != 55000 || !lc.StopLoss.Enabled() {
		t.Fatalf("resume rebase mismatch: %+v", lc)
	}

	// Pause again via stop-loss, then resume with disable=true.
	if stopped := s.engine.evaluateAndEnforceStopLoss(ctx, task, "tokens"); stopped {
		t.Fatal("second stop-loss pause must return stopped=false to keep deadlineCoordinator alive")
	}
	code, out = doAuthedJSON(t, s, token, http.MethodPost, "/api/tasks/"+task.ID+"/stop-loss/resume", `{"disable":true}`)
	if code != 200 {
		t.Fatalf("resume disable failed %d: %v", code, out)
	}
	lc = task.lifecycleSnapshot()
	if lc.Paused || lc.EndReason != "" || lc.StopLoss.Enabled() {
		t.Fatalf("resume with disable=true should disable stop-loss and unpause: %+v", lc)
	}
}

func TestStopLossSettingsInheritanceAndOverrideAPI(t *testing.T) {
	skipWithoutDSN(t)
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	clearSettings := func() {
		_, _ = pg.Exec(`DELETE FROM settings WHERE key LIKE 'stop_loss_%'`)
	}
	clearSettings()
	t.Cleanup(clearSettings)

	// Invalid global action rejected before mutation.
	if code, _ := doAuthedJSON(t, s, token, http.MethodPut, "/api/settings", `{"stop_loss_seconds":300,"stop_loss_action":"invalid"}`); code != 400 {
		t.Fatalf("expected 400 for invalid stop_loss_action, got %d", code)
	}

	code, putOut := doAuthedJSON(t, s, token, http.MethodPut, "/api/settings",
		`{"stop_loss_seconds":300,"stop_loss_tokens":120000,"stop_loss_min_findings":2,"stop_loss_min_severity":"medium","stop_loss_require_verified":true,"stop_loss_action":"pause"}`)
	if code != 200 || int(putOut["stop_loss_seconds"].(float64)) != 300 || putOut["stop_loss_action"] != "pause" {
		t.Fatalf("PUT settings failed: %d %v", code, putOut)
	}
	code, getOut := doAuthedJSON(t, s, token, http.MethodGet, "/api/settings", "")
	if code != 200 || int(getOut["stop_loss_min_findings"].(float64)) != 2 || getOut["stop_loss_min_severity"] != "medium" || getOut["stop_loss_require_verified"] != true {
		t.Fatalf("GET settings mismatch: %d %v", code, getOut)
	}

	// POST /api/tasks inheriting global defaults.
	code, created := doAuthedJSON(t, s, token, http.MethodPost, "/api/tasks", `{"description":"inherit sl","goal":"Audit https://example.com/api/v1/users for IDOR and broken access control across tenant roles."}`)
	if code != 201 {
		t.Fatalf("create task inherit failed: %d %v", code, created)
	}
	id1, _ := strconv.ParseInt(created["id"].(string), 10, 64)
	t.Cleanup(func() { _ = pg.DeleteTask(id1) })
	sl1 := created["stop_loss"].(map[string]any)
	if !sl1["enabled"].(bool) || int(sl1["seconds"].(float64)) != 300 || int64(sl1["tokens"].(float64)) != 120000 || sl1["action"] != "pause" {
		t.Fatalf("task did not inherit defaults: %v", sl1)
	}

	// POST /api/tasks explicitly disabling stop-loss despite global defaults.
	code, createdOff := doAuthedJSON(t, s, token, http.MethodPost, "/api/tasks",
		`{"description":"override off","goal":"Audit https://example.com/api/v1/orders for horizontal privilege escalation and auth bypass.","stop_loss_seconds":0,"stop_loss_tokens":0}`)
	if code != 201 {
		t.Fatalf("create task override failed: %d %v", code, createdOff)
	}
	id2, _ := strconv.ParseInt(createdOff["id"].(string), 10, 64)
	t.Cleanup(func() { _ = pg.DeleteTask(id2) })
	sl2 := createdOff["stop_loss"].(map[string]any)
	if sl2["enabled"].(bool) {
		t.Fatalf("explicit 0/0 override should disable stop-loss: %v", sl2)
	}

	// PUT /api/tasks/{id}/stop-loss mid-run update + reset_window.
	code, updated := doAuthedJSON(t, s, token, http.MethodPut, "/api/tasks/"+createdOff["id"].(string)+"/stop-loss",
		`{"seconds":90,"tokens":75000,"min_findings":1,"min_severity":"high","require_verified":false,"action":"stop","reset_window":true}`)
	if code != 200 {
		t.Fatalf("PUT task stop-loss failed: %d %v", code, updated)
	}
	slUp := updated["stop_loss"].(map[string]any)
	if !slUp["enabled"].(bool) || int(slUp["seconds"].(float64)) != 90 || int64(slUp["tokens"].(float64)) != 75000 || slUp["min_severity"] != "high" || slUp["action"] != "stop" {
		t.Fatalf("mid-run PUT task stop-loss mismatch: %v", slUp)
	}
}
