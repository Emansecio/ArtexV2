package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"iter"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func TestQuietSkipEdgeDoesNotStarveIdleWorkers(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}

	created, err := m.CreateTaskWithOptions("quiet-workers", "test idle worker slots", db.TaskCreateOptions{MaxWorkers: 3})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	tt, ok := m.Task(created.ID)
	if !ok {
		t.Fatal("task not found")
	}
	e := NewEngine(m)

	if _, err := tt.Store.AddGoal(map[string]any{"summary": "g1"}, "seed"); err != nil {
		t.Fatal(err)
	}
	fp, err := tt.Store.OpenGoalFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	e.goalFP.Store(tt.ID, fp)

	// 0 open intents, 1 running intent, 3 worker slots -> 2 slots are idle -> must NOT skip edge!
	i1, err := tt.Store.AddIntent(map[string]any{"summary": "i1"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := tt.Store.SetIntentState(i1, "running"); err != nil {
		t.Fatal(err)
	}
	if e.quietSkipEdge(tt) {
		t.Fatal("quietSkipEdge returned true with 0 open, 1 running, and 3 worker slots")
	}

	// Fill remaining 2 worker slots (3 running == 3 workers) -> saturated -> skip edge!
	i2, err := tt.Store.AddIntent(map[string]any{"summary": "i2"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	i3, err := tt.Store.AddIntent(map[string]any{"summary": "i3"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := tt.Store.SetIntentState(i2, "running"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Store.SetIntentState(i3, "running"); err != nil {
		t.Fatal(err)
	}
	if !e.quietSkipEdge(tt) {
		t.Fatal("quietSkipEdge returned false when all 3 worker slots are saturated")
	}
}

func TestAskOperatorUnattendedModeAndPlannerWake(t *testing.T) {
	skipWithoutDSN(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	m, err := NewManager(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}

	s := New(ctx, m, "", dir, dir)
	t.Cleanup(func() {
		cancel()
		_ = s.Wait(context.Background())
	})

	created, err := m.CreateTaskWithOptions("ask-op-test", "test ask_operator", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	tt, _ := m.Task(created.ID)
	taskNum := mustTaskID(t, created.ID)

	registerFakeWork := func(iid int64) (cancelled *bool) {
		flag := false
		done := make(chan error, 1)
		s.engine.workMu.Lock()
		s.engine.work[iid] = &workExecution{
			taskID: tt.ID,
			cancel: func(_ error) {
				flag = true
				_ = tt.Store.SetIntentState(iid, "paused")
				done <- nil
				close(done)
			},
			done: done,
		}
		s.engine.workMu.Unlock()
		t.Cleanup(func() {
			s.engine.workMu.Lock()
			delete(s.engine.work, iid)
			s.engine.workMu.Unlock()
		})
		return &flag
	}

	// 1. Default interactive mode (unattended_mode = false): pauses intent AND wakes planner via t.Notify().
	_ = m.SetUnattendedMode(false)
	i1, err := tt.Store.AddIntent(map[string]any{"summary": "i1"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := tt.Store.SetIntentState(i1, "running"); err != nil {
		t.Fatal(err)
	}
	i1Cancelled := registerFakeWork(i1)
	// Drain any prior notification.
	select {
	case <-tt.notify:
	default:
	}

	tool := s.toolAskOperator()
	runCtx1 := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskNum, IntentID: i1})
	res1, err := tool.Call(runCtx1, json.RawMessage(`{"question":"Need 2FA code"}`), nil)
	if err != nil || res1.IsError {
		t.Fatalf("interactive ask_operator failed: res=%+v err=%v", res1, err)
	}
	if !*i1Cancelled {
		t.Fatal("interactive ask_operator did not cancel/pause running work")
	}
	select {
	case <-tt.notify:
	default:
		t.Fatal("interactive ask_operator did not wake planner via t.Notify()")
	}
	node1, err := tt.Store.GetNode(i1)
	if err != nil || node1.State != "paused" {
		t.Fatalf("interactive ask_operator state = %q, want paused (err=%v)", node1.State, err)
	}

	// 2. Unattended mode enabled: logs [UNATTENDED — NOT PAUSED], does NOT pause intent, wakes planner.
	if err := m.SetUnattendedMode(true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.SetUnattendedMode(false) })
	if !m.UnattendedMode() {
		t.Fatal("UnattendedMode() = false after SetUnattendedMode(true)")
	}
	i2, err := tt.Store.AddIntent(map[string]any{"summary": "i2"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := tt.Store.SetIntentState(i2, "running"); err != nil {
		t.Fatal(err)
	}
	i2Cancelled := registerFakeWork(i2)
	select {
	case <-tt.notify:
	default:
	}

	runCtx2 := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskNum, IntentID: i2})
	res2, err := tool.Call(runCtx2, json.RawMessage(`{"question":"Solve login CAPTCHA"}`), nil)
	if err != nil || res2.IsError {
		t.Fatalf("unattended ask_operator failed: res=%+v err=%v", res2, err)
	}
	if *i2Cancelled {
		t.Fatal("unattended ask_operator cancelled running work")
	}
	if !strings.Contains(res2.Flatten(), "will NOT pause") {
		t.Fatalf("unattended response missing non-pause guidance: %q", res2.Flatten())
	}
	select {
	case <-tt.notify:
	default:
		t.Fatal("unattended ask_operator did not wake planner via t.Notify()")
	}
	node2, err := tt.Store.GetNode(i2)
	if err != nil || node2.State != "running" {
		t.Fatalf("unattended ask_operator must keep intent running: state=%q err=%v", node2.State, err)
	}
}

func TestMCPPoolAppliesDefaultTimeoutWhenZero(t *testing.T) {
	var sawDeadline bool
	var remaining time.Duration

	live := actool.Build(actool.Spec{
		Name:   "fake_mcp_tool",
		Schema: map[string]any{"type": "object"},
		Run: func(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			if dl, ok := ctx.Deadline(); ok {
				sawDeadline = true
				remaining = time.Until(dl)
			}
			return actool.Text("ok"), nil
		},
	})

	wrapped := pooledMCPTool{
		CoreTool: live,
		server:   &db.MCPServer{ID: 42, Name: "zero-timeout", TimeoutSeconds: 0},
		id:       42,
	}
	res, err := wrapped.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("pooledMCPTool.Call failed: res=%+v err=%v", res, err)
	}
	if !sawDeadline {
		t.Fatal("expected defaultMCPCallTimeout deadline when TimeoutSeconds == 0")
	}
	if remaining < defaultMCPCallTimeout-5*time.Second || remaining > defaultMCPCallTimeout+time.Second {
		t.Fatalf("deadline remaining = %v, want ~%v", remaining, defaultMCPCallTimeout)
	}
}

func TestOvernightAutoReopenRespectsAllOpenAndOnRecover(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}

	task, err := m.CreateTask("allopen-recover", "test AllOpen & OnRecover", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	// Set explicit profile IDs [101, 102] on the in-memory task snapshot.
	task.llmMu.Lock()
	task.LLMProfileIDs = []int64{101, 102}
	task.llmMu.Unlock()

	iid, err := task.Store.AddIntent(map[string]any{"summary": "probe"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetIntentBlockedReason(iid, db.IntentBlockedLLMTransient); err != nil {
		t.Fatal(err)
	}
	// Backdate 2 minutes (past the 45s attempt-0 cooldown).
	if _, err := m.pg.Exec(`UPDATE exploration_nodes SET completed_at = now() - INTERVAL '2 minutes' WHERE id=$1`, iid); err != nil {
		t.Fatal(err)
	}

	reg := llmpool.NewRegistry(nil, nil)
	reg.SetPolicy(1, 10*time.Minute)
	reg.Trip(101, "503", true)
	reg.Trip(102, "503", true)

	eng := NewEngine(m)
	eng.SetLLMHealth(reg)

	// Both profiles in the task's chain are open -> must NOT burn an auto-recover attempt.
	if n := eng.reopenTransientBlockedIntents(task); n != 0 {
		t.Fatalf("reopened %d intent(s) while AllOpen([101,102]) was true", n)
	}
	if got := eng.autoRecoverAttempt(task.ID, iid); got != 0 {
		t.Fatalf("autoRecoverAttempt = %d, want 0 while all breakers open", got)
	}

	// Simulate OnRecover immediate reopen (bypasses cooldown even if freshly blocked).
	if _, err := m.pg.Exec(`UPDATE exploration_nodes SET completed_at = now() WHERE id=$1`, iid); err != nil {
		t.Fatal(err)
	}
	reg.Pass(101)
	if n := eng.reopenTransientBlockedIntentsNow(task); n != 1 {
		t.Fatalf("reopenTransientBlockedIntentsNow = %d, want 1", n)
	}
}

func TestLastReadyProfileNotExhaustedOnTransientError(t *testing.T) {
	resetLLMFailStreaksForTest()
	transientErr := &llm.HTTPStatusError{
		Prefix:     "anthropic",
		StatusCode: 429,
		Body:       "rate_limit_error",
	}
	prov := &failingProvider{err: transientErr}
	exhaustCalls := 0
	hooks := taskLLMStreamHooks{
		current: func(ctx context.Context) (taskLLMSelection, error) {
			return taskLLMSelection{
				task:             &Task{ID: "99"},
				profileID:        7,
				revision:         1,
				provider:         prov,
				retry:            agent.RetryConfig{StreamInterval: time.Millisecond},
				lastReadyInChain: true,
			}, nil
		},
		exhaust: func(sel taskLLMSelection, cause error) (db.TaskLLMTransition, error) {
			exhaustCalls++
			return db.TaskLLMTransition{ChainExhausted: true}, nil
		},
	}

	for i := 0; i < 4; i++ {
		_, _, _, err := completeTaskLLM(context.Background(), "99", llm.CompletionRequest{}, hooks)
		if err == nil {
			t.Fatalf("call %d: expected transient error", i)
		}
		if isTaskLLMChainExhausted(err) {
			t.Fatalf("call %d: last ready profile must not become chainExhausted on 429", i)
		}
	}
	if exhaustCalls != 0 {
		t.Fatalf("exhaustCalls = %d, want 0 for transient errors on last ready profile", exhaustCalls)
	}
}

type flakyMainAgentProvider struct {
	calls atomic.Int32
}

func (f *flakyMainAgentProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	n := f.calls.Add(1)
	return func(yield func(llm.StreamEvent, error) bool) {
		if n == 1 {
			yield(llm.StreamEvent{}, &llm.HTTPStatusError{Prefix: "devin", StatusCode: 503, Body: "service unavailable"})
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "recovered main-agent reply"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (f *flakyMainAgentProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, errors.New("unused")
}

func TestMainAgentRetriesTransientErrorAndRecovers(t *testing.T) {
	origBackoff := mainAgentRetryBackoff
	mainAgentRetryBackoff = 10 * time.Millisecond
	t.Cleanup(func() { mainAgentRetryBackoff = origBackoff })
	// 1. Unit check on shouldRetryMainAgentError classification.
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		err  error
		want bool
	}{
		{"pool_exhausted", context.Background(), llmpool.ErrExhausted, true},
		{"http_429", context.Background(), &llm.HTTPStatusError{Prefix: "anthropic", StatusCode: 429, Body: "rate_limit_error"}, true},
		{"http_503", context.Background(), &llm.HTTPStatusError{Prefix: "devin", StatusCode: 503, Body: "unavailable"}, true},
		{"eof", context.Background(), io.EOF, true},
		{"noa_budget", context.Background(), agent.ErrNoaBudget, false},
		{"chain_exhausted", context.Background(), &taskLLMError{taskID: "1", chainExhausted: true, cause: errors.New("all exhausted")}, false},
		{"generic_400", context.Background(), &llm.HTTPStatusError{Prefix: "openai", StatusCode: 400, Body: "bad request"}, false},
		{"ctx_canceled", cancelledCtx, &llm.HTTPStatusError{Prefix: "devin", StatusCode: 503, Body: "unavailable"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldRetryMainAgentError(tc.ctx, tc.err); got != tc.want {
				t.Fatalf("shouldRetryMainAgentError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}

	// 2. End-to-end launchTaskMainChat recovery on 2nd attempt after transient 503.
	skipWithoutDSN(t)
	sCtx, sCancel := context.WithCancel(context.Background())
	defer sCancel()
	dir := t.TempDir()
	m, err := NewManager(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	s := New(sCtx, m, "", dir, dir)
	t.Cleanup(func() {
		sCancel()
		_ = s.Wait(context.Background())
	})

	created, err := m.CreateTaskWithOptions("mainagent-retry", "test mainagent transient retry", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	tt, _ := m.Task(created.ID)

	flaky := &flakyMainAgentProvider{}
	ma := agent.NewMainAgent(flaky, "flaky", dir, s.sharedTranscriptStore(), 100000, 10)
	s.taskAgentMu.Lock()
	s.taskAgents[tt.ID] = &taskAgentBundle{main: ma}
	s.taskAgentMu.Unlock()

	turnCtx, turnCancel := context.WithCancelCause(sCtx)
	s.chatMu.Lock()
	s.chatBusy[tt.ID] = true
	s.chatCancel[tt.ID] = turnCancel
	s.chatMu.Unlock()

	s.launchTaskMainChat(tt, turnCtx, turnCancel, 0, "status please", "status please")

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		s.chatMu.Lock()
		busy := s.chatBusy[tt.ID]
		s.chatMu.Unlock()
		if !busy {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	s.chatMu.Lock()
	stillBusy := s.chatBusy[tt.ID]
	s.chatMu.Unlock()
	if stillBusy {
		t.Fatal("launchTaskMainChat did not finish within deadline")
	}
	if got := flaky.calls.Load(); got != 2 {
		t.Fatalf("flaky provider calls = %d, want 2 (1 transient 503 + 1 recovered)", got)
	}
	acts, _, err := tt.Store.ActivityList(nil, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range acts {
		if a.Worker == "mainagent" && strings.Contains(a.Summary, "(main agent error:") {
			t.Fatalf("unexpected main agent error activity after recovery: %+v", a)
		}
	}
}
