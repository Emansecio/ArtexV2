package server

import (
	"context"
	"encoding/json"
	"errors"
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

// R8-SERVER-01: In attended mode, toolAskOperator runs inside the worker
// goroutine where run.done is only signaled by Engine.runIntent AFTER
// worker.Execute returns. It must request a non-blocking pause (cancelling
// workCtx with AbortWaitingForOperator) and return immediately rather than
// self-deadlocking for 30s on <-run.done.
func TestAskOperatorAttendedSelfPauseDoesNotDeadlock(t *testing.T) {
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
	_ = m.SetUnattendedMode(false)

	created, err := m.CreateTaskWithOptions("r8-ask-op", "test self-pause", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	tt, _ := m.Task(created.ID)
	taskNum := mustTaskID(t, created.ID)

	iid, err := tt.Store.AddIntent(map[string]any{"summary": "i-self-pause"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	claimToken, err := tt.Store.ClaimIntentToken(iid, "worker-test")
	if err != nil || claimToken == "" {
		t.Fatalf("ClaimIntentToken: token=%q err=%v", claimToken, err)
	}

	// Register a REAL context.WithCancelCause where run.done is NOT closed inside
	// cancel — exactly like Engine.runIntent.
	workCtx, cancelWork := context.WithCancelCause(context.Background())
	defer cancelWork(nil)
	s.engine.registerWork(tt.ID, iid, cancelWork)

	// Drain any prior planner wake notification.
	select {
	case <-tt.notify:
	default:
	}

	tool := s.toolAskOperator()
	runCtx := agent.WithRunInfo(workCtx, agent.RunInfo{TaskID: taskNum, IntentID: iid})

	type callOut struct {
		res actool.Result
		err error
	}
	doneCh := make(chan callOut, 1)
	go func() {
		res, err := tool.Call(runCtx, json.RawMessage(`{"question":"Need SMS OTP"}`), nil)
		doneCh <- callOut{res: res, err: err}
	}()

	var out callOut
	select {
	case out = <-doneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("ask_operator self-deadlocked waiting for run.done instead of returning immediately")
	}
	if out.err != nil || out.res.IsError {
		t.Fatalf("ask_operator returned error: res=%+v err=%v", out.res, out.err)
	}
	if !errors.Is(context.Cause(workCtx), agent.AbortWaitingForOperator) {
		t.Fatalf("workCtx cause = %v, want AbortWaitingForOperator", context.Cause(workCtx))
	}
	if code, _, _, ok := agent.AbortReason(workCtx); !ok || code != "waiting_for_operator" {
		t.Fatalf("AbortReason(workCtx) = (%q, %v), want (waiting_for_operator, true)", code, ok)
	}
	select {
	case <-tt.notify:
	default:
		t.Fatal("ask_operator did not wake planner via t.Notify()")
	}

	// Simulate Engine.runIntent unwinding after Execute returns: detachWork sees
	// action == "pause", settles claim to "paused", and completeWork does not block.
	action, completeWork := s.engine.detachWork(iid)
	if action != "pause" {
		t.Fatalf("detachWork action = %q, want pause", action)
	}
	if err := tt.Store.SettleIntentClaim(iid, claimToken, "paused"); err != nil {
		t.Fatalf("SettleIntentClaim: %v", err)
	}
	completeDone := make(chan struct{})
	go func() {
		completeWork(nil)
		close(completeDone)
	}()
	select {
	case <-completeDone:
	case <-time.After(time.Second):
		t.Fatal("completeWork blocked on run.done after RequestPauseWork")
	}
	node, err := tt.Store.GetNode(iid)
	if err != nil || node.State != "paused" {
		t.Fatalf("intent state = %q, want paused (err=%v)", node.State, err)
	}
}

// R8-SERVER-02: PUT /api/settings updating traffic_capture or global_proxy must
// clear cached per-profile ChatAgents (without dropping provider rate limiters)
// and invalidate per-task agent bundles BOTH when s.llmOn is false (no global
// active profile) and when s.llmOn is true.
func TestPutSettingsInvalidatesProfileChatAgentsAndTaskAgents(t *testing.T) {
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

	// Create an inactive profile so we can exercise s.llmOn == false first.
	profID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:    "r8-settings-prof-" + time.Now().Format("150405.000000"),
		Format:  "openai",
		Model:   "gpt-4o-mini",
		BaseURL: "https://api.openai.com/v1",
		APIKey:  "sk-test-r8-settings",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(profID) })

	created, err := m.CreateTaskWithOptions("r8-settings-task", "test settings invalidation", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	tt, _ := m.Task(created.ID)

	putSetting := func(body string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.putSettings(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT /api/settings %s: HTTP %d: %s", body, rec.Code, rec.Body.String())
		}
	}

	origCapture := m.TrafficEnabled()
	origProxy := m.GlobalProxy()
	t.Cleanup(func() {
		_ = m.SetTrafficEnabled(origCapture)
		_ = m.SetGlobalProxy(origProxy)
	})

	// Case 1: s.llmOn == false (no global active profile).
	s.cfgMu.Lock()
	s.llmOn = false
	s.cfgMu.Unlock()

	caBefore := s.chatAgentForProfile(profID)
	if caBefore == nil {
		t.Fatal("chatAgentForProfile returned nil")
	}
	s.provCacheMu.Lock()
	provBefore := s.provByProfile[profID]
	s.provCacheMu.Unlock()
	if provBefore == nil {
		t.Fatal("expected provider entry to be cached")
	}
	bundleBefore := s.agentsForTask(tt)
	if bundleBefore == nil {
		t.Fatal("agentsForTask returned nil")
	}

	putSetting(`{"global_proxy":"http://127.0.0.1:18080"}`)

	s.profMu.Lock()
	cachedAfterProxy := s.profChatAgents[profID]
	s.profMu.Unlock()
	if cachedAfterProxy != nil {
		t.Fatal("expected s.profChatAgents to be cleared on global_proxy change when s.llmOn == false")
	}
	s.provCacheMu.Lock()
	provAfterProxy := s.provByProfile[profID]
	s.provCacheMu.Unlock()
	if provAfterProxy != provBefore {
		t.Fatal("expected provider rate limiter cache s.provByProfile to be preserved on proxy change")
	}
	s.taskAgentMu.Lock()
	taskBundleAfterProxy := s.taskAgents[tt.ID]
	s.taskAgentMu.Unlock()
	if taskBundleAfterProxy != nil {
		t.Fatal("expected s.taskAgents to be invalidated on global_proxy change when s.llmOn == false")
	}

	// Re-populate caches, then test Case 2: s.llmOn == true with traffic_capture toggle.
	cfg := agent.ConfigFrom("openai", "gpt-4o-mini", "https://api.openai.com/v1", "sk-test-r8-settings", "")
	if err := s.applyLLM(cfg); err != nil {
		t.Fatalf("applyLLM: %v", err)
	}
	caBefore2 := s.chatAgentForProfile(profID)
	if caBefore2 == nil || caBefore2 == caBefore {
		t.Fatalf("expected rebuilt ChatAgent after invalidation (got %p, before %p)", caBefore2, caBefore)
	}
	bundleBefore2 := s.agentsForTask(tt)
	if bundleBefore2 == nil {
		t.Fatal("agentsForTask returned nil")
	}

	if origCapture {
		putSetting(`{"traffic_capture":false}`)
	} else {
		putSetting(`{"traffic_capture":true}`)
	}

	s.profMu.Lock()
	cachedAfterCapture := s.profChatAgents[profID]
	s.profMu.Unlock()
	if cachedAfterCapture != nil {
		t.Fatal("expected s.profChatAgents to be cleared on traffic_capture change when s.llmOn == true")
	}
	s.taskAgentMu.Lock()
	taskBundleAfterCapture := s.taskAgents[tt.ID]
	s.taskAgentMu.Unlock()
	if taskBundleAfterCapture != nil {
		t.Fatal("expected s.taskAgents to be invalidated on traffic_capture change when s.llmOn == true")
	}
	caAfter2 := s.chatAgentForProfile(profID)
	if caAfter2 == nil || caAfter2 == caBefore2 {
		t.Fatalf("expected fresh ChatAgent after traffic_capture toggle (got %p, before %p)", caAfter2, caBefore2)
	}
}

// R8-WEB-01: GET /api/exploration/activity/history?session=system returns
// bounded reverse-paginated system/audit events (worker='system' or
// kind IN ('llm_switch','llm_failover')) without scanning all task activity.
func TestActivityHistorySystemSession(t *testing.T) {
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

	created, err := m.CreateTaskWithOptions("r8-sys-history", "test system history", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	tt, _ := m.Task(created.ID)

	appendAct := func(a db.Activity) int64 {
		t.Helper()
		id, err := tt.Store.AppendActivity(a)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	appendAct(db.Activity{Worker: "mainagent", Kind: "text", Summary: "skip-1"})
	s1 := appendAct(db.Activity{Worker: "system", Kind: "info", Summary: "sys-1"})
	appendAct(db.Activity{Worker: "planner", Kind: "text", Summary: "skip-2"})
	s2 := appendAct(db.Activity{Worker: "mainagent", Kind: "llm_switch", Summary: "switch-2"})
	s3 := appendAct(db.Activity{Worker: "work#1", Kind: "llm_failover", Summary: "failover-3"})
	appendAct(db.Activity{Worker: "work#1", Kind: "text", Summary: "skip-3"})

	type histResp struct {
		Items          []struct{ Seq int64 } `json:"items"`
		HasMore        bool                  `json:"has_more"`
		EarliestCursor int64                 `json:"earliest_cursor"`
		SnapshotCursor int64                 `json:"snapshot_cursor"`
	}
	fetch := func(query string) histResp {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/exploration/activity/history?"+query, nil)
		rec := httptest.NewRecorder()
		s.activityHistory(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET activity/history?%s: HTTP %d: %s", query, rec.Code, rec.Body.String())
		}
		var out histResp
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		return out
	}

	p1 := fetch("task=" + created.ID + "&session=system&limit=2")
	if !p1.HasMore || len(p1.Items) != 2 || p1.Items[0].Seq != s2 || p1.Items[1].Seq != s3 {
		t.Fatalf("page1 = %+v, want seqs [%d, %d] has_more=true", p1, s2, s3)
	}
	if p1.EarliestCursor != s2 || p1.SnapshotCursor <= s3 {
		t.Fatalf("cursors unexpected: earliest=%d snapshot=%d (s2=%d s3=%d)", p1.EarliestCursor, p1.SnapshotCursor, s2, s3)
	}

	p2 := fetch("task=" + created.ID + "&session=system&limit=2&before=" + strconv.FormatInt(p1.EarliestCursor, 10))
	if p2.HasMore || len(p2.Items) != 1 || p2.Items[0].Seq != s1 {
		t.Fatalf("page2 = %+v, want seq [%d] has_more=false", p2, s1)
	}
}
