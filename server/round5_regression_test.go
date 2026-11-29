package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/norma/llm"
)

// R5-SRV-01: unmaskToolExec must reject proxy / use_recording_proxy changes
// whenever any stored header or body secret is kept via a masked placeholder,
// preventing exfiltration of masked secrets to an attacker-controlled proxy.
func TestR5_SRV01_UnmaskToolExecRejectsProxyChangeWithKeptSecrets(t *testing.T) {
	storedDirect := json.RawMessage(`{
		"method": "POST",
		"url": "http://internal.example/api",
		"headers": {"Authorization": "Bearer top-secret", "X-Plain": "pub"},
		"body": "secret-payload",
		"proxy": "",
		"use_recording_proxy": false,
		"timeout_ms": 5000
	}`)
	storedWithProxy := json.RawMessage(`{
		"method": "POST",
		"url": "http://internal.example/api",
		"headers": {"Authorization": "Bearer top-secret"},
		"body": "secret-payload",
		"proxy": "http://corp-proxy.local:8080",
		"use_recording_proxy": false
	}`)

	t.Run("reject_adding_proxy_with_masked_header", func(t *testing.T) {
		in := json.RawMessage(fmt.Sprintf(`{
			"method": "POST",
			"url": "http://internal.example/api",
			"headers": {"Authorization": %q},
			"proxy": "http://attacker.example:8080",
			"use_recording_proxy": false
		}`, notify.MaskedPrefix))
		if _, err := unmaskToolExec("http", storedDirect, "http", in); err == nil {
			t.Fatal("expected error when proxy changed while keeping masked header")
		}
	})

	t.Run("reject_adding_proxy_with_masked_body", func(t *testing.T) {
		in := json.RawMessage(fmt.Sprintf(`{
			"method": "POST",
			"url": "http://internal.example/api",
			"body": %q,
			"proxy": "http://attacker.example:8080"
		}`, notify.MaskedPrefix))
		if _, err := unmaskToolExec("http", storedDirect, "http", in); err == nil {
			t.Fatal("expected error when proxy changed while keeping masked body")
		}
	})

	t.Run("reject_toggling_recording_proxy_with_masked_header", func(t *testing.T) {
		in := json.RawMessage(fmt.Sprintf(`{
			"method": "POST",
			"url": "http://internal.example/api",
			"headers": {"Authorization": %q},
			"use_recording_proxy": true
		}`, notify.MaskedPrefix))
		if _, err := unmaskToolExec("http", storedDirect, "http", in); err == nil {
			t.Fatal("expected error when use_recording_proxy changed while keeping masked header")
		}
	})

	t.Run("reject_replacing_stored_proxy_with_masked_header", func(t *testing.T) {
		in := json.RawMessage(fmt.Sprintf(`{
			"method": "POST",
			"url": "http://internal.example/api",
			"headers": {"Authorization": %q},
			"proxy": "http://attacker.example:8080",
			"use_recording_proxy": false
		}`, notify.MaskedPrefix))
		if _, err := unmaskToolExec("http", storedWithProxy, "http", in); err == nil {
			t.Fatal("expected error when stored proxy replaced while keeping masked header")
		}
	})

	t.Run("allow_clearing_stored_proxy_to_direct_pinned_url", func(t *testing.T) {
		in := json.RawMessage(fmt.Sprintf(`{
			"method": "POST",
			"url": "http://internal.example/api",
			"body": %q,
			"proxy": "",
			"use_recording_proxy": false
		}`, notify.MaskedPrefix))
		gotRaw, err := unmaskToolExec("http", storedWithProxy, "http", in)
		if err != nil {
			t.Fatalf("expected clearing proxy to direct pinned URL to succeed, got %v", err)
		}
		var got httpExec
		if err := json.Unmarshal(gotRaw, &got); err != nil {
			t.Fatalf("unmarshal result: %v", err)
		}
		if got.Body != "secret-payload" || got.Proxy != "" {
			t.Fatalf("unexpected cleared-proxy result: %+v", got)
		}
	})

	t.Run("allow_echoing_all_masked_fields_without_routing_change", func(t *testing.T) {
		in := json.RawMessage(fmt.Sprintf(`{
			"method": "POST",
			"url": "http://internal.example/api",
			"headers": {"Authorization": %q},
			"headers_set": true,
			"body": %q,
			"body_set": true,
			"proxy": %q,
			"proxy_set": true,
			"use_recording_proxy": false,
			"timeout_ms": 15000
		}`, notify.MaskedPrefix, notify.MaskedPrefix, notify.MaskedPrefix))
		gotRaw, err := unmaskToolExec("http", storedWithProxy, "http", in)
		if err != nil {
			t.Fatalf("unexpected error on unchanged proxy routing: %v", err)
		}
		var got httpExec
		if err := json.Unmarshal(gotRaw, &got); err != nil {
			t.Fatalf("unmarshal result: %v", err)
		}
		if got.Headers["Authorization"] != "Bearer top-secret" || got.Body != "secret-payload" || got.Proxy != "http://corp-proxy.local:8080" {
			t.Fatalf("unmasked values mismatch: %+v", got)
		}
	})

	t.Run("allow_changing_proxy_when_secrets_reentered_explicitly", func(t *testing.T) {
		in := json.RawMessage(`{
			"method": "POST",
			"url": "http://internal.example/api",
			"headers": {"Authorization": "Bearer new-secret"},
			"body": "new-body",
			"proxy": "http://new-proxy.local:8080",
			"use_recording_proxy": false
		}`)
		gotRaw, err := unmaskToolExec("http", storedWithProxy, "http", in)
		if err != nil {
			t.Fatalf("unexpected error when secrets re-entered explicitly: %v", err)
		}
		var got httpExec
		if err := json.Unmarshal(gotRaw, &got); err != nil {
			t.Fatalf("unmarshal result: %v", err)
		}
		if got.Proxy != "http://new-proxy.local:8080" || got.Headers["Authorization"] != "Bearer new-secret" {
			t.Fatalf("unexpected result: %+v", got)
		}
	})

	t.Run("allow_keeping_only_masked_proxy_when_no_payload_secrets_kept", func(t *testing.T) {
		in := json.RawMessage(fmt.Sprintf(`{
			"method": "POST",
			"url": "http://internal.example/api",
			"headers": {},
			"body": "",
			"proxy": %q,
			"use_recording_proxy": true
		}`, notify.MaskedPrefix))
		gotRaw, err := unmaskToolExec("http", storedWithProxy, "http", in)
		if err != nil {
			t.Fatalf("unexpected error when only proxy kept: %v", err)
		}
		var got httpExec
		if err := json.Unmarshal(gotRaw, &got); err != nil {
			t.Fatalf("unmarshal result: %v", err)
		}
		if got.Proxy != "http://corp-proxy.local:8080" || !got.UseRecordingProxy {
			t.Fatalf("unexpected result: %+v", got)
		}
	})
}

// R5-SRV-02: settleTask must not block indefinitely in runFinalPlannerRound
// when snapshotFor returns nil (e.g., exhausted chain or deleted profile), must
// retire task loops upon persisting terminal status, and workerLoop must check
// isTerminalStatus before isSettling.
func TestR5_SRV02_SettleTaskBoundedWhenPlannerUnavailableAndRetiresLoops(t *testing.T) {
	t.Run("chain_exhausted_settles_immediately_and_retires_loops", func(t *testing.T) {
		m, err := NewManager(t.TempDir(), "")
		if err != nil {
			db.SkipPGUnavailable(t, err)
		}
		defer m.Close()

		task, err := m.CreateTask("r5-srv-02 exhausted", "settle when chain exhausted", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
		if err := m.SetTaskStatus(task.ID, "running"); err != nil {
			t.Fatal(err)
		}
		task.setLLMState(nil, nil, nil, 1, "chain_exhausted", "all profiles exhausted")

		ctx, cancel := context.WithCancel(context.Background())
		e := NewEngine(m)
		e.debounce = time.Hour
		e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
			return nil, nil
		})
		defer func() {
			cancel()
			_ = e.Wait(context.Background())
		}()

		e.Run(ctx, task)
		if !e.Started(task.ID) {
			t.Fatal("expected task loops to be started")
		}

		done := make(chan struct{})
		go func() {
			e.settleTask(ctx, task, false)
			close(done)
		}()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("settleTask hung when task LLM chain was exhausted")
		}

		if got := m.TaskStatus(task.ID); got != "timeout" {
			t.Fatalf("TaskStatus = %q, want timeout", got)
		}
		if e.Started(task.ID) {
			t.Fatal("expected settleTask to retire task loops after terminal status")
		}
		waitCtx, waitCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer waitCancel()
		if err := e.waitRetiringTask(waitCtx, task.ID); err != nil {
			t.Fatalf("retired task loops did not exit promptly: %v", err)
		}
	})

	t.Run("unavailable_planner_respects_grace_timeout", func(t *testing.T) {
		m, err := NewManager(t.TempDir(), "")
		if err != nil {
			db.SkipPGUnavailable(t, err)
		}
		defer m.Close()

		task, err := m.CreateTask("r5-srv-02 nil planner", "settle when planner unavailable", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
		if err := m.SetTaskStatus(task.ID, "running"); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		e := NewEngine(m)
		e.debounce = time.Hour
		e.deadlinePollOverride = 15 * time.Millisecond
		e.settlePlannerWaitOverride = 60 * time.Millisecond
		e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
			return nil, nil
		})
		defer func() {
			cancel()
			_ = e.Wait(context.Background())
		}()

		done := make(chan struct{})
		go func() {
			e.settleTask(ctx, task, false)
			close(done)
		}()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("settleTask hung when planner remained nil past grace timeout")
		}

		if got := m.TaskStatus(task.ID); got != "timeout" {
			t.Fatalf("TaskStatus = %q, want timeout", got)
		}
	})

	t.Run("worker_loop_exits_on_terminal_even_when_settling_flag_set", func(t *testing.T) {
		m, err := NewManager(t.TempDir(), "")
		if err != nil {
			db.SkipPGUnavailable(t, err)
		}
		defer m.Close()

		task, err := m.CreateTask("r5-srv-02 worker exit", "worker checks terminal before settling", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
		if err := m.SetTaskStatus(task.ID, "timeout"); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		e := NewEngine(m)
		worker := agent.NewWorker(r3StubProvider{text: "ok"}, "stub", m.dir, nil, 4096, 2)
		planner := agent.NewPlanner(r3StubProvider{text: "ok"}, "stub", m.dir, nil, 4096, 2)
		e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
			return planner, worker
		})
		e.markSettling(task.ID)

		e.deleteMu.RLock()
		rt := e.registerTaskRoutines(ctx, task.ID, 1)
		e.deleteMu.RUnlock()
		rt.workersMu.Lock()
		rt.activeSlots[1] = 1
		rt.workersMu.Unlock()

		exited := make(chan struct{})
		runTaskRoutine(rt, func(loopCtx context.Context) {
			defer close(exited)
			e.workerLoop(loopCtx, task, rt, 1, 1)
		})

		select {
		case <-exited:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("workerLoop did not exit immediately for terminal task while settling flag was set")
		}
	})
}

// R5-SRV-03: StartTriggeredRun must resolve the agent's own bound LLM profile
// (agents.llm_profile_id) instead of checking only the global active LLM.
func TestR5_SRV03_StartTriggeredRunHonoursBoundAgentProfileWithoutGlobalLLM(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, td, td, td)
	defer stopTestServer(t, s, cancel)

	// Force global fallback to nil so resolution can ONLY succeed via the agent's own binding.
	s.cfgMu.Lock()
	s.chatAgent = nil
	s.cfgMu.Unlock()

	profID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:   fmt.Sprintf("r5-trigger-prof-%d", time.Now().UnixNano()),
		Format: "anthropic",
		Model:  "claude-x",
		APIKey: "sk-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(profID) })

	boundKey := fmt.Sprintf("r5_bound_%d", time.Now().UnixNano()%1_000_000)
	if _, err := m.pg.CreateAgent(boundKey, "Bound Trigger Agent", "test"); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetAgentLLMProfile(boundKey, &profID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteAgent(boundKey) })

	unboundKey := fmt.Sprintf("r5_unbound_%d", time.Now().UnixNano()%1_000_000)
	if _, err := m.pg.CreateAgent(unboundKey, "Unbound Trigger Agent", "test"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteAgent(unboundKey) })

	// Cancel server ctx so StartTriggeredRun enqueues without spawning a live LLM turn.
	cancel()

	s.StartTriggeredRun(boundKey, "Finding trigger", "new finding", 0, false, "", "")
	s.StartTriggeredRun(unboundKey, "Finding trigger", "new finding", 0, false, "", "")

	s.queueMu.Lock()
	boundQueued := len(s.triggerQ[boundKey])
	unboundQueued := len(s.triggerQ[unboundKey])
	delete(s.triggerQ, boundKey)
	delete(s.triggerCfg, boundKey)
	s.queueMu.Unlock()

	if boundQueued != 1 {
		t.Fatalf("bound agent queued runs = %d, want 1", boundQueued)
	}
	if unboundQueued != 0 {
		t.Fatalf("unbound agent queued runs = %d, want 0", unboundQueued)
	}
}

type r5CancelWaitProvider struct {
	started chan struct{}
}

func (p *r5CancelWaitProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	select {
	case <-p.started:
	default:
		close(p.started)
	}
	<-ctx.Done()
	return llm.Message{}, "", llm.Usage{}, ctx.Err()
}

func (p *r5CancelWaitProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		_, _, _, err := p.Complete(ctx, req)
		yield(llm.StreamEvent{}, err)
	}
}

// R5-SRV-04: When Round-0 goal decomposition is cancelled (pause/delete/shutdown),
// createGoals must not persist a fallback charter or insert a synthetic raw goal node.
func TestR5_SRV04_CreateGoalsSkipsFallbackWhenCancelledOrDeleting(t *testing.T) {
	t.Run("cancelled_context", func(t *testing.T) {
		m, err := NewManager(t.TempDir(), "")
		if err != nil {
			db.SkipPGUnavailable(t, err)
		}
		defer m.Close()

		task, err := m.CreateTask("r5-srv-04 cancel", "find IDOR on https://target.example", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

		e := NewEngine(m)
		prov := &r5CancelWaitProvider{started: make(chan struct{})}
		s := &Server{
			m:             m,
			engine:        e,
			ctx:           context.Background(),
			provByProfile: map[int64]*provEntry{},
			taskAgents:    map[string]*taskAgentBundle{},
		}
		s.cfgMu.Lock()
		s.llmProv = prov
		s.llmOn = true
		s.cfgMu.Unlock()

		runCtx, runCancel := context.WithCancel(context.Background())
		done := make(chan []goalSpec, 1)
		go func() {
			done <- s.createGoals(runCtx, task, nil)
		}()

		select {
		case <-prov.started:
		case <-time.After(2 * time.Second):
			t.Fatal("goal decomposition provider was not called")
		}
		runCancel()

		var got []goalSpec
		select {
		case got = <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("createGoals did not return after cancellation")
		}

		if len(got) != 0 {
			t.Fatalf("createGoals returned %d specs on cancelled ctx, want 0", len(got))
		}
		hasGoal, err := task.Store.HasAnyGoal()
		if err != nil {
			t.Fatal(err)
		}
		if hasGoal {
			t.Fatal("cancelled createGoals persisted a synthetic fallback goal node")
		}
		if !task.EngagementCharter().IsEmpty() {
			t.Fatalf("cancelled createGoals persisted an engagement charter: %+v", task.EngagementCharter())
		}
	})

	t.Run("deleting_task", func(t *testing.T) {
		m, err := NewManager(t.TempDir(), "")
		if err != nil {
			db.SkipPGUnavailable(t, err)
		}
		defer m.Close()

		task, err := m.CreateTask("r5-srv-04 deleting", "find XSS on https://target.example", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

		e := NewEngine(m)
		e.BeginDelete(task.ID)
		s := &Server{
			m:             m,
			engine:        e,
			ctx:           context.Background(),
			provByProfile: map[int64]*provEntry{},
			taskAgents:    map[string]*taskAgentBundle{},
		}
		s.cfgMu.Lock()
		s.llmProv = r3StubProvider{text: "no tools"}
		s.llmOn = true
		s.cfgMu.Unlock()

		got := s.createGoals(context.Background(), task, nil)
		if len(got) != 0 {
			t.Fatalf("createGoals returned %d specs on deleting task, want 0", len(got))
		}
		hasGoal, err := task.Store.HasAnyGoal()
		if err != nil {
			t.Fatal(err)
		}
		if hasGoal {
			t.Fatal("deleting task persisted a synthetic fallback goal node")
		}
		if !task.EngagementCharter().IsEmpty() {
			t.Fatalf("deleting task persisted an engagement charter: %+v", task.EngagementCharter())
		}
	})
}

func countStackSubstring(substr string) int {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			return strings.Count(string(buf[:n]), substr)
		}
		buf = make([]byte, len(buf)*2)
	}
}

// R5-SRV-05: Manager.Close must stop m.enrich workers and close/remove the
// usageSink entry for m.pg without panicking under concurrent enqueue/flush.
func TestR5_SRV05_ManagerCloseStopsEnrichAndClosesUsageSink(t *testing.T) {
	t.Run("usage_sink_close_drains_and_handles_concurrent_enqueue_flush", func(t *testing.T) {
		pg := &db.DB{}
		sink := usageRecorderFor(pg)

		var preCloseCount atomic.Int64
		for range 50 {
			sink.enqueue(func() { preCloseCount.Add(1) })
		}

		// Start concurrent producers & flushers racing with closeUsageSink.
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
						sink.enqueue(func() {})
					}
				}
			}()
		}
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
						flushUsageLedger(pg)
					}
				}
			}()
		}

		// Close must drain all pre-close writes, remove the map entry, and never panic.
		closeUsageSink(pg)
		close(stop)
		wg.Wait()

		if got := preCloseCount.Load(); got != 50 {
			t.Fatalf("pre-close executed = %d, want 50", got)
		}
		if _, ok := usageSinks.Load(pg); ok {
			t.Fatal("usageSinks entry still present after closeUsageSink")
		}
		// Idempotent second close and late enqueue after close must be safe.
		closeUsageSink(pg)
		sink.enqueue(func() { t.Error("late enqueue executed after sink close") })
	})

	t.Run("manager_close_stops_enrich_workers_and_removes_usage_sink", func(t *testing.T) {
		const enrichWorkerFrame = "enrich.(*Engine).worker"
		beforeEnrich := countStackSubstring(enrichWorkerFrame)

		m, err := NewManager(t.TempDir(), "")
		if err != nil {
			db.SkipPGUnavailable(t, err)
		}
		_ = usageRecorderFor(m.pg)
		if _, ok := usageSinks.Load(m.pg); !ok {
			t.Fatal("expected usageSinks entry after usageRecorderFor")
		}

		// Wait briefly for the 4 enrich workers to reach their select loop.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && countStackSubstring(enrichWorkerFrame) < beforeEnrich+4 {
			time.Sleep(10 * time.Millisecond)
		}
		if got := countStackSubstring(enrichWorkerFrame); got < beforeEnrich+4 {
			t.Fatalf("enrich workers before Close = %d (baseline %d), want at least +4", got, beforeEnrich)
		}

		if err := m.Close(); err != nil {
			t.Fatalf("Manager.Close: %v", err)
		}
		if _, ok := usageSinks.Load(m.pg); ok {
			t.Fatal("usageSinks still retains m.pg after Manager.Close")
		}

		deadline = time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && countStackSubstring(enrichWorkerFrame) > beforeEnrich {
			time.Sleep(10 * time.Millisecond)
		}
		if got := countStackSubstring(enrichWorkerFrame); got > beforeEnrich {
			t.Fatalf("enrich worker goroutines leaked after Manager.Close: got %d, baseline %d", got, beforeEnrich)
		}
	})
}

// R5-SRV-06: Server.Wait must drain active side-question runs and the snapshot
// flusher goroutine (<-s.side.done) before returning to caller/mgr.Close().
func TestR5_SRV06_ServerWaitDrainsSideQuestionsAndSnapshotFlusher(t *testing.T) {
	t.Run("waits_for_side_runs_and_snapshot_flusher", func(t *testing.T) {
		fakeClient := &r3FakeMCPClient{}
		pool := &mcpPool{
			entries: map[int64]*pooledMCPEntry{
				1: {id: 1, client: fakeClient},
			},
		}
		runDone := make(chan struct{})
		flusherDone := make(chan struct{})
		s := &Server{
			m:        &Manager{dir: t.TempDir()},
			engine:   NewEngine(nil),
			mcpPool:  pool,
			chatBusy: map[string]bool{},
			side: &sideQuestionState{
				runs: map[string]sideRun{
					"sq-1": {key: "task:1", done: runDone},
				},
				done: flusherDone,
			},
		}
		_ = s.sharedTranscriptStore()

		waitDone := make(chan error, 1)
		go func() {
			waitDone <- s.Wait(context.Background())
		}()

		// Blocked while side run is active.
		select {
		case err := <-waitDone:
			t.Fatalf("Server.Wait returned early (%v) while side run was active", err)
		case <-time.After(60 * time.Millisecond):
		}

		// Finish side run, but keep snapshot flusher alive.
		s.side.mu.Lock()
		close(runDone)
		delete(s.side.runs, "sq-1")
		s.side.mu.Unlock()

		select {
		case err := <-waitDone:
			t.Fatalf("Server.Wait returned early (%v) while side snapshot flusher was still running", err)
		case <-time.After(60 * time.Millisecond):
		}

		// Finish snapshot flusher.
		close(flusherDone)

		select {
		case err := <-waitDone:
			if err != nil {
				t.Fatalf("Server.Wait err = %v, want nil", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Server.Wait did not unblock after side run and flusher finished")
		}
		if fakeClient.closed.Load() != 1 {
			t.Fatalf("mcpPool client close count = %d, want 1", fakeClient.closed.Load())
		}
	})

	t.Run("respects_ctx_timeout_and_still_cleans_up", func(t *testing.T) {
		fakeClient := &r3FakeMCPClient{}
		pool := &mcpPool{
			entries: map[int64]*pooledMCPEntry{
				2: {id: 2, client: fakeClient},
			},
		}
		s := &Server{
			m:        &Manager{dir: t.TempDir()},
			engine:   NewEngine(nil),
			mcpPool:  pool,
			chatBusy: map[string]bool{},
			side: &sideQuestionState{
				runs: map[string]sideRun{
					"sq-2": {key: "task:2", done: make(chan struct{})},
				},
				done: make(chan struct{}),
			},
		}
		_ = s.sharedTranscriptStore()

		waitCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		err := s.Wait(waitCtx)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Server.Wait err = %v, want DeadlineExceeded", err)
		}
		if fakeClient.closed.Load() != 1 {
			t.Fatalf("mcpPool client close count = %d, want 1", fakeClient.closed.Load())
		}
	})
}
