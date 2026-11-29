package server

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/gorilla/websocket"
)

type r3FakeMCPClient struct {
	closed atomic.Int32
}

func (c *r3FakeMCPClient) Tools(context.Context) ([]actool.CoreTool, error) { return nil, nil }
func (c *r3FakeMCPClient) Close() error {
	c.closed.Add(1)
	return nil
}

type r3StubProvider struct {
	text string
}

func (p r3StubProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{llm.TextBlock(p.text)},
	}, "end_turn", llm.Usage{}, nil
}

func (p r3StubProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		msg, stop, usage, err := p.Complete(ctx, req)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		if len(msg.Content) > 0 && msg.Content[0].Text != "" {
			if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: msg.Content[0].Text}, nil) {
				return
			}
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop, Usage: usage}, nil)
	}
}

// R3-SRV-01: Engine.deadlineCoordinator must freeze while a task is paused
// (neither settling at the original deadline while parked nor keeping a stale
// cached deadline after resume credits the paused interval).
func TestR3_SRV01_PauseFreezesDeadlineCoordinatorAndRefreshesTaskDeadline(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	task, err := m.CreateTask("r3-srv-01 pause deadline", "verify pause freezes deadline coordinator", nil, 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	if _, err := m.StampTaskFirstRun(task.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	origDeadline := task.lifecycleSnapshot().DeadlineAt
	if origDeadline <= 0 {
		t.Fatalf("expected stamped deadline > 0, got %d", origDeadline)
	}

	ctx, cancel := context.WithCancel(context.Background())
	e := NewEngine(m)
	e.deadlinePollOverride = 25 * time.Millisecond
	defer func() {
		cancel()
		_ = e.Wait(context.Background())
	}()

	if got := e.taskDeadline(task); got != origDeadline {
		t.Fatalf("initial taskDeadline = %d, want %d", got, origDeadline)
	}

	e.startDeadlineCoordinator(ctx, task)

	// Pause the task before the original 2s deadline and hold it past origDeadline.
	e.Pause(task.ID, agent.AbortPausedByUser)
	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}

	time.Sleep(2400 * time.Millisecond)

	if e.isSettling(task.ID) {
		t.Fatal("deadlineCoordinator entered settleTask while the task was paused")
	}
	if st := m.TaskStatus(task.ID); st != "running" {
		t.Fatalf("paused task changed status to %q before resume", st)
	}

	// Resume credits (now - paused_at) onto deadline_at in PG and on the live handle.
	if err := m.ApplyTaskAdmission(task.ID, "running", "running", false, "resume", false); err != nil {
		t.Fatal(err)
	}
	shifted := task.lifecycleSnapshot().DeadlineAt
	if shifted <= origDeadline {
		t.Fatalf("expected resumed deadline %d > original %d", shifted, origDeadline)
	}
	// Engine.taskDeadline must immediately observe the credited extension rather than a stale cache.
	if got := e.taskDeadline(task); got != shifted {
		t.Fatalf("taskDeadline after resume = %d, want shifted %d (stale cache?)", got, shifted)
	}

	e.Resume(task)
	// Shortly after resume (still well before the shifted deadline), it must remain running.
	time.Sleep(150 * time.Millisecond)
	if e.isSettling(task.ID) {
		t.Fatalf("deadlineCoordinator settled early using stale pre-pause deadline (orig=%d shifted=%d now=%d)",
			origDeadline, shifted, time.Now().Unix())
	}
}

// R3-SRV-01 (unit): deadlineCoordinator must also honor lifecycle.Paused even
// when Engine.paused is not set directly.
func TestR3_SRV01_DeadlineCoordinatorHonorsLifecyclePaused(t *testing.T) {
	task := &Task{
		ID:             "9901",
		TimeoutSeconds: 1,
		Status:         "running",
		Paused:         true,
		DeadlineAt:     time.Now().Add(-10 * time.Second).Unix(), // already in the past
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := NewEngine(nil)
	e.deadlinePollOverride = 20 * time.Millisecond
	defer func() {
		cancel()
		_ = e.Wait(context.Background())
	}()

	e.startDeadlineCoordinator(ctx, task)
	time.Sleep(120 * time.Millisecond)
	if e.isSettling(task.ID) {
		t.Fatal("deadlineCoordinator entered settleTask while lifecycle.Paused was true")
	}
}

// R3-SRV-02: Single FIFO wsSendQueue must preserve exact [delta1, activity1, delta2]
// ordering while still coalescing consecutive deltas on both sides of activity1.
func TestR3_SRV02_WSSendQueuePreservesDeltaActivityDeltaOrder(t *testing.T) {
	q := newWSSendQueue()

	q.enqueue(wsOutbound{Channel: "conv:7", Event: "delta", Data: DeltaFrame{Worker: "helper", Kind: "text", Text: "first-"}})
	q.enqueue(wsOutbound{Channel: "task:1", Event: "delta", Data: DeltaFrame{Worker: "planner", Kind: "text", Text: "p1-"}})
	q.enqueue(wsOutbound{Channel: "conv:7", Event: "delta", Data: DeltaFrame{Worker: "helper", Kind: "text", Text: "turn"}})
	q.enqueue(wsOutbound{Channel: "conv:7", Event: "activity", Data: ActivityDTO{Seq: 1, Summary: "first-turn"}})
	// Interleaved delta on another channel must still coalesce at its original slot.
	q.enqueue(wsOutbound{Channel: "task:1", Event: "delta", Data: DeltaFrame{Worker: "planner", Kind: "text", Text: "p2"}})
	// Subsequent turn delta on conv:7 MUST NOT coalesce into delta1 or leapfrog ahead of activity1.
	q.enqueue(wsOutbound{Channel: "conv:7", Event: "delta", Data: DeltaFrame{Worker: "helper", Kind: "text", Text: "second-"}})
	q.enqueue(wsOutbound{Channel: "conv:7", Event: "delta", Data: DeltaFrame{Worker: "helper", Kind: "text", Text: "turn"}})

	got := q.drain(nil, 64)
	if len(got) != 4 {
		t.Fatalf("drained %d frames, want 4: %+v", len(got), got)
	}
	// 0: conv:7 delta "first-turn"
	if got[0].Channel != "conv:7" || got[0].Event != "delta" || got[0].Data.(DeltaFrame).Text != "first-turn" {
		t.Fatalf("frame[0] = %+v, want conv:7 delta 'first-turn'", got[0])
	}
	// 1: task:1 delta "p1-p2"
	if got[1].Channel != "task:1" || got[1].Event != "delta" || got[1].Data.(DeltaFrame).Text != "p1-p2" {
		t.Fatalf("frame[1] = %+v, want task:1 delta 'p1-p2'", got[1])
	}
	// 2: conv:7 activity
	if got[2].Channel != "conv:7" || got[2].Event != "activity" {
		t.Fatalf("frame[2] = %+v, want conv:7 activity", got[2])
	}
	// 3: conv:7 delta "second-turn"
	if got[3].Channel != "conv:7" || got[3].Event != "delta" || got[3].Data.(DeltaFrame).Text != "second-turn" {
		t.Fatalf("frame[3] = %+v, want conv:7 delta 'second-turn'", got[3])
	}

	// Reset delta must not coalesce into a prior non-reset delta.
	q.enqueue(wsOutbound{Channel: "conv:7", Event: "delta", Data: DeltaFrame{Worker: "helper", Kind: "text", Text: "old"}})
	q.enqueue(wsOutbound{Channel: "conv:7", Event: "delta", Data: DeltaFrame{Worker: "helper", Kind: "text", Text: "fresh", Reset: true}})
	q.enqueue(wsOutbound{Channel: "conv:7", Event: "delta", Data: DeltaFrame{Worker: "helper", Kind: "text", Text: "-tail"}})
	got2 := q.drain(nil, 64)
	if len(got2) != 2 {
		t.Fatalf("reset test drained %d frames, want 2: %+v", len(got2), got2)
	}
	if df := got2[0].Data.(DeltaFrame); df.Text != "old" || df.Reset {
		t.Fatalf("reset frame[0] = %+v, want old/!Reset", df)
	}
	if df := got2[1].Data.(DeltaFrame); df.Text != "fresh-tail" || !df.Reset {
		t.Fatalf("reset frame[1] = %+v, want fresh-tail/Reset", df)
	}
}

// R3-SRV-02 (WebSocket end-to-end): publishing [delta1, activity1, delta2] in a
// burst over /api/ws must deliver delta1 before activity1 and delta2 after activity1.
func TestR3_SRV02_WSStreamPreservesDeltaActivityDeltaOrder(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	tok, err := signJWT(key)
	if err != nil {
		t.Fatalf("signJWT: %v", err)
	}
	srv := &Server{
		ctx:      ctx,
		m:        &Manager{},
		jwtKey:   key,
		deltaHub: NewDeltaHub(),
		engine:   &Engine{bc: NewBroadcaster()},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/ws", srv.wsStream)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/ws?token=" + tok
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer conn.Close()

	if err := conn.WriteJSON(wsControlMsg{Op: "sub", Channel: "conv:7"}); err != nil {
		t.Fatalf("ws sub: %v", err)
	}
	var ack wsOutbound
	if err := conn.ReadJSON(&ack); err != nil {
		t.Fatalf("read sub ack: %v", err)
	}
	if ack.Event != "subscribed" {
		t.Fatalf("unexpected ack: %+v", ack)
	}

	// Fire a rapid multi-turn burst on conv:7.
	srv.deltaHub.Publish("conv:7", DeltaMsg{Event: "delta", Data: DeltaFrame{Worker: "helper", Kind: "text", Text: "turn1-a"}})
	srv.deltaHub.Publish("conv:7", DeltaMsg{Event: "delta", Data: DeltaFrame{Worker: "helper", Kind: "text", Text: "turn1-b"}})
	srv.deltaHub.Publish("conv:7", DeltaMsg{Event: "activity", Data: ActivityDTO{Seq: 1, Worker: "helper", Kind: "text", Summary: "turn1"}})
	srv.deltaHub.Publish("conv:7", DeltaMsg{Event: "delta", Data: DeltaFrame{Worker: "helper", Kind: "text", Text: "turn2-a"}})
	srv.deltaHub.Publish("conv:7", DeltaMsg{Event: "delta", Data: DeltaFrame{Worker: "helper", Kind: "text", Text: "turn2-b"}})

	type rawMsg struct {
		Channel string          `json:"channel"`
		Event   string          `json:"event"`
		Data    json.RawMessage `json:"data"`
	}
	var flat []rawMsg
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var gotTurn2 strings.Builder
	seenActivity := false
	for !seenActivity || gotTurn2.String() != "turn2-aturn2-b" {
		var envelope rawMsg
		if err := conn.ReadJSON(&envelope); err != nil {
			t.Fatalf("read ws frame: %v (flat=%+v)", err, flat)
		}
		var batch []rawMsg
		if envelope.Event == "batch" {
			if err := json.Unmarshal(envelope.Data, &batch); err != nil {
				t.Fatalf("unmarshal batch: %v", err)
			}
		} else {
			batch = []rawMsg{envelope}
		}
		for _, item := range batch {
			flat = append(flat, item)
			switch item.Event {
			case "activity":
				seenActivity = true
			case "delta":
				var df DeltaFrame
				if err := json.Unmarshal(item.Data, &df); err != nil {
					t.Fatalf("unmarshal delta: %v", err)
				}
				if seenActivity {
					gotTurn2.WriteString(df.Text)
				} else if strings.Contains(df.Text, "turn2") {
					t.Fatalf("delta2 leapfrogged ahead of activity1: text=%q frames=%+v", df.Text, flat)
				}
			}
		}
	}

	// Verify exact pre-activity text as well.
	var gotTurn1 strings.Builder
	for _, item := range flat {
		if item.Event == "activity" {
			break
		}
		if item.Event == "delta" {
			var df DeltaFrame
			_ = json.Unmarshal(item.Data, &df)
			gotTurn1.WriteString(df.Text)
		}
	}
	if gotTurn1.String() != "turn1-aturn1-b" {
		t.Fatalf("pre-activity delta = %q, want 'turn1-aturn1-b'", gotTurn1.String())
	}
}

// R3-SRV-03: A timeout task that finishes done or failed and is later revived
// must start a fresh deadlineCoordinator that settles the task at timeout.
func TestR3_SRV03_RevivedDoneOrFailedTaskStartsFreshDeadlineCoordinator(t *testing.T) {
	for _, terminal := range []string{"done", "failed"} {
		t.Run(terminal, func(t *testing.T) {
			m, err := NewManager(t.TempDir(), "")
			if err != nil {
				db.SkipPGUnavailable(t, err)
			}
			defer m.Close()

			task, err := m.CreateTask("r3-srv-03 revive "+terminal, "verify fresh deadline coordinator", nil, 1, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

			if _, err := m.StampTaskFirstRun(task.ID); err != nil {
				t.Fatal(err)
			}
			if err := m.SetTaskStatus(task.ID, "running"); err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithCancel(context.Background())
			e := NewEngine(m)
			e.debounce = time.Hour // keep normal plannerLoop quiet; only settleTask runs final planner round
			e.deadlinePollOverride = 20 * time.Millisecond
			planner := agent.NewPlanner(r3StubProvider{text: "not done yet"}, "stub", m.dir, nil, 4096, 2)
			worker := agent.NewWorker(r3StubProvider{text: "ok"}, "stub", m.dir, nil, 4096, 2)
			e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
				return planner, worker
			})
			s := &Server{
				m:          m,
				engine:     e,
				ctx:        ctx,
				chatBusy:   map[string]bool{},
				chatCancel: map[string]context.CancelCauseFunc{},
			}
			defer func() {
				cancel()
				_ = e.Wait(context.Background())
			}()

			// Start initial coordinator (first run).
			e.startDeadlineCoordinator(ctx, task)
			if _, ok := e.coordStarted.Load(task.ID); !ok {
				t.Fatal("initial deadlineCoordinator did not register coordStarted")
			}

			// Task finishes done/failed and retires its runtime loops.
			if err := m.SetTaskStatus(task.ID, terminal); err != nil {
				t.Fatal(err)
			}
			e.retireTaskLoops(task.ID)
			if err := e.waitRetiringTask(ctx, task.ID); err != nil {
				t.Fatalf("waitRetiringTask: %v", err)
			}
			if _, ok := e.coordStarted.Load(task.ID); ok {
				t.Fatalf("coordStarted still set after task finished %q and retired", terminal)
			}

			// Add an open goal (just as addGoal/editGoal does before reviving a finished task)
			// so the goalless fast-path does not immediately re-settle the task to done.
			if _, err := task.Store.AddGoal(map[string]any{"text": "verify timeout after revival"}, "user"); err != nil {
				t.Fatalf("AddGoal: %v", err)
			}
			// Persist an expired deadline so ApplyTaskAdmission reloads it and the
			// revived deadlineCoordinator fires settleTask immediately.
			if _, err := m.pg.Exec(`UPDATE tasks SET deadline_at = now() - interval '2 seconds' WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
				t.Fatalf("update deadline_at: %v", err)
			}

			// Revive via admitTask (the exact path used by addGoal/editGoal -> reviveTask).
			queued, err := s.admitTask(task, "resume")
			if err != nil {
				t.Fatalf("admitTask revive from %s: %v", terminal, err)
			}
			if queued {
				t.Fatalf("revived task unexpectedly queued")
			}

			// The fresh deadlineCoordinator must fire settleTask and transition the task to timeout.
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if m.TaskStatus(task.ID) == "timeout" {
					return
				}
				time.Sleep(25 * time.Millisecond)
			}
			t.Fatalf("revived %s task did not time out; final status=%q settling=%v",
				terminal, m.TaskStatus(task.ID), e.isSettling(task.ID))
		})
	}
}

// R3-SRV-04 (1): If s.engine.Wait(ctx) times out during shutdown, Server.Wait
// must still close s.mcpPool and s.txStore instead of leaking subprocesses/files.
func TestR3_SRV04_ServerWaitClosesPoolAndTranscriptOnEngineTimeout(t *testing.T) {
	e := NewEngine(nil)
	unblock := make(chan struct{})
	e.deleteMu.RLock()
	rt := e.registerTaskRoutines(context.Background(), "77", 1)
	e.deleteMu.RUnlock()
	runTaskRoutine(rt, func(context.Context) {
		<-unblock
	})
	defer close(unblock)

	fakeClient := &r3FakeMCPClient{}
	pool := &mcpPool{
		entries: map[int64]*pooledMCPEntry{
			1: {id: 1, client: fakeClient},
		},
	}
	s := &Server{
		m:        &Manager{dir: t.TempDir()},
		engine:   e,
		mcpPool:  pool,
		chatBusy: map[string]bool{},
	}
	// Initialize shared transcript store so we can confirm Server.Wait closes it.
	if tx := s.sharedTranscriptStore(); tx == nil {
		t.Fatal("expected non-nil transcript store")
	}

	waitCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := s.Wait(waitCtx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Server.Wait err = %v, want DeadlineExceeded", err)
	}
	if fakeClient.closed.Load() != 1 {
		t.Fatalf("mcpPool client close count = %d, want 1", fakeClient.closed.Load())
	}
	pool.mu.Lock()
	poolClosed := pool.closed
	poolEntries := len(pool.entries)
	pool.mu.Unlock()
	if !poolClosed || poolEntries != 0 {
		t.Fatalf("mcpPool not closed/cleared on engine timeout: closed=%v entries=%d", poolClosed, poolEntries)
	}
	s.txMu.Lock()
	txLeft := s.txStore
	s.txMu.Unlock()
	if txLeft != nil {
		t.Fatal("transcript store was not closed when engine.Wait timed out")
	}
}

// R3-SRV-04 (2): Active chat/conversation turns tracked in s.chatBusy must block
// Server.Wait until they finish (or ctx cancels), and cleanup still runs in both cases.
func TestR3_SRV04_ServerWaitDrainsActiveChatTurns(t *testing.T) {
	t.Run("waits_for_turn_finish", func(t *testing.T) {
		fakeClient := &r3FakeMCPClient{}
		pool := &mcpPool{
			entries: map[int64]*pooledMCPEntry{
				1: {id: 1, client: fakeClient},
			},
		}
		s := &Server{
			m:        &Manager{dir: t.TempDir()},
			engine:   NewEngine(nil),
			mcpPool:  pool,
			chatBusy: map[string]bool{"conv-42": true},
		}
		_ = s.sharedTranscriptStore()

		waitDone := make(chan error, 1)
		go func() {
			waitDone <- s.Wait(context.Background())
		}()

		select {
		case err := <-waitDone:
			t.Fatalf("Server.Wait returned early (%v) while chat turn was still busy", err)
		case <-time.After(80 * time.Millisecond):
		}
		// While waiting, mcpPool must not have been torn down yet.
		if fakeClient.closed.Load() != 0 {
			t.Fatal("mcpPool closed before active chat turn finished")
		}

		// Finish the active chat turn.
		s.chatMu.Lock()
		delete(s.chatBusy, "conv-42")
		s.chatMu.Unlock()

		select {
		case err := <-waitDone:
			if err != nil {
				t.Fatalf("Server.Wait err = %v, want nil", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Server.Wait did not unblock after chat turn finished")
		}
		if fakeClient.closed.Load() != 1 {
			t.Fatalf("mcpPool client close count = %d, want 1", fakeClient.closed.Load())
		}
		s.txMu.Lock()
		txLeft := s.txStore
		s.txMu.Unlock()
		if txLeft != nil {
			t.Fatal("transcript store was not closed after chat turn drained")
		}
	})

	t.Run("respects_ctx_cancel_and_still_cleans_up", func(t *testing.T) {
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
			chatBusy: map[string]bool{"task-99": true},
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
		s.txMu.Lock()
		txLeft := s.txStore
		s.txMu.Unlock()
		if txLeft != nil {
			t.Fatal("transcript store was not closed when chat drain timed out")
		}
	})
}

// R3-SRV-05: startFindingRetest must register chatBusy and chatCancel atomically
// under chatMu so a concurrent Stop or Delete never observes chatBusy==true with
// chatCancel==nil.
func TestR3_SRV05_StartFindingRetestRegistersCancelAtomically(t *testing.T) {
	s, fid := newRetestServer(t)

	providerCancelled := make(chan struct{})
	var cancelOnce sync.Once
	setRetestProvider(s, retestProvider{
		complete: func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			<-ctx.Done()
			cancelOnce.Do(func() { close(providerCancelled) })
			return llm.Message{}, "", llm.Usage{}, ctx.Err()
		},
	})

	// Concurrently poll chatMu while startFindingRetest executes to verify the
	// invariant: whenever chatBusy[k] is true, chatCancel[k] must be non-nil.
	stopMonitor := make(chan struct{})
	var invariantViolation atomic.Bool
	var monWG sync.WaitGroup
	monWG.Add(1)
	go func() {
		defer monWG.Done()
		for {
			select {
			case <-stopMonitor:
				return
			default:
			}
			s.chatMu.Lock()
			for k, busy := range s.chatBusy {
				if busy && s.chatCancel[k] == nil {
					invariantViolation.Store(true)
				}
			}
			s.chatMu.Unlock()
		}
	}()

	w := retestRequest(s.startFindingRetest, http.MethodPost, fid, `{"notes":"verify atomic cancel"}`)
	close(stopMonitor)
	monWG.Wait()

	if invariantViolation.Load() {
		t.Fatal("observed chatBusy==true with chatCancel==nil during startFindingRetest")
	}
	if w.Code != http.StatusAccepted {
		t.Fatalf("startFindingRetest status=%d body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		Retest struct {
			ID             int64 `json:"id"`
			ConversationID int64 `json:"conversation_id"`
		} `json:"retest"`
		Created bool `json:"created"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Created || resp.Retest.ConversationID <= 0 {
		t.Fatalf("unexpected startFindingRetest response: %s", w.Body.String())
	}

	// An immediate Stop request must see the registered cancel func and return "stopping".
	stopReq := httptest.NewRequest(http.MethodPost, "/api/conversations/"+strconv.FormatInt(resp.Retest.ConversationID, 10)+"/stop", nil)
	stopReq.SetPathValue("id", strconv.FormatInt(resp.Retest.ConversationID, 10))
	stopW := httptest.NewRecorder()
	s.pgStopConversation(stopW, stopReq)
	if stopW.Code != http.StatusOK {
		t.Fatalf("pgStopConversation status=%d body=%s", stopW.Code, stopW.Body.String())
	}
	if !strings.Contains(stopW.Body.String(), `"stopping"`) {
		t.Fatalf("pgStopConversation body=%s, want status=stopping (not idle)", stopW.Body.String())
	}

	waitRetestIdle(t, s)

	// Confirm the retest record sealed as stopped (not stuck pending/running).
	r, err := s.m.pg.FindingRetestForConversation(context.Background(), resp.Retest.ConversationID)
	if err != nil {
		t.Fatal(err)
	}
	if r == nil || r.Status != "stopped" {
		t.Fatalf("retest after immediate stop = %+v, want status=stopped", r)
	}
}
