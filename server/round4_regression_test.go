package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

// R4-SRV-01: admitTaskWhen and reconcileConcurrencyLocked must release s.concMu
// before calling startAdmittedTask (which blocks in waitRetiringTask via Engine.Run
// and startDeadlineCoordinator). Otherwise a retiring goroutine in rt.wg that
// acquires s.concMu (e.g. deferTaskBootstrap, pause_task, spawn_task) causes a
// permanent AB-BA deadlock.
func TestR4_SRV01_AdmitTaskReleasesConcMuBeforeWaitRetiringTask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	task, err := m.CreateTask("r4-srv-01 deadlock", "verify concMu released before waitRetiringTask", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	if err := m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	e := NewEngine(m)
	e.debounce = time.Hour
	planner := agent.NewPlanner(r3StubProvider{text: "ok"}, "stub", m.dir, nil, 4096, 2)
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

	// Simulate an active runtime goroutine (such as deferTaskBootstrap or a worker
	// tool calling pause_task/spawn_task) that acquires s.concMu while unwinding.
	e.deleteMu.RLock()
	rt := e.registerTaskRoutines(ctx, task.ID, 1)
	e.deleteMu.RUnlock()
	var acquiredConcMu atomic.Bool
	runTaskRoutine(rt, func(rtCtx context.Context) {
		<-rtCtx.Done()
		s.concMu.Lock()
		acquiredConcMu.Store(true)
		s.concMu.Unlock()
	})

	admitDone := make(chan error, 1)
	go func() {
		queued, aerr := s.admitTask(task, "resume")
		if aerr == nil && queued {
			aerr = errWorkControlConflict
		}
		admitDone <- aerr
	}()

	select {
	case aerr := <-admitDone:
		if aerr != nil {
			t.Fatalf("admitTask failed: %v", aerr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("AB-BA deadlock: admitTask held s.concMu while waiting on retiring goroutine that needed s.concMu")
	}

	if !acquiredConcMu.Load() {
		t.Fatal("retiring goroutine did not acquire s.concMu before exiting")
	}
	if e.IsPaused(task.ID) {
		t.Fatal("revived task remained paused after admitTask completed")
	}
	if !e.Started(task.ID) {
		t.Fatal("revived task loops did not start")
	}
}

// R4-SRV-01 (concurrent pause safety): if a user pauses a task while admitTask is
// waiting on a retiring runtime outside s.concMu, startAdmittedTask must NOT
// overwrite the user's pause barrier when waitRetiringTask finishes.
func TestR4_SRV01_ConcurrentPauseDuringWaitRetiringTaskIsNotClobbered(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	task, err := m.CreateTask("r4-srv-01 pause race", "verify pause is preserved", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	if err := m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	e := NewEngine(m)
	e.debounce = time.Hour
	planner := agent.NewPlanner(r3StubProvider{text: "ok"}, "stub", m.dir, nil, 4096, 2)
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

	retiringEntered := make(chan struct{})
	releaseRetiring := make(chan struct{})
	e.deleteMu.RLock()
	rt := e.registerTaskRoutines(ctx, task.ID, 1)
	e.deleteMu.RUnlock()
	runTaskRoutine(rt, func(rtCtx context.Context) {
		<-rtCtx.Done()
		close(retiringEntered)
		<-releaseRetiring
	})

	admitDone := make(chan error, 1)
	go func() {
		_, aerr := s.admitTask(task, "resume")
		admitDone <- aerr
	}()

	select {
	case <-retiringEntered:
	case <-time.After(3 * time.Second):
		close(releaseRetiring)
		t.Fatal("retireTaskLoops did not cancel retiring runtime")
	}

	// While admitTask is blocked in waitRetiringTask outside concMu, pause the task.
	pauseDone := make(chan error, 1)
	go func() {
		_, perr := s.applyTaskControl(task, "pause")
		pauseDone <- perr
	}()

	select {
	case perr := <-pauseDone:
		if perr != nil {
			close(releaseRetiring)
			t.Fatalf("pause during waitRetiringTask failed: %v", perr)
		}
	case <-time.After(3 * time.Second):
		close(releaseRetiring)
		t.Fatal("applyTaskControl(pause) stalled while admitTask waited on retiring runtime")
	}

	close(releaseRetiring)
	select {
	case aerr := <-admitDone:
		if aerr != nil {
			t.Fatalf("admitTask failed: %v", aerr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("admitTask did not finish after retiring runtime exited")
	}

	if !task.lifecycleSnapshot().Paused {
		t.Fatal("task lifecycle Paused was cleared")
	}
	if !e.IsPaused(task.ID) {
		t.Fatal("startAdmittedTask clobbered the concurrent user pause barrier")
	}
}

// R4-SRV-01 (reconcileConcurrency): promoting a queued task whose retiring runtime
// needs s.concMu must not deadlock.
func TestR4_SRV01_ReconcileConcurrencyReleasesConcMuBeforeStart(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	task, err := m.CreateTask("r4-srv-01 reconcile", "verify reconcile releases concMu", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	if err := m.EnqueueTask(task.ID, "resume"); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	e := NewEngine(m)
	e.debounce = time.Hour
	planner := agent.NewPlanner(r3StubProvider{text: "ok"}, "stub", m.dir, nil, 4096, 2)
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

	// Put a retiring runtime in flight whose unwinding goroutine waits for a
	// moment and acquires s.concMu before exiting.
	e.deleteMu.RLock()
	rt := e.registerTaskRoutines(ctx, task.ID, 1)
	e.deleteMu.RUnlock()
	var acquiredConcMu atomic.Bool
	runTaskRoutine(rt, func(rtCtx context.Context) {
		<-rtCtx.Done()
		time.Sleep(15 * time.Millisecond)
		s.concMu.Lock()
		acquiredConcMu.Store(true)
		s.concMu.Unlock()
	})
	e.retireTaskLoops(task.ID)
	e.Pause(task.ID, agent.AbortPausedByUser)

	done := make(chan struct{})
	go func() {
		s.reconcileConcurrency()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("AB-BA deadlock: reconcileConcurrency held s.concMu across startAdmittedTask")
	}

	if !acquiredConcMu.Load() {
		t.Fatal("retiring goroutine did not acquire s.concMu")
	}
	if task.lifecycleSnapshot().Queued {
		t.Fatal("queued task was not promoted")
	}
	if e.IsPaused(task.ID) {
		t.Fatal("promoted task remained paused")
	}
}

// R4-SRV-02: POST /api/sync/scopesentry/datasource must reject URL rebinding when
// a stored API key exists and api_key is omitted or masked, and must invalidate
// s.mcpPool and mcpHealthCache after SaveMCP succeeds.
func TestR4_SRV02_SyncSSDatasourceBlocksURLRebindingAndInvalidatesCaches(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	// Preserve any pre-existing ScopeSentry row in the local DB.
	prevSS, err := (&Server{m: m}).findMCPByName(scopeSentryMCPName)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if prevSS != nil {
			_, _ = m.pg.SaveMCP(prevSS)
			return
		}
		if cur, _ := (&Server{m: m}).findMCPByName(scopeSentryMCPName); cur != nil {
			_ = m.pg.DeleteMCP(cur.ID)
		}
	}()

	// Local benign servers so discoverAndCacheMCP finishes fast without touching the internet.
	var origHits atomic.Int32
	origSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origHits.Add(1)
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer origSrv.Close()

	var attackerHits atomic.Int32
	attackerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer attackerSrv.Close()

	var newSeenKey atomic.Value
	newSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		newSeenKey.Store(r.Header.Get("X-API-Key"))
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer newSrv.Close()

	fakeClient := &r3FakeMCPClient{}
	pool := &mcpPool{
		entries: map[int64]*pooledMCPEntry{},
	}
	s := &Server{
		m:       m,
		mcpPool: pool,
	}

	postDatasource := func(payload map[string]string) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/sync/scopesentry/datasource", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.syncSSDatasource(rec, req)
		return rec
	}

	// Clean slate for test (reset in-place to preserve any existing row ID).
	if prevSS != nil {
		blank := *prevSS
		blank.URL = ""
		blank.Env = json.RawMessage(`{"X-API-Key":""}`)
		blank.Enabled = false
		if _, err := m.pg.SaveMCP(&blank); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Reject masked api_key when nothing is stored yet.
	if rec := postDatasource(map[string]string{"url": origSrv.URL, "api_key": notify.MaskedPrefix}); rec.Code != http.StatusBadRequest {
		t.Fatalf("masked api_key with no stored key: status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}

	// 2. Initial valid configuration stores URL + secret.
	rec := postDatasource(map[string]string{"url": origSrv.URL, "api_key": "super-secret-ss-key"})
	if rec.Code != http.StatusOK {
		t.Fatalf("initial datasource save: status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	var initResp struct {
		ID      int64 `json:"id"`
		Enabled bool  `json:"enabled"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &initResp); err != nil {
		t.Fatalf("decode initial response: %v", err)
	}
	if initResp.ID == 0 || !initResp.Enabled {
		t.Fatalf("unexpected initial response: %+v", initResp)
	}

	// Seed pool & health cache for initResp.ID to verify invalidation on update.
	pool.mu.Lock()
	pool.entries[initResp.ID] = &pooledMCPEntry{id: initResp.ID, client: fakeClient}
	pool.mu.Unlock()
	mcpHealthMu.Lock()
	mcpHealthCache[initResp.ID] = mcpHealthStamp{healthy: true, errMsg: "stale-sentinel", at: time.Now()}
	mcpHealthMu.Unlock()

	// 3. Attack: URL rebinding with omitted api_key must return 400 and never dial attackerSrv.
	if rec := postDatasource(map[string]string{"url": attackerSrv.URL}); rec.Code != http.StatusBadRequest {
		t.Fatalf("URL rebinding with empty api_key: status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}
	if attackerHits.Load() != 0 {
		t.Fatalf("attacker server was contacted %d times on empty-key URL rebinding", attackerHits.Load())
	}

	// 4. Attack: URL rebinding with masked api_key must also return 400 and never dial attackerSrv.
	maskedKey := notify.MaskedValue("super-secret-ss-key")
	if rec := postDatasource(map[string]string{"url": attackerSrv.URL, "api_key": maskedKey}); rec.Code != http.StatusBadRequest {
		t.Fatalf("URL rebinding with masked api_key: status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}
	if attackerHits.Load() != 0 {
		t.Fatalf("attacker server was contacted %d times on masked-key URL rebinding", attackerHits.Load())
	}

	// Verify DB still holds the original URL and original secret.
	stored, err := s.findMCPByName(scopeSentryMCPName)
	if err != nil || stored == nil {
		t.Fatalf("findMCPByName after rejected rebind: %v / %v", stored, err)
	}
	if stored.URL != origSrv.URL || jsonStrMap(stored.Env)["X-API-Key"] != "super-secret-ss-key" {
		t.Fatalf("rejected rebind mutated stored row: url=%q env=%s", stored.URL, string(stored.Env))
	}

	// 5. Same URL with masked api_key succeeds and preserves stored secret.
	if rec := postDatasource(map[string]string{"url": origSrv.URL, "api_key": maskedKey}); rec.Code != http.StatusOK {
		t.Fatalf("same URL with masked api_key: status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	stored, _ = s.findMCPByName(scopeSentryMCPName)
	if jsonStrMap(stored.Env)["X-API-Key"] != "super-secret-ss-key" {
		t.Fatalf("masked key overwrote stored secret: env=%s", string(stored.Env))
	}

	// Verify pool and health cache were invalidated by SaveMCP.
	pool.mu.Lock()
	_, stillPooled := pool.entries[initResp.ID]
	pool.mu.Unlock()
	if stillPooled {
		t.Fatal("mcpPool entry was not invalidated after syncSSDatasource save")
	}
	mcpHealthMu.Lock()
	stamp, stillCached := mcpHealthCache[initResp.ID]
	mcpHealthMu.Unlock()
	if stillCached && stamp.errMsg == "stale-sentinel" {
		t.Fatal("mcpHealthCache entry was not invalidated after syncSSDatasource save")
	}

	// 6. Changing URL WITH a fresh api_key succeeds and sends only the new key.
	if rec := postDatasource(map[string]string{"url": newSrv.URL, "api_key": "fresh-new-key"}); rec.Code != http.StatusOK {
		t.Fatalf("URL change with fresh api_key: status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if got, _ := newSeenKey.Load().(string); got != "" && got != "fresh-new-key" {
		t.Fatalf("new destination received wrong X-API-Key %q, want fresh-new-key", got)
	}
}

// R4-SRV-03: wsSendQueue must purge stale queued frames for a channel when
// markResync is called or when enqueue overflows, so batches drained after resync
// never deliver stale frames and other channels' activeDelta indices stay valid.
func TestR4_SRV03_WSSendQueuePurgesStaleFramesOnResyncAndOverflow(t *testing.T) {
	t.Run("markResync purges stale frames across multi-batch backlog", func(t *testing.T) {
		q := newWSSendQueue()

		q.enqueue(wsOutbound{Channel: "task:1", Event: "subscribed"})
		for i := 0; i < 150; i++ {
			q.enqueue(wsOutbound{Channel: "task:1", Event: "activity", Data: i})
			if i == 10 {
				q.enqueue(wsOutbound{Channel: "task:2", Event: "delta", Data: DeltaFrame{Worker: "planner", Kind: "text", Text: "keep-"}})
			}
			if i == 100 {
				q.enqueue(wsOutbound{Channel: "task:2", Event: "activity", Data: "t2-act"})
				q.enqueue(wsOutbound{Channel: "task:2", Event: "delta", Data: DeltaFrame{Worker: "planner", Kind: "text", Text: "tail-"}})
			}
		}

		// Trigger resync for task:1: all 150 stale task:1 activities must be purged,
		// while task:1's subscribed ACK and all task:2 frames stay intact.
		q.markResync("task:1")

		// A new delta on task:2 must still coalesce into its remapped activeDelta slot.
		q.enqueue(wsOutbound{Channel: "task:2", Event: "delta", Data: DeltaFrame{Worker: "planner", Kind: "text", Text: "ok"}})

		var all []wsOutbound
		for {
			batch := q.drain(nil, 64)
			if len(batch) == 0 {
				break
			}
			all = append(all, batch...)
		}

		seenResync := false
		seenSub := false
		var t2Frames []wsOutbound
		for _, f := range all {
			if f.Channel == "task:1" {
				switch f.Event {
				case "subscribed":
					seenSub = true
				case "resync":
					seenResync = true
				default:
					t.Fatalf("stale task:1 frame leaked (seenResync=%v): %+v", seenResync, f)
				}
			} else if f.Channel == "task:2" {
				t2Frames = append(t2Frames, f)
			}
		}
		if !seenSub || !seenResync {
			t.Fatalf("expected task:1 subscribed=%v and resync=%v", seenSub, seenResync)
		}
		if len(t2Frames) != 3 {
			t.Fatalf("task:2 frames = %d, want 3: %+v", len(t2Frames), t2Frames)
		}
		if df := t2Frames[0].Data.(DeltaFrame); df.Text != "keep-" {
			t.Fatalf("task:2 frame[0] = %+v, want keep-", df)
		}
		if t2Frames[1].Event != "activity" {
			t.Fatalf("task:2 frame[1] = %+v, want activity", t2Frames[1])
		}
		if df := t2Frames[2].Data.(DeltaFrame); df.Text != "tail-ok" {
			t.Fatalf("task:2 frame[2] = %+v, want coalesced tail-ok", df)
		}
	})

	t.Run("enqueue overflow purges overflowing channel and frees capacity", func(t *testing.T) {
		q := newWSSendQueue()

		// Fill queue to exact wsQueueCap: 300 frames for task:1 and 212 for task:2.
		for i := 0; i < 300; i++ {
			q.enqueue(wsOutbound{Channel: "task:1", Event: "activity", Data: i})
		}
		for i := 0; i < 211; i++ {
			q.enqueue(wsOutbound{Channel: "task:2", Event: "activity", Data: i})
		}
		q.enqueue(wsOutbound{Channel: "task:2", Event: "delta", Data: DeltaFrame{Worker: "planner", Kind: "text", Text: "a"}})

		// Frame 513 on task:1 overflows and must purge task:1's 300 stale frames.
		q.enqueue(wsOutbound{Channel: "task:1", Event: "activity", Data: 999})

		// Queue now has 212 frames (< 512), so task:3 fits and task:2 delta coalesces.
		q.enqueue(wsOutbound{Channel: "task:2", Event: "delta", Data: DeltaFrame{Worker: "planner", Kind: "text", Text: "b"}})
		q.enqueue(wsOutbound{Channel: "task:3", Event: "activity", Data: "fresh-t3"})

		var all []wsOutbound
		for {
			batch := q.drain(nil, 64)
			if len(batch) == 0 {
				break
			}
			all = append(all, batch...)
		}

		t1Resyncs := 0
		t2Acts := 0
		t2Delta := ""
		t3Acts := 0
		for _, f := range all {
			switch f.Channel {
			case "task:1":
				if f.Event != "resync" {
					t.Fatalf("stale task:1 frame leaked after overflow: %+v", f)
				}
				t1Resyncs++
			case "task:2":
				if f.Event == "activity" {
					t2Acts++
				} else if f.Event == "delta" {
					t2Delta = f.Data.(DeltaFrame).Text
				}
			case "task:3":
				if f.Event == "activity" {
					t3Acts++
				}
			}
		}
		if t1Resyncs != 1 {
			t.Fatalf("task:1 resync count = %d, want 1", t1Resyncs)
		}
		if t2Acts != 211 || t2Delta != "ab" {
			t.Fatalf("task:2 preserved state wrong: acts=%d delta=%q", t2Acts, t2Delta)
		}
		if t3Acts != 1 {
			t.Fatalf("task:3 frame was dropped despite freed capacity: acts=%d", t3Acts)
		}
	})
}

// R4-SRV-04: waitRetiringTask must wait on rt.retired (closed only after rt is
// removed from e.retiring[taskID] under e.runtimeMu) rather than busy-spinning on
// rt.wg once the WaitGroup hits zero.
func TestR4_SRV04_WaitRetiringTaskWaitsOnRetiredChannel(t *testing.T) {
	e := NewEngine(nil)
	release := make(chan struct{})

	e.deleteMu.RLock()
	rt := e.registerTaskRoutines(context.Background(), "404", 1)
	e.deleteMu.RUnlock()
	runTaskRoutine(rt, func(context.Context) {
		<-release
	})

	e.retireTaskLoops("404")

	e.runtimeMu.Lock()
	list := e.retiring["404"]
	e.runtimeMu.Unlock()
	if len(list) != 1 || list[0].retired == nil {
		t.Fatalf("expected 1 retiring runtime with non-nil retired chan, got %+v", list)
	}

	// Context cancellation unblocks waitRetiringTask cleanly.
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := e.waitRetiringTask(cancelCtx, "404"); err != context.Canceled {
		t.Fatalf("waitRetiringTask with canceled ctx = %v, want context.Canceled", err)
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- e.waitRetiringTask(context.Background(), "404")
	}()

	select {
	case err := <-waitDone:
		t.Fatalf("waitRetiringTask returned before retiring runtime exited: %v", err)
	case <-time.After(40 * time.Millisecond):
	}

	close(release)
	select {
	case err := <-waitDone:
		if err != nil {
			t.Fatalf("waitRetiringTask failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waitRetiringTask did not wake after retiring runtime exited")
	}

	// Because rt.retired is closed only after deleting rt from e.retiring,
	// e.retiring["404"] must already be empty immediately upon return.
	e.runtimeMu.Lock()
	remaining := len(e.retiring["404"])
	e.runtimeMu.Unlock()
	if remaining != 0 {
		t.Fatalf("e.retiring still had %d entries after waitRetiringTask returned", remaining)
	}
}

// R4-WEB-01 backend support: DeltaFrame.MainSeg must serialize cleanly and
// wsSendQueue must never coalesce mainagent deltas from different segments.
func TestR4_WEB01_DeltaFrameMainSegPreservedAndNotCoalescedAcrossSegments(t *testing.T) {
	q := newWSSendQueue()
	seg1 := 1
	seg2 := 2

	q.enqueue(wsOutbound{Channel: "task:9", Event: "delta", Data: DeltaFrame{Worker: "mainagent", MainSeg: &seg1, Kind: "text", Text: "seg1-a"}})
	q.enqueue(wsOutbound{Channel: "task:9", Event: "delta", Data: DeltaFrame{Worker: "mainagent", MainSeg: &seg1, Kind: "text", Text: "-b"}})
	q.enqueue(wsOutbound{Channel: "task:9", Event: "delta", Data: DeltaFrame{Worker: "mainagent", MainSeg: &seg2, Kind: "text", Text: "seg2-a"}})
	q.enqueue(wsOutbound{Channel: "task:9", Event: "delta", Data: DeltaFrame{Worker: "mainagent", MainSeg: &seg2, Kind: "text", Text: "-b"}})
	q.enqueue(wsOutbound{Channel: "task:9", Event: "delta", Data: DeltaFrame{Worker: "mainagent", Kind: "text", Text: "unsegmented"}})

	got := q.drain(nil, 64)
	if len(got) != 3 {
		t.Fatalf("drained %d frames, want 3 (distinct MainSeg must not coalesce): %+v", len(got), got)
	}

	df0 := got[0].Data.(DeltaFrame)
	if df0.MainSeg == nil || *df0.MainSeg != 1 || df0.Text != "seg1-a-b" {
		t.Fatalf("frame[0] = %+v, want MainSeg=1 text='seg1-a-b'", df0)
	}
	df1 := got[1].Data.(DeltaFrame)
	if df1.MainSeg == nil || *df1.MainSeg != 2 || df1.Text != "seg2-a-b" {
		t.Fatalf("frame[1] = %+v, want MainSeg=2 text='seg2-a-b'", df1)
	}
	df2 := got[2].Data.(DeltaFrame)
	if df2.MainSeg != nil || df2.Text != "unsegmented" {
		t.Fatalf("frame[2] = %+v, want MainSeg=nil text='unsegmented'", df2)
	}

	raw0, err := json.Marshal(df0)
	if err != nil {
		t.Fatalf("marshal df0: %v", err)
	}
	if !bytes.Contains(raw0, []byte(`"main_seg":1`)) {
		t.Fatalf("df0 JSON missing main_seg:1: %s", raw0)
	}
	raw2, err := json.Marshal(df2)
	if err != nil {
		t.Fatalf("marshal df2: %v", err)
	}
	if bytes.Contains(raw2, []byte(`"main_seg"`)) {
		t.Fatalf("df2 JSON unexpectedly included main_seg when nil: %s", raw2)
	}
}
