package server

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
)

// With no configuration at all, the resolved result must be all zeros — i.e. the
// built-in defaults of the SDK and task_llm, byte-for-byte identical to before the "configurable retries" feature landed.
func TestResolveRetryUnconfigured(t *testing.T) {
	got := resolveRetry(db.RetryOverride{}, db.LLMRetryPolicy{})
	if got != (agent.RetryConfig{}) {
		t.Fatalf("resolveRetry=%+v, want zero", got)
	}
	retries, backoff := sameProviderRetryPolicy(got)
	if retries != sameProviderStreamRetries {
		t.Fatalf("retries=%d, want %d", retries, sameProviderStreamRetries)
	}
	if d := backoff(1); d != time.Second {
		t.Fatalf("backoff(1)=%v, want 1s (the default ladder)", d)
	}
}

// The global policy applies to a profile that overrides nothing.
func TestResolveRetryFromGlobal(t *testing.T) {
	pol := db.LLMRetryPolicy{
		Connect: db.RetryRule{Attempts: 5, IntervalMS: 2000},
		Empty:   db.RetryRule{Attempts: -1},
		Stream:  db.RetryRule{Attempts: 4, IntervalMS: 1500},
	}
	got := resolveRetry(db.RetryOverride{}, pol)
	want := agent.RetryConfig{
		ConnectAttempts: 5, ConnectInterval: 2 * time.Second,
		EmptyAttempts:  -1,
		StreamAttempts: 4, StreamInterval: 1500 * time.Millisecond,
	}
	if got != want {
		t.Fatalf("resolveRetry=%+v, want %+v", got, want)
	}
	retries, backoff := sameProviderRetryPolicy(got)
	if retries != 4 {
		t.Fatalf("retries=%d, want 4", retries)
	}
	for _, attempt := range []int{0, 3} {
		if d := backoff(attempt); d != 1500*time.Millisecond {
			t.Fatalf("backoff(%d)=%v, want a fixed 1.5s", attempt, d)
		}
	}
}

// A profile override wins field by field: the pinned count replaces the global
// one, while the interval it left alone still comes from the global policy.
func TestResolveRetryProfileOverridesPerField(t *testing.T) {
	pol := db.LLMRetryPolicy{
		Connect: db.RetryRule{Attempts: 5, IntervalMS: 2000},
		Stream:  db.RetryRule{Attempts: 4, IntervalMS: 1500},
	}
	over := db.RetryOverride{
		Connect: db.RetryRule{Attempts: 1},
		Stream:  db.RetryRule{IntervalMS: 250},
	}
	got := resolveRetry(over, pol)
	if got.ConnectAttempts != 1 || got.ConnectInterval != 2*time.Second {
		t.Fatalf("connect=%d/%v, want 1 attempt inheriting the 2s interval", got.ConnectAttempts, got.ConnectInterval)
	}
	if got.StreamAttempts != 4 || got.StreamInterval != 250*time.Millisecond {
		t.Fatalf("stream=%d/%v, want the global 4 attempts with a pinned 250ms", got.StreamAttempts, got.StreamInterval)
	}
}

// -1 turns the same-provider layer off entirely (0 retries), rather than being
// mistaken for "unset".
func TestSameProviderRetryDisabled(t *testing.T) {
	retries, _ := sameProviderRetryPolicy(agent.RetryConfig{StreamAttempts: -1})
	if retries != 0 {
		t.Fatalf("retries=%d, want 0 (disabled)", retries)
	}
}

// Values beyond the sane range are clamped on the way into the DB, so a hostile
// or fat-fingered payload can't park a worker for a day.
func TestRetryRuleClamp(t *testing.T) {
	pol := db.LLMRetryPolicy{
		Connect: db.RetryRule{Attempts: -50, IntervalMS: -1},
		Stream:  db.RetryRule{Attempts: 9999, IntervalMS: 99_999_999},
	}
	got := resolveRetry(db.RetryOverride{}, pol.Clamped())
	if got.ConnectAttempts != -1 || got.ConnectInterval != 0 {
		t.Fatalf("connect=%d/%v, want -1 attempts and no interval", got.ConnectAttempts, got.ConnectInterval)
	}
	if got.StreamAttempts != 20 || got.StreamInterval != time.Hour {
		t.Fatalf("stream=%d/%v, want the 20-attempt / 1h caps", got.StreamAttempts, got.StreamInterval)
	}
}

func TestTaskLLMNoConnectMultiplication(t *testing.T) {
	defer withZeroRetryBackoff()()
	var httpHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("upstream down"))
	}))
	defer srv.Close()

	cfg := agent.Config{
		Format:  llm.FormatOpenAI,
		BaseURL: srv.URL,
		APIKey:  "k",
		Model:   "m",
		Stream:  true,
		Retry: agent.RetryConfig{
			ConnectAttempts: 2,
			ConnectInterval: time.Millisecond,
			StreamAttempts:  2,
			StreamInterval:  time.Millisecond,
		},
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	hooks := taskLLMStreamHooks{
		current: func(context.Context) (taskLLMSelection, error) {
			return taskLLMSelection{provider: prov, retry: cfg.Retry}, nil
		},
	}
	_, err = collectTaskLLMStream(streamTaskLLM(context.Background(), "99", llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("hi")},
	}, hooks))
	if err == nil {
		t.Fatal("expected 503 failure")
	}
	// ConnectAttempts=2 -> 3 total HTTP attempts (1 initial + 2 connect retries).
	// L4 must NOT multiply this into 3*(1+2) = 9 attempts.
	if got := httpHits.Load(); got != 3 {
		t.Fatalf("http hits = %d, want 3 (no L1 x L4 multiplication)", got)
	}
}

func TestLLMFailStreaksCoalescesConcurrentBurstAndClearsOnDelete(t *testing.T) {
	resetLLMFailStreaksForTest()
	t0 := time.Now()
	// First worker in a concurrent burst records failure #1.
	if noteLLMCallFailure("55", 10, t0) {
		t.Fatal("should not escalate on first failure")
	}
	// Two other workers that started BEFORE failure #1 landed belong to the same
	// concurrent blip and must not advance the streak.
	if noteLLMCallFailure("55", 10, t0) {
		t.Fatal("concurrent overlapping failure #2 must coalesce")
	}
	if noteLLMCallFailure("55", 10, t0) {
		t.Fatal("concurrent overlapping failure #3 must coalesce")
	}
	// Sequential failure #2 (started after #1 failed) advances to count 2.
	if noteLLMCallFailure("55", 10, time.Now()) {
		t.Fatal("should not escalate on second sequential failure")
	}
	clearTaskLLMFailStreaks("55")
	// After clear, a new failure starts back at count 1 instead of escalating.
	if noteLLMCallFailure("55", 10, time.Now()) {
		t.Fatal("streak was not cleared by clearTaskLLMFailStreaks")
	}
	// Two more sequential failures now escalate on the 3rd.
	if noteLLMCallFailure("55", 10, time.Now()) {
		t.Fatal("should not escalate on count 2 after clear")
	}
	if !noteLLMCallFailure("55", 10, time.Now()) {
		t.Fatal("expected escalation on 3rd sequential failure")
	}
}

type flakyPreCommitProv struct {
	calls atomic.Int32
}

func (f *flakyPreCommitProv) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	n := f.calls.Add(1)
	return func(yield func(llm.StreamEvent, error) bool) {
		if n == 1 {
			yield(llm.StreamEvent{}, llm.ErrStreamIdleTimeout)
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "recovered"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (f *flakyPreCommitProv) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, errors.New("unused")
}

func TestChatSafeWindowRetryRecoversPreCommitDrop(t *testing.T) {
	defer withZeroRetryBackoff()()
	s := &Server{}
	fp := &flakyPreCommitProv{}
	wrapped := s.wrapChatProvider("chat-test", fp, 0, agent.RetryConfig{StreamAttempts: 2})
	events, err := collectTaskLLMStream(wrapped.Stream(context.Background(), llm.CompletionRequest{}))
	if err != nil {
		t.Fatalf("expected chat safe-window retry to recover, got %v", err)
	}
	if got := fp.calls.Load(); got != 2 {
		t.Fatalf("calls = %d, want 2", got)
	}
	if len(events) == 0 || events[0].Text != "recovered" {
		t.Fatalf("unexpected events: %+v", events)
	}
}

func TestMidStreamRetryRespectsPolicyDisabled(t *testing.T) {
	var calls atomic.Int32
	fp := &flakyMidStreamOnlyProv{calls: &calls}
	ca := agent.NewChatAgent(fp, "m", t.TempDir(), nil, 32000)
	ca.SetMidStreamRetry(func() (int, time.Duration) { return -1, 0 })
	_, err := ca.Chat(context.Background(), "assistant", "conv-1", "hi", 1, 0, false, nil)
	if err == nil {
		t.Fatal("expected mid-stream failure when disabled via -1")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("calls = %d, want 1 (MidStreamRetries must honor -1 disable)", got)
	}
}

type flakyMidStreamOnlyProv struct {
	calls *atomic.Int32
}

func (f *flakyMidStreamOnlyProv) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	f.calls.Add(1)
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "thinking..."}, nil) {
			return
		}
		yield(llm.StreamEvent{}, llm.ErrStreamIdleTimeout)
	}
}

func (f *flakyMidStreamOnlyProv) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, errors.New("unused")
}

func TestModelErrorRetryWaitExhaustedCooldownAndLadder(t *testing.T) {
	reg := llmpool.NewRegistry(nil, nil)
	e := &Engine{llmHealth: reg}
	exhaustedErr := fmt.Errorf("stream failed: %w", llmpool.ErrExhausted)

	// 1. When a breaker reopens within 60s, align wait to reopen+1s (+[0,2s) jitter).
	reg.Restore(1, llmpool.State{Trips: 1, OpenUntil: time.Now().Add(12 * time.Second)})
	wait := e.modelErrorRetryWait(1, modelErrorRetryBackoff, false, exhaustedErr)
	if wait < 12*time.Second || wait > 16*time.Second {
		t.Fatalf("cooldown-aligned wait = %v, want in [12s, 16s]", wait)
	}

	// 2. When all breakers are open for >60s, fall back to progressive 5s -> 20s -> 45s ladder.
	reg.Restore(1, llmpool.State{Trips: 2, OpenUntil: time.Now().Add(5 * time.Minute)})
	wantMin := []time.Duration{2500 * time.Millisecond, 10 * time.Second, 22500 * time.Millisecond}
	wantMax := []time.Duration{5 * time.Second, 20 * time.Second, 45 * time.Second}
	for i := range 3 {
		d := e.modelErrorRetryWait(i+1, modelErrorRetryBackoff, false, exhaustedErr)
		if d < wantMin[i] || d > wantMax[i] {
			t.Fatalf("attempt %d progressive wait = %v, want in [%v, %v]", i+1, d, wantMin[i], wantMax[i])
		}
	}

	// 3. Explicit operator interval overrides exhausted cooldown/ladder.
	custom := e.modelErrorRetryWait(1, 2*time.Second, true, exhaustedErr)
	if custom < time.Second || custom > 2*time.Second {
		t.Fatalf("custom interval wait = %v, want in [1s, 2s]", custom)
	}

	// 4. Non-exhausted error keeps standard 3s half-to-full backoff.
	plain := e.modelErrorRetryWait(1, modelErrorRetryBackoff, false, errors.New("503 upstream"))
	if plain < 1500*time.Millisecond || plain > 3*time.Second {
		t.Fatalf("plain wait = %v, want in [1.5s, 3s]", plain)
	}
}

func TestPoolForTaskChainSupportsMoreThanThreeProfilesAndFailsOver(t *testing.T) {
	defer withZeroRetryBackoff()()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", t.TempDir(), t.TempDir())
	t.Cleanup(func() { _ = m.Close() })

	statuses := []int{
		http.StatusGatewayTimeout,
		http.StatusTooManyRequests,
		http.StatusServiceUnavailable,
		http.StatusBadGateway,
		http.StatusOK,
	}
	var hits [5]atomic.Int32
	profileIDs := make([]int64, 0, len(statuses))
	stamp := time.Now().UnixNano()
	for i, code := range statuses {
		idx, statusCode := i, code
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits[idx].Add(1)
			if statusCode != http.StatusOK {
				w.WriteHeader(statusCode)
				_, _ = w.Write([]byte(fmt.Sprintf("upstream error %d", statusCode)))
				return
			}
			w.Header().Set("content-type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok-from-5th\"}}]}\n\n"))
			_, _ = w.Write([]byte("data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n"))
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
		}))
		t.Cleanup(srv.Close)

		id, err := m.pg.SaveProfile(&db.LLMProfile{
			Name:        fmt.Sprintf("five-chain-%d-%d", stamp, idx+1),
			Format:      "openai",
			BaseURL:     srv.URL,
			APIKey:      "test-key",
			Model:       fmt.Sprintf("model-%d", idx+1),
			PoolExclude: true,
		})
		if err != nil {
			t.Fatalf("SaveProfile #%d: %v", idx+1, err)
		}
		profileIDs = append(profileIDs, id)
		pid := id
		t.Cleanup(func() {
			_ = m.pg.ClearLLMHealth(pid)
			_ = m.pg.DeleteProfile(pid)
		})
	}

	task, err := m.CreateTaskWithOptions("5-model failover", "verify >3 fallbacks", db.TaskCreateOptions{
		LLMProfileIDs: profileIDs,
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	t.Cleanup(func() {
		cancel()
		s.FlushLLMHealth()
	})

	rt := &taskLLMRuntime{s: s, taskID: task.ID, agentKey: "worker"}
	sel, err := rt.currentFor(context.Background())
	if err != nil {
		t.Fatalf("currentFor: %v", err)
	}
	pool, ok := sel.provider.(*llmpool.Pool)
	if !ok {
		t.Fatalf("expected *llmpool.Pool for 5-model task chain, got %T", sel.provider)
	}
	if got := len(pool.Members()); got < 5 {
		t.Fatalf("pool members = %d, want >= 5", got)
	}
	for i := range 5 {
		if pool.Members()[i].ID != profileIDs[i] {
			t.Fatalf("member[%d].ID = %d, want %d", i, pool.Members()[i].ID, profileIDs[i])
		}
	}

	events, err := collectTaskLLMStream(rt.Stream(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("ping")},
	}))
	if err != nil {
		t.Fatalf("5-model failover Stream failed: %v", err)
	}
	var gotText string
	for _, ev := range events {
		if ev.Type == llm.SETextDelta {
			gotText += ev.Text
		}
	}
	if gotText != "ok-from-5th" {
		t.Fatalf("gotText = %q, want ok-from-5th", gotText)
	}
	for i := range 5 {
		if hits[i].Load() == 0 {
			t.Fatalf("profile #%d (idx=%d) was never tried before reaching #5", profileIDs[i], i)
		}
	}

	// Verify transient failures did NOT permanently mark task_llm_profiles as quota_exhausted.
	taskNum, _ := parseTaskID(task.ID)
	pt, err := m.pg.GetTask(taskNum)
	if err != nil || pt == nil {
		t.Fatalf("GetTask: %v", err)
	}
	if len(pt.ReadyLLMProfileIDs) != 5 {
		t.Fatalf("ReadyLLMProfileIDs = %v, want all 5 still ready (not permanently quota_exhausted)", pt.ReadyLLMProfileIDs)
	}

	// Verify taskLLMRuntime caches the built Pool across turns and invalidates cleanly.
	sel2, err := rt.currentFor(context.Background())
	if err != nil {
		t.Fatalf("second currentFor: %v", err)
	}
	if sel2.provider != sel.provider {
		t.Fatal("expected taskLLMRuntime to reuse cached *llmpool.Pool across steady-state turns")
	}
	s.invalidateProfileAgents()
	sel3, err := rt.currentFor(context.Background())
	if err != nil {
		t.Fatalf("third currentFor after invalidation: %v", err)
	}
	if sel3.provider == sel.provider {
		t.Fatal("expected invalidateProfileAgents to rebuild cached *llmpool.Pool")
	}
}

type failOncePoolMember struct {
	calls atomic.Int32
	err   error
	text  string
}

func (f *failOncePoolMember) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	n := f.calls.Add(1)
	return func(yield func(llm.StreamEvent, error) bool) {
		if n == 1 || f.text == "" {
			yield(llm.StreamEvent{}, f.err)
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: f.text}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (f *failOncePoolMember) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, f.Stream, req)
}

func TestPoolExhaustedTransientGetsOnePoolLevelRetry(t *testing.T) {
	defer withZeroRetryBackoff()()
	m1 := &failOncePoolMember{err: &llm.HTTPStatusError{Prefix: "p1", StatusCode: 503, Body: "blip"}}
	m2 := &failOncePoolMember{err: &llm.HTTPStatusError{Prefix: "p2", StatusCode: 503, Body: "blip"}, text: "recovered-on-pool-retry"}
	pool := llmpool.New([]*llmpool.Member{
		{ID: 1, Name: "m1", Model: "m1", Rank: 10, Prov: m1},
		{ID: 2, Name: "m2", Model: "m2", Rank: 5, Prov: m2},
	}, llmpool.NewRegistry(nil, nil))

	hooks := taskLLMStreamHooks{
		current: func(context.Context) (taskLLMSelection, error) {
			return taskLLMSelection{provider: pool}, nil
		},
	}
	events, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "chat-blip", llm.CompletionRequest{}, hooks))
	if err != nil {
		t.Fatalf("expected 1 pool-level retry to recover from transient multi-provider blip, got %v", err)
	}
	if len(events) == 0 || events[0].Text != "recovered-on-pool-retry" {
		t.Fatalf("unexpected events: %+v", events)
	}
	if m2.calls.Load() != 2 {
		t.Fatalf("m2 calls = %d, want 2", m2.calls.Load())
	}

	// Permanent 402 across all members must NOT waste a pool-level retry.
	p1 := &failOncePoolMember{err: &llm.HTTPStatusError{Prefix: "p1", StatusCode: 402, Body: "out of credit"}}
	p2 := &failOncePoolMember{err: &llm.HTTPStatusError{Prefix: "p2", StatusCode: 402, Body: "out of credit"}}
	permPool := llmpool.New([]*llmpool.Member{
		{ID: 11, Name: "p1", Model: "p1", Rank: 10, Prov: p1},
		{ID: 12, Name: "p2", Model: "p2", Rank: 5, Prov: p2},
	}, llmpool.NewRegistry(nil, nil))
	_, err = collectTaskLLMStream(streamTaskLLM(context.Background(), "chat-402", llm.CompletionRequest{}, taskLLMStreamHooks{
		current: func(context.Context) (taskLLMSelection, error) {
			return taskLLMSelection{provider: permPool}, nil
		},
	}))
	if !errors.Is(err, llmpool.ErrExhausted) {
		t.Fatalf("expected ErrExhausted for permanent 402, got %v", err)
	}
	if p1.calls.Load() != 1 || p2.calls.Load() != 1 {
		t.Fatalf("permanent 402 should not retry pool: p1=%d p2=%d, want 1/1", p1.calls.Load(), p2.calls.Load())
	}
}

func TestPlannerErrorRetryDelayAndOvernightAutoReopen(t *testing.T) {
	reg := llmpool.NewRegistry(nil, nil)
	e := &Engine{llmHealth: reg}
	interval := 10 * time.Minute

	// Progressive planner error retry ladder (never sleeps 10m on transient failure).
	if d := e.plannerErrorRetryDelay(1, interval); d != 15*time.Second {
		t.Fatalf("streak 1 delay = %v, want 15s", d)
	}
	if d := e.plannerErrorRetryDelay(2, interval); d != 30*time.Second {
		t.Fatalf("streak 2 delay = %v, want 30s", d)
	}
	if d := e.plannerErrorRetryDelay(5, interval); d != 5*time.Minute {
		t.Fatalf("streak 5 delay = %v, want 5m", d)
	}
	// Aligns to earliest breaker reopen (+2s) when shorter than heartbeat.
	reg.Restore(1, llmpool.State{Trips: 1, OpenUntil: time.Now().Add(20 * time.Second)})
	if d := e.plannerErrorRetryDelay(1, interval); d < 19*time.Second || d > 25*time.Second {
		t.Fatalf("aligned streak 1 delay = %v, want ~22s", d)
	}

	// End-to-end DB check for overnight transient auto-reopen.
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("overnight self-heal", "test auto-reopen", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	iid, err := task.Store.AddIntent(map[string]any{"action": "probe"}, 1, nil, "planner")
	if err != nil {
		t.Fatalf("AddIntent: %v", err)
	}
	if err := task.Store.SetIntentBlockedReason(iid, db.IntentBlockedLLMTransient); err != nil {
		t.Fatalf("SetIntentBlockedReason: %v", err)
	}
	// Freshly blocked (<45s) must NOT reopen immediately.
	eng := NewEngine(m)
	if n := eng.reopenTransientBlockedIntents(task); n != 0 {
		t.Fatalf("freshly blocked intent reopened too early: n=%d", n)
	}
	// Age completed_at past the 45s first-attempt cooldown -> must reopen!
	if _, err := m.pg.Exec(`UPDATE exploration_nodes SET completed_at = now() - INTERVAL '60 seconds' WHERE id=$1`, iid); err != nil {
		t.Fatalf("backdate completed_at: %v", err)
	}
	if n := eng.reopenTransientBlockedIntents(task); n != 1 {
		t.Fatalf("expected 1 auto-reopened intent, got %d", n)
	}
	node, err := task.Store.GetNode(iid)
	if err != nil || node == nil || node.State != "open" || node.BlockedReason != "" {
		t.Fatalf("intent after auto-reopen = %+v, err=%v; want state=open blocked_reason=''", node, err)
	}
	if got := eng.autoRecoverAttempt(task.ID, iid); got != 1 {
		t.Fatalf("autoRecoverAttempt = %d, want 1", got)
	}
	// Respect maxAutoReopenPerIntent cap.
	for i := 1; i < maxAutoReopenPerIntent; i++ {
		eng.bumpAutoRecoverAttempt(task.ID, iid)
	}
	if err := task.Store.SetIntentBlockedReason(iid, db.IntentBlockedLLMTransient); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE exploration_nodes SET completed_at = now() - INTERVAL '2 hours' WHERE id=$1`, iid); err != nil {
		t.Fatal(err)
	}
	if n := eng.reopenTransientBlockedIntents(task); n != 0 {
		t.Fatalf("exceeded maxAutoReopenPerIntent cap: reopened %d", n)
	}
}
