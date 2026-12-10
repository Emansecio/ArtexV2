package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

type stubOOBBackend struct {
	mu      sync.Mutex
	mintErr error
	hits    []traffic.RawOOBInteraction
	closed  bool
}

func (b *stubOOBBackend) Mint(_ context.Context, _ string) (string, string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.mintErr != nil {
		return "", "", b.mintErr
	}
	return "c1234567890abcdefghij", "c1234567890abcdefghij1234.oast.test", nil
}

func (b *stubOOBBackend) Poll(_ context.Context) ([]traffic.RawOOBInteraction, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.hits
	b.hits = nil
	return out, nil
}

func (b *stubOOBBackend) Close() error {
	b.mu.Lock()
	b.closed = true
	b.mu.Unlock()
	return nil
}

func TestOOBManagerCorrelationPollIdempotencyAndStopTask(t *testing.T) {
	pg := openScratchPGForServerTest(t, "oob_mgr")
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	task, err := pg.CreateTask("oob manager test", "verify oob manager", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	stub := &stubOOBBackend{}
	mgr := newOOBManager(pg)
	mgr.backoffs = []time.Duration{25 * time.Millisecond}
	mgr.newBackend = func(context.Context) (traffic.OOBBackend, string, error) {
		return stub, "interactsh", nil
	}
	t.Cleanup(mgr.Close)

	corrID, fqdn, backendName, err := mgr.MintWithBackend(context.Background(), task.ID, 7, "ssrf-hook", "ex_10", "callback_url", "ssrf")
	if err != nil {
		t.Fatalf("MintWithBackend: %v", err)
	}
	if backendName != "interactsh" || corrID == "" || !strings.Contains(fqdn, corrID) {
		t.Fatalf("unexpected mint result: corr=%q fqdn=%q backend=%q", corrID, fqdn, backendName)
	}

	// Deliver a synthetic interaction and verify Poll enriches correlation metadata & consumes idempotently.
	stub.mu.Lock()
	stub.hits = append(stub.hits, traffic.RawOOBInteraction{
		CorrID:     corrID,
		Protocol:   "dns",
		RemoteAddr: "203.0.113.5",
		RawRequest: "DNS A query for " + fqdn,
		Summary:    "DNS A query from 203.0.113.5",
		ReceivedAt: time.Now().UTC(),
	})
	stub.mu.Unlock()

	hits, err := mgr.Poll(context.Background(), task.ID, "", true)
	if err != nil || len(hits) != 1 {
		t.Fatalf("first Poll = %+v err=%v, want 1 hit", hits, err)
	}
	if hits[0].OriginTrafficID != "ex_10" || hits[0].Param != "callback_url" || hits[0].VulnClass != "ssrf" {
		t.Fatalf("missing correlation enrichment: %+v", hits[0])
	}

	// Second Poll(onlyUnconsumed=true) returns 0 hits (consumed_at marked).
	hits2, err := mgr.Poll(context.Background(), task.ID, "", true)
	if err != nil || len(hits2) != 0 {
		t.Fatalf("second Poll = %+v err=%v, want 0 hits", hits2, err)
	}

	// Planner cannot call mint via traffic_oob, but can call poll & status.
	s := &Server{m: &Manager{pg: pg, oob: mgr, trafficOn: true}}
	plannerCtx := withToolCallerAgentKey(agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: task.ID}), "planner")
	mintRes, err := s.toolTrafficOOB().Call(plannerCtx, json.RawMessage(`{"action":"mint","tag":"blocked"}`), nil)
	if err != nil || !mintRes.IsError || !strings.Contains(mintRes.Flatten(), "planner") {
		t.Fatalf("expected planner mint denial, got err=%v res=%s", err, mintRes.Flatten())
	}
	statusRes, err := s.toolTrafficOOB().Call(plannerCtx, json.RawMessage(`{"action":"status"}`), nil)
	if err != nil || statusRes.IsError || !strings.Contains(statusRes.Flatten(), `"backend":"interactsh"`) {
		t.Fatalf("expected planner status ok, got err=%v res=%s", err, statusRes.Flatten())
	}

	// StopTask cancels poller and closes backend cleanly.
	mgr.StopTask(task.ID)
	stub.mu.Lock()
	closed := stub.closed
	stub.mu.Unlock()
	if !closed {
		t.Fatal("StopTask did not close OOB backend")
	}
}

func TestOOBManagerFallbackToLocalHTTPListener(t *testing.T) {
	pg := openScratchPGForServerTest(t, "oob_fallback")
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	task, err := pg.CreateTask("oob local fallback", "verify local fallback", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	failingStub := &stubOOBBackend{mintErr: errors.New("interactsh unreachable")}
	mgr := newOOBManager(pg)
	mgr.backoffs = []time.Duration{50 * time.Millisecond}
	mgr.newBackend = func(context.Context) (traffic.OOBBackend, string, error) {
		return failingStub, "interactsh", nil
	}
	t.Cleanup(mgr.Close)

	corrID, fqdn, backendName, err := mgr.MintWithBackend(context.Background(), task.ID, 0, "local-ssrf", "ex_99", "url", "ssrf")
	if err != nil {
		t.Fatalf("MintWithBackend fallback failed: %v", err)
	}
	if backendName != "local_http" || corrID == "" || !strings.Contains(fqdn, corrID) {
		t.Fatalf("expected local_http fallback, got backend=%q corr=%q fqdn=%q", backendName, corrID, fqdn)
	}

	// Hit the local fallback HTTP endpoint and verify Poll captures it.
	resp, err := http.Get("http://" + fqdn + "?probe=1")
	if err != nil {
		t.Fatalf("GET local fallback callback: %v", err)
	}
	_ = resp.Body.Close()

	hits, err := mgr.Poll(context.Background(), task.ID, corrID, true)
	if err != nil || len(hits) != 1 || hits[0].Protocol != "http" || hits[0].OriginTrafficID != "ex_99" {
		t.Fatalf("local_http Poll = %+v err=%v", hits, err)
	}
}

type blockingOOBBackend struct {
	mintStarted  chan struct{}
	mintRelease  chan struct{}
	pollDuration time.Duration
	closed       atomic.Bool
}

func (b *blockingOOBBackend) Mint(_ context.Context, _ string) (string, string, error) {
	select {
	case <-b.mintStarted:
	default:
		close(b.mintStarted)
	}
	<-b.mintRelease
	return "", "", errors.New("mint aborted on stop")
}

func (b *blockingOOBBackend) Poll(_ context.Context) ([]traffic.RawOOBInteraction, error) {
	if b.pollDuration > 0 {
		time.Sleep(b.pollDuration)
	}
	return nil, nil
}

func (b *blockingOOBBackend) Close() error {
	b.closed.Store(true)
	select {
	case <-b.mintRelease:
	default:
		close(b.mintRelease)
	}
	return nil
}

func TestOOBManagerConcurrencyStopFallbackRaceAndOracleFastFail(t *testing.T) {
	pg := openScratchPGForServerTest(t, "oob_reg")
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	task, err := pg.CreateTask("oob reg test", "verify lock split and stop race", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	// 1. Concurrent MintWithBackend + StopTask must NOT spawn local_http listener.
	blk := &blockingOOBBackend{
		mintStarted: make(chan struct{}),
		mintRelease: make(chan struct{}),
	}
	mgr := newOOBManager(pg)
	mgr.backoffs = []time.Duration{time.Hour}
	mgr.newBackend = func(context.Context) (traffic.OOBBackend, string, error) {
		return blk, "interactsh", nil
	}
	t.Cleanup(mgr.Close)

	mintDone := make(chan error, 1)
	go func() {
		_, _, _, merr := mgr.MintWithBackend(context.Background(), task.ID, 0, "race", "", "", "ssrf")
		mintDone <- merr
	}()
	<-blk.mintStarted
	mgr.StopTask(task.ID)
	if merr := <-mintDone; merr == nil {
		t.Fatal("expected MintWithBackend to fail after StopTask without local_http fallback")
	}
	if st := mgr.Status(task.ID); st.Active || st.Backend != "inactive" || st.Correlations != 0 {
		t.Fatalf("unexpected status after StopTask race: %+v", st)
	}

	// 2. Slow Poll (300ms) must not block concurrent MintWithBackend (<150ms).
	slowPoll := &blockingOOBBackend{
		mintStarted:  make(chan struct{}),
		mintRelease:  make(chan struct{}),
		pollDuration: 300 * time.Millisecond,
	}
	mgr2 := newOOBManager(pg)
	mgr2.backoffs = []time.Duration{time.Hour}
	mgr2.newBackend = func(context.Context) (traffic.OOBBackend, string, error) {
		return &stubOOBBackend{}, "interactsh", nil
	}
	// Prime with slowPoll on task, then swap to fast minting while slowPoll is polling.
	mgr2.newBackend = func(context.Context) (traffic.OOBBackend, string, error) {
		return struct {
			*stubOOBBackend
			poll func(context.Context) ([]traffic.RawOOBInteraction, error)
		}{}, "", errors.New("unused")
	}
	_ = slowPoll
	mgr2.newBackend = func(context.Context) (traffic.OOBBackend, string, error) {
		return &slowPollFastMintBackend{delay: 300 * time.Millisecond}, "interactsh", nil
	}
	t.Cleanup(mgr2.Close)
	if _, err := mgr2.ensureRunner(context.Background(), task.ID); err != nil {
		t.Fatal(err)
	}
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		_, _ = mgr2.Poll(context.Background(), task.ID, "", false)
	}()
	time.Sleep(30 * time.Millisecond)
	start := time.Now()
	if _, _, _, merr := mgr2.MintWithBackend(context.Background(), task.ID, 0, "fast", "", "", "ssrf"); merr != nil {
		t.Fatalf("MintWithBackend during slow Poll: %v", merr)
	}
	if elapsed := time.Since(start); elapsed > 150*time.Millisecond {
		t.Fatalf("MintWithBackend blocked %v on slow Poll", elapsed)
	}
	<-pollDone
	mgr2.StopTask(task.ID)

	// 3. runOOBOracle on public target when Interactsh fails: creates 0 local_http runners/correlations.
	t.Setenv(oobEnvCallbackURL, "")
	mgr3 := newOOBManager(pg)
	mgr3.backoffs = []time.Duration{time.Hour}
	mgr3.newBackend = func(context.Context) (traffic.OOBBackend, string, error) {
		return &stubOOBBackend{mintErr: errors.New("interactsh down")}, "interactsh", nil
	}
	t.Cleanup(mgr3.Close)
	tr, _ := traffic.Open(t.TempDir(), "127.0.0.1:0")
	t.Cleanup(func() { _ = tr.Close() })
	s := &Server{m: &Manager{pg: pg, traffic: tr, oob: mgr3}}
	beforeCorr := mgr3.Status(task.ID).Correlations
	tid := task.ID
	res := s.runOOBOracle(context.Background(), &db.DBFinding{ID: 1, TaskID: &tid, VulnClass: "ssrf"}, []db.FindingTrafficBinding{{
		Role:     "proof",
		Snapshot: db.TrafficEvidenceSnapshot{Method: "GET", URL: "https://example.org/fetch?url=http://127.0.0.1/x"},
	}})
	if res.Verdict != OracleInconclusive || mgr3.Status(task.ID).Active || mgr3.Status(task.ID).Correlations != beforeCorr {
		t.Fatalf("runOOBOracle leaked runner or fell back on public target: res=%+v status=%+v", res, mgr3.Status(task.ID))
	}

	// 4. runOOBOracle immediate non-timeout error returns fast (<1.5s vs 3s).
	mgr4 := newOOBManager(pg)
	mgr4.backoffs = []time.Duration{time.Hour}
	mgr4.newBackend = func(context.Context) (traffic.OOBBackend, string, error) {
		return &stubOOBBackend{}, "interactsh", nil
	}
	t.Cleanup(mgr4.Close)
	tr4, _ := traffic.Open(t.TempDir(), "127.0.0.1:0")
	t.Cleanup(func() { _ = tr4.Close() })
	_ = tr4.SetUpstreamProxy("http://127.0.0.1:1")
	s4 := &Server{m: &Manager{pg: pg, traffic: tr4, oob: mgr4}}
	fastStart := time.Now()
	fastRes := s4.runOOBOracle(context.Background(), &db.DBFinding{ID: 2, TaskID: &tid, VulnClass: "ssrf"}, []db.FindingTrafficBinding{{
		Role:     "proof",
		Snapshot: db.TrafficEvidenceSnapshot{Method: "GET", URL: "http://203.0.113.9/fetch?url=http://127.0.0.1/x"},
	}})
	if elapsed := time.Since(fastStart); elapsed >= 1500*time.Millisecond || fastRes.Verdict != OracleInconclusive {
		t.Fatalf("runOOBOracle did not fast-fail on non-timeout error: elapsed=%v res=%+v", elapsed, fastRes)
	}
}

type slowPollFastMintBackend struct {
	delay time.Duration
}

func (b *slowPollFastMintBackend) Mint(_ context.Context, _ string) (string, string, error) {
	return "c1234567890abcdefghij", "c1234567890abcdefghij1234.oast.test", nil
}

func (b *slowPollFastMintBackend) Poll(_ context.Context) ([]traffic.RawOOBInteraction, error) {
	time.Sleep(b.delay)
	return nil, nil
}

func (b *slowPollFastMintBackend) Close() error { return nil }

func TestOOBManagerPollInvokesOnHitCallback(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	task, err := pg.CreateTask("oob onHit callback test", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	stub := &stubOOBBackend{
		hits: []traffic.RawOOBInteraction{{
			CorrID:     "cb1234567890abcdefgh",
			Protocol:   "http",
			RemoteAddr: "198.51.100.7:44321",
			Summary:    "GET /cb",
			ReceivedAt: time.Now().UTC(),
		}},
	}
	mgr := newOOBManager(pg)
	mgr.backoffs = []time.Duration{time.Hour}
	mgr.newBackend = func(context.Context) (traffic.OOBBackend, string, error) {
		return stub, "interactsh", nil
	}
	t.Cleanup(mgr.Close)

	var gotTaskID int64
	var gotSaved int
	mgr.SetOnHit(func(taskID int64, saved int) {
		// Calling Status inside onHit verifies the callback runs outside locks (no deadlock).
		_ = mgr.Status(taskID)
		gotTaskID, gotSaved = taskID, saved
	})

	r, err := mgr.ensureRunner(context.Background(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := mgr.Mint(context.Background(), task.ID, 0, "ssrf", "", "url", "ssrf"); err != nil {
		t.Fatal(err)
	}
	saved, err := mgr.pollRunnerOnce(context.Background(), r)
	if err != nil || saved != 1 {
		t.Fatalf("pollRunnerOnce = (%d, %v), want (1, nil)", saved, err)
	}
	if gotTaskID != task.ID || gotSaved != 1 {
		t.Fatalf("onHit = (%d, %d), want (%d, 1)", gotTaskID, gotSaved, task.ID)
	}
}
