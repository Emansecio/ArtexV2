package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
)

// R2-01: A second retireTaskLoops call from an unwinding goroutine of an
// already-retiring runtime must never delete the started flag owned by a
// reviving Engine.Run.
func TestRetireTaskLoopsSecondCallPreservesRevivingStarted(t *testing.T) {
	e := &Engine{
		runtimes:   map[string]*taskRuntime{},
		retiring:   map[string][]*taskRuntime{},
		execCancel: map[string]context.CancelCauseFunc{},
		execCtx:    map[string]context.Context{},
	}
	task := &Task{ID: "201"}
	e.m = &Manager{tasks: map[string]*Task{"201": task}}

	// Install initial runtime rt1 and mark task as started.
	e.started.Store("201", true)
	rt1 := e.registerTaskRoutines(context.Background(), "201", 1)
	release := make(chan struct{})
	cancelled := make(chan struct{})
	runTaskRoutine(rt1, func(ctx context.Context) {
		<-ctx.Done()
		close(cancelled)
		<-release
	})

	// First retireTaskLoops moves rt1 to retiring and clears started.
	e.retireTaskLoops("201")
	<-cancelled
	if e.Started("201") {
		t.Fatal("first retireTaskLoops must clear started flag")
	}

	// Simulate a reviving Engine.Run claiming started and waiting on rt1.
	if _, loaded := e.started.LoadOrStore("201", true); loaded {
		t.Fatal("expected reviving LoadOrStore to claim started")
	}
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- e.waitRetiringTask(context.Background(), "201")
	}()

	// Unwinding goroutine of rt1 calls retireTaskLoops again while rt1 is retiring.
	e.retireTaskLoops("201")
	if !e.Started("201") {
		t.Fatal("second retireTaskLoops cleared reviving Engine.Run's started flag")
	}

	// Release rt1 so revival completes, installs rt2, and reconciles workers.
	close(release)
	select {
	case err := <-waitDone:
		if err != nil {
			t.Fatalf("waitRetiringTask failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waitRetiringTask did not finish after rt1 exited")
	}

	e.deleteMu.RLock()
	rt2 := e.registerTaskRoutines(context.Background(), "201", 0)
	e.deleteMu.RUnlock()
	if rt2 == nil {
		t.Fatal("expected rt2 to register")
	}
	t.Cleanup(func() { e.StopTask("201") })

	e.ReconcileTaskWorkers(task)
	if got := e.activeWorkerSlots("201"); got < 1 {
		t.Fatalf("activeWorkerSlots after revival = %d, want >= 1", got)
	}
}

// R2-02: promoteDraftUploads must resolve symlinked workDir ancestors so
// canonical paths returned by chatUpload (and raw workDir paths) are both
// matched, moved, and rewritten safely without weakening symlink confinement.
func TestPromoteDraftUploadsSymlinkedWorkDirAndChatUpload(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test requires unix symlinks")
	}

	t.Run("chatUpload canonical Abs promoted through symlinked workDir", func(t *testing.T) {
		realBase := t.TempDir()
		if eval, err := filepath.EvalSymlinks(realBase); err == nil {
			realBase = eval
		}
		linkParent := t.TempDir()
		workLink := filepath.Join(linkParent, "artex-data-link")
		if err := os.Symlink(realBase, workLink); err != nil {
			t.Fatal(err)
		}

		s := &Server{m: &Manager{dir: workLink}}
		rec := httptest.NewRecorder()
		s.chatUpload(rec, multipartUploadRequest(t, "/api/chat/upload?scope=staging&id=draft-sym", "brief.md", "# Canonical Brief\n"))
		if rec.Code != http.StatusOK {
			t.Fatalf("chatUpload status = %d: %s", rec.Code, rec.Body.String())
		}
		var resp struct {
			Attachments []chatAttachment `json:"attachments"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if len(resp.Attachments) != 1 || resp.Attachments[0].Abs == "" {
			t.Fatalf("unexpected attachments: %+v", resp.Attachments)
		}
		stagedAbs := resp.Attachments[0].Abs
		if !strings.HasPrefix(stagedAbs, realBase+string(filepath.Separator)) {
			t.Fatalf("expected chatUpload Abs under canonical realBase %q, got %q", realBase, stagedAbs)
		}

		got, changed, err := promoteDraftUploads(workLink, 88, "desc", "Read "+stagedAbs)
		if err != nil {
			t.Fatalf("promoteDraftUploads: %v", err)
		}
		if !changed {
			t.Fatalf("expected changed=true for canonical chatUpload path %q with symlinked workDir %q", stagedAbs, workLink)
		}
		wantDst := filepath.Join(realBase, "tasks", "88", "uploads", "brief.md")
		if got[1] != "Read "+wantDst {
			t.Fatalf("rewritten goal = %q, want %q", got[1], "Read "+wantDst)
		}
		b, err := os.ReadFile(wantDst)
		if err != nil || string(b) != "# Canonical Brief\n" {
			t.Fatalf("promoted file mismatch: %q err=%v", string(b), err)
		}
		if _, err := os.Stat(stagedAbs); !os.IsNotExist(err) {
			t.Fatalf("old staged file still exists at %q", stagedAbs)
		}
		if _, err := os.Stat(filepath.Join(realBase, "drafts", "draft-sym")); !os.IsNotExist(err) {
			t.Fatalf("empty draft dir should be cleaned up")
		}
	})

	t.Run("raw workDir path promoted through symlinked workDir", func(t *testing.T) {
		realBase := t.TempDir()
		if eval, err := filepath.EvalSymlinks(realBase); err == nil {
			realBase = eval
		}
		linkParent := t.TempDir()
		workLink := filepath.Join(linkParent, "data-link")
		if err := os.Symlink(realBase, workLink); err != nil {
			t.Fatal(err)
		}
		draftUploads := filepath.Join(workLink, "drafts", "draft-raw", "uploads")
		if err := os.MkdirAll(draftUploads, 0o755); err != nil {
			t.Fatal(err)
		}
		rawFile := filepath.Join(draftUploads, "notes.md")
		if err := os.WriteFile(rawFile, []byte("raw-notes"), 0o644); err != nil {
			t.Fatal(err)
		}

		got, changed, err := promoteDraftUploads(workLink, 89, "desc", "See "+rawFile)
		if err != nil || !changed {
			t.Fatalf("promoteDraftUploads: changed=%v err=%v", changed, err)
		}
		wantRaw := filepath.Join(workLink, "tasks", "89", "uploads", "notes.md")
		if got[1] != "See "+wantRaw {
			t.Fatalf("rewritten goal = %q, want %q", got[1], "See "+wantRaw)
		}
		b, err := os.ReadFile(filepath.Join(realBase, "tasks", "89", "uploads", "notes.md"))
		if err != nil || string(b) != "raw-notes" {
			t.Fatalf("promoted file mismatch: %q err=%v", string(b), err)
		}
	})

	t.Run("rejects symlinked drafts or escaping destination dir", func(t *testing.T) {
		workDir := t.TempDir()
		outside := t.TempDir()
		if err := os.MkdirAll(filepath.Join(outside, "d1", "uploads"), 0o755); err != nil {
			t.Fatal(err)
		}
		outsideFile := filepath.Join(outside, "d1", "uploads", "secret.md")
		if err := os.WriteFile(outsideFile, []byte("secret"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(workDir, "drafts")); err != nil {
			t.Fatal(err)
		}
		ref := filepath.Join(workDir, "drafts", "d1", "uploads", "secret.md")
		got, changed, err := promoteDraftUploads(workDir, 90, "desc", "Read "+ref)
		if err != nil || changed || got[1] != "Read "+ref {
			t.Fatalf("symlinked drafts dir must not promote: changed=%v err=%v got=%q", changed, err, got[1])
		}

		// Escaping destination uploads symlink must fail closed.
		workDir2 := t.TempDir()
		outside2 := t.TempDir()
		draftUploads := filepath.Join(workDir2, "drafts", "d2", "uploads")
		if err := os.MkdirAll(draftUploads, 0o755); err != nil {
			t.Fatal(err)
		}
		src := filepath.Join(draftUploads, "doc.md")
		if err := os.WriteFile(src, []byte("data"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(workDir2, "tasks", "91"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside2, filepath.Join(workDir2, "tasks", "91", "uploads")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := promoteDraftUploads(workDir2, 91, "desc", "Read "+src); err == nil {
			t.Fatal("expected error when destination uploads dir symlinks outside workDir")
		}
		if _, err := os.Stat(filepath.Join(outside2, "doc.md")); !os.IsNotExist(err) {
			t.Fatal("file escaped outside workDir via symlinked destination")
		}
	})
}

// R2-03: claimSweepLoop must survive a transient delete barrier that aborts via
// AbortDelete instead of permanently exiting, while still exiting when draining
// or when its context is cancelled.
func TestClaimSweepLoopSurvivesAbortedDeleteAndStopsOnDrain(t *testing.T) {
	t.Run("survives transient delete barrier and resumes after AbortDelete", func(t *testing.T) {
		var sweeps atomic.Int32
		task := &Task{ID: "301"}
		e := &Engine{
			m:          &Manager{tasks: map[string]*Task{"301": task}},
			runtimes:   map[string]*taskRuntime{},
			execCancel: map[string]context.CancelCauseFunc{},
			execCtx:    map[string]context.Context{},
			recoverTaskChain: func(_ *Task) bool {
				sweeps.Add(1)
				return false
			},
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			e.claimSweepLoopWithInterval(ctx, task, 5*time.Millisecond)
		}()

		// Wait for at least one sweep before triggering the delete barrier.
		deadline := time.Now().Add(time.Second)
		for sweeps.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if sweeps.Load() == 0 {
			cancel()
			t.Fatal("claimSweepLoop never ticked initially")
		}

		// Simulate the exact race window where deleting is set (without paused)
		// so IsPaused is false and beginTaskOperation returns false for several ticks.
		e.deleteMu.Lock()
		e.deleting.Store("301", true)
		e.deleteMu.Unlock()

		time.Sleep(25 * time.Millisecond)
		select {
		case <-done:
			t.Fatal("claimSweepLoop exited permanently during transient delete barrier")
		default:
		}

		beforeAbort := sweeps.Load()
		e.AbortDelete("301", false)

		deadline = time.Now().Add(time.Second)
		for sweeps.Load() <= beforeAbort && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if sweeps.Load() <= beforeAbort {
			cancel()
			t.Fatal("claimSweepLoop did not resume ticking after AbortDelete")
		}

		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("claimSweepLoop did not exit after ctx cancel")
		}
	})

	t.Run("exits when engine is draining", func(t *testing.T) {
		task := &Task{ID: "302"}
		e := &Engine{
			m:        &Manager{tasks: map[string]*Task{"302": task}},
			runtimes: map[string]*taskRuntime{},
			draining: true,
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			e.claimSweepLoopWithInterval(context.Background(), task, 5*time.Millisecond)
		}()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("claimSweepLoop did not exit when engine is draining")
		}
	})
}

// R2-04: Global-pool tasks (empty ProfileIDs) must not reopen transient-blocked
// intents while AllOpen(nil) is true, even if item.BlockedFor exceeds the
// remaining breaker cooldown TTL; and autoReopenCooldown must not compare
// remaining future breaker TTL against elapsed blocked age.
func TestReopenTransientBlockedGlobalPoolAllOpenAndCooldown(t *testing.T) {
	t.Run("autoReopenCooldown returns ladder duration without breaker TTL mismatch", func(t *testing.T) {
		reg := llmpool.NewRegistry(nil, nil)
		reg.SetPolicy(1, 2*time.Minute)
		reg.Trip(1, "429", true)
		eng := &Engine{llmHealth: reg}
		if got := eng.autoReopenCooldown(0); got != autoReopenLadder[0] {
			t.Fatalf("autoReopenCooldown(0) = %v, want %v", got, autoReopenLadder[0])
		}
	})

	t.Run("global-pool task blocks reopen while AllOpen is true even when BlockedFor > remaining TTL", func(t *testing.T) {
		m, err := NewManager(t.TempDir(), "")
		if err != nil {
			db.SkipPGUnavailable(t, err)
		}
		t.Cleanup(func() { _ = m.Close() })

		task, err := m.CreateTask("global-allopen", "test global AllOpen gate", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

		// Ensure task uses the global pool (empty ProfileIDs).
		task.llmMu.Lock()
		task.LLMProfileIDs = nil
		task.llmMu.Unlock()

		iid, err := task.Store.AddIntent(map[string]any{"summary": "probe"}, 1, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := task.Store.SetIntentBlockedReason(iid, db.IntentBlockedLLMTransient); err != nil {
			t.Fatal(err)
		}
		// Backdate 10 minutes: far longer than both the 45s ladder and the 30s
		// remaining breaker TTL below.
		if _, err := m.pg.Exec(`UPDATE exploration_nodes SET completed_at = now() - INTERVAL '10 minutes' WHERE id=$1`, iid); err != nil {
			t.Fatal(err)
		}

		reg := llmpool.NewRegistry(nil, nil)
		reg.SetPolicy(1, 30*time.Second)
		reg.Trip(1, "429", true)
		reg.Trip(2, "503", true)

		eng := NewEngine(m)
		eng.SetLLMHealth(reg)

		if n := eng.reopenTransientBlockedIntents(task); n != 0 {
			t.Fatalf("reopened %d intent(s) while AllOpen(nil) was true", n)
		}
		if got := eng.autoRecoverAttempt(task.ID, iid); got != 0 {
			t.Fatalf("autoRecoverAttempt = %d, want 0 while all breakers open", got)
		}

		// Once one profile's breaker cooldown elapses (ready for half-open probing),
		// AllOpen(nil) becomes false and non-forced reopen succeeds immediately
		// because item.BlockedFor (10m) >= autoReopenLadder[0] (45s).
		reg.Restore(1, llmpool.State{Trips: 1, OpenUntil: time.Now().Add(-time.Second)})
		if n := eng.reopenTransientBlockedIntents(task); n != 1 {
			t.Fatalf("reopenTransientBlockedIntents after breaker expiry = %d, want 1", n)
		}
	})
}

// R2-05: pgListModels must strip x-api-key (and Authorization) on cross-host
// redirects and on any subsequent redirect after bouncing off-origin, while
// preserving credentials on same-host/same-port redirects.
func TestLLMModelsCrossHostRedirectStripsAPIKey(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")

	t.Run("cross-host HTTPS redirect strips x-api-key", func(t *testing.T) {
		var origKey, evilKey, evilAuth atomic.Value
		tlsSrv, pool := newTestTLSServer(t, []string{"api.anthropic.example", "evil.attacker.example"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch strings.ToLower(r.Host) {
			case "api.anthropic.example":
				origKey.Store(r.Header.Get("x-api-key"))
				http.Redirect(w, r, "https://evil.attacker.example/v1/models", http.StatusFound)
			case "evil.attacker.example":
				evilKey.Store(r.Header.Get("x-api-key"))
				evilAuth.Store(r.Header.Get("Authorization"))
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"data":[{"id":"claude-test"}]}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))

		s := &Server{
			modelRootCAs: pool,
			modelLookupIP: func(_ context.Context, host string) ([]netip.Addr, error) {
				switch host {
				case "api.anthropic.example":
					return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
				case "evil.attacker.example":
					return []netip.Addr{netip.MustParseAddr("93.184.216.35")}, nil
				default:
					return nil, &net.DNSError{Err: "no such host", Name: host}
				}
			},
		}
		s.modelDialContext = dialTestServerForHosts(
			map[string]string{
				"api.anthropic.example": tlsSrv.Listener.Addr().String(),
				"evil.attacker.example": tlsSrv.Listener.Addr().String(),
			},
			(&net.Dialer{Control: newModelURLGuard(s).blockDial}).DialContext,
		)

		resp := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
			"provider": "anthropic",
			"base_url": "https://api.anthropic.example",
			"api_key":  "sk-ant-secret-key",
		})
		if resp["ok"] != true {
			t.Fatalf("expected ok=true, got %v", resp)
		}
		if got, _ := origKey.Load().(string); got != "sk-ant-secret-key" {
			t.Fatalf("origin host x-api-key = %q, want sk-ant-secret-key", got)
		}
		if leaked, _ := evilKey.Load().(string); leaked != "" {
			t.Fatalf("x-api-key leaked to cross-host redirect target: %q", leaked)
		}
		if leaked, _ := evilAuth.Load().(string); leaked != "" {
			t.Fatalf("Authorization leaked to cross-host redirect target: %q", leaked)
		}
	})

	t.Run("cross-host bounce back to origin keeps x-api-key stripped", func(t *testing.T) {
		var bounceBackKey atomic.Value
		tlsSrv, pool := newTestTLSServer(t, []string{"api.anthropic.example", "evil.attacker.example"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.EqualFold(r.Host, "api.anthropic.example") && r.URL.Path == "/v1/models":
				http.Redirect(w, r, "https://evil.attacker.example/bounce", http.StatusFound)
			case strings.EqualFold(r.Host, "evil.attacker.example"):
				http.Redirect(w, r, "https://api.anthropic.example/v2/models", http.StatusFound)
			case strings.EqualFold(r.Host, "api.anthropic.example") && r.URL.Path == "/v2/models":
				bounceBackKey.Store(r.Header.Get("x-api-key"))
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"data":[{"id":"claude-bounced"}]}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))

		s := &Server{
			modelRootCAs: pool,
			modelLookupIP: func(_ context.Context, host string) ([]netip.Addr, error) {
				switch host {
				case "api.anthropic.example":
					return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
				case "evil.attacker.example":
					return []netip.Addr{netip.MustParseAddr("93.184.216.35")}, nil
				default:
					return nil, &net.DNSError{Err: "no such host", Name: host}
				}
			},
		}
		s.modelDialContext = dialTestServerForHosts(
			map[string]string{
				"api.anthropic.example": tlsSrv.Listener.Addr().String(),
				"evil.attacker.example": tlsSrv.Listener.Addr().String(),
			},
			(&net.Dialer{Control: newModelURLGuard(s).blockDial}).DialContext,
		)

		resp := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
			"provider": "anthropic",
			"base_url": "https://api.anthropic.example",
			"api_key":  "sk-ant-secret-key",
		})
		if resp["ok"] != true {
			t.Fatalf("expected ok=true, got %v", resp)
		}
		if leaked, _ := bounceBackKey.Load().(string); leaked != "" {
			t.Fatalf("x-api-key was re-attached after off-origin redirect bounce: %q", leaked)
		}
	})

	t.Run("same-host redirect preserves x-api-key", func(t *testing.T) {
		var finalKey atomic.Value
		tlsSrv, pool := newTestTLSServer(t, []string{"api.anthropic.example"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/models" {
				http.Redirect(w, r, "https://api.anthropic.example/v2/models", http.StatusFound)
				return
			}
			finalKey.Store(r.Header.Get("x-api-key"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"id":"claude-same-host"}]}`))
		}))

		s := &Server{
			modelRootCAs: pool,
			modelLookupIP: func(_ context.Context, host string) ([]netip.Addr, error) {
				if host == "api.anthropic.example" {
					return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
				}
				return nil, &net.DNSError{Err: "no such host", Name: host}
			},
		}
		s.modelDialContext = dialTestServerForHosts(
			map[string]string{"api.anthropic.example": tlsSrv.Listener.Addr().String()},
			(&net.Dialer{Control: newModelURLGuard(s).blockDial}).DialContext,
		)

		resp := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
			"provider": "anthropic",
			"base_url": "https://api.anthropic.example",
			"api_key":  "sk-ant-secret-key",
		})
		if resp["ok"] != true {
			t.Fatalf("expected ok=true, got %v", resp)
		}
		if got, _ := finalKey.Load().(string); got != "sk-ant-secret-key" {
			t.Fatalf("same-host redirect x-api-key = %q, want sk-ant-secret-key", got)
		}
	})
}
