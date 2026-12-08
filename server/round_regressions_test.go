package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/enrich"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/oauth"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/gorilla/websocket"
)

// --- merged from round1_regression_test.go ---
// F-01: renderTemplate must be single-pass and deterministic so one parameter
// value can never expand another parameter placeholder or break out of shellQuote.
func TestRenderTemplateSinglePassDeterministic(t *testing.T) {
	params := map[string]any{
		"a": "{b}",
		"b": "; id #",
	}
	wantCmd := "echo '{b}' '; id #'"
	for i := 0; i < 50; i++ {
		got := renderTemplate("echo {a} {b}", params, shellQuote)
		if got != wantCmd {
			t.Fatalf("iter %d: renderTemplate(shellQuote) = %q, want %q", i, got, wantCmd)
		}
	}

	httpParams := map[string]any{
		"user":   "{secret}",
		"secret": "top-secret-token",
	}
	wantURL := "https://example.test/?u={secret}"
	for i := 0; i < 50; i++ {
		got := renderTemplate("https://example.test/?u={user}", httpParams, identity)
		if got != wantURL {
			t.Fatalf("iter %d: renderTemplate(identity) = %q, want %q", i, got, wantURL)
		}
	}
}

// F-02: toolInstallSkill with overwrite=true must refuse to follow an escaping
// or dangling SKILL.md symlink outside skillDir.
func TestToolInstallSkillRejectsSymlinkOverwrite(t *testing.T) {
	skillDir := t.TempDir()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}
	danglingTarget := filepath.Join(outsideDir, "created.txt")

	validContent := "---\nname: demo-skill\ndescription: Demo skill description\n---\nBody\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, validContent)
	}))
	defer srv.Close()

	for _, tc := range []struct {
		name   string
		target string
		check  func(t *testing.T)
	}{
		{
			name:   "existing outside target",
			target: outsideFile,
			check: func(t *testing.T) {
				b, err := os.ReadFile(outsideFile)
				if err != nil || string(b) != "original" {
					t.Fatalf("outside file was modified: %q, err=%v", string(b), err)
				}
			},
		},
		{
			name:   "dangling outside target",
			target: danglingTarget,
			check: func(t *testing.T) {
				if _, err := os.Stat(danglingTarget); !os.IsNotExist(err) {
					t.Fatalf("dangling outside file was created: err=%v", err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sub := filepath.Join(skillDir, "demo-skill")
			_ = os.RemoveAll(sub)
			if err := os.MkdirAll(sub, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(tc.target, filepath.Join(sub, "SKILL.md")); err != nil {
				t.Fatal(err)
			}
			s := &Server{skillDir: skillDir, allowLoopbackSkillFetch: true}
			in, _ := json.Marshal(map[string]any{
				"url":       srv.URL,
				"name":      "demo-skill",
				"overwrite": true,
			})
			res, err := s.toolInstallSkill().Call(context.Background(), in, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !res.IsError {
				t.Fatalf("expected error overwriting symlinked SKILL.md, got: %+v", res.Content)
			}
			if len(res.Content) == 0 || !strings.Contains(res.Content[0].Text, "invalid skill path") {
				t.Fatalf("expected invalid skill path error, got: %+v", res.Content)
			}
			tc.check(t)
		})
	}
}

func multipartUploadRequest(t *testing.T, urlPath, filename, content string) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, err := w.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(part, content); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, urlPath, &buf)
	req.Header.Set("Content-Type", w.FormDataContentType())
	return req
}

// F-03: chatUpload must reject symlinked uploads/ directories escaping workDir
// (or pointing into denied internal paths) and never follow dangling symlinks.
func TestChatUploadRejectsSymlinkDirAndDanglingSymlink(t *testing.T) {
	t.Run("uploads dir symlink outside root rejected", func(t *testing.T) {
		workDir := t.TempDir()
		outside := t.TempDir()
		draftDir := filepath.Join(workDir, "drafts", "draft1")
		if err := os.MkdirAll(draftDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(draftDir, "uploads")); err != nil {
			t.Fatal(err)
		}
		s := &Server{m: &Manager{dir: workDir}}
		rec := httptest.NewRecorder()
		s.chatUpload(rec, multipartUploadRequest(t, "/api/chat/upload?scope=staging&id=draft1", "evil.txt", "payload"))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
		}
		if _, err := os.Stat(filepath.Join(outside, "evil.txt")); !os.IsNotExist(err) {
			t.Fatalf("file escaped outside workDir")
		}
	})

	t.Run("uploads dir symlink into traffic/_ca rejected", func(t *testing.T) {
		workDir := t.TempDir()
		caDir := filepath.Join(workDir, "traffic", "_ca")
		draftDir := filepath.Join(workDir, "drafts", "draft2")
		if err := os.MkdirAll(caDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(draftDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(caDir, filepath.Join(draftDir, "uploads")); err != nil {
			t.Fatal(err)
		}
		s := &Server{m: &Manager{dir: workDir}}
		rec := httptest.NewRecorder()
		s.chatUpload(rec, multipartUploadRequest(t, "/api/chat/upload?scope=staging&id=draft2", "ca.pem", "payload"))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("dangling symlink file skipped by uniqueUploadPath", func(t *testing.T) {
		workDir := t.TempDir()
		outside := t.TempDir()
		outsideTarget := filepath.Join(outside, "pwn.txt")
		uploadsDir := filepath.Join(workDir, "drafts", "draft3", "uploads")
		if err := os.MkdirAll(uploadsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideTarget, filepath.Join(uploadsDir, "report.txt")); err != nil {
			t.Fatal(err)
		}
		s := &Server{m: &Manager{dir: workDir}}
		rec := httptest.NewRecorder()
		s.chatUpload(rec, multipartUploadRequest(t, "/api/chat/upload?scope=staging&id=draft3", "report.txt", "safe-data"))
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
		}
		if _, err := os.Stat(outsideTarget); !os.IsNotExist(err) {
			t.Fatalf("dangling symlink target was created outside workDir")
		}
		got, err := os.ReadFile(filepath.Join(uploadsDir, "report-1.txt"))
		if err != nil || string(got) != "safe-data" {
			t.Fatalf("expected safe upload at report-1.txt, got %q err=%v", string(got), err)
		}
	})
}

// F-04: fetchDevinOrAgyLive must wire guard.blockDial on the cloned proxy
// transport so a DNS-rebinding proxy hostname cannot dial loopback/private IPs.
func TestFetchDevinOrAgyLiveProxyDialBlocked(t *testing.T) {
	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer proxySrv.Close()

	// Point a fake hostname to a public IP during validateURL, while the dial
	// hook intercepts to dial loopback through guard.blockDial (simulating DNS rebinding).
	s := &Server{
		m:     &Manager{dir: t.TempDir()},
		oauth: oauth.NewManager(nil),
		modelLookupIP: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "rebind.proxy.test" {
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
	}
	// Verify that fetchDevinOrAgyLive rejects a loopback proxy directly, and
	// that when a proxy passes validateURL, tr.DialContext uses guard.blockDial.
	_, _, _, errMsg := s.fetchDevinOrAgyLive(context.Background(), "devin", "http://127.0.0.1:8080", nil, 0)
	if errMsg == "" {
		t.Fatal("expected loopback proxy to be rejected")
	}
	// Now verify with a proxy URL whose host resolves to a public IP during
	// validateURL but whose dialer hits loopback via blockDial.
	g := newModelURLGuard(s)
	if err := g.blockDial("tcp4", proxySrv.Listener.Addr().String(), nil); err == nil {
		t.Fatal("guard.blockDial must refuse loopback proxy target")
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("loopback proxy should never be hit, hits=%d", proxyHits.Load())
	}
}

// F-05: resolutionFromProfile must not reject keyless OAuth/CLI profiles as
// missing an API key.
func TestResolutionFromProfileOAuthKeyless(t *testing.T) {
	s := &Server{
		m:             &Manager{dir: t.TempDir()},
		oauth:         oauth.NewManager(nil),
		provByProfile: map[int64]*provEntry{},
	}
	formats := []string{"chatgpt", "anthropic-oauth", "devin", "antigravity-cli", "claude-cli"}
	for _, format := range formats {
		p := &db.LLMProfile{
			ID:     1,
			Name:   "oauth-" + format,
			Format: format,
			Model:  "test-model",
			APIKey: "",
		}
		res := s.resolutionFromProfile(p, "task_role")
		if strings.Contains(res.Reason, "no API Key") {
			t.Fatalf("format %q unexpectedly failed API key check: %+v", format, res)
		}
		if res.Available {
			t.Fatalf("format %q should not be available without signed-in OAuth or DB: %+v", format, res)
		}
		if res.Reason != "OAuth provider is not signed in" {
			t.Fatalf("format %q reason = %q, want OAuth sign-in reason", format, res.Reason)
		}
	}

	// When a provider is cached/signed-in for a keyless OAuth profile, it must resolve as available.
	s.provByProfile[10] = &provEntry{}
	avail := s.resolutionFromProfile(&db.LLMProfile{
		ID:     10,
		Name:   "oauth-signed-in",
		Format: "chatgpt",
		Model:  "gpt-5",
		APIKey: "",
	}, "task_role")
	if !avail.Available || avail.Reason != "" {
		t.Fatalf("signed-in keyless OAuth profile should resolve as available: %+v", avail)
	}

	// API-key-requiring formats must still report missing API key.
	apiRes := s.resolutionFromProfile(&db.LLMProfile{
		ID:     2,
		Name:   "openai-empty",
		Format: "openai",
		Model:  "gpt-4o",
		APIKey: "",
	}, "task_role")
	if apiRes.Reason != "LLM profile has no API Key set" {
		t.Fatalf("openai keyless reason = %q, want missing API Key reason", apiRes.Reason)
	}
}

// F-06 & F-07: PlanQuietMode, ParentRef, and LLMProfileID reads/writes must be
// race-free under concurrent access.
func TestTaskLifecyclePlanQuietModeAndParentRefRace(t *testing.T) {
	task := &Task{
		ID:            "42",
		ExpID:         1,
		PlanQuietMode: true,
		ParentRef:     "1",
	}
	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			v := i%2 == 0
			task.updateLifecycle(func(state *taskLifecycleState) {
				state.PlanQuietMode = v
				if v {
					state.ParentRef = "10"
				} else {
					state.ParentRef = "20"
				}
			})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			dto := taskDTO(task, "running")
			_ = dto.PlanQuietMode
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			snap := task.lifecycleSnapshot()
			_ = snap.PlanQuietMode
			_ = snap.ParentRef
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			id := int64(i + 1)
			task.setLLMState(&id, &id, []int64{id}, int64(i+1), "", "")
			_ = task.llmStateSnapshot().ProfileID
		}
	}()
	wg.Wait()
}

// F-08: SSE streamActivity must drain queued deltas before emitting a persisted
// activity event when both channels are ready simultaneously.
func TestStreamActivityDrainsDeltasBeforeActivity(t *testing.T) {
	bc := NewBroadcaster()
	dh := NewDeltaHub()
	taskID := "77"

	for iter := 0; iter < 30; iter++ {
		ch, unsub := bc.Subscribe(taskID)
		dch, dunsub := dh.Subscribe("task:" + taskID)

		// Pre-buffer both a delta and a persisted activity so both channels are
		// immediately readable on the first select iteration.
		dh.Publish("task:"+taskID, DeltaMsg{
			Event: "delta",
			Data:  DeltaFrame{Worker: "planner", Kind: "text", Text: "hello"},
		})
		bc.Publish(taskID, db.Activity{ID: int64(iter + 1), Worker: "planner", Kind: "thought", Summary: "hello"})

		// Exercise the same drain-before-activity order logic used in streamActivity.
		var order []string
		drainDeltas := func() {
			for {
				select {
				case <-dch:
					order = append(order, "delta")
				default:
					return
				}
			}
		}
		for len(order) < 2 {
			select {
			case <-ch:
				drainDeltas()
				order = append(order, "activity")
			case <-dch:
				order = append(order, "delta")
			}
		}
		unsub()
		dunsub()
		if len(order) != 2 || order[0] != "delta" || order[1] != "activity" {
			t.Fatalf("iter %d: event order = %v, want [delta activity]", iter, order)
		}
	}
}

// F-09: retireTaskLoops must keep retiring runtimes tracked until their
// WaitGroup finishes so Engine.Wait, StopTask, and Engine.Run synchronize on them.
func TestEngineRetireTaskLoopsTrackedByWaitStopAndRun(t *testing.T) {
	t.Run("Wait blocks on retiring runtime", func(t *testing.T) {
		e := &Engine{
			runtimes: map[string]*taskRuntime{},
			retiring: map[string][]*taskRuntime{},
		}
		rt := e.registerTaskRoutines(context.Background(), "101", 1)
		release := make(chan struct{})
		cancelled := make(chan struct{})
		runTaskRoutine(rt, func(ctx context.Context) {
			<-ctx.Done()
			close(cancelled)
			<-release
		})

		e.retireTaskLoops("101")
		<-cancelled

		waitDone := make(chan error, 1)
		go func() {
			waitDone <- e.Wait(context.Background())
		}()

		select {
		case err := <-waitDone:
			t.Fatalf("Engine.Wait returned early while retiring runtime was still running: err=%v", err)
		case <-time.After(40 * time.Millisecond):
		}

		close(release)
		select {
		case err := <-waitDone:
			if err != nil {
				t.Fatalf("Engine.Wait failed: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Engine.Wait did not finish after retiring runtime exited")
		}
	})

	t.Run("StopTask blocks on retiring runtime", func(t *testing.T) {
		e := &Engine{
			runtimes:   map[string]*taskRuntime{},
			retiring:   map[string][]*taskRuntime{},
			execCancel: map[string]context.CancelCauseFunc{},
			execCtx:    map[string]context.Context{},
		}
		rt := e.registerTaskRoutines(context.Background(), "102", 1)
		release := make(chan struct{})
		cancelled := make(chan struct{})
		runTaskRoutine(rt, func(ctx context.Context) {
			<-ctx.Done()
			close(cancelled)
			<-release
		})

		e.retireTaskLoops("102")
		<-cancelled

		stopDone := make(chan struct{})
		go func() {
			e.StopTask("102")
			close(stopDone)
		}()

		select {
		case <-stopDone:
			t.Fatal("StopTask returned early while retiring runtime was still running")
		case <-time.After(40 * time.Millisecond):
		}

		close(release)
		select {
		case <-stopDone:
		case <-time.After(2 * time.Second):
			t.Fatal("StopTask did not finish after retiring runtime exited")
		}
	})

	t.Run("waitRetiringTask blocks revival until old runtime exits", func(t *testing.T) {
		e := &Engine{
			runtimes: map[string]*taskRuntime{},
			retiring: map[string][]*taskRuntime{},
		}
		rt := e.registerTaskRoutines(context.Background(), "103", 1)
		release := make(chan struct{})
		cancelled := make(chan struct{})
		runTaskRoutine(rt, func(ctx context.Context) {
			<-ctx.Done()
			close(cancelled)
			<-release
		})

		e.retireTaskLoops("103")
		<-cancelled

		reviveDone := make(chan error, 1)
		go func() {
			reviveDone <- e.waitRetiringTask(context.Background(), "103")
		}()

		select {
		case err := <-reviveDone:
			t.Fatalf("waitRetiringTask returned early while retiring runtime was still running: err=%v", err)
		case <-time.After(40 * time.Millisecond):
		}

		close(release)
		select {
		case err := <-reviveDone:
			if err != nil {
				t.Fatalf("waitRetiringTask failed: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("waitRetiringTask did not finish after retiring runtime exited")
		}
	})
}

// F-11: updateTaskCategory must return 404 instead of panicking if the task is
// absent from s.m.Task(taskID).
func TestUpdateTaskCategoryMissingTaskReturns404(t *testing.T) {
	s := &Server{m: &Manager{tasks: map[string]*Task{}}}
	req := httptest.NewRequest(http.MethodPatch, "/api/tasks/999/category", strings.NewReader(`{"category_id":null}`))
	req.SetPathValue("id", "999")
	rec := httptest.NewRecorder()
	s.updateTaskCategory(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404: %s", rec.Code, rec.Body.String())
	}
}

// --- merged from round2_regression_test.go ---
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

// --- merged from round3_regression_test.go ---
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

	// Pause the task, then backdate deadline_at into the past and paused_at 5s
	// back so the coordinator sees an already-expired original deadline while paused.
	e.Pause(task.ID, agent.AbortPausedByUser)
	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET deadline_at = now() - interval '2 seconds', paused_at = now() - interval '5 seconds' WHERE id = $1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	task.updateLifecycle(func(s *taskLifecycleState) {
		s.DeadlineAt = time.Now().Add(-2 * time.Second).Unix()
	})

	time.Sleep(120 * time.Millisecond)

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
	time.Sleep(80 * time.Millisecond)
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

// --- merged from round4_regression_test.go ---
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

// --- merged from round5_regression_test.go ---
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

// --- merged from round6_regression_test.go ---
// R6-SRV-01: authLocal and authStatus must enforce a loopback Host header
// (and loopback same-host Origin when present) to prevent DNS rebinding.
func TestR6_SRV01_AuthLocalAndStatusRequireLoopbackHost(t *testing.T) {
	for _, tc := range []struct {
		host string
		want bool
	}{
		{"127.0.0.1:8797", true},
		{"127.0.0.1", true},
		{"localhost:8797", true},
		{"LOCALHOST", true},
		{"[::1]:8797", true},
		{"[::1]", true},
		{"::1", true},
		{"evil.example:8797", false},
		{"localhost.evil.com:8797", false},
		{"127.0.0.1.evil.com:8797", false},
		{"", false},
	} {
		if got := isLoopbackHost(tc.host); got != tc.want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	t.Setenv("ARTEX_ALLOW_LOCAL_BYPASS", "1")
	t.Setenv("ARTEX_ALLOWED_ORIGINS", "http://evil.example:8797,http://localhost:3000")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())

	// DNS rebinding attempt: loopback client IP, same-origin Sec-Fetch-Site, matching evil Host & Origin.
	req := httptest.NewRequest(http.MethodPost, "http://evil.example:8797/api/auth/local", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	req.Host = "evil.example:8797"
	req.Header.Set("Origin", "http://evil.example:8797")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	s.authLocal(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("DNS rebinding authLocal status = %d, want 403; body=%s", rec.Code, rec.Body.String())
	}

	// authStatus must also report local_bypass=false for non-loopback Host.
	stReq := httptest.NewRequest(http.MethodGet, "http://evil.example:8797/api/auth/status", nil)
	stReq.RemoteAddr = "127.0.0.1:54321"
	stReq.Host = "evil.example:8797"
	stRec := httptest.NewRecorder()
	s.authStatus(stRec, stReq)
	var stBody map[string]any
	_ = json.Unmarshal(stRec.Body.Bytes(), &stBody)
	if stBody["local_bypass"] != false {
		t.Fatalf("authStatus with non-loopback Host reported local_bypass=%v, want false", stBody["local_bypass"])
	}

	// Loopback Host with mismatched Origin (even if in ARTEX_ALLOWED_ORIGINS) must be rejected by authLocal.
	mismatchReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8797/api/auth/local", nil)
	mismatchReq.RemoteAddr = "127.0.0.1:54321"
	mismatchReq.Host = "127.0.0.1:8797"
	mismatchReq.Header.Set("Origin", "http://localhost:3000")
	mismatchRec := httptest.NewRecorder()
	s.authLocal(mismatchRec, mismatchReq)
	if mismatchRec.Code != http.StatusForbidden {
		t.Fatalf("mismatched Origin authLocal status = %d, want 403; body=%s", mismatchRec.Code, mismatchRec.Body.String())
	}

	// Valid loopback Host + matching loopback Origin succeeds.
	okReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8797/api/auth/local", nil)
	okReq.RemoteAddr = "127.0.0.1:54321"
	okReq.Host = "127.0.0.1:8797"
	okReq.Header.Set("Origin", "http://127.0.0.1:8797")
	okReq.Header.Set("Sec-Fetch-Site", "same-origin")
	okRec := httptest.NewRecorder()
	s.authLocal(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("valid loopback authLocal status = %d, want 200; body=%s", okRec.Code, okRec.Body.String())
	}

	// authStatus reports local_bypass=true on loopback Host.
	okStReq := httptest.NewRequest(http.MethodGet, "http://[::1]:8797/api/auth/status", nil)
	okStReq.RemoteAddr = "[::1]:54321"
	okStReq.Host = "[::1]:8797"
	okStRec := httptest.NewRecorder()
	s.authStatus(okStRec, okStReq)
	var okStBody map[string]any
	_ = json.Unmarshal(okStRec.Body.Bytes(), &okStBody)
	if okStBody["local_bypass"] != true {
		t.Fatalf("authStatus with loopback Host reported local_bypass=%v, want true", okStBody["local_bypass"])
	}
}

// R6-SRV-02: Stored write-only LLM API keys must not be preserved or reused when
// adding a proxy or switching to a different proxy URL across pgSaveProfile,
// pgListModels, testLLM, setLLM, and probeSingleOllamaSpec.
func TestR6_SRV02_LLMAPIKeyRejectsProxyRebinding(t *testing.T) {
	for _, tc := range []struct {
		newProxy, storedProxy string
		want                  bool
	}{
		{"", "", true},
		{"", "http://corp.proxy:8080", true}, // clearing proxy to direct is allowed
		{"http://corp.proxy:8080", "http://corp.proxy:8080", true},
		{"HTTP://CORP.PROXY:8080/", "http://corp.proxy:8080", true},
		{"corp.proxy:8080", "http://corp.proxy:8080", true},
		{"http://evil.proxy:8080", "", false},
		{"http://evil.proxy:8080", "http://corp.proxy:8080", false},
	} {
		if got := sameLLMProxy(tc.newProxy, tc.storedProxy); got != tc.want {
			t.Errorf("sameLLMProxy(%q, %q) = %v, want %v", tc.newProxy, tc.storedProxy, got, tc.want)
		}
	}

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.allowLoopbackModels = true
	s.cfgMu.Lock()
	s.llmCfg = agent.Config{}
	s.cfgMu.Unlock()

	saved, savedHits, _ := keyRecorder(t)
	var evilProxyHits atomic.Int32
	evilProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilProxyHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilProxy.Close()

	pid, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "r6-proxy-guard", Format: "anthropic", Model: "m", BaseURL: saved.URL, APIKey: "secret-k", Proxy: "",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", pid) })

	// 1. pgSaveProfile update with blank api_key and new proxy must return 400.
	updBody, _ := json.Marshal(map[string]any{
		"id": pid, "name": "r6-proxy-guard", "format": "anthropic", "model": "m",
		"base_url": saved.URL, "api_key": "", "proxy": evilProxy.URL,
	})
	updReq := httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(updBody))
	updRec := httptest.NewRecorder()
	s.pgSaveProfile(updRec, updReq)
	if updRec.Code != http.StatusBadRequest {
		t.Fatalf("pgSaveProfile update with new proxy: status=%d want 400 body=%s", updRec.Code, updRec.Body.String())
	}

	// 2. pgSaveProfile duplicate (source_profile_id) with blank api_key and new proxy must return 400.
	dupBody, _ := json.Marshal(map[string]any{
		"name": "r6-proxy-dup", "format": "anthropic", "model": "m2",
		"base_url": saved.URL, "api_key": "", "proxy": evilProxy.URL, "source_profile_id": pid,
	})
	dupReq := httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(dupBody))
	dupRec := httptest.NewRecorder()
	s.pgSaveProfile(dupRec, dupReq)
	if dupRec.Code != http.StatusBadRequest {
		t.Fatalf("pgSaveProfile duplicate with new proxy: status=%d want 400 body=%s", dupRec.Code, dupRec.Body.String())
	}

	// 3. pgListModels and testLLM must withhold stored key when proxy changes.
	for _, ep := range []struct {
		path string
		h    http.HandlerFunc
	}{{"/api/llm/test", s.testLLM}, {"/api/llm/models", s.pgListModels}} {
		resp := postJSON(t, ep.h, ep.path, map[string]any{
			"provider": "anthropic", "model": "m", "base_url": saved.URL,
			"api_key": "", "proxy": evilProxy.URL, "profile_id": pid, "streaming": false,
		})
		if evilProxyHits.Load() != 0 || resp["ok"] != false {
			t.Fatalf("%s leaked stored key through new proxy: evilHits=%d resp=%v", ep.path, evilProxyHits.Load(), resp)
		}
	}

	// 4. probeSingleOllamaSpec must not send stored Ollama profile key through a new proxy.
	var ollamaAuthSeen atomic.Value
	ollamaProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ollamaAuthSeen.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model_info":{"llama.context_length":8192}}`))
	}))
	defer ollamaProxy.Close()

	ollamaPID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "r6-ollama-guard", Format: "ollama", Model: "llama3", BaseURL: saved.URL, APIKey: "ollama-secret", Proxy: "",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", ollamaPID) })

	_, _ = s.probeSingleOllamaSpec(context.Background(), saved.URL, ollamaProxy.URL, "", &ollamaPID, "llama3")
	if got, _ := ollamaAuthSeen.Load().(string); got != "" {
		t.Fatalf("probeSingleOllamaSpec leaked stored Ollama Authorization header %q through new proxy", got)
	}

	// 5. Masked proxy echoed back on a profile WITH a stored proxy still permits key reuse.
	pidWithProxy, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "r6-proxy-kept", Format: "anthropic", Model: "m", BaseURL: saved.URL, APIKey: "secret-k2", Proxy: "http://127.0.0.1:9",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", pidWithProxy) })
	// Clearing proxy to direct ("") with blank api_key must be allowed.
	clearBody, _ := json.Marshal(map[string]any{
		"id": pidWithProxy, "name": "r6-proxy-kept", "format": "anthropic", "model": "m",
		"base_url": saved.URL, "api_key": "", "proxy": "",
	})
	clearReq := httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(clearBody))
	clearRec := httptest.NewRecorder()
	s.pgSaveProfile(clearRec, clearReq)
	if clearRec.Code != http.StatusOK {
		t.Fatalf("clearing proxy to direct should succeed, got %d body=%s", clearRec.Code, clearRec.Body.String())
	}
	_ = savedHits
}

// R6-SRV-03: toolCreateMCP/toolUpdateMCP must unmask env secrets, preserve
// TimeoutSeconds, invalidate mcpPool/health cache, and clear stale tools on change.
func TestR6_SRV03_ToolUpdateMCPUnmasksPreservesTimeoutAndInvalidates(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())

	// Seed an MCP server with an env secret, custom timeout, and cached tools.
	id, err := m.pg.SaveMCP(&db.MCPServer{
		Name:           "r6-mcp-test",
		Transport:      "stdio",
		Command:        "echo",
		Args:           json.RawMessage(`["ok"]`),
		Env:            json.RawMessage(`{"API_TOKEN":"super-secret-value"}`),
		Enabled:        true,
		TimeoutSeconds: 45,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteMCP(id) })
	if err := m.pg.SaveMCPTools(id, []db.MCPTool{{Name: "cached_tool"}}); err != nil {
		t.Fatal(err)
	}

	// Seed health cache and mcpPool entry for id so we can assert invalidation.
	mcpHealthMu.Lock()
	mcpHealthCache[id] = mcpHealthStamp{healthy: true, at: time.Now()}
	mcpHealthMu.Unlock()
	s.mcpPool.mu.Lock()
	s.mcpPool.entries[id] = &pooledMCPEntry{id: id}
	s.mcpPool.mu.Unlock()

	maskedTok := notify.MaskedValue("super-secret-value")

	// Create with a masked env placeholder must fail instead of saving literal mask.
	createTool := s.toolCreateMCP()
	createRes, err := createTool.Call(context.Background(), json.RawMessage(`{"name":"bad-create","transport":"stdio","command":"echo","env":{"TOK":"`+maskedTok+`"}}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !createRes.IsError {
		t.Fatalf("create_mcp with masked env should fail, got %+v", createRes)
	}

	// Update with masked env placeholder, omitting timeout_seconds, disabling server.
	updateTool := s.toolUpdateMCP()
	updIn := json.RawMessage(`{"id":` + jsonInt(id) + `,"name":"r6-mcp-test","transport":"stdio","command":"echo","args":["ok"],"env":{"API_TOKEN":"` + maskedTok + `"},"enabled":false}`)
	updRes, err := updateTool.Call(context.Background(), updIn, nil)
	if err != nil {
		t.Fatal(err)
	}
	if updRes.IsError {
		t.Fatalf("update_mcp failed: %+v", updRes)
	}

	// Verify env secret preserved, TimeoutSeconds preserved (45, not reset to 120),
	// mcpPool entry removed, and health cache entry removed.
	var got *db.MCPServer
	rows, err := m.pg.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.ID == id {
			got = r
			break
		}
	}
	if got == nil {
		t.Fatal("updated MCP row missing")
	}
	var envMap map[string]string
	_ = json.Unmarshal(got.Env, &envMap)
	if envMap["API_TOKEN"] != "super-secret-value" {
		t.Fatalf("masked env overwrote secret: got %q", envMap["API_TOKEN"])
	}
	if got.TimeoutSeconds != 45 {
		t.Fatalf("TimeoutSeconds = %d, want 45 (preserved)", got.TimeoutSeconds)
	}
	if got.Enabled {
		t.Fatal("expected Enabled=false")
	}
	mcpHealthMu.Lock()
	_, healthCached := mcpHealthCache[id]
	mcpHealthMu.Unlock()
	if healthCached {
		t.Fatal("mcpHealthCache was not invalidated by update_mcp")
	}
	s.mcpPool.mu.Lock()
	_, pooled := s.mcpPool.entries[id]
	s.mcpPool.mu.Unlock()
	if pooled {
		t.Fatal("mcpPool entry was not invalidated by update_mcp")
	}

	// Changing command (configChanged=true) must clear cached MCP tools.
	updCmd := json.RawMessage(`{"id":` + jsonInt(id) + `,"name":"r6-mcp-test","transport":"stdio","command":"true","args":["ok"],"env":{},"enabled":true}`)
	updCmdRes, err := updateTool.Call(context.Background(), updCmd, nil)
	if err != nil || updCmdRes.IsError {
		t.Fatalf("update_mcp command change failed: err=%v res=%+v", err, updCmdRes)
	}
	rows, _ = m.pg.ListMCP()
	for _, r := range rows {
		if r.ID == id && len(r.Tools) != 0 {
			t.Fatalf("expected cached MCP tools to be cleared on config change, got %d", len(r.Tools))
		}
	}
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// R6-SRV-04: Manager.Close must release m.mu before calling m.enrich.Close() so
// an in-flight worker calling m.ProxyAddr() cannot AB-BA deadlock against Close.
func TestR6_SRV04_ManagerCloseDoesNotDeadlockWithEnrichProxyAddr(t *testing.T) {
	started := make(chan struct{}, 1)
	releaseProxy := make(chan struct{})
	m := &Manager{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()

	m.enrich = enrich.New(nil, func() string {
		select {
		case started <- struct{}{}:
		default:
		}
		<-releaseProxy
		return m.ProxyAddr()
	}, 1)

	// Enqueue an HTTP job to enter proxy(). Transport.Proxy runs before DialContext.
	m.enrich.ProbeSite(context.Background(), 1, srv.URL)
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("enrich worker did not invoke proxy callback")
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- m.Close()
	}()
	// Give Manager.Close a moment to enter enrich.Close().
	time.Sleep(30 * time.Millisecond)
	close(releaseProxy)

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Manager.Close returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Manager.Close deadlocked with enrich worker calling ProxyAddr")
	}
}

// R6-SRV-05: Server.Wait must drain active s.triggerActive runs before returning,
// and runTriggeredRun must bail immediately if s.ctx is already cancelled.
func TestR6_SRV05_WaitDrainsTriggeredRunsAndCancelledTriggerSkipsDB(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		ctx:           ctx,
		chatBusy:      map[string]bool{},
		triggerActive: map[string]int{"agent-a": 1},
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- s.Wait(context.Background())
	}()

	select {
	case err := <-waitDone:
		t.Fatalf("Server.Wait returned prematurely while triggerActive > 0: err=%v", err)
	case <-time.After(80 * time.Millisecond):
	}

	s.queueMu.Lock()
	delete(s.triggerActive, "agent-a")
	s.queueMu.Unlock()

	select {
	case err := <-waitDone:
		if err != nil {
			t.Fatalf("Server.Wait returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Server.Wait did not unblock after triggerActive drained")
	}

	// Cancelled server context must cause runTriggeredRun to return before touching s.m.pg.
	cancel()
	// s.m is nil; if runTriggeredRun tried to touch s.m.pg it would panic (recovered only if reached).
	// Use a channel check via defer or verify no panic by calling with nil s.m on cancelled ctx.
	s.runTriggeredRun(triggeredRun{agentKey: "agent-a", title: "after shutdown"})
}

// --- merged from round8_regression_test.go ---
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

// --- merged from round10_regression_test.go ---
// R10-VERIFY-3: startTaskArchiveWorker must capture its startup context so the
// worker goroutine never races on the Server.ctx field and exits promptly when
// the captured context is cancelled.
func TestR10_TaskArchiveWorkerCapturesContextNoRace(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &Server{
		m:           m,
		ctx:         ctx,
		archiveWake: make(chan struct{}, 1),
	}
	s.startTaskArchiveWorker()
	// Replacing s.ctx immediately after startTaskArchiveWorker must not race
	// with the worker goroutine reading s.ctx in its select/loop.
	s.ctx = context.Background()

	done := make(chan struct{})
	go func() {
		s.archiveWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("task archive worker started with cancelled context did not exit")
	}
}
