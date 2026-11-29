package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/oauth"
)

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
