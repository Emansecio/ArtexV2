package tool

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/permission"
)

// TestShellToolsJSONSessionID drives the tools via their JSON input (snake_case
// session_id) to guard against missing json tags — without tags session_id never
// binds and every read/send/close reports "session not found".
func TestShellToolsJSONSessionID(t *testing.T) {
	if !ptySupported() {
		t.Skip("no PTY on this platform")
	}
	m, err := NewManager("test-tools")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Cleanup()
	s, err := m.openSession("cat", "", nil, 24, 80, "hands-free", nil)
	if err != nil {
		t.Fatal(err)
	}
	tc := &ToolContext{Tasks: m}
	ctx := context.Background()
	res, _ := NewShellRead().Call(ctx, []byte(`{"session_id":"`+s.id+`","view":"stream"}`), tc)
	if res.IsError {
		t.Fatalf("shell_read by session_id failed: %s", res.Flatten())
	}
	res, _ = NewShellClose().Call(ctx, []byte(`{"session_id":"`+s.id+`"}`), tc)
	if res.IsError {
		t.Fatalf("shell_close by session_id failed: %s", res.Flatten())
	}
}

// TestShellMonitor: a session in monitor mode fires a notification when a watched
// pattern shows up in the output — without ending the session.
func TestShellMonitor(t *testing.T) {
	if !ptySupported() {
		t.Skip("no PTY on this platform")
	}
	m, err := NewManager("test-mon")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Cleanup()
	s, err := m.openSession("printf 'START\\n'; sleep 0.3; printf 'TRIGGERWORD\\n'; sleep 5", "", nil, 24, 80, "monitor", nil)
	if err != nil {
		t.Fatal(err)
	}
	go m.monitorWaiter(s, []*regexp.Regexp{regexp.MustCompile("TRIGGERWORD")})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, n := range m.DrainNotifications() {
			if strings.Contains(n.Summary, "TRIGGERWORD") {
				return // success
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("expected monitor notification for TRIGGERWORD")
}

// TestShellSessionEcho drives a real PTY: `cat` echoes stdin, so sending a line
// should show up in the incremental read — exercising open/send/read end to end.
func TestShellSessionEcho(t *testing.T) {
	if !ptySupported() {
		t.Skip("no PTY on this platform")
	}
	m, err := NewManager("test-shell")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Cleanup()

	s, err := m.openSession("cat", "", nil, 24, 80, "hands-free", nil)
	if err != nil {
		t.Fatalf("openSession: %v", err)
	}
	if _, err := s.ptmx.Write([]byte("hello-pty\r")); err != nil {
		t.Fatalf("write: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	var out string
	for time.Now().Before(deadline) {
		out, _, _ = s.readSince(0, 0, 8192, true)
		if strings.Contains(out, "hello-pty") {
			return // success
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("expected echoed input in output, got %q", out)
}

func TestKeyToBytes(t *testing.T) {
	cases := map[string]string{
		"ctrl+c": "\x03", "ctrl+d": "\x04", "enter": "\r", "tab": "\t",
		"esc": "\x1b", "up": "\x1b[A", "backspace": "\x7f",
	}
	for k, want := range cases {
		got, ok := keyToBytes(k)
		if !ok || got != want {
			t.Errorf("keyToBytes(%q)=%q,%v want %q", k, got, ok, want)
		}
	}
	if _, ok := keyToBytes("bogus"); ok {
		t.Errorf("expected bogus key to be rejected")
	}
}

func TestHexToBytes(t *testing.T) {
	got := hexToBytes([]string{"0x1b", "5b", "0x41"})
	if string(got) != "\x1b[A" {
		t.Errorf("hexToBytes=%q want ESC[A", got)
	}
}

func TestReadSinceIncremental(t *testing.T) {
	s := &ptySession{}
	s.append([]byte("line1\nline2\n"))
	out, cur, _ := s.readSince(0, 0, 8192, false)
	if out != "line1\nline2\n" {
		t.Fatalf("got %q", out)
	}
	s.append([]byte("line3\n"))
	out2, _, _ := s.readSince(cur, 0, 8192, false)
	if out2 != "line3\n" {
		t.Fatalf("incremental got %q", out2)
	}
}

// Regression test for RT-04: interactive shell tools must enforce bash safety
// floor on shell_open and require approval for mutating shell operations.
func TestShellToolPermissions(t *testing.T) {
	ctx := context.Background()
	open := NewShellOpen()
	send := NewShellSend()
	closeTool := NewShellClose()
	read := NewShellRead()
	list := NewShellList()

	catRaw, _ := json.Marshal(map[string]any{"command": "rm -rf /"})
	if d := open.CheckPermissions(ctx, catRaw, permission.Context{}); d.Behavior != permission.Deny {
		t.Fatalf("shell_open(rm -rf /) behavior=%v, want Deny", d.Behavior)
	}
	okRaw, _ := json.Marshal(map[string]any{"command": "python3"})
	if d := open.CheckPermissions(ctx, okRaw, permission.Context{}); d.Behavior != permission.Ask {
		t.Fatalf("shell_open(python3) behavior=%v, want Ask", d.Behavior)
	}
	if d := send.CheckPermissions(ctx, []byte(`{"session_id":"sh_1","text":"ls"}`), permission.Context{}); d.Behavior != permission.Ask {
		t.Fatalf("shell_send behavior=%v, want Ask", d.Behavior)
	}
	if d := closeTool.CheckPermissions(ctx, []byte(`{"session_id":"sh_1"}`), permission.Context{}); d.Behavior != permission.Ask {
		t.Fatalf("shell_close behavior=%v, want Ask", d.Behavior)
	}
	if d := read.CheckPermissions(ctx, []byte(`{"session_id":"sh_1"}`), permission.Context{}); d.Behavior != permission.Allow {
		t.Fatalf("shell_read behavior=%v, want Allow", d.Behavior)
	}
	if d := list.CheckPermissions(ctx, []byte(`{}`), permission.Context{}); d.Behavior != permission.Allow {
		t.Fatalf("shell_list behavior=%v, want Allow", d.Behavior)
	}

	// Under ModeDontAsk, Stage 4 must deny non-read-only shell tools while
	// allowing read-only shell_read/shell_list.
	pctx := permission.Context{Mode: permission.ModeDontAsk}
	for _, tc := range []struct {
		tl   CoreTool
		in   []byte
		want permission.Behavior
	}{
		{open, okRaw, permission.Deny},
		{send, []byte(`{"session_id":"sh_1","text":"id"}`), permission.Deny},
		{closeTool, []byte(`{"session_id":"sh_1"}`), permission.Deny},
		{read, []byte(`{"session_id":"sh_1"}`), permission.Allow},
		{list, []byte(`{}`), permission.Allow},
	} {
		td := tc.tl.CheckPermissions(ctx, tc.in, pctx)
		got := permission.Evaluate(ctx, permission.Request{
			ToolName:     tc.tl.Name(),
			Input:        tc.in,
			IsReadOnly:   tc.tl.IsReadOnly(tc.in),
			ToolDecision: td,
			Ctx:          pctx,
		})
		if got.Behavior != tc.want {
			t.Errorf("%s in ModeDontAsk = %v, want %v", tc.tl.Name(), got.Behavior, tc.want)
		}
	}
}

// Regression test for RT-02: shell_send reading cursor while readLoop appends
// output must be race-free under -race.
func TestShellSendConcurrentOutputNoRace(t *testing.T) {
	if !ptySupported() {
		t.Skip("no PTY on this platform")
	}
	m, err := NewManager("test-race-send")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Cleanup()
	s, err := m.openSession("while true; do printf 'tick\\n'; sleep 0.02; done", "", nil, 24, 80, "hands-free", nil)
	if err != nil {
		t.Fatal(err)
	}
	tc := &ToolContext{Tasks: m}
	send := NewShellSend()
	for range 5 {
		in := []byte(`{"session_id":"` + s.id + `","text":"x","wait":false}`)
		res, err := send.Call(context.Background(), in, tc)
		if err != nil || res.IsError {
			t.Fatalf("shell_send failed: err=%v res=%s", err, res.Flatten())
		}
		time.Sleep(15 * time.Millisecond)
	}
}

// Regression test for RT-11: readLoop must close and nil s.ptmx when a PTY
// child exits naturally so the master FD is not leaked.
func TestShellReadLoopClosesPTMXOnNaturalExit(t *testing.T) {
	if !ptySupported() {
		t.Skip("no PTY on this platform")
	}
	m, err := NewManager("test-ptmx-close")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Cleanup()
	s, err := m.openSession("printf 'bye\\n'", "", nil, 24, 80, "hands-free", nil)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for short PTY command to exit")
	}
	s.mu.Lock()
	ptmx := s.ptmx
	s.mu.Unlock()
	if ptmx != nil {
		t.Fatal("expected s.ptmx to be closed and nil after natural child exit")
	}
	if _, err := s.writeInput([]byte("x")); err == nil {
		t.Fatal("expected writeInput to fail after PTMX close")
	}
}

// Regression test for RT-12: waitComplete and monitorWaiter must both wake on
// the same output update without stealing wakeups from one another.
func TestShellBroadcastWakeupDoesNotStealMonitorOrWait(t *testing.T) {
	m, err := NewManager("test-broadcast")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Cleanup()
	s := &ptySession{
		id:      "sh_broadcast",
		command: "sim",
		state:   "running",
		updated: make(chan struct{}),
		done:    make(chan struct{}),
	}
	go m.monitorWaiter(s, []*regexp.Regexp{regexp.MustCompile("ALERT_TOKEN")})
	waitRes := make(chan string, 1)
	go func() {
		waitRes <- s.waitComplete(context.Background(), 0, 5*time.Second, 0, 5*time.Second, nil, "DONE_SENTINEL")
	}()
	// Give both waiters a moment to block on s.updated.
	time.Sleep(25 * time.Millisecond)

	s.append([]byte("ALERT_TOKEN and DONE_SENTINEL\n"))

	select {
	case by := <-waitRes:
		if by != "sentinel" {
			t.Fatalf("waitComplete returned %q, want sentinel", by)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waitComplete missed broadcast wakeup")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, n := range m.DrainNotifications() {
			if strings.Contains(n.Summary, "ALERT_TOKEN") {
				close(s.done)
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	close(s.done)
	t.Fatal("monitorWaiter missed broadcast wakeup")
}

// Regression test for RT5-04: waitComplete must only match prompt/sentinel
// against output produced strictly after the `after` offset so historical
// prompts/sentinels in the ring buffer do not trigger premature completion
// when the PTY echoes the newly sent command.
func TestShellWaitCompleteIgnoresPriorOutputBeforeAfter(t *testing.T) {
	t.Run("prompt_regex", func(t *testing.T) {
		s := &ptySession{
			id:      "sh_prompt",
			command: "python3",
			state:   "running",
			updated: make(chan struct{}),
			done:    make(chan struct{}),
		}
		defer close(s.done)

		// Prior turn ended with a non-anchored prompt.
		s.append([]byte("Python 3.12\n>>> "))
		after := s.totalBytes()

		prompt := regexp.MustCompile(`>>> `)
		waitRes := make(chan string, 1)
		go func() {
			waitRes <- s.waitComplete(context.Background(), after, 5*time.Second, 0, 5*time.Second, prompt, "")
		}()
		time.Sleep(20 * time.Millisecond)

		// PTY immediately echoes the new command before executing it.
		s.append([]byte("print(42)\r\n"))
		select {
		case by := <-waitRes:
			t.Fatalf("waitComplete returned prematurely (%q) on echoed command due to historical prompt", by)
		case <-time.After(60 * time.Millisecond):
		}

		// Command finishes and prints the new prompt split across two chunks.
		s.append([]byte("42\r\n>>"))
		s.append([]byte("> "))
		select {
		case by := <-waitRes:
			if by != "prompt" {
				t.Fatalf("waitComplete returned %q, want prompt", by)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("waitComplete did not match new prompt after command output")
		}
	})

	t.Run("repeated_sentinel", func(t *testing.T) {
		s := &ptySession{
			id:      "sh_sentinel",
			command: "sh",
			state:   "running",
			updated: make(chan struct{}),
			done:    make(chan struct{}),
		}
		defer close(s.done)

		// Prior turn already emitted the same sentinel.
		s.append([]byte("first output\n__CMD_DONE__\n"))
		after := s.totalBytes()

		waitRes := make(chan string, 1)
		go func() {
			waitRes <- s.waitComplete(context.Background(), after, 5*time.Second, 0, 5*time.Second, nil, "__CMD_DONE__")
		}()
		time.Sleep(20 * time.Millisecond)

		s.append([]byte("second command running...\n"))
		select {
		case by := <-waitRes:
			t.Fatalf("waitComplete returned prematurely (%q) on historical sentinel", by)
		case <-time.After(60 * time.Millisecond):
		}

		s.append([]byte("__CMD_DONE__\n"))
		select {
		case by := <-waitRes:
			if by != "sentinel" {
				t.Fatalf("waitComplete returned %q, want sentinel", by)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("waitComplete did not match new sentinel")
		}
	})
}

// Regression test for RT6-03: waitComplete must honor startup_grace_ms even
// after early output (e.g. a startup banner) arrives, never firing "quiet"
// before the grace window expires, while still allowing prompt/sentinel matches
// during grace and extending quiet past grace when output arrives late.
func TestShellWaitCompleteHonorsStartupGraceAfterEarlyOutput(t *testing.T) {
	t.Run("early_banner_does_not_shorten_grace", func(t *testing.T) {
		s := &ptySession{
			id:      "sh_grace",
			command: "msfconsole",
			state:   "running",
			updated: make(chan struct{}),
			done:    make(chan struct{}),
		}
		defer close(s.done)

		quiet := 60 * time.Millisecond
		grace := 260 * time.Millisecond
		start := time.Now()
		waitRes := make(chan string, 1)
		go func() {
			waitRes <- s.waitComplete(context.Background(), 0, quiet, grace, 2*time.Second, nil, "")
		}()

		time.Sleep(20 * time.Millisecond)
		s.append([]byte("Starting framework banner...\n"))

		// Previously qt.Reset(quiet) fired ~80ms after start (60ms after banner),
		// well before the 260ms startup grace window elapsed.
		select {
		case by := <-waitRes:
			t.Fatalf("waitComplete returned prematurely (%q) after %v (want >= %v)", by, time.Since(start), grace)
		case <-time.After(140 * time.Millisecond):
		}

		select {
		case by := <-waitRes:
			elapsed := time.Since(start)
			if by != "quiet" {
				t.Fatalf("waitComplete returned %q, want quiet", by)
			}
			if elapsed < grace {
				t.Fatalf("waitComplete returned quiet after %v, before grace %v", elapsed, grace)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("waitComplete did not return quiet after grace expired")
		}
	})

	t.Run("prompt_still_completes_during_grace", func(t *testing.T) {
		s := &ptySession{
			id:      "sh_grace_prompt",
			command: "msfconsole",
			state:   "running",
			updated: make(chan struct{}),
			done:    make(chan struct{}),
		}
		defer close(s.done)

		prompt := regexp.MustCompile(`msf6 > $`)
		start := time.Now()
		waitRes := make(chan string, 1)
		go func() {
			waitRes <- s.waitComplete(context.Background(), 0, 60*time.Millisecond, 500*time.Millisecond, 2*time.Second, prompt, "")
		}()

		time.Sleep(20 * time.Millisecond)
		s.append([]byte("Banner\n"))
		time.Sleep(40 * time.Millisecond)
		s.append([]byte("msf6 > "))

		select {
		case by := <-waitRes:
			if by != "prompt" {
				t.Fatalf("waitComplete returned %q, want prompt", by)
			}
			if elapsed := time.Since(start); elapsed >= 400*time.Millisecond {
				t.Fatalf("prompt match waited for grace (%v)", elapsed)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("waitComplete did not return on prompt during grace")
		}
	})

	t.Run("late_output_extends_quiet_past_grace", func(t *testing.T) {
		s := &ptySession{
			id:      "sh_grace_late",
			command: "msfconsole",
			state:   "running",
			updated: make(chan struct{}),
			done:    make(chan struct{}),
		}
		defer close(s.done)

		quiet := 140 * time.Millisecond
		grace := 180 * time.Millisecond
		start := time.Now()
		waitRes := make(chan string, 1)
		go func() {
			waitRes <- s.waitComplete(context.Background(), 0, quiet, grace, 2*time.Second, nil, "")
		}()

		// Output arrives near the end of grace (remaining ~60ms < quiet 140ms):
		// full quiet window must still elapse after this output.
		time.Sleep(120 * time.Millisecond)
		outAt := time.Now()
		s.append([]byte("still initializing...\n"))

		select {
		case by := <-waitRes:
			if by != "quiet" {
				t.Fatalf("waitComplete returned %q, want quiet", by)
			}
			if sinceOut := time.Since(outAt); sinceOut < quiet {
				t.Fatalf("waitComplete fired %v after late output, want >= %v (total %v)", sinceOut, quiet, time.Since(start))
			}
		case <-time.After(2 * time.Second):
			t.Fatal("waitComplete did not return quiet")
		}
	})
}
