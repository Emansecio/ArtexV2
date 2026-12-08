package oauth

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type spyClaudeStore struct {
	upserts int
	deletes int
}

func (s *spyClaudeStore) GetOAuthCredential(string) (*Credential, error) { return nil, nil }
func (s *spyClaudeStore) UpsertOAuthCredential(*Credential) error {
	s.upserts++
	return nil
}
func (s *spyClaudeStore) DeleteOAuthCredential(string) error {
	s.deletes++
	return nil
}
func (s *spyClaudeStore) GetSetting(string) (string, bool, error) { return "", false, nil }
func (s *spyClaudeStore) SetSetting(string, string) error         { return nil }

func writeFakeClaudeAuthBinary(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "claude")
	if err := os.WriteFile(path, []byte("#!/usr/bin/env sh\n"+script), 0o755); err != nil {
		t.Fatalf("write fake claude auth binary: %v", err)
	}
	return path
}

func TestOAuthClaudeCLIAutodetectAndCache(t *testing.T) {
	callsFile := filepath.Join(t.TempDir(), "calls")
	bin := writeFakeClaudeAuthBinary(t, `
if [ "$1" = "auth" ] && [ "$2" = "status" ]; then
  echo x >> "`+callsFile+`"
  echo '{"loggedIn":true,"authMethod":"claude.ai","apiProvider":"firstParty","email":"alice@example.com","subscriptionType":"max"}'
  exit 0
fi
exit 1
`)
	t.Setenv("ARTEX_CLAUDE_CLI_PATH", bin)

	store := &spyClaudeStore{}
	mgr := NewManager(store)

	st := mgr.StatusOf(ProviderClaudeCLI)
	if !st.Connected || st.State != "connected" {
		t.Fatalf("expected connected status on autodetect, got %+v", st)
	}
	if st.AccountHint != "alice@example.com (Claude Max)" {
		t.Fatalf("unexpected account_hint: %q", st.AccountHint)
	}
	if !mgr.IsConnected(ProviderClaudeCLI) {
		t.Fatal("expected IsConnected(claude-cli) == true")
	}

	// Second call within TTL must hit cache without re-running binary.
	_ = mgr.StatusOf(ProviderClaudeCLI)
	raw, _ := os.ReadFile(callsFile)
	if got := len(strings.Fields(string(raw))); got != 1 {
		t.Fatalf("expected 1 probe call while cache is warm, got %d", got)
	}

	// Verify(force=true) bypasses cache and re-probes.
	st2 := mgr.Verify(context.Background(), ProviderClaudeCLI, true)
	if !st2.Connected {
		t.Fatalf("expected connected after forced verify, got %+v", st2)
	}
	raw, _ = os.ReadFile(callsFile)
	if got := len(strings.Fields(string(raw))); got != 2 {
		t.Fatalf("expected 2 probe calls after force verify, got %d", got)
	}
	if store.upserts != 0 || store.deletes != 0 {
		t.Fatalf("claude-cli must never write credentials to DB: upserts=%d deletes=%d", store.upserts, store.deletes)
	}
}

func TestOAuthClaudeCLINotInstalled(t *testing.T) {
	t.Setenv("ARTEX_CLAUDE_CLI_PATH", filepath.Join(t.TempDir(), "does-not-exist"))

	mgr := NewManager(&spyClaudeStore{})
	st := mgr.StatusOf(ProviderClaudeCLI)
	if st.Connected || st.State != "disconnected" {
		t.Fatalf("expected disconnected (not error) when CLI absent, got %+v", st)
	}
	if _, err := mgr.StartLogin(ProviderClaudeCLI); err == nil {
		t.Fatal("expected StartLogin to fail when claude binary is missing")
	}
}

func TestOAuthClaudeCLILoginAndSignOut(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "logged_in")
	bin := writeFakeClaudeAuthBinary(t, `
if [ "$1" = "auth" ] && [ "$2" = "status" ]; then
  if [ -f "`+stateFile+`" ]; then
    echo '{"loggedIn":true,"email":"bob@example.com","subscriptionType":"pro"}'
  else
    echo '{"loggedIn":false}'
  fi
  exit 0
fi
if [ "$1" = "auth" ] && [ "$2" = "login" ]; then
  touch "`+stateFile+`"
  exit 0
fi
if [ "$1" = "auth" ] && [ "$2" = "logout" ]; then
  rm -f "`+stateFile+`"
  exit 0
fi
exit 1
`)
	t.Setenv("ARTEX_CLAUDE_CLI_PATH", bin)

	store := &spyClaudeStore{}
	mgr := NewManager(store)

	if mgr.IsConnected(ProviderClaudeCLI) {
		t.Fatal("expected initially disconnected")
	}

	res, err := mgr.StartLogin(ProviderClaudeCLI)
	if err != nil {
		t.Fatalf("StartLogin: %v", err)
	}
	if !res.BrowserOpenedByCLI {
		t.Fatalf("expected BrowserOpenedByCLI=true, got %+v", res)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := mgr.StatusOf(ProviderClaudeCLI)
		if st.Connected && !st.Pending {
			if st.AccountHint != "bob@example.com (Claude Pro)" {
				t.Fatalf("unexpected account hint after login: %q", st.AccountHint)
			}
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !mgr.StatusOf(ProviderClaudeCLI).Connected {
		t.Fatalf("expected connected after login reaper finished, got %+v", mgr.StatusOf(ProviderClaudeCLI))
	}

	if err := mgr.SignOut(ProviderClaudeCLI); err != nil {
		t.Fatalf("SignOut: %v", err)
	}
	stAfter := mgr.StatusOf(ProviderClaudeCLI)
	if stAfter.Connected || stAfter.State != "disconnected" {
		t.Fatalf("expected disconnected after SignOut, got %+v", stAfter)
	}
	if store.upserts != 0 || store.deletes != 0 {
		t.Fatalf("claude-cli must never mutate oauth_credentials table: upserts=%d deletes=%d", store.upserts, store.deletes)
	}
}

func TestStatusesExcludesDeprecatedDirectAnthropicOAuth(t *testing.T) {
	t.Setenv("ARTEX_CLAUDE_CLI_PATH", filepath.Join(t.TempDir(), "does-not-exist"))
	mgr := NewManager(&spyClaudeStore{})
	for _, list := range [][]Status{mgr.Statuses(), mgr.VerifyAll(context.Background(), false)} {
		var sawClaudeCLI bool
		for _, st := range list {
			if st.Provider == ProviderAnthropic {
				t.Fatalf("deprecated direct anthropic oauth must not be advertised in statuses: %+v", list)
			}
			if st.Provider == ProviderClaudeCLI {
				sawClaudeCLI = true
			}
		}
		if !sawClaudeCLI {
			t.Fatalf("expected claude-cli in statuses: %+v", list)
		}
	}
}

// LLM-R2-08: SignOut during an in-flight claudeCLIStatus probe must discard
// the stale probe result instead of overwriting post-signout state.
func TestOAuthClaudeCLISignOutDuringInFlightProbeDiscardsStaleResult(t *testing.T) {
	dir := t.TempDir()
	startedFile := filepath.Join(dir, "probe_started")
	releaseFile := filepath.Join(dir, "probe_release")

	bin := writeFakeClaudeAuthBinary(t, `
if [ "$1" = "auth" ] && [ "$2" = "status" ]; then
  touch "`+startedFile+`"
  while [ ! -f "`+releaseFile+`" ]; do
    sleep 0.01
  done
  echo '{"loggedIn":true,"email":"stale@example.com","subscriptionType":"max"}'
  exit 0
fi
if [ "$1" = "auth" ] && [ "$2" = "logout" ]; then
  exit 0
fi
exit 1
`)
	t.Setenv("ARTEX_CLAUDE_CLI_PATH", bin)

	mgr := NewManager(&spyClaudeStore{})
	statusCh := make(chan Status, 1)
	go func() {
		statusCh <- mgr.Verify(context.Background(), ProviderClaudeCLI, true)
	}()

	// Wait until the fake probe subprocess is running.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(startedFile); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(startedFile); err != nil {
		t.Fatal("timed out waiting for in-flight probe to start")
	}

	// SignOut bumps generation while probe is in flight.
	if err := mgr.SignOut(ProviderClaudeCLI); err != nil {
		t.Fatalf("SignOut: %v", err)
	}
	// Release the stale probe so it returns LoggedIn:true.
	if err := os.WriteFile(releaseFile, []byte("go"), 0o600); err != nil {
		t.Fatalf("write release file: %v", err)
	}

	st := <-statusCh
	if st.Connected || st.State != "disconnected" {
		t.Fatalf("expected stale probe after SignOut to return disconnected, got %+v", st)
	}
	mgr.mu.Lock()
	cachedStatus := mgr.claudeStatus
	cachedAt := mgr.claudeStatusAt
	mgr.mu.Unlock()
	if cachedStatus != nil || !cachedAt.IsZero() {
		t.Fatalf("stale probe must not repopulate claudeStatus/claudeStatusAt: status=%+v at=%v", cachedStatus, cachedAt)
	}
}

// LLM-R3-02: Canceling the first caller's context during a shared claudeCLIStatus
// probe must not abort the detached probe for concurrent waiters or poison the
// cache with an error state.
func TestOAuthClaudeCLIStatusCallerCancelDoesNotPoisonSharedProbeOrCache(t *testing.T) {
	dir := t.TempDir()
	startedFile := filepath.Join(dir, "probe_started")
	releaseFile := filepath.Join(dir, "probe_release")

	bin := writeFakeClaudeAuthBinary(t, `
if [ "$1" = "auth" ] && [ "$2" = "status" ]; then
  touch "`+startedFile+`"
  while [ ! -f "`+releaseFile+`" ]; do
    sleep 0.01
  done
  echo '{"loggedIn":true,"email":"healthy@example.com","subscriptionType":"max"}'
  exit 0
fi
exit 1
`)
	t.Setenv("ARTEX_CLAUDE_CLI_PATH", bin)

	mgr := NewManager(&spyClaudeStore{})
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()

	caller1Done := make(chan Status, 1)
	go func() {
		caller1Done <- mgr.Verify(ctx1, ProviderClaudeCLI, true)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(startedFile); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(startedFile); err != nil {
		t.Fatal("timed out waiting for probe to start")
	}

	// Second caller joins the same in-flight probe.
	caller2Done := make(chan Status, 1)
	go func() {
		caller2Done <- mgr.Verify(context.Background(), ProviderClaudeCLI, true)
	}()
	time.Sleep(25 * time.Millisecond)

	// Abort caller 1 (simulating browser reload / closed HTTP connection).
	cancel1()
	select {
	case st1 := <-caller1Done:
		if st1.State == "error" || st1.LastError != "" {
			t.Fatalf("canceled caller returned error status: %+v", st1)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("caller 1 did not return promptly on ctx cancel")
	}

	// Cache must not be poisoned while probe is still running.
	mgr.mu.Lock()
	errMid := mgr.lastErr[ProviderClaudeCLI]
	atMid := mgr.claudeStatusAt
	mgr.mu.Unlock()
	if errMid != "" || !atMid.IsZero() {
		t.Fatalf("caller cancel mutated cache: lastErr=%q claudeStatusAt=%v", errMid, atMid)
	}

	// Release the detached probe and confirm caller 2 and cache see healthy session.
	if err := os.WriteFile(releaseFile, []byte("go"), 0o600); err != nil {
		t.Fatalf("write release file: %v", err)
	}
	select {
	case st2 := <-caller2Done:
		if !st2.Connected || st2.State != "connected" || st2.LastError != "" {
			t.Fatalf("caller 2 expected healthy connected status, got %+v", st2)
		}
		if st2.AccountHint != "healthy@example.com (Claude Max)" {
			t.Fatalf("unexpected account hint: %q", st2.AccountHint)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("caller 2 did not receive completed probe status")
	}
}

// LLM-R3-07: startClaudeCLILogin must bound cmd.Wait() via cmd.WaitDelay when a
// grandchild inherits stdio pipes, and guard post-probe lastErr writes with
// generation + pending checks so concurrent SignOut is never clobbered.
func TestOAuthClaudeCLILoginWaitDelayAndGenerationGuard(t *testing.T) {
	t.Run("grandchild_holding_stdio_does_not_hang_cleanup", func(t *testing.T) {
		if claudeCLILoginWaitDelay != 2*time.Second {
			t.Fatalf("unexpected default claudeCLILoginWaitDelay: %v", claudeCLILoginWaitDelay)
		}
		origDelay := claudeCLILoginWaitDelay
		claudeCLILoginWaitDelay = 80 * time.Millisecond
		t.Cleanup(func() { claudeCLILoginWaitDelay = origDelay })

		dir := t.TempDir()
		loginStarted := filepath.Join(dir, "login_started")
		bin := writeFakeClaudeAuthBinary(t, `
if [ "$1" = "auth" ] && [ "$2" = "login" ]; then
  # Spawn a background child inheriting stdout/stderr pipes, then block.
  sleep 5 &
  touch "`+loginStarted+`"
  sleep 5
  exit 0
fi
if [ "$1" = "auth" ] && [ "$2" = "logout" ]; then
  exit 0
fi
exit 1
`)
		t.Setenv("ARTEX_CLAUDE_CLI_PATH", bin)

		mgr := NewManager(&spyClaudeStore{})
		if _, err := mgr.StartLogin(ProviderClaudeCLI); err != nil {
			t.Fatalf("StartLogin: %v", err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(loginStarted); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if _, err := os.Stat(loginStarted); err != nil {
			t.Fatal("timed out waiting for fake login process")
		}

		done := make(chan error, 1)
		go func() {
			done <- mgr.SignOut(ProviderClaudeCLI)
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("SignOut: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("SignOut hung waiting for grandchild holding login stdio pipes")
		}
	})

	t.Run("signout_during_post_login_probe_does_not_clobber_lastErr", func(t *testing.T) {
		dir := t.TempDir()
		probeStarted := filepath.Join(dir, "probe_started")
		probeRelease := filepath.Join(dir, "probe_release")
		bin := writeFakeClaudeAuthBinary(t, `
if [ "$1" = "auth" ] && [ "$2" = "login" ]; then
  exit 0
fi
if [ "$1" = "auth" ] && [ "$2" = "status" ]; then
  touch "`+probeStarted+`"
  while [ ! -f "`+probeRelease+`" ]; do
    sleep 0.01
  done
  echo '{"loggedIn":false}'
  exit 0
fi
if [ "$1" = "auth" ] && [ "$2" = "logout" ]; then
  exit 0
fi
exit 1
`)
		t.Setenv("ARTEX_CLAUDE_CLI_PATH", bin)

		mgr := NewManager(&spyClaudeStore{})
		if _, err := mgr.StartLogin(ProviderClaudeCLI); err != nil {
			t.Fatalf("StartLogin: %v", err)
		}

		// Wait until the login reaper exits cmd.Wait() and enters post-login claudeCLIStatus probe.
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(probeStarted); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if _, err := os.Stat(probeStarted); err != nil {
			t.Fatal("timed out waiting for post-login status probe")
		}

		// SignOut runs concurrently while the post-login probe is blocked.
		if err := mgr.SignOut(ProviderClaudeCLI); err != nil {
			t.Fatalf("SignOut: %v", err)
		}
		// Unblock the stale post-login probe (which reports loggedIn=false).
		if err := os.WriteFile(probeRelease, []byte("go"), 0o600); err != nil {
			t.Fatalf("write release file: %v", err)
		}
		time.Sleep(100 * time.Millisecond)

		mgr.mu.Lock()
		gotErr := mgr.lastErr[ProviderClaudeCLI]
		mgr.mu.Unlock()
		if gotErr != "" {
			t.Fatalf("stale login reaper clobbered lastErr after SignOut: %q", gotErr)
		}
	})
}

// LLM-R4-03: claudeCLIStatus(ctx, true) must not join a pre-existing in-flight
// probe, and a stale detached probe finishing later must not clobber the fresher
// status; startClaudeCLILogin and signOutClaudeCLI must clear claudeProbeFlight.
func TestOAuthClaudeCLIForceProbeAndLifecycleDetachStaleFlight(t *testing.T) {
	dir := t.TempDir()
	countFile := filepath.Join(dir, "count")
	firstStarted := filepath.Join(dir, "first_started")
	firstRelease := filepath.Join(dir, "first_release")

	bin := writeFakeClaudeAuthBinary(t, `
if [ "$1" = "auth" ] && [ "$2" = "status" ]; then
  if [ ! -f "`+firstStarted+`" ]; then
    touch "`+firstStarted+`"
    echo 1 > "`+countFile+`"
    while [ ! -f "`+firstRelease+`" ]; do
      sleep 0.01
    done
    echo '{"loggedIn":false}'
    exit 0
  fi
  echo 2 > "`+countFile+`"
  echo '{"loggedIn":true,"email":"fresh@example.com","subscriptionType":"max"}'
  exit 0
fi
if [ "$1" = "auth" ] && [ "$2" = "logout" ]; then
  exit 0
fi
exit 1
`)
	t.Setenv("ARTEX_CLAUDE_CLI_PATH", bin)

	mgr := NewManager(&spyClaudeStore{})
	staleDone := make(chan Status, 1)
	go func() {
		staleDone <- mgr.claudeCLIStatus(context.Background(), false)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(firstStarted); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(firstStarted); err != nil {
		t.Fatal("timed out waiting for first probe to start")
	}

	// Forced probe must detach the blocked flight and run a fresh probe immediately.
	forceCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	st := mgr.claudeCLIStatus(forceCtx, true)
	if !st.Connected || st.AccountHint != "fresh@example.com (Claude Max)" {
		_ = os.WriteFile(firstRelease, []byte("go"), 0o600)
		t.Fatalf("forced probe did not return fresh status: %+v", st)
	}

	// Now unblock the older stale probe (which returns loggedIn=false) and verify
	// it does not clobber the cached fresh status.
	if err := os.WriteFile(firstRelease, []byte("go"), 0o600); err != nil {
		t.Fatalf("write release file: %v", err)
	}
	<-staleDone
	time.Sleep(30 * time.Millisecond)

	after := mgr.StatusOf(ProviderClaudeCLI)
	if !after.Connected || after.AccountHint != "fresh@example.com (Claude Max)" {
		t.Fatalf("stale detached probe clobbered cached fresh status: %+v", after)
	}

	// SignOut must clear any active claudeProbeFlight under m.mu.
	mgr.mu.Lock()
	mgr.claudeProbeFlight = &claudeProbeFlight{done: make(chan struct{}), gen: mgr.generation[ProviderClaudeCLI]}
	mgr.mu.Unlock()
	if err := mgr.SignOut(ProviderClaudeCLI); err != nil {
		t.Fatalf("SignOut: %v", err)
	}
	mgr.mu.Lock()
	leftover := mgr.claudeProbeFlight
	mgr.mu.Unlock()
	if leftover != nil {
		t.Fatal("SignOut did not clear m.claudeProbeFlight")
	}
}
