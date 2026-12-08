package oauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

type memStore struct {
	mu       sync.Mutex
	creds    map[string]*Credential
	settings map[string]string
}

func newMemStore() *memStore {
	return &memStore{creds: map[string]*Credential{}, settings: map[string]string{}}
}

func (s *memStore) GetOAuthCredential(provider string) (*Credential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.creds[provider]; ok {
		cp := *c
		return &cp, nil
	}
	return nil, nil
}

func (s *memStore) UpsertOAuthCredential(c *Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *c
	s.creds[c.Provider] = &cp
	return nil
}

func (s *memStore) DeleteOAuthCredential(provider string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.creds, provider)
	return nil
}

func (s *memStore) GetSetting(key string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.settings[key]
	return v, ok, nil
}

func (s *memStore) SetSetting(key, val string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settings[key] = val
	return nil
}

func TestPKCEAndManualParse(t *testing.T) {
	v := RandomToken()
	if len(v) < 32 {
		t.Fatalf("verifier too short: %d", len(v))
	}
	c1 := PKCEChallenge(v)
	c2 := PKCEChallenge(v)
	if c1 == "" || c1 != c2 {
		t.Fatalf("PKCE challenge not deterministic")
	}
	code, state := ParseManualInput("http://localhost:53692/callback?code=abc123&state=xyz")
	if code != "abc123" || state != "xyz" {
		t.Fatalf("got code=%q state=%q", code, state)
	}
	code, state = ParseManualInput("tok123#st456")
	if code != "tok123" || state != "st456" {
		t.Fatalf("got code=%q state=%q", code, state)
	}
}

func TestLoopbackStateValidation(t *testing.T) {
	cb, err := OpenLoopback("/auth/callback", "expected-state", nil)
	if err != nil {
		t.Fatalf("OpenLoopback: %v", err)
	}
	defer cb.Close()

	base := fmt.Sprintf("http://127.0.0.1:%d", cb.Port)
	resp, err := http.Get(base + "/auth/callback?code=bad&state=wrong")
	if err != nil {
		t.Fatalf("wrong state GET: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong state, got %d", resp.StatusCode)
	}

	resp, err = http.Get(base + "/auth/callback?code=good-code&state=expected-state&client_id=oaiapp_123")
	if err != nil {
		t.Fatalf("valid GET: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	q, err := cb.Wait(ctx)
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if q.Get("code") != "good-code" || q.Get("client_id") != "oaiapp_123" {
		t.Fatalf("unexpected query: %v", q)
	}
}

func TestSingleFlightRefresh(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(50 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "fresh-token",
			"refresh_token": "fresh-refresh",
			"scope":         chatGPTScope,
			"expires_in":    3600,
		})
	}))
	defer srv.Close()

	st := newMemStore()
	_ = st.UpsertOAuthCredential(&Credential{
		Provider:     ProviderChatGPT,
		ClientID:     "oaiapp_test",
		AccessToken:  "old-token",
		RefreshToken: "old-refresh",
		Scopes:       chatGPTScope,
		ExpiresAt:    time.Now().Unix() + 10, // expiring (<180s)
	})
	mgr := NewManager(st)
	mgr.chatGPTTokenURL = srv.URL

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, err := mgr.AccessToken(context.Background(), ProviderChatGPT, false)
			if err != nil {
				errs <- err
				return
			}
			if tok != "fresh-token" {
				errs <- fmt.Errorf("got token %q", tok)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected single-flight refresh (1 hit), got %d", got)
	}
}

func TestDevinPKCEAndExpiryWithoutRefreshToken(t *testing.T) {
	exp := time.Now().Add(2 * time.Hour).Unix()
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d,"email":"dev@cognition.ai"}`, exp)))
	jwtTok := "hdr." + payload + ".sig"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["code"] != "devin-code" || body["code_verifier"] == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"token": jwtTok})
	}))
	defer srv.Close()

	st := newMemStore()
	mgr := NewManager(st)
	mgr.devinTokenURL = srv.URL

	res, err := mgr.StartLogin(ProviderDevin)
	if err != nil {
		t.Fatalf("StartLogin devin: %v", err)
	}
	if res.ManualRequired {
		t.Fatalf("devin should use loopback, not manual_required")
	}
	u, err := url.Parse(res.AuthURL)
	if err != nil || u.Path != "/auth/cli/continue" || u.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("unexpected devin auth url: %q", res.AuthURL)
	}

	// Hit loopback callback
	cbResp, err := http.Get(fmt.Sprintf("%s?code=devin-code&state=%s", res.RedirectURI, res.State))
	if err != nil {
		t.Fatalf("callback GET: %v", err)
	}
	cbResp.Body.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !mgr.IsConnected(ProviderDevin) {
		time.Sleep(20 * time.Millisecond)
	}
	if !mgr.IsConnected(ProviderDevin) {
		t.Fatalf("devin should be connected after callback")
	}
	cred, err := mgr.Credential(context.Background(), ProviderDevin, false)
	if err != nil || cred.AccessToken != jwtTok || cred.AccountHint != "dev@cognition.ai" {
		t.Fatalf("unexpected devin credential: cred=%+v err=%v", cred, err)
	}

	// Force refresh on token without RefreshToken (after 10s grace or simulated expired) must revoke session.
	mgr.mu.Lock()
	mgr.lastRefresh[ProviderDevin] = time.Now().Add(-30 * time.Second)
	mgr.mu.Unlock()
	if _, err := mgr.AccessToken(context.Background(), ProviderDevin, true); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("expected ErrSessionRevoked on forceRefresh without refresh token, got %v", err)
	}
	if mgr.IsConnected(ProviderDevin) {
		t.Fatalf("expected devin session to be cleared after revocation")
	}
}

func TestAntigravityManualHandoffNilLoopbackAndRefresh(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake agy script is unix-only")
	}
	tmp := t.TempDir()
	t.Setenv("ARTEX_AGY_HOME", filepath.Join(tmp, "agy-home"))

	authURL := "https://accounts.google.com/o/oauth2/v2/auth?client_id=" + llm.AgyOAuthClientID + "&scope=openid"
	script := `#!/bin/sh
set -eu
GEMINI_DIR=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--gemini-dir" ]; then
    GEMINI_DIR="$2"
    shift 2
    continue
  fi
  shift
done
echo "Visit: ` + authURL + `"
IFS= read -r code
if [ "$code" != "google-auth-code" ]; then
  exit 1
fi
mkdir -p "$GEMINI_DIR/antigravity-cli"
cat > "$GEMINI_DIR/antigravity-cli/antigravity-oauth-token" <<EOF
{"auth_method":"consumer","id_token_email":"agy@example.com","token":{"access_token":"ya29.initial","refresh_token":"1//refresh","expiry":"2030-01-02T03:04:05Z"}}
EOF
`
	fakeBin := filepath.Join(tmp, "fake-agy")
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake agy: %v", err)
	}
	t.Setenv("ARTEX_AGY_PATH", fakeBin)

	st := newMemStore()
	mgr := NewManager(st)

	// Verify SignOut with pending antigravity login (pl.cb == nil) never panics.
	res, err := mgr.StartLogin(ProviderAntigravity)
	if err != nil {
		t.Fatalf("StartLogin antigravity: %v", err)
	}
	if !res.ManualRequired || !strings.Contains(res.AuthURL, llm.AgyOAuthClientID) {
		t.Fatalf("unexpected start result: %+v", res)
	}
	if err := mgr.SignOut(ProviderAntigravity); err != nil {
		t.Fatalf("SignOut with nil cb: %v", err)
	}

	// Start again; pasting a malformed URL without code= must return an error
	// WITHOUT tearing down the pending login process, so a subsequent valid paste succeeds.
	res, err = mgr.StartLogin(ProviderAntigravity)
	if err != nil {
		t.Fatalf("StartLogin antigravity 2: %v", err)
	}
	if _, err := mgr.CompleteManual(context.Background(), ProviderAntigravity, "http://localhost:8080/cb?state=only"); err == nil {
		t.Fatalf("expected validation error for callback URL missing code")
	}
	if !mgr.StatusOf(ProviderAntigravity).Pending {
		t.Fatalf("expected pending antigravity login to remain active after malformed input")
	}
	status, err := mgr.CompleteManual(context.Background(), ProviderAntigravity, "http://localhost:8080/cb?code=google-auth-code")
	if err != nil {
		t.Fatalf("CompleteManual antigravity: %v", err)
	}
	if !status.Connected || status.AccountHint != "agy@example.com" {
		t.Fatalf("unexpected status: %+v", status)
	}

	// Verify Google OAuth2 refresh flow.
	refreshSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "ya29.refreshed",
			"expires_in":   3600,
		})
	}))
	defer refreshSrv.Close()
	mgr.agyTokenURL = refreshSrv.URL
	mgr.mu.Lock()
	mgr.lastRefresh[ProviderAntigravity] = time.Now().Add(-30 * time.Second)
	mgr.mu.Unlock()

	cred, err := mgr.Credential(context.Background(), ProviderAntigravity, true)
	if err != nil || cred.AccessToken != "ya29.refreshed" || cred.RefreshToken != "1//refresh" {
		t.Fatalf("unexpected refreshed agy credential: cred=%+v err=%v", cred, err)
	}
}

func TestSingleFlightRefreshLeaderCancelDoesNotAbortWaiter(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "fresh-after-leader-cancel",
			"refresh_token": "fresh-refresh",
			"scope":         chatGPTScope,
			"expires_in":    3600,
		})
	}))
	defer srv.Close()

	st := newMemStore()
	_ = st.UpsertOAuthCredential(&Credential{
		Provider:     ProviderChatGPT,
		ClientID:     "oaiapp_test",
		AccessToken:  "old-token",
		RefreshToken: "old-refresh",
		Scopes:       chatGPTScope,
		ExpiresAt:    time.Now().Unix() + 10,
	})
	mgr := NewManager(st)
	mgr.chatGPTTokenURL = srv.URL

	leaderCtx, leaderCancel := context.WithCancel(context.Background())
	leaderErrCh := make(chan error, 1)
	go func() {
		_, err := mgr.Credential(leaderCtx, ProviderChatGPT, false)
		leaderErrCh <- err
	}()

	<-started

	waiterResCh := make(chan string, 1)
	waiterErrCh := make(chan error, 1)
	go func() {
		c, err := mgr.Credential(context.Background(), ProviderChatGPT, false)
		if err != nil {
			waiterErrCh <- err
			return
		}
		waiterResCh <- c.AccessToken
	}()

	// Give waiter time to join the in-flight refresh, then cancel the leader's ctx.
	time.Sleep(25 * time.Millisecond)
	leaderCancel()
	if err := <-leaderErrCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("leader err = %v, want context.Canceled", err)
	}

	close(release)
	select {
	case err := <-waiterErrCh:
		t.Fatalf("waiter failed after leader cancel: %v", err)
	case tok := <-waiterResCh:
		if tok != "fresh-after-leader-cancel" {
			t.Fatalf("waiter token = %q, want fresh-after-leader-cancel", tok)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for waiter")
	}
}

func TestSingleFlightRefreshTransientErrorReusesUnexpiredForAllWaiters(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("temporary outage"))
	}))
	defer srv.Close()

	st := newMemStore()
	_ = st.UpsertOAuthCredential(&Credential{
		Provider:     ProviderChatGPT,
		ClientID:     "oaiapp_test",
		AccessToken:  "still-valid-token",
		RefreshToken: "old-refresh",
		Scopes:       chatGPTScope,
		ExpiresAt:    time.Now().Unix() + 120, // <180s (expiring) but still valid
	})
	mgr := NewManager(st)
	mgr.chatGPTTokenURL = srv.URL

	type res struct {
		tok string
		err error
	}
	ch1 := make(chan res, 1)
	ch2 := make(chan res, 1)
	go func() {
		c, err := mgr.Credential(context.Background(), ProviderChatGPT, false)
		tok := ""
		if c != nil {
			tok = c.AccessToken
		}
		ch1 <- res{tok, err}
	}()
	<-started
	go func() {
		c, err := mgr.Credential(context.Background(), ProviderChatGPT, false)
		tok := ""
		if c != nil {
			tok = c.AccessToken
		}
		ch2 <- res{tok, err}
	}()
	time.Sleep(25 * time.Millisecond)
	close(release)

	r1, r2 := <-ch1, <-ch2
	if r1.err != nil || r1.tok != "still-valid-token" {
		t.Fatalf("leader got (%q, %v), want (still-valid-token, nil)", r1.tok, r1.err)
	}
	if r2.err != nil || r2.tok != "still-valid-token" {
		t.Fatalf("waiter got (%q, %v), want (still-valid-token, nil)", r2.tok, r2.err)
	}
}

func TestSingleFlightRefreshSignOutDuringTransientErrorReturnsNotConnected(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("temporary outage"))
	}))
	defer srv.Close()

	st := newMemStore()
	_ = st.UpsertOAuthCredential(&Credential{
		Provider:     ProviderChatGPT,
		ClientID:     "oaiapp_test",
		AccessToken:  "signed-out-token",
		RefreshToken: "old-refresh",
		Scopes:       chatGPTScope,
		ExpiresAt:    time.Now().Unix() + 120,
	})
	mgr := NewManager(st)
	mgr.chatGPTTokenURL = srv.URL

	errCh := make(chan error, 1)
	go func() {
		_, err := mgr.Credential(context.Background(), ProviderChatGPT, false)
		errCh <- err
	}()
	<-started
	if err := mgr.SignOut(ProviderChatGPT); err != nil {
		t.Fatalf("SignOut: %v", err)
	}
	close(release)

	if err := <-errCh; !errors.Is(err, ErrNotConnected) {
		t.Fatalf("Credential after concurrent SignOut + TransientError = %v, want ErrNotConnected", err)
	}
}

func TestAntigravityLoginEarlyExitFailsImmediately(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake agy script is unix-only")
	}
	tmp := t.TempDir()
	t.Setenv("ARTEX_AGY_HOME", filepath.Join(tmp, "agy-home"))

	script := `#!/bin/sh
echo "fatal: unsupported platform flag" >&2
exit 2
`
	fakeBin := filepath.Join(tmp, "fake-agy-fail")
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake agy: %v", err)
	}
	t.Setenv("ARTEX_AGY_PATH", fakeBin)

	mgr := NewManager(newMemStore())
	start := time.Now()
	_, err := mgr.StartLogin(ProviderAntigravity)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected error on early agy exit")
	}
	if elapsed > 5*time.Second {
		t.Fatalf("StartLogin took %v, expected immediate failure on early exit", elapsed)
	}
	if !strings.Contains(err.Error(), "unsupported platform flag") {
		t.Fatalf("error %q missing stderr detail", err.Error())
	}
}

func TestCloseResourcesNotCalledUnderManagerLock(t *testing.T) {
	mgr := NewManager(newMemStore())
	waitDone := make(chan struct{})
	pl := &pendingLogin{
		provider: ProviderAntigravity,
		agy: &agyPendingLogin{
			waitDone: waitDone,
		},
	}
	mgr.mu.Lock()
	mgr.pending[ProviderAntigravity] = pl
	mgr.mu.Unlock()

	signOutDone := make(chan error, 1)
	go func() {
		signOutDone <- mgr.SignOut(ProviderAntigravity)
	}()

	// Give SignOut time to detach pendingLogin and block inside closeResources() on <-waitDone.
	time.Sleep(25 * time.Millisecond)

	// Acquiring mgr.mu via StatusOf must NOT deadlock or block while closeResources() runs.
	statusDone := make(chan struct{})
	go func() {
		_ = mgr.StatusOf(ProviderAnthropic)
		close(statusDone)
	}()

	select {
	case <-statusDone:
	case <-time.After(1 * time.Second):
		close(waitDone)
		t.Fatal("StatusOf blocked on mgr.mu while pendingLogin.closeResources() was running")
	}

	close(waitDone)
	if err := <-signOutDone; err != nil {
		t.Fatalf("SignOut err: %v", err)
	}
}

// LLM-R2-09: finishPending must increment m.generation[provider] when storing a
// newly authenticated credential so an in-flight refresh for the prior token
// cannot overwrite the new credential.
func TestFinishPendingIncrementsGenerationPreventingStaleRefreshOverwrite(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "stale-refreshed-token",
			"refresh_token": "stale-refreshed-rt",
			"expires_in":    3600,
		})
	}))
	defer srv.Close()

	st := newMemStore()
	_ = st.UpsertOAuthCredential(&Credential{
		Provider:     ProviderChatGPT,
		ClientID:     "cid",
		AccessToken:  "old-expiring-token",
		RefreshToken: "old-refresh",
		Scopes:       chatGPTScope,
		ExpiresAt:    time.Now().Unix() + 60,
	})
	mgr := NewManager(st)
	mgr.chatGPTTokenURL = srv.URL

	refreshDone := make(chan error, 1)
	go func() {
		_, err := mgr.Credential(context.Background(), ProviderChatGPT, false)
		refreshDone <- err
	}()
	<-started

	// Complete a fresh login via finishPending while the old refresh is in flight.
	pl := &pendingLogin{provider: ProviderChatGPT}
	mgr.mu.Lock()
	mgr.pending[ProviderChatGPT] = pl
	mgr.mu.Unlock()
	mgr.finishPending(pl, &Credential{
		Provider:     ProviderChatGPT,
		ClientID:     "cid",
		AccessToken:  "brand-new-login-token",
		RefreshToken: "brand-new-rt",
		Scopes:       chatGPTScope,
		ExpiresAt:    time.Now().Unix() + 7200,
	}, nil)

	// Unblock the stale refresh and verify it does NOT clobber the new login token.
	close(release)
	<-refreshDone

	got, err := mgr.Credential(context.Background(), ProviderChatGPT, false)
	if err != nil {
		t.Fatalf("Credential: %v", err)
	}
	if got.AccessToken != "brand-new-login-token" {
		t.Fatalf("cached AccessToken = %q, want brand-new-login-token (stale refresh overwrote new login)", got.AccessToken)
	}
	stored, err := st.GetOAuthCredential(ProviderChatGPT)
	if err != nil || stored == nil || stored.AccessToken != "brand-new-login-token" {
		t.Fatalf("stored credential = %+v, err=%v, want brand-new-login-token", stored, err)
	}
}

// LLM-R2-11: completeAntigravityManual must serialize concurrent CompleteManual
// calls without aborting the active leader, wait for active credential reads
// before cleanup removes tempDir, and never deadlock on timeout.
func TestCompleteAntigravityManualSynchronizesWithConcurrentCleanupAndDuplicateCalls(t *testing.T) {
	t.Run("duplicate_complete_manual_does_not_abort_leader", func(t *testing.T) {
		tempDir := t.TempDir()
		if err := llm.StageAgyCredentials(llm.AgyCredential{
			Access:    "agy-access-ok",
			Refresh:   "agy-refresh-ok",
			ExpiresMS: time.Now().Add(time.Hour).UnixMilli(),
			Email:     "tester@example.com",
		}, tempDir); err != nil {
			t.Fatalf("StageAgyCredentials: %v", err)
		}

		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe: %v", err)
		}
		defer pr.Close()

		waitDone := make(chan struct{})
		codeRead := make(chan string, 1)
		go func() {
			buf := make([]byte, 256)
			n, _ := pr.Read(buf)
			codeRead <- strings.TrimSpace(string(buf[:n]))
		}()

		st := newMemStore()
		mgr := NewManager(st)
		pl := &pendingLogin{
			provider: ProviderAntigravity,
			agy: &agyPendingLogin{
				stdin:    pw,
				tempDir:  tempDir,
				waitDone: waitDone,
			},
		}
		mgr.mu.Lock()
		mgr.pending[ProviderAntigravity] = pl
		mgr.mu.Unlock()

		leaderDone := make(chan error, 1)
		go func() {
			_, err := mgr.CompleteManual(context.Background(), ProviderAntigravity, "code-one")
			leaderDone <- err
		}()

		// Wait until leader has written its code and is blocked on <-waitDone.
		if got := <-codeRead; got != "code-one" {
			t.Fatalf("stdin code = %q, want code-one", got)
		}

		// Concurrent duplicate CompleteManual must return errAgyCompleteInProgress
		// without calling finishPending or aborting the leader.
		_, dupErr := mgr.CompleteManual(context.Background(), ProviderAntigravity, "code-two")
		if !errors.Is(dupErr, errAgyCompleteInProgress) {
			t.Fatalf("duplicate CompleteManual err = %v, want errAgyCompleteInProgress", dupErr)
		}
		mgr.mu.Lock()
		stillPending := mgr.pending[ProviderAntigravity] == pl
		mgr.mu.Unlock()
		if !stillPending {
			t.Fatal("duplicate CompleteManual unexpectedly detached pendingLogin")
		}

		// Let the leader complete.
		close(waitDone)
		if err := <-leaderDone; err != nil {
			t.Fatalf("leader CompleteManual err = %v", err)
		}
		cred, err := st.GetOAuthCredential(ProviderAntigravity)
		if err != nil || cred == nil || cred.AccessToken != "agy-access-ok" {
			t.Fatalf("stored credential = %+v, err=%v, want agy-access-ok", cred, err)
		}
	})

	t.Run("cleanup_waits_for_active_complete_before_removing_tempDir", func(t *testing.T) {
		tempDir := t.TempDir()
		if err := llm.StageAgyCredentials(llm.AgyCredential{
			Access:    "agy-access-sync",
			Refresh:   "agy-refresh-sync",
			ExpiresMS: time.Now().Add(time.Hour).UnixMilli(),
			Email:     "sync@example.com",
		}, tempDir); err != nil {
			t.Fatalf("StageAgyCredentials: %v", err)
		}

		waitDone := make(chan struct{})
		close(waitDone)
		agy := &agyPendingLogin{
			tempDir:  tempDir,
			waitDone: waitDone,
		}
		release, err := agy.beginComplete()
		if err != nil {
			t.Fatalf("beginComplete: %v", err)
		}

		cleanupDone := make(chan struct{})
		go func() {
			defer close(cleanupDone)
			agy.cleanup()
		}()

		// Give cleanup() time to reach activeWG.Wait().
		time.Sleep(30 * time.Millisecond)
		select {
		case <-cleanupDone:
			t.Fatal("cleanup() removed tempDir while beginComplete was still active")
		default:
		}
		if _, err := llm.ExportAgyCredentials(tempDir); err != nil {
			t.Fatalf("ExportAgyCredentials failed while activeWG held: %v", err)
		}

		release()
		select {
		case <-cleanupDone:
		case <-time.After(2 * time.Second):
			t.Fatal("cleanup() did not unblock after release()")
		}
		if _, err := os.Stat(tempDir); !os.IsNotExist(err) {
			t.Fatalf("expected tempDir removed after cleanup, stat err=%v", err)
		}
	})

	t.Run("timeout_in_completeAntigravityManual_does_not_deadlock", func(t *testing.T) {
		tempDir := t.TempDir()
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe: %v", err)
		}
		defer pr.Close()

		waitDone := make(chan struct{})
		pl := &pendingLogin{
			provider: ProviderAntigravity,
			agy: &agyPendingLogin{
				stdin:    pw,
				tempDir:  tempDir,
				waitDone: waitDone,
			},
		}
		// Close waitDone shortly after stdin closes to simulate killed process exiting.
		go func() {
			buf := make([]byte, 64)
			_, _ = pr.Read(buf)
			time.Sleep(40 * time.Millisecond)
			close(waitDone)
		}()

		mgr := NewManager(newMemStore())
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
		defer cancel()

		done := make(chan error, 1)
		go func() {
			_, err := mgr.completeAntigravityManual(ctx, pl, "slow-code")
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "timed out") {
				t.Fatalf("expected timeout error, got %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("completeAntigravityManual deadlocked on timeout")
		}
	})
}

// LLM-R3-06: Verify must not record caller context cancellation as lastErr, and
// must check m.generation[provider] before mutating lastErr/verifiedAt so a
// concurrent SignOut is never flipped from "disconnected" to "error".
func TestVerifyCallerCancelAndConcurrentSignOutDoNotCorruptStatus(t *testing.T) {
	t.Run("caller_cancel_does_not_mark_error", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-release
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "refreshed-ok",
				"refresh_token": "refreshed-rt",
				"expires_in":    3600,
			})
		}))
		defer srv.Close()

		st := newMemStore()
		_ = st.UpsertOAuthCredential(&Credential{
			Provider:     ProviderChatGPT,
			ClientID:     "cid",
			AccessToken:  "expiring-token",
			RefreshToken: "rt-1",
			Scopes:       chatGPTScope,
			ExpiresAt:    time.Now().Unix() + 60, // triggers refresh inside Credential
		})
		mgr := NewManager(st)
		mgr.chatGPTTokenURL = srv.URL

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan Status, 1)
		go func() {
			done <- mgr.Verify(ctx, ProviderChatGPT, true)
		}()
		<-started

		cancel()
		got := <-done
		close(release)

		if got.State != "connected" || got.LastError != "" {
			t.Fatalf("caller cancel corrupted Verify status: %+v", got)
		}
		after := mgr.StatusOf(ProviderChatGPT)
		if after.State != "connected" || after.LastError != "" || after.VerifiedAt != 0 {
			t.Fatalf("caller cancel polluted cached status: %+v", after)
		}
	})

	t.Run("concurrent_signout_does_not_mark_error", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-release
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "stale-refreshed",
				"refresh_token": "stale-rt",
				"expires_in":    3600,
			})
		}))
		defer srv.Close()

		st := newMemStore()
		_ = st.UpsertOAuthCredential(&Credential{
			Provider:     ProviderChatGPT,
			ClientID:     "cid",
			AccessToken:  "expiring-token",
			RefreshToken: "rt-1",
			Scopes:       chatGPTScope,
			ExpiresAt:    time.Now().Unix() + 60,
		})
		mgr := NewManager(st)
		mgr.chatGPTTokenURL = srv.URL

		done := make(chan Status, 1)
		go func() {
			done <- mgr.Verify(context.Background(), ProviderChatGPT, true)
		}()
		<-started

		if err := mgr.SignOut(ProviderChatGPT); err != nil {
			t.Fatalf("SignOut: %v", err)
		}
		close(release)

		got := <-done
		if got.State != "disconnected" || got.LastError != "" {
			t.Fatalf("Verify after concurrent SignOut corrupted status: %+v", got)
		}
		after := mgr.StatusOf(ProviderChatGPT)
		if after.State != "disconnected" || after.LastError != "" {
			t.Fatalf("StatusOf after concurrent SignOut corrupted: %+v", after)
		}
	})
}

// LLM-R4-02: finishPending (when storing a fresh credential) and SignOut must
// delete m.flights[provider] so subsequent Credential() calls do not join a
// doomed pre-generation refresh flight.
func TestFinishPendingAndSignOutClearInFlightRefresh(t *testing.T) {
	t.Run("finishPending_clears_stale_flight_so_Credential_uses_new_token", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-release
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "stale-refreshed",
				"refresh_token": "stale-rt",
				"expires_in":    3600,
			})
		}))
		defer srv.Close()

		st := newMemStore()
		_ = st.UpsertOAuthCredential(&Credential{
			Provider:     ProviderChatGPT,
			ClientID:     "cid",
			AccessToken:  "old-expiring",
			RefreshToken: "old-rt",
			Scopes:       chatGPTScope,
			ExpiresAt:    time.Now().Unix() + 60,
		})
		mgr := NewManager(st)
		mgr.chatGPTTokenURL = srv.URL

		oldDone := make(chan error, 1)
		go func() {
			_, err := mgr.Credential(context.Background(), ProviderChatGPT, false)
			oldDone <- err
		}()
		<-started

		// Simulate a fresh login finishing while the old refresh flight is still blocked.
		pl := &pendingLogin{provider: ProviderChatGPT}
		mgr.mu.Lock()
		mgr.pending[ProviderChatGPT] = pl
		mgr.mu.Unlock()
		mgr.finishPending(pl, &Credential{
			Provider:     ProviderChatGPT,
			ClientID:     "cid",
			AccessToken:  "brand-new-token",
			RefreshToken: "brand-new-rt",
			Scopes:       chatGPTScope,
			ExpiresAt:    time.Now().Unix() + 3600,
		}, nil)

		// New Credential() call must immediately return the brand-new credential
		// without waiting on the blocked pre-generation flight.
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		cred, err := mgr.Credential(ctx, ProviderChatGPT, false)
		if err != nil {
			close(release)
			t.Fatalf("Credential after finishPending failed: %v", err)
		}
		if cred.AccessToken != "brand-new-token" {
			close(release)
			t.Fatalf("AccessToken = %q, want brand-new-token", cred.AccessToken)
		}

		// Releasing the old flight must not overwrite the fresh credential or clear a newer flight.
		close(release)
		if err := <-oldDone; !errors.Is(err, ErrNotConnected) {
			t.Fatalf("old flight err = %v, want ErrNotConnected", err)
		}
		cred2, err := mgr.Credential(context.Background(), ProviderChatGPT, false)
		if err != nil || cred2.AccessToken != "brand-new-token" {
			t.Fatalf("after old flight exit: cred=%+v err=%v", cred2, err)
		}
	})

	t.Run("SignOut_clears_stale_flight_so_relogin_starts_fresh_flight", func(t *testing.T) {
		var calls atomic.Int32
		started1 := make(chan struct{})
		release1 := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := calls.Add(1)
			if n == 1 {
				close(started1)
				<-release1
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  fmt.Sprintf("tok-%d", n),
				"refresh_token": fmt.Sprintf("rt-%d", n),
				"expires_in":    3600,
			})
		}))
		defer srv.Close()

		st := newMemStore()
		_ = st.UpsertOAuthCredential(&Credential{
			Provider:     ProviderChatGPT,
			ClientID:     "cid",
			AccessToken:  "old-expiring",
			RefreshToken: "old-rt",
			Scopes:       chatGPTScope,
			ExpiresAt:    time.Now().Unix() + 60,
		})
		mgr := NewManager(st)
		mgr.chatGPTTokenURL = srv.URL

		oldDone := make(chan error, 1)
		go func() {
			_, err := mgr.Credential(context.Background(), ProviderChatGPT, false)
			oldDone <- err
		}()
		<-started1

		if err := mgr.SignOut(ProviderChatGPT); err != nil {
			close(release1)
			t.Fatalf("SignOut: %v", err)
		}
		mgr.mu.Lock()
		hasFlight := mgr.flights[ProviderChatGPT] != nil
		mgr.mu.Unlock()
		if hasFlight {
			close(release1)
			t.Fatal("SignOut did not clear m.flights[provider]")
		}

		close(release1)
		<-oldDone
	})
}

// LLM-R5-01: OAuth sentinels and transient HTTP token-endpoint failures must
// preserve *llm.HTTPStatusError metadata so llmpool trips hard failures on the
// first call and treats 408/429/5xx token blips as transient.
func TestOAuthErrorsPreserveHTTPStatusContract(t *testing.T) {
	t.Run("sentinels_expose_401_and_preserve_errors_is", func(t *testing.T) {
		if !errors.Is(ErrNotConnected, ErrNotConnected) || errors.Is(ErrNotConnected, ErrSessionRevoked) {
			t.Fatal("ErrNotConnected sentinel identity broken")
		}
		if !errors.Is(ErrSessionRevoked, ErrSessionRevoked) || errors.Is(ErrSessionRevoked, ErrNotConnected) {
			t.Fatal("ErrSessionRevoked sentinel identity broken")
		}
		if ErrNotConnected.Error() != "oauth account not connected" {
			t.Fatalf("ErrNotConnected.Error() = %q", ErrNotConnected.Error())
		}
		if ErrSessionRevoked.Error() != "oauth session expired; sign in again in Models & Fallbacks" {
			t.Fatalf("ErrSessionRevoked.Error() = %q", ErrSessionRevoked.Error())
		}
		for name, err := range map[string]error{
			"ErrNotConnected":   ErrNotConnected,
			"ErrSessionRevoked": ErrSessionRevoked,
		} {
			if got := llm.StatusCodeOf(err); got != http.StatusUnauthorized {
				t.Fatalf("%s StatusCodeOf = %d, want 401", name, got)
			}
			var httpErr *llm.HTTPStatusError
			if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusUnauthorized {
				t.Fatalf("%s errors.As(*llm.HTTPStatusError) failed: %v", name, httpErr)
			}
			if llm.IsTransientError(err) {
				t.Fatalf("%s should not be transient", name)
			}
		}
	})

	for _, status := range []int{http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(fmt.Sprintf("transient_http_%d", status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if status == http.StatusTooManyRequests {
					w.Header().Set("Retry-After", "45")
				}
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"error":"temporarily_unavailable","error_description":"token server blip"}`))
			}))
			defer srv.Close()

			mgr := NewManager(newMemStore())
			mgr.anthropicTokenURL = srv.URL
			mgr.chatGPTTokenURL = srv.URL
			mgr.agyTokenURL = srv.URL
			mgr.devinTokenURL = srv.URL

			cases := []struct {
				name string
				call func() error
			}{
				{
					name: "anthropic",
					call: func() error {
						_, err := mgr.exchangeAnthropic(context.Background(), map[string]any{"grant_type": "refresh_token"}, nil)
						return err
					},
				},
				{
					name: "chatgpt",
					call: func() error {
						_, err := mgr.exchangeChatGPT(context.Background(), url.Values{"grant_type": {"refresh_token"}}, "cid", nil)
						return err
					},
				},
				{
					name: "antigravity",
					call: func() error {
						_, err := mgr.refreshAntigravity(context.Background(), &Credential{Provider: ProviderAntigravity, RefreshToken: "rt"})
						return err
					},
				},
				{
					name: "devin",
					call: func() error {
						_, err := mgr.exchangeDevin(context.Background(), "code", "verifier")
						return err
					},
				},
			}

			for _, tc := range cases {
				err := tc.call()
				if err == nil {
					t.Fatalf("%s HTTP %d: expected error", tc.name, status)
				}
				var te *TransientError
				if !errors.As(err, &te) {
					t.Fatalf("%s HTTP %d: expected *TransientError, got %T (%v)", tc.name, status, err, err)
				}
				if got := llm.StatusCodeOf(err); got != status {
					t.Fatalf("%s HTTP %d: StatusCodeOf = %d, want %d (%v)", tc.name, status, got, status, err)
				}
				if !llm.IsTransientError(err) {
					t.Fatalf("%s HTTP %d: IsTransientError = false, want true (%v)", tc.name, status, err)
				}
				if status == http.StatusTooManyRequests {
					if got := llm.RetryAfterOf(err); got != 45*time.Second {
						t.Fatalf("%s HTTP 429: RetryAfterOf = %v, want 45s", tc.name, got)
					}
				}
			}
		})
	}
}

// LLM-R6-01: Restarting StartLogin within the 5-minute window must close the
// previous pending loopback listener before rebinding so the preferred port is
// reused instead of silently falling back to an ephemeral :0 port.
func TestStartLoginRestartRebindsPreferredLoopbackPort(t *testing.T) {
	cases := []struct {
		provider string
		port     int
	}{
		{ProviderChatGPT, 1455},
		{ProviderDevin, devinCallbackPort},
		{ProviderAnthropic, 53692},
	}
	for _, tc := range cases {
		t.Run(tc.provider, func(t *testing.T) {
			probe, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", tc.port))
			if err != nil {
				t.Skipf("preferred port %d already in use externally: %v", tc.port, err)
			}
			_ = probe.Close()

			mgr := NewManager(newMemStore())
			defer func() { _ = mgr.SignOut(tc.provider) }()

			res1, err := mgr.StartLogin(tc.provider)
			if err != nil {
				t.Fatalf("first StartLogin(%s): %v", tc.provider, err)
			}
			wantPort := fmt.Sprintf(":%d/", tc.port)
			if !strings.Contains(res1.RedirectURI, wantPort) {
				t.Fatalf("first RedirectURI = %q, want preferred port %d", res1.RedirectURI, tc.port)
			}

			res2, err := mgr.StartLogin(tc.provider)
			if err != nil {
				t.Fatalf("second StartLogin(%s): %v", tc.provider, err)
			}
			if !strings.Contains(res2.RedirectURI, wantPort) {
				t.Fatalf("second RedirectURI = %q, want preferred port %d (old listener was not closed before rebind)", res2.RedirectURI, tc.port)
			}
			if res2.State == res1.State {
				t.Fatalf("expected distinct state on restarted login, both were %q", res2.State)
			}
			mgr.mu.Lock()
			active := mgr.pending[tc.provider]
			mgr.mu.Unlock()
			if active == nil || active.state != res2.State {
				t.Fatalf("pending login not updated to restarted session: %+v", active)
			}
		})
	}
}

// LLM-R6-02: A forceRefresh=true waiter joining a non-force Credential() flight
// must never receive the un-refreshed fallback credential when refresh fails
// with a transient error.
func TestForceRefreshWaiterDoesNotReceiveUnrefreshedFallbackOnTransientError(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("temporary outage"))
	}))
	defer srv.Close()

	st := newMemStore()
	_ = st.UpsertOAuthCredential(&Credential{
		Provider:     ProviderChatGPT,
		ClientID:     "oaiapp_test",
		AccessToken:  "still-valid-token",
		RefreshToken: "old-refresh",
		Scopes:       chatGPTScope,
		ExpiresAt:    time.Now().Unix() + 120,
	})
	mgr := NewManager(st)
	mgr.chatGPTTokenURL = srv.URL

	type res struct {
		cred *Credential
		err  error
	}
	nonForceCh := make(chan res, 1)
	forceCh := make(chan res, 1)

	go func() {
		c, err := mgr.Credential(context.Background(), ProviderChatGPT, false)
		nonForceCh <- res{c, err}
	}()
	<-started

	go func() {
		c, err := mgr.Credential(context.Background(), ProviderChatGPT, true)
		forceCh <- res{c, err}
	}()
	time.Sleep(25 * time.Millisecond)
	close(release)

	nf := <-nonForceCh
	if nf.err != nil || nf.cred == nil || nf.cred.AccessToken != "still-valid-token" {
		t.Fatalf("non-force leader = (%+v, %v), want unexpired fallback", nf.cred, nf.err)
	}
	fr := <-forceCh
	var te *TransientError
	if fr.cred != nil || !errors.As(fr.err, &te) {
		t.Fatalf("forceRefresh waiter = (%+v, %v), want (nil, *TransientError)", fr.cred, fr.err)
	}
}

func TestVerifyForceRefreshesRefreshableAndPreservesNonRefreshable(t *testing.T) {
	t.Run("refreshable_provider_force_true_hits_upstream", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "fresh-forced-token",
				"refresh_token": "fresh-rt",
				"expires_in":    3600,
			})
		}))
		defer srv.Close()

		st := newMemStore()
		_ = st.UpsertOAuthCredential(&Credential{
			Provider:     ProviderChatGPT,
			ClientID:     "oaiapp_test",
			AccessToken:  "old-unexpired-token",
			RefreshToken: "rt-1",
			Scopes:       chatGPTScope,
			ExpiresAt:    time.Now().Unix() + 3600, // well outside 180s expiry margin
		})
		mgr := NewManager(st)
		mgr.chatGPTTokenURL = srv.URL

		stNoForce := mgr.Verify(context.Background(), ProviderChatGPT, false)
		if !stNoForce.Connected || hits.Load() != 0 {
			t.Fatalf("Verify(force=false) on unexpired token: status=%+v hits=%d, want connected & 0 hits", stNoForce, hits.Load())
		}

		stForce := mgr.Verify(context.Background(), ProviderChatGPT, true)
		if !stForce.Connected || stForce.State != "connected" || hits.Load() != 1 {
			t.Fatalf("Verify(force=true) did not force upstream refresh: status=%+v hits=%d", stForce, hits.Load())
		}
		if got, _ := st.GetOAuthCredential(ProviderChatGPT); got == nil || got.AccessToken != "fresh-forced-token" {
			t.Fatalf("stored credential not updated by Verify(force=true): %+v", got)
		}
	})

	t.Run("non_refreshable_provider_force_true_preserves_valid_session", func(t *testing.T) {
		st := newMemStore()
		_ = st.UpsertOAuthCredential(&Credential{
			Provider:    ProviderDevin,
			AccessToken: "devin-valid-token",
			ExpiresAt:   time.Now().Unix() + 3600,
		})
		mgr := NewManager(st)

		got := mgr.Verify(context.Background(), ProviderDevin, true)
		if !got.Connected || got.State != "connected" || got.LastError != "" {
			t.Fatalf("Verify(force=true) on non-refreshable Devin corrupted valid session: %+v", got)
		}
		if c, _ := st.GetOAuthCredential(ProviderDevin); c == nil || c.AccessToken != "devin-valid-token" {
			t.Fatalf("Verify(force=true) deleted valid non-refreshable Devin credential: %+v", c)
		}
	})
}
