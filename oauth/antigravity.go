package oauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/llm"
)

const (
	ProviderAntigravity = "antigravity-cli"

	agyGoogleTokenURL  = "https://oauth2.googleapis.com/token"
	agyClientSecretB64 = "R09DU1BYLUs1OEZXUjQ4NkxkTEoxbUxCOHNYQzR6NnFEQWY="
)

var (
	agyLoginNonce            atomic.Uint64
	errAgyCompleteInProgress = errors.New("Antigravity CLI sign-in is already in progress")
)

type agyPendingLogin struct {
	cmd        *exec.Cmd
	stdin      io.WriteCloser
	tempDir    string
	waitDone   chan struct{}
	waitErr    error
	mu         sync.Mutex
	stdinMu    sync.Mutex
	closed     bool
	completing bool
	activeWG   sync.WaitGroup
}

func (a *agyPendingLogin) beginComplete() (func(), error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil, errors.New("no active Antigravity CLI login process")
	}
	if a.completing {
		return nil, errAgyCompleteInProgress
	}
	a.completing = true
	a.activeWG.Add(1)
	var once sync.Once
	return func() { once.Do(a.activeWG.Done) }, nil
}

func (a *agyPendingLogin) writeCodeAndCloseStdin(code string) error {
	a.stdinMu.Lock()
	defer a.stdinMu.Unlock()
	if a.stdin == nil {
		return errors.New("agy login stdin unavailable")
	}
	if _, err := io.WriteString(a.stdin, code+"\n"); err != nil {
		return fmt.Errorf("send authorization code to agy: %w", err)
	}
	_ = a.stdin.Close()
	return nil
}

func (a *agyPendingLogin) cleanup() {
	if a == nil {
		return
	}
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	a.mu.Unlock()
	stopProcess(a.cmd, a.stdin, &a.stdinMu, a.waitDone)
	a.activeWG.Wait()
	if a.tempDir != "" {
		_ = os.RemoveAll(a.tempDir)
	}
}

func (m *Manager) startAntigravityLogin() (*StartResult, error) {
	startCtx, startCancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer startCancel()

	binary, err := llm.ResolveAgyBinary(startCtx, m.httpClient())
	if err != nil {
		return nil, err
	}
	tempDir := filepath.Join(llm.AgyGeminiDir(), "logins", fmt.Sprintf("login-%d-%d", os.Getpid(), agyLoginNonce.Add(1)))
	if err := os.MkdirAll(tempDir, 0o700); err != nil {
		return nil, fmt.Errorf("create temp agy login dir: %w", err)
	}

	cmd := exec.Command(binary, "acp", "--login", "--gemini-dir", tempDir, "--app-data-dir", "antigravity-cli")
	cmd.Env = append(llm.ApplyProxyEnv(os.Environ(), os.Getenv("ARTEX_LLM_PROXY")), llm.AgyCredentialEnv()...)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		_ = os.RemoveAll(tempDir)
		return nil, fmt.Errorf("agy login stdin unavailable: %w", err)
	}
	failEarly := func(msg string, err error) (*StartResult, error) {
		_ = stdin.Close()
		_ = os.RemoveAll(tempDir)
		return nil, fmt.Errorf("%s: %w", msg, err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return failEarly("agy login stdout unavailable", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return failEarly("agy login stderr unavailable", err)
	}
	if err := cmd.Start(); err != nil {
		return failEarly("start agy acp --login", err)
	}
	abortStarted := func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = os.RemoveAll(tempDir)
	}

	type urlResult struct {
		url string
		err error
	}
	urlCh := make(chan urlResult, 1)
	var (
		sendOnce  sync.Once
		stderrBuf claudeBoundedBuf
		scanWG    sync.WaitGroup
	)
	send := func(r urlResult) { sendOnce.Do(func() { urlCh <- r }) }
	scanStream := func(r io.Reader, capture *claudeBoundedBuf) {
		defer scanWG.Done()
		var parser llm.AgyAuthURLParser
		buf := make([]byte, 4096)
		for {
			n, rerr := r.Read(buf)
			if n > 0 {
				if capture != nil {
					_, _ = capture.Write(buf[:n])
				}
				if u, perr := parser.Push(string(buf[:n]), false); perr != nil {
					send(urlResult{err: perr})
					return
				} else if u != "" {
					send(urlResult{url: u})
				}
			}
			if rerr != nil {
				if u, perr := parser.Push("", true); perr == nil && u != "" {
					send(urlResult{url: u})
				}
				return
			}
		}
	}
	scanWG.Add(2)
	go scanStream(stdout, nil)
	go scanStream(stderr, &stderrBuf)
	go func() {
		scanWG.Wait()
		close(urlCh)
	}()

	var authURL string
	select {
	case res, ok := <-urlCh:
		if !ok {
			_ = stdin.Close()
			timer := time.AfterFunc(2*time.Second, func() { _ = cmd.Process.Kill() })
			waitErr := cmd.Wait()
			timer.Stop()
			_ = os.RemoveAll(tempDir)
			if detail := stderrBuf.String(); detail != "" {
				return nil, fmt.Errorf("Antigravity CLI exited before printing authorization URL: %s", truncateDetail(detail, 240))
			}
			if waitErr != nil {
				return nil, fmt.Errorf("Antigravity CLI exited before printing authorization URL: %w", waitErr)
			}
			return nil, errors.New("Antigravity CLI exited before printing authorization URL")
		}
		if res.err != nil {
			abortStarted()
			return nil, res.err
		}
		authURL = res.url
	case <-startCtx.Done():
		abortStarted()
		return nil, errors.New("timed out waiting for Antigravity CLI authorization URL")
	}

	agyPend := &agyPendingLogin{cmd: cmd, stdin: stdin, tempDir: tempDir, waitDone: make(chan struct{})}
	go func() {
		agyPend.waitErr = cmd.Wait()
		close(agyPend.waitDone)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	pl := &pendingLogin{provider: ProviderAntigravity, cancel: cancel, agy: agyPend}
	m.installPending(pl)
	go func() {
		<-ctx.Done()
		m.finishPending(pl, nil, errors.New("login timed out or was cancelled"))
	}()
	return &StartResult{Provider: ProviderAntigravity, AuthURL: authURL, ManualRequired: true}, nil
}

func (m *Manager) completeAntigravityManual(ctx context.Context, pl *pendingLogin, code string) (*Credential, error) {
	if pl.agy == nil {
		return nil, errors.New("no active Antigravity CLI login process")
	}
	release, err := pl.agy.beginComplete()
	if err != nil {
		return nil, err
	}
	defer release()
	if err := pl.agy.writeCodeAndCloseStdin(code); err != nil {
		return nil, err
	}

	waitCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	select {
	case <-pl.agy.waitDone:
		if pl.agy.waitErr != nil {
			return nil, errors.New("Antigravity CLI sign-in failed; please try signing in again")
		}
	case <-waitCtx.Done():
		release()
		pl.agy.cleanup()
		return nil, errors.New("Antigravity CLI sign-in timed out")
	}

	exported, err := llm.ExportAgyCredentials(pl.agy.tempDir)
	if err != nil {
		return nil, err
	}
	return &Credential{
		Provider:     ProviderAntigravity,
		ClientID:     llm.AgyOAuthClientID,
		AccessToken:  exported.Access,
		RefreshToken: exported.Refresh,
		IDToken:      exported.AccountID,
		AccountHint:  firstNonEmpty(exported.Email, exported.AccountID, "Google"),
		ExpiresAt:    exported.ExpiresMS / 1000,
		UpdatedAt:    time.Now().Unix(),
	}, nil
}

func (m *Manager) refreshAntigravity(ctx context.Context, current *Credential) (*Credential, error) {
	if strings.TrimSpace(current.RefreshToken) == "" {
		return nil, ErrSessionRevoked
	}
	secretBytes, err := base64.StdEncoding.DecodeString(agyClientSecretB64)
	if err != nil {
		return nil, errors.New("internal Antigravity OAuth secret decode error")
	}
	form := url.Values{
		"client_id":     {llm.AgyOAuthClientID},
		"client_secret": {string(secretBytes)},
		"grant_type":    {"refresh_token"},
		"refresh_token": {current.RefreshToken},
	}
	resp, body, err := m.postToken(ctx, m.agyTokenURL, agyGoogleTokenURL, "application/x-www-form-urlencoded", []byte(form.Encode()), 64*1024, "Antigravity CLI refresh")
	if err != nil {
		return nil, err
	}
	var parsed oauthTokenResp
	_ = json.Unmarshal(body, &parsed)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if (resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized) && isRevokedOAuthError(parsed.Error) {
			return nil, ErrSessionRevoked
		}
		if isTransientHTTPStatus(resp.StatusCode) {
			return nil, transientHTTPError("Antigravity CLI refresh", resp, parsed.ErrorDescription, parsed.Error)
		}
		return nil, fmt.Errorf("Antigravity CLI refresh failed: HTTP %d", resp.StatusCode)
	}
	access := strings.TrimSpace(parsed.AccessToken)
	if access == "" {
		return nil, errors.New("Antigravity CLI refresh returned empty access_token")
	}
	if parsed.ExpiresIn <= 0 || parsed.ExpiresIn > 365*24*3600 {
		return nil, errors.New("Antigravity CLI refresh returned invalid expires_in")
	}
	hint, accountID := current.AccountHint, current.IDToken
	if parsed.IDToken != "" {
		if em, sub, _, ok := decodeJWTClaims(parsed.IDToken); ok && (em != "" || sub != "") {
			if accountID != "" && sub != "" && accountID != sub {
				return nil, errors.New("Antigravity CLI refresh changed account identity")
			}
			hint, accountID = firstNonEmpty(em, hint), firstNonEmpty(sub, accountID)
		}
	}
	now := time.Now().Unix()
	return &Credential{
		Provider:     ProviderAntigravity,
		ClientID:     llm.AgyOAuthClientID,
		AccessToken:  access,
		RefreshToken: firstNonEmpty(strings.TrimSpace(parsed.RefreshToken), current.RefreshToken),
		IDToken:      accountID,
		AccountHint:  hint,
		ExpiresAt:    now + parsed.ExpiresIn - min(int64(60), parsed.ExpiresIn/10),
		UpdatedAt:    now,
	}, nil
}
