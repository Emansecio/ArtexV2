package oauth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
)

const (
	// ProviderClaudeCLI delegates auth/inference strictly to the local `claude` CLI binary.
	ProviderClaudeCLI = "claude-cli"

	claudeCLILoginTimeout  = 5 * time.Minute
	claudeCLILogoutTimeout = 15 * time.Second
)

type claudeProbeFlight struct {
	done   chan struct{}
	gen    int
	seq    uint64
	status Status
}

type claudeCLIPendingLogin struct {
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	waitDone chan struct{}
	waitErr  error
	mu       sync.Mutex
	closed   bool
}

func (c *claudeCLIPendingLogin) cleanup() {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.mu.Unlock()
	stopProcess(c.cmd, c.stdin, nil, c.waitDone)
}

func claudeCLICmd(ctx context.Context, bin string, args ...string) *exec.Cmd {
	var cmd *exec.Cmd
	if ctx != nil {
		cmd = exec.CommandContext(ctx, bin, args...)
	} else {
		cmd = exec.Command(bin, args...)
	}
	cmd.Dir = os.TempDir()
	cmd.Env = llm.SanitizeClaudeCLIEnv(os.Environ(), llm.ClaudeCLIEnvOptions{})
	return cmd
}

func (m *Manager) buildClaudeCLIStatusLocked() Status {
	st := Status{
		Provider:  ProviderClaudeCLI,
		Pending:   m.pending[ProviderClaudeCLI] != nil,
		LastError: m.lastErr[ProviderClaudeCLI],
	}
	if vAt := m.verifiedAt[ProviderClaudeCLI]; !vAt.IsZero() {
		st.VerifiedAt = vAt.Unix()
	}
	if m.claudeStatus != nil && m.claudeStatus.LoggedIn {
		st.Connected = true
		st.AccountHint = m.claudeStatus.AccountHint()
	}
	st.State = statusState(st.LastError, st.Connected)
	return st
}

// claudeCLIStatus probes `claude auth status --json` single-flight (outside m.mu)
// with a 60s cache unless force is true. Never touches Keychain or oauth_credentials.
func (m *Manager) claudeCLIStatus(ctx context.Context, force bool) Status {
	if ctx == nil {
		ctx = context.Background()
	}
	unlockStatus := func() Status {
		out := m.buildClaudeCLIStatusLocked()
		m.mu.Unlock()
		return out
	}
	waitFlight := func(f *claudeProbeFlight) Status {
		select {
		case <-f.done:
			return f.status
		case <-ctx.Done():
			m.mu.Lock()
			return unlockStatus()
		}
	}

	m.mu.Lock()
	if !force && !m.claudeStatusAt.IsZero() && time.Since(m.claudeStatusAt) < verifyCacheTTL {
		return unlockStatus()
	}
	gen := m.generation[ProviderClaudeCLI]
	if flight := m.claudeProbeFlight; flight != nil && !force && flight.gen == gen {
		m.mu.Unlock()
		return waitFlight(flight)
	}
	if ctx.Err() != nil {
		return unlockStatus()
	}
	m.claudeProbeSeq++
	seq := m.claudeProbeSeq
	flight := &claudeProbeFlight{done: make(chan struct{}), gen: gen, seq: seq}
	m.claudeProbeFlight = flight
	m.mu.Unlock()

	go func() {
		pctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		probed, err := llm.ProbeClaudeCLIAuthStatus(pctx)
		cancel()

		now := time.Now()
		m.mu.Lock()
		if m.claudeProbeFlight == flight {
			m.claudeProbeFlight = nil
		}
		if m.generation[ProviderClaudeCLI] == gen && m.claudeProbeSeq == seq {
			m.claudeStatusAt = now
			if err == nil || errors.Is(err, llm.ErrClaudeCLINotInstalled) {
				cp := probed
				m.claudeStatus = &cp
				if err == nil {
					m.verifiedAt[ProviderClaudeCLI] = now
					if probed.LoggedIn {
						delete(m.lastErr, ProviderClaudeCLI)
					}
				}
			} else {
				m.claudeStatus = nil
				m.lastErr[ProviderClaudeCLI] = err.Error()
				m.verifiedAt[ProviderClaudeCLI] = now
			}
		}
		flight.status = m.buildClaudeCLIStatusLocked()
		close(flight.done)
		m.mu.Unlock()
	}()

	return waitFlight(flight)
}

type claudeBoundedBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *claudeBoundedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if rem := 8192 - b.buf.Len(); rem > 0 {
		_, _ = b.buf.Write(p[:min(len(p), rem)])
	}
	return len(p), nil
}

func (b *claudeBoundedBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}

var claudeCLILoginWaitDelay = 2 * time.Second

func (m *Manager) startClaudeCLILogin() (*StartResult, error) {
	bin, err := llm.ResolveClaudeCLIBinary()
	if err != nil {
		m.mu.Lock()
		m.lastErr[ProviderClaudeCLI] = err.Error()
		m.mu.Unlock()
		return nil, err
	}

	cmd := claudeCLICmd(nil, bin, "auth", "login", "--claudeai")
	cmd.WaitDelay = claudeCLILoginWaitDelay
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("claude login stdin unavailable: %w", err)
	}
	outBuf := &claudeBoundedBuf{}
	cmd.Stdout, cmd.Stderr = outBuf, outBuf
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("start claude auth login: %w", err)
	}

	pend := &claudeCLIPendingLogin{cmd: cmd, stdin: stdin, waitDone: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), claudeCLILoginTimeout)
	pl := &pendingLogin{provider: ProviderClaudeCLI, cancel: cancel, claudeCLI: pend}

	m.mu.Lock()
	old := m.pending[ProviderClaudeCLI]
	m.generation[ProviderClaudeCLI]++
	m.claudeProbeFlight = nil
	gen := m.generation[ProviderClaudeCLI]
	m.pending[ProviderClaudeCLI] = pl
	delete(m.lastErr, ProviderClaudeCLI)
	m.mu.Unlock()
	old.closeResources()

	go func() {
		defer cancel()
		waitCh := make(chan error, 1)
		go func() { waitCh <- cmd.Wait() }()

		var waitErr error
		timedOut := false
		select {
		case waitErr = <-waitCh:
		case <-ctx.Done():
			timedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
			_ = stdin.Close()
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			waitErr = <-waitCh
		}
		pend.waitErr = waitErr
		close(pend.waitDone)
		_ = stdin.Close()

		m.mu.Lock()
		stillCurrent := m.pending[ProviderClaudeCLI] == pl && m.generation[ProviderClaudeCLI] == gen
		if stillCurrent {
			delete(m.pending, ProviderClaudeCLI)
			m.claudeStatusAt = time.Time{}
			m.claudeProbeFlight = nil
			m.claudeProbeSeq++
		}
		m.mu.Unlock()
		if !stillCurrent {
			return
		}

		setErr := func(msg string) {
			m.mu.Lock()
			if m.generation[ProviderClaudeCLI] == gen && m.pending[ProviderClaudeCLI] == nil && m.lastErr[ProviderClaudeCLI] == "" {
				m.lastErr[ProviderClaudeCLI] = msg
			}
			m.mu.Unlock()
		}
		if waitErr != nil && (!errors.Is(waitErr, exec.ErrWaitDelay) || timedOut) {
			msg := "Claude Code CLI sign-in failed"
			if timedOut {
				msg = "Claude Code CLI sign-in timed out"
			} else if detail := outBuf.String(); detail != "" {
				msg = fmt.Sprintf("Claude Code CLI sign-in failed: %s", truncateDetail(detail, 240))
			}
			setErr(msg)
			return
		}
		if !m.claudeCLIStatus(context.Background(), true).Connected {
			setErr("Claude Code CLI finished without an active session; try signing in again")
			return
		}
		m.notifyAsyncLogin(ProviderClaudeCLI)
	}()

	return &StartResult{Provider: ProviderClaudeCLI, BrowserOpenedByCLI: true}, nil
}

func (m *Manager) signOutClaudeCLI() error {
	m.mu.Lock()
	m.generation[ProviderClaudeCLI]++
	m.claudeProbeFlight = nil
	old := m.pending[ProviderClaudeCLI]
	delete(m.pending, ProviderClaudeCLI)
	m.claudeStatus = nil
	m.claudeStatusAt = time.Time{}
	delete(m.verifiedAt, ProviderClaudeCLI)
	delete(m.lastErr, ProviderClaudeCLI)
	m.mu.Unlock()

	old.closeResources()
	if bin, err := llm.ResolveClaudeCLIBinary(); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), claudeCLILogoutTimeout)
		defer cancel()
		_ = claudeCLICmd(ctx, bin, "auth", "logout").Run()
	}
	llm.ShutdownClaudeCLIPool()
	return nil
}
