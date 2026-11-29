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
	// ProviderClaudeCLI delegates authentication and inference strictly to the
	// local unmodified `claude` CLI binary (never reads/stores private tokens).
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

	mu     sync.Mutex
	closed bool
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

	if c.stdin != nil {
		_ = c.stdin.Close()
	}
	if c.cmd != nil && c.cmd.Process != nil {
		select {
		case <-c.waitDone:
		default:
			_ = c.cmd.Process.Kill()
		}
	}
	if c.waitDone != nil {
		<-c.waitDone
	}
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
	switch {
	case st.LastError != "":
		st.State = "error"
	case st.Connected:
		st.State = "connected"
	default:
		st.State = "disconnected"
	}
	return st
}

// claudeCLIStatus probes `claude auth status --json` single-flight (outside m.mu)
// with a 60s cache unless force is true. Never touches Keychain or oauth_credentials.
func (m *Manager) claudeCLIStatus(ctx context.Context, force bool) Status {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	if !force && !m.claudeStatusAt.IsZero() && time.Since(m.claudeStatusAt) < verifyCacheTTL {
		out := m.buildClaudeCLIStatusLocked()
		m.mu.Unlock()
		return out
	}
	gen := m.generation[ProviderClaudeCLI]
	if flight := m.claudeProbeFlight; flight != nil && !force && flight.gen == gen {
		m.mu.Unlock()
		select {
		case <-flight.done:
			return flight.status
		case <-ctx.Done():
			m.mu.Lock()
			out := m.buildClaudeCLIStatusLocked()
			m.mu.Unlock()
			return out
		}
	}
	if ctx.Err() != nil {
		out := m.buildClaudeCLIStatusLocked()
		m.mu.Unlock()
		return out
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
			if err == nil {
				cp := probed
				m.claudeStatus = &cp
				m.verifiedAt[ProviderClaudeCLI] = now
				if probed.LoggedIn {
					delete(m.lastErr, ProviderClaudeCLI)
				}
			} else if errors.Is(err, llm.ErrClaudeCLINotInstalled) {
				cp := probed
				m.claudeStatus = &cp
				// Keep passive status "disconnected" (red) instead of "error" (amber)
				// when Claude Code CLI is simply not installed on the host.
			} else {
				m.claudeStatus = nil
				m.lastErr[ProviderClaudeCLI] = err.Error()
				m.verifiedAt[ProviderClaudeCLI] = now
			}
		}
		out := m.buildClaudeCLIStatusLocked()
		flight.status = out
		close(flight.done)
		m.mu.Unlock()
	}()

	select {
	case <-flight.done:
		return flight.status
	case <-ctx.Done():
		m.mu.Lock()
		out := m.buildClaudeCLIStatusLocked()
		m.mu.Unlock()
		return out
	}
}

type claudeBoundedBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *claudeBoundedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	const maxBytes = 8192
	if b.buf.Len() < maxBytes {
		rem := maxBytes - b.buf.Len()
		if len(p) > rem {
			_, _ = b.buf.Write(p[:rem])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *claudeBoundedBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}

func (m *Manager) startClaudeCLILogin() (*StartResult, error) {
	bin, err := llm.ResolveClaudeCLIBinary()
	if err != nil {
		m.mu.Lock()
		m.lastErr[ProviderClaudeCLI] = err.Error()
		m.mu.Unlock()
		return nil, err
	}

	cmd := exec.Command(bin, "auth", "login", "--claudeai")
	cmd.Dir = os.TempDir()
	cmd.Env = llm.SanitizeClaudeCLIEnv(os.Environ(), llm.ClaudeCLIEnvOptions{})
	cmd.WaitDelay = 2 * time.Second

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("claude login stdin unavailable: %w", err)
	}
	outBuf := &claudeBoundedBuf{}
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("start claude auth login: %w", err)
	}

	pend := &claudeCLIPendingLogin{
		cmd:      cmd,
		stdin:    stdin,
		waitDone: make(chan struct{}),
	}

	m.mu.Lock()
	old := m.pending[ProviderClaudeCLI]
	m.generation[ProviderClaudeCLI]++
	m.claudeProbeFlight = nil
	gen := m.generation[ProviderClaudeCLI]
	ctx, cancel := context.WithTimeout(context.Background(), claudeCLILoginTimeout)
	pl := &pendingLogin{
		provider:  ProviderClaudeCLI,
		cancel:    cancel,
		claudeCLI: pend,
	}
	m.pending[ProviderClaudeCLI] = pl
	delete(m.lastErr, ProviderClaudeCLI)
	m.mu.Unlock()
	if old != nil {
		old.closeResources()
	}

	// Single bounded reaper goroutine: owns cmd.Wait(), handles timeout/cancel,
	// and re-probes `claude auth status --json` once login exits.
	go func() {
		defer cancel()
		waitCh := make(chan error, 1)
		go func() {
			waitCh <- cmd.Wait()
		}()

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

		if waitErr != nil && (!errors.Is(waitErr, exec.ErrWaitDelay) || timedOut) {
			detail := strings.TrimSpace(outBuf.String())
			msg := "Claude Code CLI sign-in failed"
			if timedOut {
				msg = "Claude Code CLI sign-in timed out"
			} else if detail != "" {
				if len(detail) > 240 {
					detail = detail[:240] + "…"
				}
				msg = fmt.Sprintf("Claude Code CLI sign-in failed: %s", detail)
			}
			m.mu.Lock()
			if m.generation[ProviderClaudeCLI] == gen && m.pending[ProviderClaudeCLI] == nil {
				m.lastErr[ProviderClaudeCLI] = msg
			}
			m.mu.Unlock()
			return
		}

		st := m.claudeCLIStatus(context.Background(), true)
		if !st.Connected {
			m.mu.Lock()
			if m.generation[ProviderClaudeCLI] == gen && m.pending[ProviderClaudeCLI] == nil && m.lastErr[ProviderClaudeCLI] == "" {
				m.lastErr[ProviderClaudeCLI] = "Claude Code CLI finished without an active session; try signing in again"
			}
			m.mu.Unlock()
		}
	}()

	return &StartResult{
		Provider:           ProviderClaudeCLI,
		BrowserOpenedByCLI: true,
	}, nil
}

func (m *Manager) signOutClaudeCLI() error {
	m.mu.Lock()
	m.generation[ProviderClaudeCLI]++
	m.claudeProbeFlight = nil
	old := m.pending[ProviderClaudeCLI]
	if old != nil {
		delete(m.pending, ProviderClaudeCLI)
	}
	m.claudeStatus = nil
	m.claudeStatusAt = time.Time{}
	delete(m.verifiedAt, ProviderClaudeCLI)
	delete(m.lastErr, ProviderClaudeCLI)
	m.mu.Unlock()

	if old != nil {
		old.closeResources()
	}

	if bin, err := llm.ResolveClaudeCLIBinary(); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), claudeCLILogoutTimeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, "auth", "logout")
		cmd.Dir = os.TempDir()
		cmd.Env = llm.SanitizeClaudeCLIEnv(os.Environ(), llm.ClaudeCLIEnvOptions{})
		_ = cmd.Run()
	}
	llm.ShutdownClaudeCLIPool()
	return nil
}
