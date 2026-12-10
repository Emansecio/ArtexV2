package oauth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
)

const (
	// ProviderQoderCLI delegates auth/inference strictly to the local `qodercli` binary via ACP.
	ProviderQoderCLI = "qoder-cli"

	qoderCLILoginTimeout   = 5 * time.Minute
	qoderCLILoginWaitDelay = 2 * time.Second
)

type qoderProbeFlight struct {
	done   chan struct{}
	gen    int
	seq    uint64
	status Status
}

type qoderCLIPendingLogin struct {
	cmd      *exec.Cmd
	waitDone chan struct{}
	mu       sync.Mutex
	closed   bool
}

func (q *qoderCLIPendingLogin) cleanup() {
	if q == nil {
		return
	}
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	q.closed = true
	q.mu.Unlock()
	stopProcess(q.cmd, nil, nil, q.waitDone)
}

func (m *Manager) buildQoderCLIStatusLocked() Status {
	st := Status{
		Provider:  ProviderQoderCLI,
		Pending:   m.pending[ProviderQoderCLI] != nil,
		LastError: m.lastErr[ProviderQoderCLI],
	}
	if vAt := m.verifiedAt[ProviderQoderCLI]; !vAt.IsZero() {
		st.VerifiedAt = vAt.Unix()
	}
	if m.qoderStatus != nil && m.qoderStatus.LoggedIn {
		st.Connected = true
		st.AccountHint = m.qoderStatus.AccountHint()
	}
	st.State = statusState(st.LastError, st.Connected)
	return st
}

// qoderCLIStatus probes `qodercli status -o json` single-flight (outside m.mu)
// with a 60s cache unless force is true. Never reads ~/.qoder/.auth directly.
func (m *Manager) qoderCLIStatus(ctx context.Context, force bool) Status {
	if ctx == nil {
		ctx = context.Background()
	}
	unlockStatus := func() Status {
		out := m.buildQoderCLIStatusLocked()
		m.mu.Unlock()
		return out
	}
	waitFlight := func(f *qoderProbeFlight) Status {
		select {
		case <-f.done:
			return f.status
		case <-ctx.Done():
			m.mu.Lock()
			return unlockStatus()
		}
	}

	m.mu.Lock()
	if !force && !m.qoderStatusAt.IsZero() && time.Since(m.qoderStatusAt) < verifyCacheTTL {
		return unlockStatus()
	}
	gen := m.generation[ProviderQoderCLI]
	if flight := m.qoderProbeFlight; flight != nil && !force && flight.gen == gen {
		m.mu.Unlock()
		return waitFlight(flight)
	}
	if ctx.Err() != nil {
		return unlockStatus()
	}
	m.qoderProbeSeq++
	seq := m.qoderProbeSeq
	flight := &qoderProbeFlight{done: make(chan struct{}), gen: gen, seq: seq}
	m.qoderProbeFlight = flight
	m.mu.Unlock()

	go func() {
		pctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		probed, err := llm.ProbeQoderCLIAuthStatus(pctx)
		cancel()

		now := time.Now()
		m.mu.Lock()
		if m.qoderProbeFlight == flight {
			m.qoderProbeFlight = nil
		}
		if m.generation[ProviderQoderCLI] == gen && m.qoderProbeSeq == seq {
			m.qoderStatusAt = now
			if err == nil || errors.Is(err, llm.ErrQoderCLINotInstalled) {
				cp := probed
				m.qoderStatus = &cp
				if err == nil {
					m.verifiedAt[ProviderQoderCLI] = now
					if probed.LoggedIn {
						delete(m.lastErr, ProviderQoderCLI)
					}
				}
			} else {
				m.qoderStatus = nil
				m.lastErr[ProviderQoderCLI] = err.Error()
				m.verifiedAt[ProviderQoderCLI] = now
			}
		}
		flight.status = m.buildQoderCLIStatusLocked()
		close(flight.done)
		m.mu.Unlock()
	}()

	return waitFlight(flight)
}

func (m *Manager) startQoderCLILogin() (*StartResult, error) {
	bin, err := llm.ResolveQoderCLIBinary()
	if err != nil {
		m.mu.Lock()
		m.lastErr[ProviderQoderCLI] = err.Error()
		m.mu.Unlock()
		return nil, err
	}

	cmd := exec.Command(bin, "login")
	cmd.Dir = os.TempDir()
	cmd.Env = llm.SanitizeQoderCLIEnv(os.Environ(), "")
	cmd.WaitDelay = qoderCLILoginWaitDelay
	outBuf := &claudeBoundedBuf{}
	cmd.Stdout, cmd.Stderr = outBuf, outBuf
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start qodercli login: %w", err)
	}

	pend := &qoderCLIPendingLogin{cmd: cmd, waitDone: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), qoderCLILoginTimeout)
	pl := &pendingLogin{provider: ProviderQoderCLI, cancel: cancel, qoderCLI: pend}

	m.mu.Lock()
	old := m.pending[ProviderQoderCLI]
	m.generation[ProviderQoderCLI]++
	m.qoderProbeFlight = nil
	gen := m.generation[ProviderQoderCLI]
	m.pending[ProviderQoderCLI] = pl
	delete(m.lastErr, ProviderQoderCLI)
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
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			waitErr = <-waitCh
		}
		close(pend.waitDone)

		m.mu.Lock()
		stillCurrent := m.pending[ProviderQoderCLI] == pl && m.generation[ProviderQoderCLI] == gen
		if stillCurrent {
			delete(m.pending, ProviderQoderCLI)
			m.qoderStatusAt = time.Time{}
			m.qoderProbeFlight = nil
			m.qoderProbeSeq++
		}
		m.mu.Unlock()
		if !stillCurrent {
			return
		}

		setErr := func(msg string) {
			m.mu.Lock()
			if m.generation[ProviderQoderCLI] == gen && m.pending[ProviderQoderCLI] == nil && m.lastErr[ProviderQoderCLI] == "" {
				m.lastErr[ProviderQoderCLI] = msg
			}
			m.mu.Unlock()
		}
		if waitErr != nil && (!errors.Is(waitErr, exec.ErrWaitDelay) || timedOut) {
			msg := "Qoder CLI sign-in failed"
			if timedOut {
				msg = "Qoder CLI sign-in timed out"
			} else if detail := outBuf.String(); detail != "" {
				msg = fmt.Sprintf("Qoder CLI sign-in failed: %s", truncateDetail(detail, 240))
			}
			setErr(msg)
			return
		}
		if !m.qoderCLIStatus(context.Background(), true).Connected {
			setErr("Qoder CLI finished without an active session; try signing in again")
			return
		}
		m.notifyAsyncLogin(ProviderQoderCLI)
	}()

	return &StartResult{Provider: ProviderQoderCLI, BrowserOpenedByCLI: true}, nil
}

func (m *Manager) signOutQoderCLI() error {
	m.mu.Lock()
	m.generation[ProviderQoderCLI]++
	m.qoderProbeFlight = nil
	old := m.pending[ProviderQoderCLI]
	delete(m.pending, ProviderQoderCLI)
	m.qoderStatus = nil
	m.qoderStatusAt = time.Time{}
	delete(m.verifiedAt, ProviderQoderCLI)
	delete(m.lastErr, ProviderQoderCLI)
	m.mu.Unlock()

	old.closeResources()
	llm.ShutdownQoderCLIPool()
	return nil
}
