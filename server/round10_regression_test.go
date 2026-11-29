package server

import (
	"context"
	"testing"
	"time"
)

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
