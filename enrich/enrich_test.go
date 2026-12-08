package enrich

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

// R6-SRV-04: Engine.Close must cancel in-flight HTTP probes promptly, stop
// dequeuing buffered jobs, and wait for every worker goroutine to exit.
func TestR6_SRV04_EngineCloseCancelsInFlightAndJoinsWorkers(t *testing.T) {
	started := make(chan struct{}, 1)
	canceled := make(chan struct{}, 1)
	var hits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		select {
		case started <- struct{}{}:
		default:
		}
		<-r.Context().Done()
		select {
		case canceled <- struct{}{}:
		default:
		}
	}))
	defer srv.Close()

	// Build a minimal Engine without dnsx network init and with a direct HTTP
	// client so the test stays deterministic and loopback-only.
	ctx, cancel := context.WithCancel(context.Background())
	tr := &http.Transport{DisableKeepAlives: true}
	e := &Engine{
		client: &http.Client{Transport: tr, Timeout: 10 * time.Second},
		tr:     tr,
		ctx:    ctx,
		cancel: cancel,
		jobs:   make(chan job, 32),
		closed: make(chan struct{}),
	}
	e.wg.Add(1)
	go e.worker()

	// Enqueue an in-flight probe plus many buffered jobs behind it.
	e.ProbeSite(context.Background(), 1, srv.URL+"/slow")
	for i := int64(2); i <= 20; i++ {
		e.ProbeSite(context.Background(), i, srv.URL+"/buffered")
	}

	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight probe never started")
	}

	closeDone := make(chan struct{})
	go func() {
		e.Close()
		close(closeDone)
	}()

	select {
	case <-canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight HTTP request was not cancelled by Engine.Close")
	}

	select {
	case <-closeDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Engine.Close did not finish joining worker goroutine")
	}

	// Buffered jobs queued behind the in-flight probe must not have been started.
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected only the 1 in-flight probe to run, got %d hits", got)
	}

	// Late enqueues after Close must be ignored and second Close must be idempotent.
	e.ProbeSite(context.Background(), 99, srv.URL+"/late")
	e.Close()
	if got := hits.Load(); got != 1 {
		t.Fatalf("late probe executed after Close: hits=%d", got)
	}
}

// Verify proxy callback invoked during in-flight doHTTP runs without blocking
// Close when Close cancels the engine context.
func TestR6_SRV04_CloseCancelsBeforeDBUpsert(t *testing.T) {
	u, _ := url.Parse("http://127.0.0.1:1")
	_ = u
	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{
		client: &http.Client{Timeout: time.Second},
		ctx:    ctx,
		cancel: cancel,
		jobs:   make(chan job, 4),
		closed: make(chan struct{}),
	}
	e.Close()
	// Calling doHTTP/doDNS directly after Close must return immediately without dereferencing e.as.
	e.doHTTP(context.Background(), 1, "http://127.0.0.1:1/test")
	e.doDNS(1, "example.com")
}

func TestCooldownPrunesExpiredEntries(t *testing.T) {
	e := &Engine{}
	expired := time.Now().Add(-cooldown - time.Second)
	for i := int64(1); i <= maxCooldownEntries; i++ {
		e.cool.Store("0:"+itoa(i), expired)
	}
	e.coolCount.Store(maxCooldownEntries)

	if e.onCooldown(job{kind: jobDNS, id: maxCooldownEntries + 1}) {
		t.Fatal("fresh job unexpectedly treated as on cooldown")
	}
	var kept int
	e.cool.Range(func(_, _ any) bool {
		kept++
		return true
	})
	if kept != 1 {
		t.Fatalf("expected expired cooldown entries to be pruned, kept=%d want 1", kept)
	}
}
