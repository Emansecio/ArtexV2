package egress

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestFormalSharePanicSafetyUnblocksFollowers proves that if the leader fn() in
// Governor.share panics, the leader re-panics (never swallowing the panic), ALL
// concurrent followers unblock immediately with errFlightPanicked (zero
// deadlock), and g.flights[key] is cleaned up so later callers succeed.
func TestFormalSharePanicSafetyUnblocksFollowers(t *testing.T) {
	g := New(open)
	const (
		host      = "example.com"
		key       = "ns\x00task:1\x00GET https://example.com/panic"
		followers = 8
	)

	leaderEntered := make(chan struct{})
	releasePanic := make(chan struct{})

	leaderPanicked := make(chan any, 1)
	go func() {
		defer func() {
			leaderPanicked <- recover()
		}()
		_, _ = g.share(context.Background(), host, key, func() (any, time.Duration, error) {
			close(leaderEntered)
			<-releasePanic
			panic("boom inside leader fn")
		})
	}()

	<-leaderEntered

	followerErrs := make(chan error, followers)
	var wg sync.WaitGroup
	for range followers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := g.share(ctx, host, key, func() (any, time.Duration, error) {
				return "follower-should-not-run", time.Minute, nil
			})
			followerErrs <- err
		}()
	}

	// Give followers a moment to attach to the in-flight entry.
	time.Sleep(20 * time.Millisecond)
	close(releasePanic)

	// Leader must re-panic cleanly.
	select {
	case rec := <-leaderPanicked:
		if rec != "boom inside leader fn" {
			t.Fatalf("leader panic = %v, want %q", rec, "boom inside leader fn")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for leader panic")
	}

	// All followers must unblock immediately with errFlightPanicked (never ctx timeout!).
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("followers deadlocked after leader panic")
	}
	close(followerErrs)
	for err := range followerErrs {
		if !errors.Is(err, errFlightPanicked) {
			t.Fatalf("follower err = %v, want errFlightPanicked", err)
		}
	}

	// g.flights[key] must be deleted so a subsequent call executes freshly.
	g.mu.Lock()
	_, leftover := g.flights[key]
	g.mu.Unlock()
	if leftover {
		t.Fatal("panicked flight was not deleted from g.flights")
	}
	val, err := g.share(context.Background(), host, key, func() (any, time.Duration, error) {
		return "recovered", time.Minute, nil
	})
	if err != nil || val != "recovered" {
		t.Fatalf("post-panic share = (%v, %v), want (recovered, nil)", val, err)
	}
}

// TestFormalBoundedHostsGrowth proves g.hosts never grows unboundedly across
// thousands of distinct hosts and never evicts hosts with active in-flight work.
func TestFormalBoundedHostsGrowth(t *testing.T) {
	t.Run("default_cap_4096_enforced", func(t *testing.T) {
		g := New(open)
		for i := range 6000 {
			_ = g.host(fmt.Sprintf("host-%05d.example.test", i))
			g.mu.Lock()
			n := len(g.hosts)
			g.mu.Unlock()
			if n > defaultMaxTrackedHosts {
				t.Fatalf("step %d: len(g.hosts) = %d exceeded defaultMaxTrackedHosts=%d", i, n, defaultMaxTrackedHosts)
			}
		}
	})

	t.Run("active_inflight_hosts_never_evicted_and_backoff_hosts_bounded", func(t *testing.T) {
		g := New(open)
		g.maxTrackedHosts = 16

		// Acquire 4 active in-flight hosts.
		activeKeys := []string{"active-0.test", "active-1.test", "active-2.test", "active-3.test"}
		releases := make([]func(), 0, len(activeKeys))
		for _, k := range activeKeys {
			rel, err := g.acquire(context.Background(), k)
			if err != nil {
				t.Fatalf("acquire(%s): %v", k, err)
			}
			releases = append(releases, rel)
		}
		defer func() {
			for _, rel := range releases {
				rel()
			}
		}()

		// Flood with 100 idle hosts (half with future notBefore backoffs).
		for i := range 100 {
			k := fmt.Sprintf("flood-%03d.test", i)
			h := g.host(k)
			if i%2 == 0 {
				g.mu.Lock()
				h.notBefore = time.Now().Add(time.Minute)
				g.mu.Unlock()
			}
			g.mu.Lock()
			n := len(g.hosts)
			for _, ak := range activeKeys {
				if _, ok := g.hosts[ak]; !ok {
					g.mu.Unlock()
					t.Fatalf("step %d: active in-flight host %q was evicted", i, ak)
				}
			}
			g.mu.Unlock()
			if n > g.maxTrackedHosts {
				t.Fatalf("step %d: len(g.hosts) = %d exceeded maxTrackedHosts=%d", i, n, g.maxTrackedHosts)
			}
		}
	})
}

// TestFormalRetryAfterOverflowFreedom proves g.backoff never overflows, wraps
// negative, or returns a duration exceeding MaxDelay for any Retry-After header
// or retry attempt index.
func TestFormalRetryAfterOverflowFreedom(t *testing.T) {
	profiles := []Profile{
		Profiles["quiet"],
		Profiles["balanced"],
		Profiles["aggressive"],
		{Name: "tight", RPS: 5, Burst: 5, MaxPerHost: 1, MaxGlobal: 1, BaseDelay: 500 * time.Millisecond, MaxDelay: 1500 * time.Millisecond},
		{Name: "zero-delay", RPS: 5, Burst: 5, MaxPerHost: 1, MaxGlobal: 1, BaseDelay: 0, MaxDelay: 0},
	}
	headers := []string{
		"",
		"0",
		"1",
		"2",
		"60",
		"3600",
		"9223372036854775807",
		"999999999999999999999999999999",
		"-1",
		"-9223372036854775808",
		"not-a-number",
		time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat),
		time.Now().Add(500 * time.Millisecond).UTC().Format(http.TimeFormat),
		"Wed, 21 Oct 2999 07:28:00 GMT",
	}
	attempts := []int{0, 1, 2, 3, 10, 31, 32, 33, 34, 35, 62, 63, 64, 100, 1000}

	for _, p := range profiles {
		g := New(p)
		for _, hv := range headers {
			h := http.Header{}
			if hv != "" {
				h.Set("Retry-After", hv)
			}
			for _, att := range attempts {
				d, ok := g.backoff(h, att)
				if d < 0 {
					t.Fatalf("profile=%s header=%q attempt=%d: negative backoff %v", p.Name, hv, att, d)
				}
				if ok && d > p.MaxDelay {
					t.Fatalf("profile=%s header=%q attempt=%d: backoff %v exceeded MaxDelay %v", p.Name, hv, att, d, p.MaxDelay)
				}
			}
		}
	}
}

// TestFormalNonIdempotentNonRetryInvariant proves that mutating HTTP methods
// (POST, PUT, PATCH, DELETE) and ANY request carrying a non-empty body are
// NEVER retried on 429 or 503, whereas bodiless GET/HEAD/OPTIONS retry up to
// 1 + MaxRetries times.
func TestFormalNonIdempotentNonRetryInvariant(t *testing.T) {
	p := open
	p.MaxRetries = 3
	p.BaseDelay = time.Millisecond
	p.MaxDelay = 50 * time.Millisecond

	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		// Non-idempotent methods and bodied requests MUST execute exactly once.
		noRetryCases := []struct {
			method string
			body   string
		}{
			{http.MethodPost, ""},
			{http.MethodPost, `{"a":1}`},
			{http.MethodPut, `{"a":1}`},
			{http.MethodPatch, `{"a":1}`},
			{http.MethodDelete, ""},
			{http.MethodGet, "non-empty-body"},
			{http.MethodHead, "non-empty-body"},
			{http.MethodOptions, "non-empty-body"},
		}
		for _, tc := range noRetryCases {
			g := New(p)
			var hits atomic.Int32
			base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				hits.Add(1)
				return &http.Response{
					StatusCode: status,
					Header:     http.Header{},
					Body:       io.NopCloser(strings.NewReader("busy")),
					Request:    req,
				}, nil
			})
			tr := g.Transport("inv", base)
			var body io.Reader
			if tc.body != "" {
				body = strings.NewReader(tc.body)
			}
			req, err := http.NewRequestWithContext(context.Background(), tc.method, "https://example.test/api", body)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatalf("status=%d %s body=%q: %v", status, tc.method, tc.body, err)
			}
			resp.Body.Close()
			if hits.Load() != 1 {
				t.Fatalf("status=%d %s body=%q: hits=%d, want 1 (must never retry)", status, tc.method, tc.body, hits.Load())
			}
		}

		// Bodiless GET/HEAD/OPTIONS retry up to 1 + MaxRetries.
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions} {
			g := New(p)
			var hits atomic.Int32
			base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				hits.Add(1)
				return &http.Response{
					StatusCode: status,
					Header:     http.Header{},
					Body:       io.NopCloser(strings.NewReader("busy")),
					Request:    req,
				}, nil
			})
			tr := g.Transport("inv", base)
			req, _ := http.NewRequestWithContext(context.Background(), method, "https://example.test/api", nil)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatalf("status=%d %s: %v", status, method, err)
			}
			resp.Body.Close()
			want := int32(1 + p.MaxRetries)
			if hits.Load() != want {
				t.Fatalf("status=%d %s: hits=%d, want %d", status, method, hits.Load(), want)
			}
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
