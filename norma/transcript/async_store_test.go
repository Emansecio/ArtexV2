package transcript

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

func TestAsyncStoreConcurrentAppendFlushLoad(t *testing.T) {
	s := NewStore(t.TempDir())
	defer func() {
		if err := s.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
	}()

	const writers = 4
	const msgsEach = 25
	var wg sync.WaitGroup
	for g := range writers {
		g := g
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := s.NewWriter(fmt.Sprintf("sess-%d", g), "")
			for i := range msgsEach {
				w.RecordMessage(llm.UserText(fmt.Sprintf("msg-%d-%d", g, i)), llm.Usage{InputTokens: 1})
			}
			if err := w.Flush(); err != nil {
				t.Errorf("flush %d: %v", g, err)
			}
		}()
	}
	wg.Wait()

	for g := range writers {
		recs, err := s.Load(s.MainPath(fmt.Sprintf("sess-%d", g)))
		if err != nil {
			t.Fatalf("load %d: %v", g, err)
		}
		if len(recs) != msgsEach {
			t.Fatalf("sess-%d records=%d, want %d", g, len(recs), msgsEach)
		}
	}
}

// Regression test for RT-13: racing Append and Close on a freshly created Store
// must never leak a runWriter goroutine or block Close.
func TestAsyncStoreConcurrentAppendCloseNoLeak(t *testing.T) {
	dir := t.TempDir()
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	rec := Record{UUID: "u1", SessionID: "s1", Type: "message"}
	for i := range 100 {
		s := NewStore(dir)
		p := s.MainPath(fmt.Sprintf("race-%d", i))
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_ = s.Append(p, rec)
		}()
		go func() {
			defer wg.Done()
			<-start
			if err := s.Close(); err != nil {
				t.Errorf("close %d: %v", i, err)
			}
		}()
		close(start)
		wg.Wait()
		// A second Close must be idempotent.
		if err := s.Close(); err != nil {
			t.Fatalf("second close %d: %v", i, err)
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseGoroutines+10 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutine leak after 100 Append/Close races: base=%d now=%d", baseGoroutines, runtime.NumGoroutine())
}

// Regression test for RT2-03: every Append that returns nil while racing with
// Close (and concurrent Flush) must be durably persisted on disk — never
// silently enqueued into a dead channel after runWriter exited.
func TestAsyncStoreConcurrentAppendCloseNoSilentDrop(t *testing.T) {
	dir := t.TempDir()
	for iter := range 60 {
		s := NewStore(dir)
		p := s.MainPath(fmt.Sprintf("nodrop-%d", iter))
		// Seed one record so runWriter is already running when Close races.
		if err := s.Append(p, Record{UUID: "seed", SessionID: "s", Type: "message"}); err != nil {
			t.Fatalf("seed append %d: %v", iter, err)
		}

		const appenders = 8
		var (
			mu       sync.Mutex
			accepted = map[string]bool{"seed": true}
		)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for a := range appenders {
			a := a
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				id := fmt.Sprintf("u-%d-%d", iter, a)
				if err := s.Append(p, Record{UUID: id, SessionID: "s", Type: "message"}); err == nil {
					mu.Lock()
					accepted[id] = true
					mu.Unlock()
				}
			}()
		}
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_ = s.Flush()
		}()
		go func() {
			defer wg.Done()
			<-start
			if err := s.Close(); err != nil {
				t.Errorf("close %d: %v", iter, err)
			}
		}()
		close(start)
		wg.Wait()

		recs, err := s.Load(p)
		if err != nil {
			t.Fatalf("load %d: %v", iter, err)
		}
		got := make(map[string]bool, len(recs))
		for _, r := range recs {
			got[r.UUID] = true
		}
		for id := range accepted {
			if !got[id] {
				t.Fatalf("iter %d: record %q returned nil from Append but was silently dropped on disk (got %d records, accepted %d)", iter, id, len(recs), len(accepted))
			}
		}
	}
}

// RT4-05: A write error on one session path must not break Append, Flush, or
// Load for another session sharing the same Store.
func TestAsyncStorePerPathErrorIsolation(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)
	defer func() { _ = s.Close() }()

	// Create a regular file where pathA expects a parent directory so pathA
	// deterministically fails inside runWriter.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("not-a-dir"), 0o644); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	badPath := filepath.Join(blocker, "sess-a.jsonl")
	goodPath := s.MainPath("sess-b")

	if err := s.Append(badPath, Record{UUID: "bad-1", SessionID: "a", Type: "message"}); err != nil {
		t.Fatalf("initial async Append(badPath) unexpectedly failed synchronously: %v", err)
	}
	// Wait until runWriter has processed badPath and recorded its per-path error.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s.errMu.Lock()
		_, hasErr := s.errsByPath[badPath]
		s.errMu.Unlock()
		if hasErr {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Session B must still Append, Flush (via Writer), and Load cleanly.
	wb := s.NewWriter("sess-b", "")
	wb.RecordMessage(llm.UserText("hello from B"), llm.Usage{})
	if err := wb.Err(); err != nil {
		t.Fatalf("session B write tainted by session A error: %v", err)
	}
	if err := wb.Flush(); err != nil {
		t.Fatalf("session B Flush tainted by session A error: %v", err)
	}
	recs, err := s.Load(goodPath)
	if err != nil {
		t.Fatalf("session B Load tainted by session A error: %v", err)
	}
	if len(recs) != 1 || recs[0].Message == nil || recs[0].Message.Text() != "hello from B" {
		t.Fatalf("unexpected session B records: %+v", recs)
	}

	// Session A must still observe its own recorded error on Load/Append.
	if _, err := s.Load(badPath); err == nil {
		t.Fatal("expected Load(badPath) to return session A's recorded write error")
	}
}
