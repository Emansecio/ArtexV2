package server

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// Formal Invariant S1: retireTaskLoops MUST clear e.settling[taskID] so a
// stop-loss-halted task that is later revived is never permanently stuck in
// settling state (which previously disabled retries and future timeouts).
func TestFormalInvariant_RetireTaskLoopsClearsSettling(t *testing.T) {
	e := NewEngine(nil)
	const taskID = "42"
	if !e.markSettling(taskID) {
		t.Fatal("markSettling failed on fresh task")
	}
	if !e.isSettling(taskID) {
		t.Fatal("expected task to be marked settling")
	}
	e.retireTaskLoops(taskID)
	if e.isSettling(taskID) {
		t.Fatal("counterexample: retireTaskLoops leaked e.settling[taskID]=true")
	}
	if !e.markSettling(taskID) {
		t.Fatal("revived task must be able to enter settling again")
	}
}

// Formal Invariant S2: CORS origin validation rejects userinfo, paths, queries,
// fragments, and untrusted X-Forwarded-Proto spoofing.
func TestFormalInvariant_CORSOriginStrictParsingAndTrustedProxy(t *testing.T) {
	t.Setenv("ARTEX_ALLOWED_ORIGINS", "")
	badOrigins := []string{
		"http://user@localhost:8080",
		"http://user:pass@localhost:8080",
		"http://localhost:8080/path",
		"http://localhost:8080?q=1",
		"http://localhost:8080#frag",
		"javascript://localhost:8080",
	}
	for _, orig := range badOrigins {
		if isOriginAllowedWithScheme(orig, "localhost:8080", "http") {
			t.Errorf("counterexample: malformed origin %q was allowed", orig)
		}
	}

	// Untrusted peer spoofing X-Forwarded-Proto: https must NOT pass an https origin over plain HTTP.
	req := httptest.NewRequest(http.MethodGet, "http://localhost:8080/api/ws", nil)
	req.Host = "localhost:8080"
	req.RemoteAddr = "198.51.100.10:12345"
	req.Header.Set("Origin", "https://localhost:8080")
	req.Header.Set("X-Forwarded-Proto", "https")
	if isOriginAllowedForRequest(req) {
		t.Fatal("counterexample: untrusted X-Forwarded-Proto: https allowed cross-scheme origin")
	}
	// Trusted proxy DOES honor X-Forwarded-Proto: https.
	trusted := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	if !isOriginAllowedForRequestWithProxies(req, trusted) {
		t.Fatal("trusted proxy X-Forwarded-Proto: https should be honored")
	}
}

// Formal Invariant S3: /api/auth/local rejects proxied requests carrying X-Real-IP
// (in addition to X-Forwarded-For and Forwarded).
func TestFormalInvariant_AuthLocalRejectsXRealIP(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8797/api/auth/local", nil)
	req.Host = "127.0.0.1:8797"
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("X-Real-IP", "203.0.113.5")
	rec := httptest.NewRecorder()
	s.authLocal(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("counterexample: /api/auth/local with X-Real-IP returned %d, want 403", rec.Code)
	}
}

// Formal Invariant S4: Cross-host redirect hops NEVER forward Cookie/Authorization/API keys.
func TestFormalInvariant_StripSensitiveAuthHeadersOnCrossHostHop(t *testing.T) {
	in := []traffic.ReplayHeader{
		{Name: "Host", Value: "target.example"},
		{Name: "Cookie", Value: "session=secret"},
		{Name: "Authorization", Value: "Bearer tok"},
		{Name: "Proxy-Authorization", Value: "Basic abc"},
		{Name: "X-API-Key", Value: "k123"},
		{Name: "X-Auth-Token", Value: "t123"},
		{Name: "Accept", Value: "text/html"},
	}
	got := stripSensitiveAuthHeaders(in)
	if len(got) != 1 || got[0].Name != "Accept" {
		t.Fatalf("counterexample: sensitive headers leaked across hosts: %+v", got)
	}
}

// Formal Invariant S5: XSS oracle subprocess buffers stay strictly bounded.
func TestFormalInvariant_CappedBufferNeverExceedsMax(t *testing.T) {
	cb := &cappedBuffer{max: 1024}
	chunk := bytes.Repeat([]byte("A"), 500)
	for i := 0; i < 10; i++ {
		n, err := cb.Write(chunk)
		if err != nil || n != len(chunk) {
			t.Fatalf("write failed: n=%d err=%v", n, err)
		}
	}
	if cb.Len() != 1024 {
		t.Fatalf("cappedBuffer grew to %d, want 1024", cb.Len())
	}
}

// Formal Invariant S6: Archive packing skips FIFOs without deadlocking, and
// extraction rejects int64-overflowing tar headers without wrapping negative.
func TestFormalInvariant_ArchiveSkipsFIFOAndRejectsOverflowHeader(t *testing.T) {
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "ok.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(src, "trap.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	pkgPath := filepath.Join(t.TempDir(), "out.tar.zst")
	_, _, sum, err := writeTaskArchivePackage(pkgPath, src, &db.TaskArchiveSnapshot{})
	if err != nil {
		t.Fatalf("counterexample: FIFO broke archive pack: %v", err)
	}
	dst := t.TempDir()
	if err := extractTaskArchivePackage(pkgPath, sum, dst); err != nil {
		t.Fatalf("extract clean archive failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, "trap.fifo")); !os.IsNotExist(err) {
		t.Fatalf("FIFO must not be archived/extracted")
	}

	// Build a zstd-compressed tar with a header whose Size exceeds maxArchiveBytes.
	badPkg := filepath.Join(t.TempDir(), "overflow.tar.zst")
	f, err := os.Create(badPkg)
	if err != nil {
		t.Fatal(err)
	}
	zw, _ := zstd.NewWriter(f)
	tw := tar.NewWriter(zw)
	_ = tw.WriteHeader(&tar.Header{Name: "a.txt", Mode: 0o600, Size: 10, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("0123456789"))
	_ = tw.WriteHeader(&tar.Header{Name: "bomb.bin", Mode: 0o600, Size: maxArchiveBytes + 1, Typeflag: tar.TypeReg})
	_ = zw.Close()
	_ = f.Close()
	rawBad, _ := os.ReadFile(badPkg)
	badSum := sha256.Sum256(rawBad)
	if err := extractTaskArchivePackage(badPkg, hex.EncodeToString(badSum[:]), t.TempDir()); err == nil {
		t.Fatal("counterexample: oversized tar header was accepted")
	}
}

// Formal Invariant S7: openAskOperatorImage rejects files with extra hard links.
func TestFormalInvariant_AskOperatorRejectsHardLinks(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.png")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(dir, "img.png")
	if err := os.Link(outside, linked); err != nil {
		t.Skipf("hard link unsupported: %v", err)
	}
	lst, err := os.Lstat(linked)
	if err != nil {
		t.Fatal(err)
	}
	if f, err := openAskOperatorImage(linked, lst); err == nil {
		_ = f.Close()
		t.Fatal("counterexample: openAskOperatorImage accepted hard-linked file")
	}
}

// Formal Invariant S8: wsSendQueue preserves control frames (subscribed/pong)
// even when the data queue is full, and maintains delta-before-activity causality.
func TestFormalInvariant_WSQueuePreservesControlAndCausality(t *testing.T) {
	q := newWSSendQueue()
	for i := 0; i < wsQueueCap+5; i++ {
		q.enqueue(wsOutbound{Channel: "logs", Event: "log", Data: i})
	}
	q.enqueue(wsOutbound{Channel: "task:1", Event: "subscribed"})
	q.enqueue(wsOutbound{Event: "pong"})
	batch := q.drain(nil, 64)
	sawSub, sawPong := false, false
	for _, m := range batch {
		if m.Event == "subscribed" && m.Channel == "task:1" {
			sawSub = true
		}
		if m.Event == "pong" {
			sawPong = true
		}
	}
	if !sawSub || !sawPong {
		t.Fatalf("counterexample: control frames dropped under full queue (sub=%v pong=%v)", sawSub, sawPong)
	}

	// Delta coalescing preserves exact concatenation and never reorders after activity.
	q2 := newWSSendQueue()
	q2.enqueue(wsOutbound{Channel: "task:1", Event: "delta", Data: DeltaFrame{Worker: "w1", Kind: "text", Text: "hello "}})
	q2.enqueue(wsOutbound{Channel: "task:1", Event: "delta", Data: DeltaFrame{Worker: "w1", Kind: "text", Text: "world"}})
	q2.enqueue(wsOutbound{Channel: "task:1", Event: "activity", Data: "done"})
	q2.enqueue(wsOutbound{Channel: "task:1", Event: "delta", Data: DeltaFrame{Worker: "w1", Kind: "text", Text: "next"}})
	out := q2.drain(nil, 64)
	if len(out) != 3 || out[0].Event != "delta" || out[0].Data.(DeltaFrame).Text != "hello world" || out[1].Event != "activity" || out[2].Event != "delta" || out[2].Data.(DeltaFrame).Text != "next" {
		t.Fatalf("counterexample: delta-before-activity ordering violated: %+v", out)
	}
}

// Formal Invariant S9: Optimized redactPlaybookText preserves exact redaction
// guarantees for secrets, URLs, emails, IPv4, IPv6, target terms, and placeholders.
func TestFormalInvariant_PlaybookRedactionSoundness(t *testing.T) {
	terms := []string{"secretcorp.internal", "Target"}
	compiled := compileTargetTerms(terms)
	in := strings.Join([]string{
		"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.abcdefghijklmno",
		"Hit https://secretcorp.internal/api/v1/users?token=abc from 10.20.30.40 and 2001:db8::1.",
		"Contact admin@secretcorp.internal with password=\"supersecret123\" and AKIA1234567890ABCDEF.",
		"Target term appears outside placeholder <target-host>.",
	}, "\n")
	out := redactPlaybookText(in, compiled)
	for _, forbidden := range []string{"secretcorp.internal", "eyJhbGciOiJIUzI1NiJ9", "10.20.30.40", "2001:db8::1", "admin@", "supersecret123", "AKIA1234567890ABCDEF"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("counterexample: leaked %q in redacted playbook:\n%s", forbidden, out)
		}
	}
	if !strings.Contains(out, "<target-host>") {
		t.Fatalf("placeholder <target-host> was corrupted:\n%s", out)
	}
}
