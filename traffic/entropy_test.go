package traffic

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/egress"
)

func TestAnalyzeTokenEntropySequentialVsCryptoRand(t *testing.T) {
	// 1. Predictable sequential numeric counter -> predictable_sequential.
	seq := make([]string, 64)
	for i := range seq {
		seq[i] = fmt.Sprintf("%016d", 1000000+i)
	}
	repSeq := AnalyzeTokenEntropy(seq)
	if repSeq.Verdict != EntropySequential {
		t.Fatalf("sequential tokens verdict = %q (bits=%v patterns=%v), want %q", repSeq.Verdict, repSeq.EffectiveBits, repSeq.PatternsDetected, EntropySequential)
	}

	// 2. Cryptographically random 128-bit hex tokens -> cryptographically_strong.
	strong := make([]string, 128)
	for i := range strong {
		buf := make([]byte, 16)
		if _, err := rand.Read(buf); err != nil {
			t.Fatal(err)
		}
		strong[i] = hex.EncodeToString(buf)
	}
	repStrong := AnalyzeTokenEntropy(strong)
	if repStrong.Verdict != EntropyStrong {
		t.Fatalf("crypto/rand tokens verdict = %q (bits=%v fips=%+v patterns=%v), want %q",
			repStrong.Verdict, repStrong.EffectiveBits, repStrong.FIPS, repStrong.PatternsDetected, EntropyStrong)
	}
	if repStrong.UniqueCount != 128 || repStrong.EffectiveBits < 80 {
		t.Fatalf("crypto/rand stats unexpected: %+v", repStrong)
	}

	// 3. CSPRNG tokens encoded as Base64URL, Base64Std, and UUIDv4 must score EntropyStrong.
	b64URL := make([]string, 128)
	b64Std := make([]string, 128)
	uuids := make([]string, 128)
	for i := range 128 {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			t.Fatal(err)
		}
		b64URL[i] = base64.RawURLEncoding.EncodeToString(buf)
		b64Std[i] = base64.StdEncoding.EncodeToString(buf)
		u := buf[:16]
		u[6] = (u[6] & 0x0f) | 0x40
		u[8] = (u[8] & 0x3f) | 0x80
		uuids[i] = fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
	}
	for name, set := range map[string][]string{"base64url": b64URL, "base64std": b64Std, "uuidv4": uuids} {
		rep := AnalyzeTokenEntropy(set)
		if rep.Verdict != EntropyStrong {
			t.Fatalf("%s CSPRNG tokens verdict=%q (fips=%+v bits=%v), want %q", name, rep.Verdict, rep.FIPS, rep.EffectiveBits, EntropyStrong)
		}
	}
}

func TestHarvestAndAnalyzeTokensLive(t *testing.T) {
	tr, _, _ := startProxy(t)
	var counter atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := counter.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", fmt.Sprintf("reset_tok=%012d; HttpOnly", 50000+n))
		_, _ = io.WriteString(w, fmt.Sprintf(`{"data":{"token":"%012d"}}`, 50000+n))
	}))
	t.Cleanup(srv.Close)

	baseID := seedExchangeForTools(t, tr, "POST", srv.URL+"/api/reset", 200, "application/json",
		[]byte(`{"email":"a@b.test"}`), []byte(`{"data":{"token":"000000050000"}}`), "19", "proxy", 1000)

	rep, err := tr.HarvestAndAnalyzeTokens(t.Context(), EntropySpec{
		FromID:      baseID,
		ExtractFrom: "json_path",
		ExtractKey:  "data.token",
		SampleCount: 20,
		TaskID:      "19",
	}, ToolOptions{})
	if err != nil {
		t.Fatalf("HarvestAndAnalyzeTokens: %v", err)
	}
	if rep.Collected != 20 || rep.Verdict != EntropySequential || len(rep.SampleTrafficIDs) == 0 {
		t.Fatalf("unexpected live harvest report: %+v", rep)
	}

	// Verify rejecting DialContext prevents origin hits and valid run reuses keep-alive TCP connections.
	var blockedHits atomic.Int32
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blockedHits.Add(1)
	}))
	t.Cleanup(srv2.Close)
	blockedID := seedExchangeForTools(t, tr, "POST", srv2.URL+"/blocked", 200, "application/json", nil, []byte(`{"data":{"token":"1"}}`), "19", "proxy", 1001)
	if _, err := tr.HarvestAndAnalyzeTokens(t.Context(), EntropySpec{
		FromID: blockedID, ExtractFrom: "json_path", ExtractKey: "data.token", SampleCount: 20,
	}, ToolOptions{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("denied")
		},
	}); err == nil || blockedHits.Load() != 0 {
		t.Fatalf("HarvestAndAnalyzeTokens bypassed DialContext: err=%v hits=%d", err, blockedHits.Load())
	}

	// Re-run with pooled client against a fresh server tracking ConnState connections.
	var cSeq atomic.Int64
	var cMu sync.Mutex
	conns := map[string]struct{}{}
	poolSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := cSeq.Add(1)
		_, _ = io.WriteString(w, fmt.Sprintf(`{"token":"%012d"}`, n))
	}))
	poolSrv.Config.ConnState = func(c net.Conn, st http.ConnState) {
		if st == http.StateNew {
			cMu.Lock()
			conns[c.RemoteAddr().String()] = struct{}{}
			cMu.Unlock()
		}
	}
	poolSrv.Start()
	t.Cleanup(poolSrv.Close)
	poolID := seedExchangeForTools(t, tr, "GET", poolSrv.URL+"/tok", 200, "application/json", nil, []byte(`{"token":"1"}`), "19", "proxy", 1002)
	repPool, err := tr.HarvestAndAnalyzeTokens(t.Context(), EntropySpec{
		FromID: poolID, ExtractFrom: "json_path", ExtractKey: "token", SampleCount: 24, TaskID: "19",
	}, ToolOptions{})
	if err != nil || repPool.Collected != 24 || len(repPool.SampleTrafficIDs) > 3 {
		t.Fatalf("pooled harvest unexpected: rep=%+v err=%v", repPool, err)
	}
	cMu.Lock()
	connCount := len(conns)
	cMu.Unlock()
	if connCount > entropyConcurrency {
		t.Fatalf("expected connection reuse <= %d connections, opened %d", entropyConcurrency, connCount)
	}
}

func TestTokensToBitStreamSkipsFalseBase64OnUniformCaseAndBase32(t *testing.T) {
	// 1. CSPRNG unpadded uppercase & lowercase Base32 tokens ([A-Z2-7] / [a-z2-7],
	// 20 bytes = 160 bits divisible by 5 so no padding-bit skew) must NOT be misdecoded as Base64.
	b32Enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	b32Upper := make([]string, 64)
	b32Lower := make([]string, 64)
	for i := range b32Upper {
		buf := make([]byte, 20)
		if _, err := rand.Read(buf); err != nil {
			t.Fatal(err)
		}
		enc := b32Enc.EncodeToString(buf)
		b32Upper[i] = enc
		b32Lower[i] = strings.ToLower(enc)
	}
	for label, set := range map[string][]string{"upper_base32": b32Upper, "lower_base32": b32Lower} {
		if _, isRaw := tokensToBitStream(set); isRaw {
			t.Fatalf("%s: expected isRaw=false without base64 evidence", label)
		}
		rep := AnalyzeTokenEntropy(set)
		if rep.Verdict == EntropyWeak {
			t.Fatalf("%s: false weak_entropy verdict on CSPRNG base32 tokens: %+v", label, rep)
		}
	}

	// 2. Real mixed-case raw Base64 tokens still decode to binary bit stream (isRaw=true).
	b64Tokens := make([]string, 32)
	for i := range b64Tokens {
		buf := make([]byte, 12)
		if _, err := rand.Read(buf); err != nil {
			t.Fatal(err)
		}
		b64Tokens[i] = base64.RawURLEncoding.EncodeToString(buf)
	}
	if _, isRaw := tokensToBitStream(b64Tokens); !isRaw {
		t.Fatal("expected isRaw=true for mixed-case rawurl base64 tokens")
	}
}

func TestHarvestAndAnalyzeTokensObserves429InEgressGovernor(t *testing.T) {
	tr, _ := openTraffic(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	hk := egress.HostKey(u)

	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	gov := egress.SetProfile(egress.Profile{Name: "test-entropy", RPS: 100, Burst: 100, MaxPerHost: 4, MaxGlobal: 16})
	gov.SetAIMDCooldownForTest(time.Nanosecond)

	baseID := seedExchangeForTools(t, tr, "GET", srv.URL+"/tok", 200, "text/plain", nil, []byte("ok"), "77", "proxy", 1000)
	_, err := tr.HarvestAndAnalyzeTokens(t.Context(), EntropySpec{
		FromID:      baseID,
		ExtractFrom: "header",
		ExtractKey:  "X-Token",
		SampleCount: 20,
		TaskID:      "77",
	}, ToolOptions{})
	if err == nil {
		t.Fatal("expected error when target returns only 429")
	}
	if lim := gov.HostLimit(hk); lim >= 4 {
		t.Fatalf("HarvestAndAnalyzeTokens did not feed 429 into ObserveResponse: HostLimit=%d, want < 4", lim)
	}
}
