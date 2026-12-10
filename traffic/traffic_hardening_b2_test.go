package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/traffic/rewrite"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

type multiCorrOOBStub struct {
	mu           sync.Mutex
	mintSeq      int
	interactions []oobStubRow
	consumedAll  bool
	consumedIDs  []string
}

type oobStubRow struct {
	corrID   string
	consumed bool
}

func (m *multiCorrOOBStub) Mint(_ context.Context, _, _ int64, tag, _, _, _ string) (string, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mintSeq++
	cid := "camp-" + tag
	return cid, cid + ".oob.test", nil
}

func (m *multiCorrOOBStub) Poll(_ context.Context, _ int64, corrID string, onlyUnconsumed bool) ([]OOBInteraction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if corrID == "" && onlyUnconsumed {
		m.consumedAll = true
	}
	var out []OOBInteraction
	for i := range m.interactions {
		row := &m.interactions[i]
		if corrID != "" && row.corrID != corrID {
			continue
		}
		if onlyUnconsumed && row.consumed {
			continue
		}
		out = append(out, OOBInteraction{CorrID: row.corrID, Protocol: "dns"})
		if onlyUnconsumed {
			row.consumed = true
			m.consumedIDs = append(m.consumedIDs, row.corrID)
		}
	}
	return out, nil
}

func TestFuzzOOBDoesNotSwallowOtherWorkerInteractions(t *testing.T) {
	tr, _ := openTraffic(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)

	baseID := seedExchangeForTools(t, tr, "GET", srv.URL+"/probe?cb=1", 200, "text/plain", nil, []byte("ok"), "88", "proxy", 1000)
	oob := &multiCorrOOBStub{
		interactions: []oobStubRow{
			{corrID: "other-worker-corr"},
			{corrID: "camp-fuzz-0"},
		},
	}

	rep, err := tr.RunFuzz(context.Background(), FuzzSpec{
		FromID:  baseID,
		Mode:    "sniper",
		Targets: []string{"query:cb"},
		PayloadSets: []FuzzPayloadSet{{
			Type:   "list",
			Values: []string{"http://{{OOB}}/a", "http://{{OOB}}/b"},
		}},
		TaskID: "88",
	}, ToolOptions{OOB: oob})
	if err != nil {
		t.Fatalf("RunFuzz: %v", err)
	}
	if oob.consumedAll {
		t.Fatal("RunFuzz polled with empty corrID and onlyUnconsumed=true, swallowing other workers' hits")
	}
	if !slices.Contains(oob.consumedIDs, "camp-fuzz-0") {
		t.Fatalf("expected camp-fuzz-0 to be consumed, got %v", oob.consumedIDs)
	}
	for _, row := range oob.interactions {
		if row.corrID == "other-worker-corr" && row.consumed {
			t.Fatal("other-worker-corr was wrongly marked consumed by RunFuzz")
		}
	}
	if len(rep.Outliers) != 1 || rep.Outliers[0].OOBCorrID != "camp-fuzz-0" || !rep.Outliers[0].OOBHit {
		t.Fatalf("expected 1 outlier for camp-fuzz-0, got %+v", rep.Outliers)
	}
}

func TestTrafficFuzzToolDocumentsOOBPlaceholder(t *testing.T) {
	tr, _ := openTraffic(t)
	for _, tl := range tr.Tools() {
		if tl.Name() != "traffic_fuzz" {
			continue
		}
		if !strings.Contains(tl.Description(), "{{OOB}}") {
			t.Fatalf("traffic_fuzz description missing {{OOB}}: %s", tl.Description())
		}
		raw, _ := json.Marshal(tl.InputSchema())
		if !strings.Contains(string(raw), "{{OOB}}") {
			t.Fatalf("traffic_fuzz schema missing {{OOB}}: %s", string(raw))
		}
		return
	}
	t.Fatal("traffic_fuzz tool not found")
}

func TestHookSetTimeoutCircuitBreakerAndWorkerNotice(t *testing.T) {
	slowSrc := `package hook
func OnRequest(req *Request) error {
	for i := 0; i < 1000000; i++ {
		req.SetHeader("X-Loop", "1")
	}
	return nil
}`
	hs, errs := CompileHooks([]HookDef{{
		ID: 91, Name: "slow-loop", Enabled: true, Phase: rewrite.PhaseRequest, Source: slowSrc,
	}}, nil)
	if len(errs) > 0 {
		t.Fatalf("CompileHooks errors: %v", errs)
	}
	hs.hookTimeout = time.Millisecond
	hs.phaseTimeout = 5 * time.Millisecond

	var notices []HookTripNotice
	hs.OnCircuitTrip(func(n HookTripNotice) {
		notices = append(notices, n)
	})

	u, _ := url.Parse("http://example.com/test")
	in := rewrite.Input{Request: rewrite.Request{Method: "GET", URL: u, Header: http.Header{}}}

	// Timeouts 1..3 must NOT trip the circuit (>3 threshold).
	for i := 1; i <= 3; i++ {
		res := hs.Apply(rewrite.PhaseRequest, in, nil)
		if hs.IsTripped(91) {
			t.Fatalf("hook tripped prematurely on timeout #%d", i)
		}
		if len(res.Lines) != 1 || res.Lines[0].Outcome != rewrite.OutcomeError {
			t.Fatalf("call #%d: unexpected lines %+v", i, res.Lines)
		}
	}

	// 4th timeout (>3) trips circuit breaker and notifies worker.
	res4 := hs.Apply(rewrite.PhaseRequest, in, nil)
	if !hs.IsTripped(91) {
		t.Fatal("expected hook 91 to trip after >3 timeouts")
	}
	if len(notices) != 1 || notices[0].HookID != 91 || notices[0].Timeouts != 4 {
		t.Fatalf("expected 1 HookTripNotice with timeouts=4, got %+v", notices)
	}
	if drained := hs.DrainTripNotices(); len(drained) != 1 || drained[0].HookID != 91 {
		t.Fatalf("DrainTripNotices = %+v, want 1 notice", drained)
	}
	if drained2 := hs.DrainTripNotices(); len(drained2) != 0 {
		t.Fatalf("expected empty DrainTripNotices after drain, got %+v", drained2)
	}
	if le := hs.LastError(91); le == nil || le.Class != "circuit_open" {
		t.Fatalf("LastError(91) = %+v, want class=circuit_open", le)
	}
	if len(res4.Lines) < 2 || res4.Lines[len(res4.Lines)-1].Reason != "circuit_open" {
		t.Fatalf("expected circuit_open trace line on 4th call, got %+v", res4.Lines)
	}

	// Subsequent call skips VM execution immediately with circuit_open.
	res5 := hs.Apply(rewrite.PhaseRequest, in, nil)
	if len(res5.Lines) != 1 || res5.Lines[0].Outcome != rewrite.OutcomeSkipped || res5.Lines[0].Reason != "circuit_open" {
		t.Fatalf("expected skipped/circuit_open on 5th call, got %+v", res5.Lines)
	}
}

func TestMITMUpstreamGateConfiguresHTTP11ALPN(t *testing.T) {
	tr, _ := openTraffic(t)
	if err := tr.SetUpstreamDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, context.Canceled
	}); err != nil {
		t.Fatalf("SetUpstreamDialer: %v", err)
	}
	t.Cleanup(func() { _ = tr.SetUpstreamDialer(nil) })

	tr.upstreamGateMu.Lock()
	g := tr.upstreamGate
	tr.upstreamGateMu.Unlock()
	if g == nil || g.transport == nil || g.transport.TLSClientConfig == nil {
		t.Fatal("expected upstreamGate transport with TLSClientConfig")
	}
	if !slices.Equal(g.transport.TLSClientConfig.NextProtos, []string{"http/1.1"}) {
		t.Fatalf("NextProtos = %v, want [http/1.1]", g.transport.TLSClientConfig.NextProtos)
	}
	if g.transport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion = %v, want TLS 1.2", g.transport.TLSClientConfig.MinVersion)
	}
	if g.transport.TLSNextProto == nil || len(g.transport.TLSNextProto) != 0 || g.transport.ForceAttemptHTTP2 {
		t.Fatalf("expected HTTP/2 disabled on gate transport")
	}
}

func TestPaceReplayAndRaceForwardWAFBodyPreview(t *testing.T) {
	t.Setenv("ARTEX_EGRESS_ADAPTIVE", "1")
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "test", RPS: 100, Burst: 10, MaxPerHost: 8, MaxGlobal: 16})
	egress.Current().SetAIMDCooldownForTest(25 * time.Millisecond)
	t.Cleanup(func() { egress.Current().SetAIMDCooldownForTest(0) })

	cfBody := []byte("<html><title>Attention Required! | Cloudflare</title></html>")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write(cfBody)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL + "/waf")
	host := egress.HostKey(u)

	// 1. Pace Responseheaders forwards body sample when present.
	s := &sink{}
	s.Responseheaders(&mproxy.Flow{
		Request:  &mproxy.Request{Method: http.MethodGet, URL: u, Header: http.Header{}},
		Response: &mproxy.Response{StatusCode: http.StatusForbidden, Header: http.Header{"Content-Type": {"text/html"}}, Body: cfBody},
	})
	if got := egress.Current().HostLimit(host); got != 4 {
		t.Fatalf("HostLimit after pace Responseheaders WAF 403 = %d, want 4", got)
	}

	time.Sleep(40 * time.Millisecond)

	// 2. Replay (raw framing) forwards body sample to ObserveResponseWithBody.
	tr, _ := openTraffic(t)
	if _, err := tr.Replay(t.Context(), ReplayRequest{
		Method:             http.MethodGet,
		URL:                srv.URL + "/waf",
		PreserveRawFraming: true,
	}); err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if got := egress.Current().HostLimit(host); got != 2 {
		t.Fatalf("HostLimit after Replay WAF 403 = %d, want 2", got)
	}

	time.Sleep(40 * time.Millisecond)

	// 3. Race forwards body sample to ObserveResponseWithBody.
	seedID := seedExchangeForTools(t, tr, "GET", srv.URL+"/waf", 200, "text/html", nil, []byte("ok"), "1", "proxy", 1000)
	if _, err := tr.RunRace(t.Context(), RaceSpec{
		Requests:     []StructuredReplayInput{{FromID: seedID}},
		RepeatSingle: 2,
		Strategy:     RaceLastByteH1,
		TimeoutSec:   5,
	}, ToolOptions{}); err != nil {
		t.Fatalf("RunRace: %v", err)
	}
	if got := egress.Current().HostLimit(host); got != 1 {
		t.Fatalf("HostLimit after Race WAF 403 = %d, want 1", got)
	}
}

func TestMITMProxyResponseForwardsDecodedWAFBodyPreview(t *testing.T) {
	t.Setenv("ARTEX_EGRESS_ADAPTIVE", "1")
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "test", RPS: 100, Burst: 10, MaxPerHost: 8, MaxGlobal: 16})
	egress.Current().SetAIMDCooldownForTest(time.Nanosecond)
	t.Cleanup(func() { egress.Current().SetAIMDCooldownForTest(0) })

	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	_, _ = zw.Write([]byte("<html><title>Attention Required! | Cloudflare</title></html>"))
	_ = zw.Close()
	gzPayload := gzBuf.Bytes()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write(gzPayload)
	}))
	defer srv.Close()

	tr, _, proxyURL := startProxy(t)
	u, _ := url.Parse(srv.URL)
	host := egress.HostKey(u)

	client := proxyClient(t, tr, egress.MarkProxyURL(proxyURL))
	resp, err := client.Get(srv.URL + "/waf-gz")
	if err != nil {
		t.Fatalf("proxy GET /waf-gz: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	if got := egress.Current().HostLimit(host); got != 4 {
		t.Fatalf("HostLimit after MITM gzipped WAF 403 = %d, want 4", got)
	}
	var found *egress.HostNoise
	for _, h := range egress.Current().Snapshot() {
		if h.Host == host {
			hc := h
			found = &hc
			break
		}
	}
	if found == nil {
		t.Fatalf("expected %s in egress Snapshot()", host)
	}
	if found.WAFVendor != "cloudflare" {
		t.Fatalf("WAFVendor = %q, want cloudflare", found.WAFVendor)
	}
	if found.CurLimit != 4 || found.Rate403 != 1.0 {
		t.Fatalf("unexpected HostNoise after single MITM WAF 403: %+v", *found)
	}
}
