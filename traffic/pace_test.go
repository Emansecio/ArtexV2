package traffic

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/egress"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// startProxy runs a real recording proxy on a free loopback port and returns it
// with its sink and URL. extra addons run after the recording sink.
func startProxy(t *testing.T, extra ...mproxy.Addon) (*Traffic, *sink, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	s := tr.proxy.Addons[0].(*sink)
	for _, a := range extra {
		tr.proxy.AddAddon(a)
	}
	go func() { _ = tr.Start() }()
	t.Cleanup(func() {
		_ = tr.proxy.Close()
		_ = tr.Close()
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("proxy did not listen on %s: %v", addr, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return tr, s, "http://" + addr
}

// proxyClient is a curl-like client: it sends the proxy URL's userinfo as
// Proxy-Authorization on CONNECT and on plain-HTTP requests, and trusts the CA.
func proxyClient(t *testing.T, tr *Traffic, proxyURL string) *http.Client {
	t.Helper()
	pem, err := os.ReadFile(tr.CACertPath())
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("no CA in", tr.CACertPath())
	}
	u, _ := url.Parse(proxyURL)
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u), TLSClientConfig: &tls.Config{RootCAs: pool}}}
}

// probe records the ClientConn of each request the proxy sees, after the sink.
type probe struct {
	mproxy.BaseAddon
	mu   sync.Mutex
	conn map[string]string // "METHOD url" -> ClientConn.Id
}

func (p *probe) Requestheaders(f *mproxy.Flow) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn == nil {
		p.conn = map[string]string{}
	}
	p.conn[f.Request.Method+" "+f.Request.URL.String()] = f.ConnContext.ClientConn.Id.String()
}

func get(t *testing.T, c *http.Client, u string) {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("GET %s: %d", u, resp.StatusCode)
	}
}

func markedCount(s *sink) int {
	n := 0
	s.paced.Range(func(any, any) bool { n++; return true })
	return n
}

func hostRPM(host string) int {
	for _, h := range egress.Current().Snapshot() {
		if h.Host == host {
			return h.RPM
		}
	}
	return 0
}

// A marked client (the Bash proxy URL) is paced and counted, through a CONNECT
// tunnel and on plain HTTP; an unmarked one (WebFetch, custom tools, enrich)
// is not paced here. No Proxy-Authorization reaches a target or the recording,
// every exchange is recorded, and a closed connection loses its mark.
func TestBashPacingThroughProxy(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	// 10 req/s, burst 1, no jitter: from the second request on, each waits 100 ms.
	egress.SetProfile(egress.Profile{Name: "test", RPS: 10, Burst: 1, MaxPerHost: 1, MaxGlobal: 8})

	var mu sync.Mutex
	leaked := map[string]string{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v := r.Header.Get("Proxy-Authorization"); v != "" {
			mu.Lock()
			leaked[r.URL.Path] = v
			mu.Unlock()
		}
		_, _ = io.WriteString(w, "ok")
	})
	marked := httptest.NewServer(handler)
	defer marked.Close()
	unmarked := httptest.NewServer(handler)
	defer unmarked.Close()
	tlsSrv := httptest.NewTLSServer(handler)
	defer tlsSrv.Close()
	// The MITM leaf for a bare IP has no IP SAN: address the TLS target by name.
	tlsURL := strings.Replace(tlsSrv.URL, "127.0.0.1", "localhost", 1)

	p := &probe{}
	tr, s, proxyURL := startProxy(t, p)
	bash := proxyClient(t, tr, egress.MarkProxyURL(proxyURL))
	plain := proxyClient(t, tr, proxyURL)

	start := time.Now()
	for range 3 {
		get(t, bash, marked.URL+"/bash")
	}
	if d := time.Since(start); d < 180*time.Millisecond {
		t.Fatalf("3 marked requests to one host took %v, want >= 180ms of pacing", d)
	}
	if n := hostRPM(strings.TrimPrefix(marked.URL, "http://")); n != 3 {
		t.Fatalf("egress counter for the marked host = %d, want 3", n)
	}
	for range 3 {
		get(t, plain, unmarked.URL+"/plain")
	}
	if n := hostRPM(strings.TrimPrefix(unmarked.URL, "http://")); n != 0 {
		t.Fatalf("unmarked requests were paced by the proxy: counter %d, want 0", n)
	}
	get(t, bash, tlsURL+"/tls1")
	get(t, bash, tlsURL+"/tls2")
	tlsHost := strings.TrimPrefix(tlsURL, "https://")
	if n := hostRPM(tlsHost); n != 2 {
		t.Fatalf("egress counter for the tunnelled host = %d, want 2", n)
	}

	p.mu.Lock()
	connectID := p.conn["CONNECT //"+tlsHost]
	inner1, inner2 := p.conn["GET "+tlsURL+"/tls1"], p.conn["GET "+tlsURL+"/tls2"]
	p.mu.Unlock()
	if connectID == "" || inner1 != connectID || inner2 != connectID {
		t.Fatalf("tunnel flows do not share the CONNECT's connection: connect=%q inner=%q,%q", connectID, inner1, inner2)
	}
	mu.Lock()
	if len(leaked) != 0 {
		t.Fatalf("Proxy-Authorization reached the target: %v", leaked)
	}
	mu.Unlock()

	rows, err := tr.Search("", 0, 100)
	if err != nil || len(rows) != 8 {
		t.Fatalf("recorded %d exchanges (err %v), want 8", len(rows), err)
	}
	for _, r := range rows {
		req, _, err := tr.Get(r.ID)
		if err != nil || strings.Contains(strings.ToLower(req), "proxy-authorization") {
			t.Fatalf("recorded request %s keeps Proxy-Authorization (err %v):\n%s", r.ID, err, req)
		}
	}

	if markedCount(s) == 0 {
		t.Fatal("no connection marked")
	}
	bash.CloseIdleConnections()
	plain.CloseIdleConnections()
	deadline := time.Now().Add(5 * time.Second)
	for markedCount(s) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d marks left after the clients closed", markedCount(s))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Off: a marked request is neither paced nor counted.
func TestBashPacingOff(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	tr, _, proxyURL := startProxy(t)
	bash := proxyClient(t, tr, egress.MarkProxyURL(proxyURL))
	for range 3 {
		get(t, bash, srv.URL+"/")
	}
	if snap := egress.Current().Snapshot(); len(snap) != 0 {
		t.Fatalf("off counted marked requests: %v", snap)
	}
}

// The sink drops Proxy-Authorization from every request and marks only on the
// pace marker; a disconnect clears the mark.
func TestSinkStripsAndMarks(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	s := &sink{}
	flow := func(method, auth string, conn *mproxy.ClientConn) *mproxy.Flow {
		u, _ := url.Parse("http://a.example/")
		h := http.Header{}
		if auth != "" {
			h.Set("Proxy-Authorization", auth)
		}
		return &mproxy.Flow{Request: &mproxy.Request{Method: method, URL: u, Header: h}, ConnContext: &mproxy.ConnContext{ClientConn: conn}}
	}
	f := flow(http.MethodGet, "Basic dXNlcjpwYXNz", &mproxy.ClientConn{}) // user:pass, not the marker
	s.Requestheaders(f)
	if f.Request.Header.Get("Proxy-Authorization") != "" || markedCount(s) != 0 {
		t.Fatalf("foreign credentials: header %q, marks %d", f.Request.Header.Get("Proxy-Authorization"), markedCount(s))
	}
	conn := &mproxy.ClientConn{}
	conn.Id[0] = 1
	f = flow(http.MethodConnect, "Basic YXJ0ZXgtcGFjZTphcnRleC1wYWNl", conn) // artex-pace:artex-pace
	s.Requestheaders(f)
	if f.Request.Header.Get("Proxy-Authorization") != "" || markedCount(s) != 1 {
		t.Fatalf("marker on CONNECT: header %q, marks %d", f.Request.Header.Get("Proxy-Authorization"), markedCount(s))
	}
	s.ClientDisconnected(conn)
	if markedCount(s) != 0 {
		t.Fatal("mark kept after disconnect")
	}
}

func TestProxyResponseheadersAndReplayObserveEgressAIMD(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "test", RPS: 100, Burst: 10, MaxPerHost: 4, MaxGlobal: 16})
	egress.Current().SetAIMDCooldownForTest(25 * time.Millisecond)
	t.Cleanup(func() { egress.Current().SetAIMDCooldownForTest(0) })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/limit" {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, "slow down")
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	tr, _, proxyURL := startProxy(t)
	host := strings.TrimPrefix(srv.URL, "http://")
	if got := egress.Current().HostLimit(host); got != 4 {
		t.Fatalf("initial HostLimit(%s) = %d, want 4", host, got)
	}

	// 1. Marked proxy request hitting 429 triggers Responseheaders -> ObserveResponse -> halves limit to 2.
	bash := proxyClient(t, tr, egress.MarkProxyURL(proxyURL))
	resp, err := bash.Get(srv.URL + "/limit")
	if err != nil {
		t.Fatalf("bash GET /limit: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if got := egress.Current().HostLimit(host); got != 2 {
		t.Fatalf("HostLimit after proxy 429 = %d, want 2", got)
	}

	// 2. Replay hitting 429 after cooldown triggers Admit + ObserveResponse -> halves limit to 1.
	time.Sleep(45 * time.Millisecond)
	res, err := tr.Replay(t.Context(), ReplayRequest{
		Method: http.MethodGet,
		URL:    srv.URL + "/limit",
		TaskID: "99",
	})
	if err != nil {
		t.Fatalf("Replay /limit: %v", err)
	}
	if res.Status != http.StatusTooManyRequests {
		t.Fatalf("Replay status = %d, want 429", res.Status)
	}
	if got := egress.Current().HostLimit(host); got != 1 {
		t.Fatalf("HostLimit after Replay 429 = %d, want 1", got)
	}
}

func TestPaceFailClosedOnAuthBudgetExceededAndHostQuarantine(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	t.Setenv("ARTEX_AUTH_MAX_ATTEMPTS", "2")

	var upstreamHits int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		upstreamHits++
		mu.Unlock()
		if r.URL.Path == "/login" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, "bad credentials")
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	tr, _, proxyURL := startProxy(t)
	bash := proxyClient(t, tr, egress.MarkProxyURL(proxyURL))

	// 1. Two failed POST /login attempts reach upstream; 3rd is blocked fail-closed with 429.
	for i := range 2 {
		resp, err := bash.Post(srv.URL+"/login", "application/json", strings.NewReader(`{"u":"a","p":"b"}`))
		if err != nil {
			t.Fatalf("login attempt %d: %v", i+1, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("login attempt %d status = %d, want 401", i+1, resp.StatusCode)
		}
	}
	resp, err := bash.Post(srv.URL+"/login", "application/json", strings.NewReader(`{"u":"a","p":"c"}`))
	if err != nil {
		t.Fatalf("3rd login attempt: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("X-Artex-Policy-Block") != "auth_budget_exceeded" {
		t.Fatalf("3rd login attempt = %d (header %q), want 429 auth_budget_exceeded", resp.StatusCode, resp.Header.Get("X-Artex-Policy-Block"))
	}
	mu.Lock()
	hitsAfterAuth := upstreamHits
	mu.Unlock()
	if hitsAfterAuth != 2 {
		t.Fatalf("upstream received %d hits, want 2 (blocked request must not hit target)", hitsAfterAuth)
	}

	// 2. Quarantined host is blocked fail-closed even in off profile.
	host := strings.TrimPrefix(srv.URL, "http://")
	egress.Current().QuarantineHost(host, 10*time.Second)
	t.Cleanup(func() { egress.Current().QuarantineHost(host, 0) })

	qResp, err := bash.Get(srv.URL + "/health")
	if err != nil {
		t.Fatalf("quarantined GET: %v", err)
	}
	_, _ = io.Copy(io.Discard, qResp.Body)
	qResp.Body.Close()
	if qResp.StatusCode != http.StatusTooManyRequests || qResp.Header.Get("X-Artex-Policy-Block") != "host_quarantined" {
		t.Fatalf("quarantined GET = %d (header %q), want 429 host_quarantined", qResp.StatusCode, qResp.Header.Get("X-Artex-Policy-Block"))
	}
	mu.Lock()
	hitsAfterQuarantine := upstreamHits
	mu.Unlock()
	if hitsAfterQuarantine != 2 {
		t.Fatalf("quarantined request leaked upstream: hits=%d, want 2", hitsAfterQuarantine)
	}
}
