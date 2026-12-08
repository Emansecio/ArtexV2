package traffic

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestReplayRejectsPreserveRawFramingWithApplyRules(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	_, err = tr.Replay(t.Context(), ReplayRequest{
		Method:             http.MethodPost,
		URL:                "http://127.0.0.1:1/test",
		PreserveRawFraming: true,
		ApplyRules:         true,
	})
	if err == nil || !strings.Contains(err.Error(), "preserve_raw_framing") || !strings.Contains(err.Error(), "apply_rules") {
		t.Fatalf("expected validation error rejecting preserve_raw_framing+apply_rules, got %v", err)
	}
}

func TestFuzzRejectsHostHeaderMutation(t *testing.T) {
	if _, err := parseFuzzTarget("header:Host"); err == nil {
		t.Fatal("expected parseFuzzTarget to reject header:Host")
	}
	if _, err := parseFuzzTarget("header:host"); err == nil {
		t.Fatal("expected parseFuzzTarget to reject header:host")
	}
	req := ReplayRequest{Method: http.MethodGet, URL: "https://example.com/"}
	if err := applyFuzzPayload(&req, fuzzTarget{kind: "header", name: "Host"}, "evil.example"); err == nil {
		t.Fatal("expected applyFuzzPayload to reject Host header mutation")
	}
}

func TestMITMUpstreamGateEnforcesDialerForPlainHTTPAndConnect(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "gated-ok")
	}))
	defer backend.Close()
	tlsBackend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "tls-gated-ok")
	}))
	defer tlsBackend.Close()

	var dialCalls atomic.Int32
	var blockAll atomic.Bool
	blockedErr := errors.New("blocked by policy dialer")
	if err := tr.SetUpstreamDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialCalls.Add(1)
		if blockAll.Load() {
			return nil, blockedErr
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}); err != nil {
		t.Fatalf("SetUpstreamDialer: %v", err)
	}

	gateURL := tr.upstreamGateURL.Load()
	if gateURL == nil {
		t.Fatal("expected upstreamGateURL to be active")
	}
	cli := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(gateURL),
			TLSClientConfig: tlsBackend.Client().Transport.(*http.Transport).TLSClientConfig,
		},
	}
	defer cli.CloseIdleConnections()

	// 1. Plain HTTP absolute-form request goes through policy dialer.
	resp, err := cli.Get(backend.URL + "/plain")
	if err != nil {
		t.Fatalf("plain HTTP via gate: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "gated-ok" {
		t.Fatalf("unexpected plain body %q", string(body))
	}
	if dialCalls.Load() == 0 {
		t.Fatal("policy dialer was not invoked for plain HTTP")
	}

	// 2. HTTPS CONNECT tunnel goes through policy dialer.
	beforeTLS := dialCalls.Load()
	resp, err = cli.Get(tlsBackend.URL + "/tls")
	if err != nil {
		t.Fatalf("HTTPS CONNECT via gate: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "tls-gated-ok" {
		t.Fatalf("unexpected tls body %q", string(body))
	}
	if dialCalls.Load() <= beforeTLS {
		t.Fatal("policy dialer was not invoked for HTTPS CONNECT")
	}

	// 3. Policy dialer denial blocks both plain HTTP and CONNECT.
	blockAll.Store(true)
	cli.CloseIdleConnections()
	resp, err = cli.Get(backend.URL + "/blocked")
	if err == nil && resp.StatusCode == http.StatusOK {
		resp.Body.Close()
		t.Fatal("expected plain HTTP request to be blocked by policy dialer")
	}
	if resp != nil && resp.Body != nil {
		resp.Body.Close()
	}
	if _, err := cli.Get(tlsBackend.URL + "/blocked-tls"); err == nil {
		t.Fatal("expected HTTPS CONNECT to be blocked by policy dialer")
	}

	// 4. External HTTP upstream proxy is preserved when SetUpstreamProxy is set.
	blockAll.Store(false)
	var extHits atomic.Int32
	extProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		extHits.Add(1)
		if r.Method == http.MethodConnect {
			up, derr := net.Dial("tcp", r.Host)
			if derr != nil {
				http.Error(w, derr.Error(), http.StatusBadGateway)
				return
			}
			hj := w.(http.Hijacker)
			cc, _, _ := hj.Hijack()
			_, _ = cc.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			go func() { _, _ = io.Copy(up, cc); _ = up.Close() }()
			go func() { _, _ = io.Copy(cc, up); _ = cc.Close() }()
			return
		}
		u, _ := url.Parse(r.URL.String())
		r2, _ := http.NewRequestWithContext(r.Context(), r.Method, u.String(), nil)
		out, derr := http.DefaultTransport.RoundTrip(r2)
		if derr != nil {
			http.Error(w, derr.Error(), http.StatusBadGateway)
			return
		}
		defer out.Body.Close()
		w.WriteHeader(out.StatusCode)
		_, _ = io.Copy(w, out.Body)
	}))
	defer extProxy.Close()
	if err := tr.SetUpstreamProxy(extProxy.URL); err != nil {
		t.Fatalf("SetUpstreamProxy: %v", err)
	}
	cli.CloseIdleConnections()
	resp, err = cli.Get(tlsBackend.URL + "/via-ext")
	if err != nil {
		t.Fatalf("HTTPS via external upstream: %v", err)
	}
	resp.Body.Close()
	if extHits.Load() == 0 {
		t.Fatal("expected external upstream proxy to be used when SetUpstreamProxy is set")
	}
}
