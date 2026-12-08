package traffic

import (
	"bufio"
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
	"time"

	"github.com/Autumn-27/artex/intercept"
)

func TestMITMUpstreamGateEnforcesPolicyBeforeExternalUpstreamProxy(t *testing.T) {
	tr, _, proxyURLStr := startProxy(t)
	mitmURL, err := url.Parse(proxyURLStr)
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := mitmURL.Host

	// Origin server that handles both allowed and blocked paths if reached.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "origin-ok")
	}))
	t.Cleanup(origin.Close)
	originURL, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}

	// Mock external HTTP upstream proxy supporting both plain HTTP and CONNECT.
	var extHTTPUpstreamHits atomic.Int32
	extHTTPProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		extHTTPUpstreamHits.Add(1)
		if r.Method == http.MethodConnect {
			conn, derr := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(r.Context(), "tcp", r.Host)
			if derr != nil {
				http.Error(w, derr.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = conn.Close()
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			cc, _, herr := hj.Hijack()
			if herr != nil {
				_ = conn.Close()
				return
			}
			_, _ = cc.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			go func() {
				_, _ = io.Copy(conn, cc)
				_ = conn.Close()
			}()
			go func() {
				_, _ = io.Copy(cc, conn)
				_ = cc.Close()
			}()
			return
		}
		outReq, _ := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), r.Body)
		resp, derr := http.DefaultTransport.RoundTrip(outReq)
		if derr != nil {
			http.Error(w, derr.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(extHTTPProxy.Close)

	// Policy dialer that blocks blocked.invalid:* and allows originURL.Host without dialing directly
	// when invoked with WithPolicyCheckOnly.
	errBlocked := errors.New("blocked by target policy")
	policyDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if strings.EqualFold(host, "blocked.invalid") {
			return nil, errBlocked
		}
		// Policy-only probe from external-upstream paths must not need a direct dial.
		if _, err := (&intercept.Interceptor{}).DialSOCKS5(ctx, network, addr); errors.Is(err, intercept.ErrPolicyCheckAllowed) {
			return nil, intercept.ErrPolicyCheckAllowed
		}
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
	}
	if err := tr.SetUpstreamDialer(policyDial); err != nil {
		t.Fatal(err)
	}
	if err := tr.SetUpstreamProxy(extHTTPProxy.URL); err != nil {
		t.Fatal(err)
	}

	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(mitmURL)},
		Timeout:   5 * time.Second,
	}

	// 1. Plain HTTP to blocked.invalid must be rejected BEFORE dialing extHTTPProxy.
	resp, err := client.Get("http://blocked.invalid/secret")
	if err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode < 500 {
			t.Fatalf("plain HTTP blocked.invalid unexpectedly succeeded: status=%d", resp.StatusCode)
		}
	}
	if extHTTPUpstreamHits.Load() != 0 {
		t.Fatalf("plain HTTP blocked target reached external upstream proxy (%d hits)", extHTTPUpstreamHits.Load())
	}

	// 2. CONNECT to blocked.invalid:443 must be rejected BEFORE dialing extHTTPProxy.
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "CONNECT blocked.invalid:443 HTTP/1.1\r\nHost: blocked.invalid:443\r\n\r\n")
	br := bufio.NewReader(conn)
	cResp, cErr := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	_ = conn.Close()
	if cErr == nil && cResp.StatusCode == http.StatusOK {
		t.Fatalf("CONNECT blocked.invalid:443 unexpectedly succeeded")
	}
	if extHTTPUpstreamHits.Load() != 0 {
		t.Fatalf("CONNECT blocked target reached external upstream proxy (%d hits)", extHTTPUpstreamHits.Load())
	}

	// 3. Plain HTTP to allowed origin succeeds through extHTTPProxy.
	resp, err = client.Get(origin.URL + "/ok")
	if err != nil {
		t.Fatalf("allowed plain HTTP via external upstream failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "origin-ok" {
		t.Fatalf("allowed plain HTTP = (%d, %q), want (200, origin-ok)", resp.StatusCode, string(body))
	}
	if extHTTPUpstreamHits.Load() == 0 {
		t.Fatalf("allowed plain HTTP did not go through external upstream proxy")
	}

	// 4. dialRawTarget (preserve_raw_framing) enforces policyDial before dialing extHTTPProxy.
	beforeRaw := extHTTPUpstreamHits.Load()
	if c, derr := tr.dialRawTarget(t.Context(), policyDial, "blocked.invalid:443"); derr == nil {
		_ = c.Close()
		t.Fatal("dialRawTarget unexpectedly allowed blocked.invalid:443")
	}
	if extHTTPUpstreamHits.Load() != beforeRaw {
		t.Fatalf("dialRawTarget dialed external upstream proxy for blocked target")
	}
	// Allowed dialRawTarget tunnels through extHTTPProxy to originURL.Host.
	rawConn, derr := tr.dialRawTarget(t.Context(), policyDial, originURL.Host)
	if derr != nil {
		t.Fatalf("dialRawTarget allowed host failed: %v", derr)
	}
	_ = rawConn.Close()
	if extHTTPUpstreamHits.Load() <= beforeRaw {
		t.Fatalf("dialRawTarget did not tunnel through external upstream proxy")
	}

	// 5. SOCKS5 external upstream proxy also enforces policyDial BEFORE dialing the SOCKS5 server.
	var socks5Conns atomic.Int32
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socksLn.Close() })
	go func() {
		for {
			sc, aerr := socksLn.Accept()
			if aerr != nil {
				return
			}
			socks5Conns.Add(1)
			_ = sc.Close()
		}
	}()
	if err := tr.SetUpstreamProxy("socks5://" + socksLn.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if c, derr := tr.upstreamGate.dialDirectOrUpstream(t.Context(), "tcp", "blocked.invalid:443", true); derr == nil {
		_ = c.Close()
		t.Fatal("SOCKS5 upstream unexpectedly allowed blocked.invalid:443")
	}
	if socks5Conns.Load() != 0 {
		t.Fatalf("blocked target dialed SOCKS5 upstream proxy (%d connections)", socks5Conns.Load())
	}
}
