package traffic

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/intercept"
	xproxy "golang.org/x/net/proxy"
)

type upstreamSnapKey struct{}

func checkPolicyDialer(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), network, targetAddr string) error {
	if dial == nil {
		return nil
	}
	conn, err := dial(intercept.WithPolicyCheckOnly(ctx), network, targetAddr)
	if err != nil {
		if errors.Is(err, intercept.ErrPolicyCheckAllowed) {
			return nil
		}
		return err
	}
	if conn != nil {
		_ = conn.Close()
	}
	return nil
}

func hostPortForURL(u *url.URL) string {
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

// mitmUpstreamGate is an internal loopback proxy chained behind go-mitmproxy
// via SetUpstreamProxy so every upstream connection (CONNECT tunnels and plain
// HTTP absolute-form requests) enforces the configured policy dialer without
// forking go-mitmproxy, while preserving optional external http/https/socks5
// upstream proxies.
type mitmUpstreamGate struct {
	t         *Traffic
	dial      func(ctx context.Context, network, addr string) (net.Conn, error)
	ln        net.Listener
	srv       *http.Server
	transport *http.Transport
	url       *url.URL
	closeOnce sync.Once
}

// SetUpstreamDialer installs a policy dialer on the MITM proxy by chaining an
// internal loopback CONNECT/HTTP proxy behind go-mitmproxy. Passing nil disables
// the internal gate and reverts go-mitmproxy to dialing t.upstream directly.
func (t *Traffic) SetUpstreamDialer(dial func(ctx context.Context, network, addr string) (net.Conn, error)) error {
	if t == nil {
		return nil
	}
	t.upstreamGateMu.Lock()
	old := t.upstreamGate
	if dial == nil {
		t.upstreamGate = nil
		t.upstreamGateURL.Store(nil)
		t.upstreamGateMu.Unlock()
		if old != nil {
			_ = old.Close()
		}
		return nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.upstreamGateMu.Unlock()
		return err
	}
	gateURL, _ := url.Parse("http://" + ln.Addr().String())
	g := &mitmUpstreamGate{
		t:    t,
		dial: dial,
		ln:   ln,
		url:  gateURL,
	}
	g.transport = &http.Transport{
		Proxy: func(req *http.Request) (*url.URL, error) {
			if up, _ := req.Context().Value(upstreamSnapKey{}).(*url.URL); up != nil {
				return up, nil
			}
			return nil, nil
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if up, _ := ctx.Value(upstreamSnapKey{}).(*url.URL); up != nil {
				return (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, network, addr)
			}
			return g.dialDirectOrUpstream(ctx, network, addr, false)
		},
		DisableCompression: true,
		DisableKeepAlives:  true,
		ForceAttemptHTTP2:  false,
		// Force HTTP/1.1 ALPN for plain-HTTP/upstream-proxy RoundTrips handled by
		// this gate transport. Note: HTTPS CONNECT tunnels in handleConnect splice
		// raw TCP directly between go-mitmproxy and the origin/upstream, so TLS/ALPN
		// for intercepted HTTPS flows is negotiated by go-mitmproxy itself.
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // matches MITM proxy SslInsecure
			MinVersion:         tls.VersionTLS12,
			NextProtos:         []string{"http/1.1"},
		},
		TLSNextProto:    make(map[string]func(string, *tls.Conn) http.RoundTripper),
		IdleConnTimeout: 30 * time.Second,
	}
	g.srv = &http.Server{
		Handler:           g,
		ReadHeaderTimeout: 30 * time.Second,
	}
	t.upstreamGate = g
	t.upstreamGateURL.Store(gateURL)
	t.upstreamGateMu.Unlock()

	go func() {
		_ = g.srv.Serve(ln)
	}()
	if old != nil {
		_ = old.Close()
	}
	return nil
}

func (g *mitmUpstreamGate) Close() error {
	if g == nil {
		return nil
	}
	var err error
	g.closeOnce.Do(func() {
		if g.transport != nil {
			g.transport.CloseIdleConnections()
		}
		if g.srv != nil {
			err = g.srv.Close()
		} else if g.ln != nil {
			err = g.ln.Close()
		}
	})
	return err
}

func (g *mitmUpstreamGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		g.handleConnect(w, r)
		return
	}
	g.handlePlainHTTP(w, r)
}

func (g *mitmUpstreamGate) handleConnect(w http.ResponseWriter, r *http.Request) {
	addr := strings.TrimSpace(r.Host)
	if addr == "" && r.URL != nil {
		addr = strings.TrimSpace(r.URL.Host)
	}
	if addr == "" {
		http.Error(w, "missing CONNECT target", http.StatusBadRequest)
		return
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "443")
	}

	upstreamConn, err := g.dialDirectOrUpstream(r.Context(), "tcp", addr, true)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upstreamConn.Close()
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, buf, err := hj.Hijack()
	if err != nil {
		_ = upstreamConn.Close()
		return
	}
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = clientConn.Close()
		_ = upstreamConn.Close()
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if buf != nil && buf.Reader.Buffered() > 0 {
			_, _ = io.Copy(upstreamConn, buf)
		} else {
			_, _ = io.Copy(upstreamConn, clientConn)
		}
		closeWrite(upstreamConn)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upstreamConn)
		closeWrite(clientConn)
	}()
	wg.Wait()
	_ = clientConn.Close()
	_ = upstreamConn.Close()
}

func (g *mitmUpstreamGate) handlePlainHTTP(w http.ResponseWriter, r *http.Request) {
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	if outReq.URL == nil {
		http.Error(w, "missing request URL", http.StatusBadRequest)
		return
	}
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = cmp.Or(r.Host, "")
	}
	if outReq.URL.Host == "" {
		http.Error(w, "missing target host", http.StatusBadRequest)
		return
	}
	outReq.Header.Del("Proxy-Connection")
	outReq.Header.Del("Proxy-Authorization")

	if g.t != nil {
		if up := g.t.upstream.Load(); up != nil {
			if err := checkPolicyDialer(outReq.Context(), g.dial, "tcp", hostPortForURL(outReq.URL)); err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			outReq = outReq.WithContext(context.WithValue(outReq.Context(), upstreamSnapKey{}, up))
		}
	}

	resp, err := g.transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	dst := w.Header()
	for k, vals := range resp.Header {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (g *mitmUpstreamGate) dialDirectOrUpstream(ctx context.Context, network, addr string, useExternalUpstream bool) (net.Conn, error) {
	if !useExternalUpstream || g.t == nil || g.t.upstream.Load() == nil {
		return g.dial(ctx, network, addr)
	}
	up := g.t.upstream.Load()
	if up == nil {
		return g.dial(ctx, network, addr)
	}
	switch up.Scheme {
	case "http", "https":
		return g.t.dialRawTarget(ctx, g.dial, addr)
	case "socks5":
		if err := checkPolicyDialer(ctx, g.dial, network, addr); err != nil {
			return nil, err
		}
		baseDialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
		sd, err := xproxy.FromURL(up, baseDialer)
		if err != nil {
			return nil, err
		}
		if cd, ok := sd.(xproxy.ContextDialer); ok {
			return cd.DialContext(ctx, network, addr)
		}
		type dialRes struct {
			c   net.Conn
			err error
		}
		ch := make(chan dialRes)
		done := make(chan struct{})
		defer close(done)
		go func() {
			c, derr := sd.Dial(network, addr)
			select {
			case ch <- dialRes{c, derr}:
			case <-done:
				if c != nil {
					_ = c.Close()
				}
			}
		}()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case res := <-ch:
			return res.c, res.err
		}
	default:
		return nil, errors.New("unsupported upstream proxy scheme: " + up.Scheme)
	}
}
