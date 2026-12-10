package traffic

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/traffic/rewrite"
)

const (
	maxReplayBody     = 8 * 1024 * 1024
	maxReplayResponse = 2 * 1024 * 1024
	maxReplayHeaders  = 200
	replayNonceHeader = "X-ARTEX-Replay-Nonce"
)

type replayNonceEntry struct {
	bypassRules bool
	taskID      string
	sourceTool  string
	notifier    *recordResultNotifier
}

var replayNonces struct {
	mu   sync.Mutex
	live map[string]replayNonceEntry
}

func registerReplayNonce() (string, error) { return registerReplayNonceWithMeta(true, "") }

func registerReplayNonceWithMeta(bypassRules bool, taskID string) (string, error) {
	return registerReplayNonceFull(bypassRules, taskID, "replay", nil)
}

func registerReplayNonceFull(bypassRules bool, taskID, sourceTool string, notifier *recordResultNotifier) (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("replay nonce: %w", err)
	}
	nonce := hex.EncodeToString(raw[:])
	replayNonces.mu.Lock()
	if replayNonces.live == nil {
		replayNonces.live = map[string]replayNonceEntry{}
	}
	replayNonces.live[nonce] = replayNonceEntry{
		bypassRules: bypassRules,
		taskID:      sanitizeTaskIDAttr(taskID),
		sourceTool:  strings.TrimSpace(sourceTool),
		notifier:    notifier,
	}
	replayNonces.mu.Unlock()
	return nonce, nil
}

// deleteReplayNonce removes nonce if still present and reports whether it was unconsumed.
func deleteReplayNonce(nonce string) (unconsumed bool) {
	if nonce == "" {
		return true
	}
	replayNonces.mu.Lock()
	_, unconsumed = replayNonces.live[nonce]
	if unconsumed {
		delete(replayNonces.live, nonce)
	}
	replayNonces.mu.Unlock()
	return unconsumed
}

func consumeReplayNonce(nonce string) bool { _, ok := consumeReplayNonceMeta(nonce); return ok }

func consumeReplayNonceMeta(nonce string) (replayNonceEntry, bool) {
	if nonce == "" {
		return replayNonceEntry{}, false
	}
	replayNonces.mu.Lock()
	entry, ok := replayNonces.live[nonce]
	if ok {
		delete(replayNonces.live, nonce)
	}
	replayNonces.mu.Unlock()
	return entry, ok
}

func replayNonceCount() int {
	replayNonces.mu.Lock()
	defer replayNonces.mu.Unlock()
	return len(replayNonces.live)
}

var (
	ErrReplayInvalid  = errors.New("invalid replay request")
	ErrReplayTooLarge = errors.New("replay body too large")
)

type ReplayHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type ReplayRequest struct {
	Method, URL, TaskID, CSRFSourceURL     string
	SourceTool                             string
	Headers                                []ReplayHeader
	Body                                   []byte
	ApplyRules, EnforceSafety, RefreshCSRF bool
	PreserveRawFraming                     bool
	DialContext                            func(context.Context, string, string) (net.Conn, error)  `json:"-"`
	CheckURL                               func(ctx context.Context, toolName, rawURL string) error `json:"-"`
}

type ReplayResult struct {
	ExchangeID                     string
	Status                         int
	Headers                        []ReplayHeader
	Raw                            string
	Body                           []byte `json:"-"`
	DurationMS                     int64
	Truncated, Recorded, AuthStale bool
}

var replayDropped = map[string]bool{
	"Content-Length": true, "Transfer-Encoding": true, "Connection": true,
	"Proxy-Connection": true, "Proxy-Authorization": true, "Keep-Alive": true,
	"Te": true, "Trailer": true, "Expect": true,
	http.CanonicalHeaderKey(replayNonceHeader): true,
}

func (t *Traffic) replayRecorded(scheme, host string) bool {
	return scheme != "https" || !t.tunneling(hostOnly(host))
}

func replayInvalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrReplayInvalid, fmt.Sprintf(format, args...))
}

func validHeaderName(name string) bool { return rewrite.ValidToken(name) }

func httpHeaderToReplayHeaders(h http.Header, sorted bool) []ReplayHeader {
	var keys []string
	if sorted {
		keys = slices.Sorted(maps.Keys(h))
	} else {
		keys = slices.Collect(maps.Keys(h))
	}
	out := make([]ReplayHeader, 0, len(keys))
	for _, k := range keys {
		for _, v := range h[k] {
			out = append(out, ReplayHeader{Name: k, Value: v})
		}
	}
	return out
}

// Replay sends req through the local recording proxy without following redirects,
// keeping cookies, or adding Accept-Encoding.
func (t *Traffic) Replay(ctx context.Context, req ReplayRequest) (ReplayResult, error) {
	method := strings.TrimSpace(req.Method)
	target, err := url.Parse(strings.TrimSpace(req.URL))
	switch {
	case method == "" || strings.EqualFold(method, http.MethodConnect):
		return ReplayResult{}, replayInvalid("method must be set and cannot be CONNECT")
	case !validHeaderName(method):
		return ReplayResult{}, replayInvalid("method %q is not a valid token", method)
	case err != nil:
		return ReplayResult{}, replayInvalid("url: %v", err)
	case target.Scheme != "http" && target.Scheme != "https":
		return ReplayResult{}, replayInvalid("url must be absolute http or https")
	case target.Host == "" || target.Hostname() == "":
		return ReplayResult{}, replayInvalid("url has no host")
	case target.User != nil:
		return ReplayResult{}, replayInvalid("url must not carry user info; send an Authorization header instead")
	case len(req.Body) > maxReplayBody:
		return ReplayResult{}, fmt.Errorf("%w: body is %d bytes, over the %d-byte limit", ErrReplayTooLarge, len(req.Body), maxReplayBody)
	case len(req.Headers) > maxReplayHeaders:
		return ReplayResult{}, replayInvalid("%d headers, over the limit of %d", len(req.Headers), maxReplayHeaders)
	}
	if req.CheckURL != nil {
		sourceTool := strings.TrimSpace(req.SourceTool)
		if sourceTool == "" {
			sourceTool = "traffic_replay"
		}
		if err := req.CheckURL(ctx, sourceTool, target.String()); err != nil {
			return ReplayResult{}, err
		}
	}
	if req.EnforceSafety {
		if safety := ClassifyReplaySafety(method, target.String(), req.Headers, req.Body, nil); !safety.Safe {
			return ReplayResult{}, fmt.Errorf("%w: %s", ErrReplayUnsafe, safety.Reason)
		}
	}
	if req.RefreshCSRF {
		req = t.refreshReplayCSRF(ctx, req)
	}
	if req.PreserveRawFraming && req.ApplyRules {
		return ReplayResult{}, replayInvalid("preserve_raw_framing cannot be combined with apply_rules")
	}
	if req.PreserveRawFraming {
		return t.replayRawFraming(ctx, req, method, target)
	}

	connectionNamed := map[string]bool{}
	for _, h := range req.Headers {
		if http.CanonicalHeaderKey(strings.TrimSpace(h.Name)) == "Connection" {
			for _, tok := range strings.Split(h.Value, ",") {
				if tok = strings.TrimSpace(tok); tok != "" {
					connectionNamed[http.CanonicalHeaderKey(tok)] = true
				}
			}
		}
	}

	header := http.Header{}
	host := ""
	for _, h := range req.Headers {
		name := strings.TrimSpace(h.Name)
		if !validHeaderName(name) {
			return ReplayResult{}, replayInvalid("invalid header name %q", h.Name)
		}
		if strings.ContainsAny(h.Value, "\r\n\x00") {
			return ReplayResult{}, replayInvalid("header %s contains a line break", name)
		}
		canonical := http.CanonicalHeaderKey(name)
		switch {
		case canonical == "Upgrade":
			return ReplayResult{}, replayInvalid("Upgrade requests cannot be replayed")
		case canonical == "Host":
			if host = strings.TrimSpace(h.Value); !strings.EqualFold(host, target.Host) {
				return ReplayResult{}, replayInvalid("Host %q differs from the URL host %q; the replay would contact or record a different host than the URL says, so edit the URL instead", host, target.Host)
			}
		case replayDropped[canonical], connectionNamed[canonical]:
		default:
			header.Add(canonical, h.Value)
		}
	}
	if _, ok := header["User-Agent"]; !ok {
		header["User-Agent"] = []string{""}
	}

	var (
		client    *http.Client
		closeIdle func()
		direct    bool
	)
	if req.DialContext != nil && !req.ApplyRules {
		direct = true
		client, closeIdle = t.directReplayClient(req.DialContext)
	} else {
		client, closeIdle, err = t.replayClient()
		if err != nil {
			return ReplayResult{}, err
		}
	}
	defer closeIdle()

	var body io.Reader
	if len(req.Body) > 0 {
		body = bytes.NewReader(req.Body)
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, target.String(), body)
	if err != nil {
		return ReplayResult{}, replayInvalid("%v", err)
	}
	httpReq.Header = header
	if host != "" {
		httpReq.Host = host
	}
	recorded := t != nil && t.db != nil && t.replayRecorded(target.Scheme, target.Host)
	sourceTool := strings.TrimSpace(req.SourceTool)
	if sourceTool == "" {
		sourceTool = "replay"
	}
	var (
		nonce    string
		notifier *recordResultNotifier
	)
	if recorded && !direct {
		notifier = newRecordResultNotifier()
		nonce, err = registerReplayNonceFull(!req.ApplyRules, req.TaskID, sourceTool, notifier)
		if err != nil {
			return ReplayResult{}, err
		}
		defer deleteReplayNonce(nonce)
		httpReq.Header.Set(replayNonceHeader, nonce)
	}

	releaseEgress, egressHost, egressGov, err := admitReplayEgress(ctx, target, req.TaskID)
	if err != nil {
		return ReplayResult{}, err
	}
	defer releaseEgress()

	start := time.Now()
	resp, err := client.Do(httpReq)
	if err != nil {
		if egressGov != nil && isTimeoutError(err) {
			egressGov.ObserveResponse(egressHost, 0, nil, time.Since(start), true)
		}
		releaseEgress()
		return ReplayResult{}, fmt.Errorf("replay %s %s: %w", method, target.Redacted(), err)
	}
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxReplayResponse+1))
	_ = resp.Body.Close()
	if readErr != nil {
		if egressGov != nil && isTimeoutError(readErr) {
			egressGov.ObserveResponse(egressHost, resp.StatusCode, resp.Header, time.Since(start), true)
		}
		releaseEgress()
		return ReplayResult{}, fmt.Errorf("replay %s %s: reading response: %w", method, target.Redacted(), readErr)
	}
	if egressGov != nil {
		egressGov.ObserveResponseWithBody(egressHost, resp.StatusCode, resp.Header, egress.DecodeWAFBodyPreview(resp.Header, data), time.Since(start), false)
	}
	releaseEgress()
	truncated := len(data) > maxReplayResponse
	if truncated {
		data = data[:maxReplayResponse]
	}
	var exchangeID string
	if recorded {
		if direct {
			reqHdrClone := header.Clone()
			reqHdrClone.Del(replayNonceHeader)
			notifier = newRecordResultNotifier()
			t.recordViewsWithMeta(
				requestView{method: method, url: target, proto: "HTTP/1.1", header: reqHdrClone, rawHost: host, body: req.Body},
				responseView{status: resp.StatusCode, header: resp.Header, body: data},
				nil,
				recordMeta{taskID: req.TaskID, isReplay: true, sourceTool: sourceTool, notifier: notifier},
			)
			select {
			case exchangeID = <-notifier.ch:
			case <-ctx.Done():
			case <-t.closed:
			}
		} else if notifier != nil {
			if unconsumed := deleteReplayNonce(nonce); !unconsumed {
				select {
				case exchangeID = <-notifier.ch:
				case <-ctx.Done():
				case <-t.closed:
				}
			}
		}
	}
	hdrs := httpHeaderToReplayHeaders(resp.Header, true)
	return ReplayResult{
		ExchangeID: exchangeID,
		Status:     resp.StatusCode,
		Headers:    hdrs,
		Body:       append([]byte(nil), data...),
		Truncated:  truncated,
		Recorded:   exchangeID != "",
		AuthStale:  IsAuthStale(resp.StatusCode, hdrs, data),
		DurationMS: time.Since(start).Milliseconds(),
		Raw:        fmt.Sprintf("%s %s\n%s\n%s", resp.Proto, resp.Status, headerLines(resp.Header), data),
	}, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

var rawFramingDropped = map[string]bool{
	"Proxy-Connection":                         true,
	"Proxy-Authorization":                      true,
	http.CanonicalHeaderKey(replayNonceHeader): true,
}

func (t *Traffic) replayRawFraming(ctx context.Context, req ReplayRequest, method string, target *url.URL) (ReplayResult, error) {
	kept := make([]ReplayHeader, 0, len(req.Headers))
	reqHeader := http.Header{}
	hostHdr := ""
	hasHost := false
	for _, h := range req.Headers {
		name := strings.TrimSpace(h.Name)
		if !validHeaderName(name) {
			return ReplayResult{}, replayInvalid("invalid header name %q", h.Name)
		}
		if strings.ContainsAny(h.Value, "\r\n\x00") {
			return ReplayResult{}, replayInvalid("header %s contains a line break", name)
		}
		canonical := http.CanonicalHeaderKey(name)
		switch {
		case canonical == "Upgrade":
			return ReplayResult{}, replayInvalid("Upgrade requests cannot be replayed")
		case canonical == "Host":
			if hostHdr = strings.TrimSpace(h.Value); !strings.EqualFold(hostHdr, target.Host) {
				return ReplayResult{}, replayInvalid("Host %q differs from the URL host %q; the replay would contact or record a different host than the URL says, so edit the URL instead", hostHdr, target.Host)
			}
			hasHost = true
			kept = append(kept, ReplayHeader{Name: name, Value: hostHdr})
		case rawFramingDropped[canonical]:
		default:
			kept = append(kept, ReplayHeader{Name: name, Value: h.Value})
			reqHeader.Add(canonical, h.Value)
		}
	}

	reqTarget := target.RequestURI()
	if reqTarget == "" {
		reqTarget = "/"
	}
	var rawBuf bytes.Buffer
	rawBuf.WriteString(method)
	rawBuf.WriteByte(' ')
	rawBuf.WriteString(reqTarget)
	rawBuf.WriteString(" HTTP/1.1\r\n")
	if !hasHost {
		rawBuf.WriteString("Host: ")
		rawBuf.WriteString(target.Host)
		rawBuf.WriteString("\r\n")
	}
	for _, h := range kept {
		rawBuf.WriteString(h.Name)
		rawBuf.WriteString(": ")
		rawBuf.WriteString(h.Value)
		rawBuf.WriteString("\r\n")
	}
	rawBuf.WriteString("\r\n")
	rawBuf.Write(req.Body)

	host := target.Hostname()
	port := target.Port()
	if port == "" {
		if target.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	dialAddr := net.JoinHostPort(host, port)

	releaseEgress, egressHost, egressGov, err := admitReplayEgress(ctx, target, req.TaskID)
	if err != nil {
		return ReplayResult{}, err
	}
	defer releaseEgress()

	start := time.Now()
	conn, err := t.dialRawTarget(ctx, req.DialContext, dialAddr)
	if err != nil {
		if egressGov != nil && isTimeoutError(err) {
			egressGov.ObserveResponse(egressHost, 0, nil, time.Since(start), true)
		}
		releaseEgress()
		return ReplayResult{}, fmt.Errorf("replay %s %s: %w", method, target.Redacted(), err)
	}
	rawConn := conn
	defer rawConn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	} else {
		_ = rawConn.SetDeadline(time.Now().Add(30 * time.Second))
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = rawConn.SetDeadline(time.Now()) })
	defer stopCancel()

	if target.Scheme == "https" {
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: true, //nolint:gosec // matches MITM proxy SslInsecure for pentest/local targets
			MinVersion:         tls.VersionTLS12,
			NextProtos:         []string{"http/1.1"},
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			if egressGov != nil && isTimeoutError(err) {
				egressGov.ObserveResponse(egressHost, 0, nil, time.Since(start), true)
			}
			releaseEgress()
			if ctx.Err() != nil {
				return ReplayResult{}, fmt.Errorf("replay %s %s: %w", method, target.Redacted(), ctx.Err())
			}
			return ReplayResult{}, fmt.Errorf("replay %s %s: tls handshake: %w", method, target.Redacted(), err)
		}
		conn = tlsConn
	}

	if _, err := conn.Write(rawBuf.Bytes()); err != nil {
		if egressGov != nil && isTimeoutError(err) {
			egressGov.ObserveResponse(egressHost, 0, nil, time.Since(start), true)
		}
		releaseEgress()
		if ctx.Err() != nil {
			return ReplayResult{}, fmt.Errorf("replay %s %s: %w", method, target.Redacted(), ctx.Err())
		}
		return ReplayResult{}, fmt.Errorf("replay %s %s: write: %w", method, target.Redacted(), err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: method, URL: target})
	if err != nil {
		if egressGov != nil && isTimeoutError(err) {
			egressGov.ObserveResponse(egressHost, 0, nil, time.Since(start), true)
		}
		releaseEgress()
		if ctx.Err() != nil {
			return ReplayResult{}, fmt.Errorf("replay %s %s: %w", method, target.Redacted(), ctx.Err())
		}
		return ReplayResult{}, fmt.Errorf("replay %s %s: read response: %w", method, target.Redacted(), err)
	}
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxReplayResponse+1))
	_ = resp.Body.Close()
	if readErr != nil {
		if egressGov != nil && isTimeoutError(readErr) {
			egressGov.ObserveResponse(egressHost, resp.StatusCode, resp.Header, time.Since(start), true)
		}
		releaseEgress()
		if ctx.Err() != nil {
			return ReplayResult{}, fmt.Errorf("replay %s %s: reading response: %w", method, target.Redacted(), ctx.Err())
		}
		return ReplayResult{}, fmt.Errorf("replay %s %s: reading response: %w", method, target.Redacted(), readErr)
	}
	if egressGov != nil {
		egressGov.ObserveResponseWithBody(egressHost, resp.StatusCode, resp.Header, egress.DecodeWAFBodyPreview(resp.Header, data), time.Since(start), false)
	}
	releaseEgress()

	truncated := len(data) > maxReplayResponse
	if truncated {
		data = data[:maxReplayResponse]
	}

	var exchangeID string
	recorded := false
	if t != nil && t.db != nil {
		notifier := newRecordResultNotifier()
		sourceTool := strings.TrimSpace(req.SourceTool)
		if sourceTool == "" {
			sourceTool = "replay"
		}
		t.recordViewsWithMeta(
			requestView{method: method, url: target, proto: "HTTP/1.1", header: reqHeader, rawHost: hostHdr, body: req.Body},
			responseView{status: resp.StatusCode, header: resp.Header, body: data},
			nil,
			recordMeta{taskID: req.TaskID, isReplay: true, sourceTool: sourceTool, notifier: notifier},
		)
		select {
		case exchangeID = <-notifier.ch:
		case <-ctx.Done():
		case <-t.closed:
		}
		recorded = exchangeID != ""
	}

	hdrs := httpHeaderToReplayHeaders(resp.Header, true)
	return ReplayResult{
		ExchangeID: exchangeID,
		Status:     resp.StatusCode,
		Headers:    hdrs,
		Body:       append([]byte(nil), data...),
		Truncated:  truncated,
		Recorded:   recorded,
		AuthStale:  IsAuthStale(resp.StatusCode, hdrs, data),
		DurationMS: time.Since(start).Milliseconds(),
		Raw:        fmt.Sprintf("%s %s\n%s\n%s", resp.Proto, resp.Status, headerLines(resp.Header), data),
	}, nil
}

func (t *Traffic) dialRawTarget(ctx context.Context, dialCtx func(context.Context, string, string) (net.Conn, error), dialAddr string) (net.Conn, error) {
	var upstream *url.URL
	if t != nil {
		upstream = t.upstream.Load()
	}
	if upstream == nil {
		if dialCtx == nil {
			dialCtx = (&net.Dialer{Timeout: 15 * time.Second}).DialContext
		}
		return dialCtx(ctx, "tcp", dialAddr)
	}
	if upstream.Scheme != "http" && upstream.Scheme != "https" {
		return nil, fmt.Errorf("preserve_raw_framing does not support upstream proxy scheme %q", upstream.Scheme)
	}
	if err := checkPolicyDialer(ctx, dialCtx, "tcp", dialAddr); err != nil {
		return nil, err
	}
	upHost := upstream.Hostname()
	upPort := upstream.Port()
	if upPort == "" {
		if upstream.Scheme == "https" {
			upPort = "443"
		} else {
			upPort = "80"
		}
	}
	conn, err := (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(upHost, upPort))
	if err != nil {
		return nil, fmt.Errorf("dial upstream proxy: %w", err)
	}
	rawConn := conn
	if dl, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	} else {
		_ = rawConn.SetDeadline(time.Now().Add(15 * time.Second))
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = rawConn.SetDeadline(time.Now()) })
	defer stopCancel()
	if upstream.Scheme == "https" {
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName:         upHost,
			InsecureSkipVerify: true, //nolint:gosec // matches MITM proxy SslInsecure
			MinVersion:         tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("upstream proxy tls handshake: %w", err)
		}
		conn = tlsConn
	}
	var connectReq bytes.Buffer
	connectReq.WriteString("CONNECT ")
	connectReq.WriteString(dialAddr)
	connectReq.WriteString(" HTTP/1.1\r\nHost: ")
	connectReq.WriteString(dialAddr)
	connectReq.WriteString("\r\n")
	if upstream.User != nil {
		pass, _ := upstream.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(upstream.User.Username() + ":" + pass))
		connectReq.WriteString("Proxy-Authorization: Basic ")
		connectReq.WriteString(cred)
		connectReq.WriteString("\r\n")
	}
	connectReq.WriteString("\r\n")
	if _, err := conn.Write(connectReq.Bytes()); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream CONNECT write: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream CONNECT response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream CONNECT rejected: %s", resp.Status)
	}
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

func (t *Traffic) upstreamProxyFunc() func(*http.Request) (*url.URL, error) {
	if t == nil {
		return nil
	}
	return func(*http.Request) (*url.URL, error) {
		return t.upstream.Load(), nil
	}
}

func (t *Traffic) directReplayClient(dialCtx func(context.Context, string, string) (net.Conn, error)) (*http.Client, func()) {
	var dial func(context.Context, string, string) (net.Conn, error)
	if dialCtx != nil {
		dial = dialCtx
	}
	tr := &http.Transport{
		DialContext:        dial,
		Proxy:              t.upstreamProxyFunc(),
		DisableCompression: true,
		DisableKeepAlives:  true,
		TLSClientConfig:    &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec // pentest target TLS matches proxy SslInsecure
	}
	// If upstream proxy is configured, avoid sending proxy address through target-pinned DialContext.
	if t != nil && t.upstream.Load() != nil {
		tr.DialContext = (&net.Dialer{Timeout: 15 * time.Second}).DialContext
	}
	cli := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return cli, tr.CloseIdleConnections
}

func (t *Traffic) replayClient() (*http.Client, func(), error) {
	if t == nil {
		return nil, nil, errors.New("traffic proxy unavailable")
	}
	t.replayClientMu.Lock()
	if t.replayHTTPCli != nil {
		cli := t.replayHTTPCli
		t.replayClientMu.Unlock()
		return cli, func() {}, nil
	}
	t.replayClientMu.Unlock()

	proxyURL, err := url.Parse(t.ProxyAddr())
	if err != nil {
		return nil, nil, fmt.Errorf("proxy address: %w", err)
	}
	if proxyURL.Hostname() == "0.0.0.0" {
		proxyURL.Host = "127.0.0.1:" + proxyURL.Port()
	}
	pem, err := os.ReadFile(t.CACertPath())
	if err != nil {
		return nil, nil, fmt.Errorf("proxy CA: %w", err)
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if !roots.AppendCertsFromPEM(pem) {
		return nil, nil, fmt.Errorf("proxy CA: no certificate in %s", t.CACertPath())
	}
	tr := &http.Transport{
		Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DisableCompression:  true,
		MaxIdleConnsPerHost: 16,
	}
	client := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	t.replayClientMu.Lock()
	if t.replayHTTPCli != nil {
		tr.CloseIdleConnections()
		cli := t.replayHTTPCli
		t.replayClientMu.Unlock()
		return cli, func() {}, nil
	}
	t.replayRootCAs = roots
	t.replayHTTPTr = tr
	t.replayHTTPCli = client
	t.replayClientMu.Unlock()
	return client, func() {}, nil
}

func admitReplayEgress(ctx context.Context, target *url.URL, taskIDStr string) (release func(), host string, gov *egress.Governor, err error) {
	gov = egress.Current()
	if gov == nil || target == nil {
		return func() {}, "", nil, nil
	}
	if !egress.AdaptiveEnabled() && gov.Profile().RPS <= 0 {
		return func() {}, "", nil, nil
	}
	host = egress.HostKey(target)
	taskID, _ := strconv.ParseInt(sanitizeTaskIDAttr(taskIDStr), 10, 64)
	release, err = gov.Admit(ctx, egress.AdmitReq{
		Host:   host,
		TaskID: taskID,
		Lane:   egress.LaneActive,
	})
	if err != nil {
		return nil, host, gov, err
	}
	if release == nil {
		release = func() {}
	}
	return release, host, gov, nil
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
