package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
)

const (
	oobWaitTimeout      = 3 * time.Second
	oobCallbackBodyCap  = 64 * 1024
	oobEnvCallbackURL   = "ARTEX_OOB_CALLBACK_URL"
	oobEnvListenAddr    = "ARTEX_OOB_LISTEN_ADDR"
)

var xmlExternalEntityRE = regexp.MustCompile(`(?i)(\b(?:SYSTEM|PUBLIC\s+["'][^"']*["'])\s+["'])(https?://[^"']+)(["'])`)

// sharedOOBListeners multiplexes concurrent OOB verifications sharing a fixed
// bind address so two concurrent checks never collide on net.Listen.
var sharedOOBMu sync.Mutex
var sharedOOBServers = map[string]*sharedOOBServer{}

type sharedOOBServer struct {
	addr     string
	ln       net.Listener
	srv      *http.Server
	mu       sync.Mutex
	waiters  map[string]chan oobCallbackHit
	refCount int
}

func acquireOOBWaiter(extBase, nonce string) (callbackURL string, hitCh chan oobCallbackHit, release func(), err error) {
	var bindAddr string
	var cbURL *url.URL
	if extBase != "" {
		cbURL, err = url.Parse(extBase)
		if err != nil || (cbURL.Scheme != "http" && cbURL.Scheme != "https") || cbURL.Hostname() == "" {
			return "", nil, nil, fmt.Errorf("invalid %s: %q", oobEnvCallbackURL, extBase)
		}
		listenOverride := strings.TrimSpace(os.Getenv(oobEnvListenAddr))
		switch {
		case listenOverride != "":
			bindAddr = listenOverride
		case isLoopbackHost(cbURL.Hostname()) && cbURL.Port() != "" && cbURL.Port() != "0":
			bindAddr = cbURL.Host
		case isLoopbackHost(cbURL.Hostname()):
			bindAddr = "127.0.0.1:0"
		default:
			return "", nil, nil, fmt.Errorf("public %s (%s) requires %s so a reverse proxy/tunnel can forward callbacks to a known local port", oobEnvCallbackURL, extBase, oobEnvListenAddr)
		}
	} else {
		bindAddr = "127.0.0.1:0"
	}

	hitCh = make(chan oobCallbackHit, 1)
	// Ephemeral :0 binds create a dedicated short-lived listener; fixed addresses are multiplexed.
	if strings.HasSuffix(bindAddr, ":0") {
		ln, lErr := net.Listen("tcp", bindAddr)
		if lErr != nil {
			return "", nil, nil, fmt.Errorf("failed to bind OOB listener: %w", lErr)
		}
		srv := &http.Server{
			ReadHeaderTimeout: 2 * time.Second,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(io.LimitReader(r.Body, oobCallbackBodyCap))
				if oobRequestContainsNonce(r, body, nonce) {
					select {
					case hitCh <- oobCallbackHit{Method: r.Method, Path: r.URL.RequestURI(), RemoteAddr: r.RemoteAddr}:
					default:
					}
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("ok"))
			}),
		}
		go func() { _ = srv.Serve(ln) }()
		if cbURL != nil {
			if isLoopbackHost(cbURL.Hostname()) && cbURL.Port() == "0" {
				cbURL.Host = ln.Addr().String()
			}
			callbackURL = strings.TrimRight(cbURL.String(), "/") + "/" + nonce
		} else {
			callbackURL = fmt.Sprintf("http://%s/%s", ln.Addr().String(), nonce)
		}
		release = func() {
			shutCtx, shutCancel := context.WithTimeout(context.Background(), time.Second)
			defer shutCancel()
			_ = srv.Shutdown(shutCtx)
			_ = ln.Close()
		}
		return callbackURL, hitCh, release, nil
	}

	sharedOOBMu.Lock()
	shared := sharedOOBServers[bindAddr]
	if shared == nil {
		ln, lErr := net.Listen("tcp", bindAddr)
		if lErr != nil {
			sharedOOBMu.Unlock()
			return "", nil, nil, fmt.Errorf("failed to bind OOB listener %s: %w", bindAddr, lErr)
		}
		shared = &sharedOOBServer{
			addr:    bindAddr,
			ln:      ln,
			waiters: map[string]chan oobCallbackHit{},
		}
		shared.srv = &http.Server{
			ReadHeaderTimeout: 2 * time.Second,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(io.LimitReader(r.Body, oobCallbackBodyCap))
				shared.mu.Lock()
				for n, ch := range shared.waiters {
					if oobRequestContainsNonce(r, body, n) {
						select {
						case ch <- oobCallbackHit{Method: r.Method, Path: r.URL.RequestURI(), RemoteAddr: r.RemoteAddr}:
						default:
						}
					}
				}
				shared.mu.Unlock()
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("ok"))
			}),
		}
		sharedOOBServers[bindAddr] = shared
		go func(s *sharedOOBServer) { _ = s.srv.Serve(s.ln) }(shared)
	}
	shared.mu.Lock()
	shared.waiters[nonce] = hitCh
	shared.refCount++
	shared.mu.Unlock()
	sharedOOBMu.Unlock()

	callbackURL = strings.TrimRight(cbURL.String(), "/") + "/" + nonce
	release = func() {
		sharedOOBMu.Lock()
		shared.mu.Lock()
		delete(shared.waiters, nonce)
		shared.refCount--
		empty := shared.refCount <= 0
		shared.mu.Unlock()
		if empty && sharedOOBServers[bindAddr] == shared {
			delete(sharedOOBServers, bindAddr)
			sharedOOBMu.Unlock()
			shutCtx, shutCancel := context.WithTimeout(context.Background(), time.Second)
			defer shutCancel()
			_ = shared.srv.Shutdown(shutCtx)
			_ = shared.ln.Close()
			return
		}
		sharedOOBMu.Unlock()
	}
	return callbackURL, hitCh, release, nil
}

var oobPlaceholders = []string{
	"{{OOB_URL}}", "{{oob_url}}",
	"{{CALLBACK_URL}}", "{{callback_url}}",
	"{{CALLBACK}}", "{{callback}}",
	"{{COLLABORATOR}}", "{{collaborator}}",
	"{{INTERACTSH}}", "{{interactsh}}",
	"{{OAST}}", "{{oast}}",
	"${OOB_URL}", "${oob_url}",
	"${CALLBACK_URL}", "${callback_url}",
	"__OOB_URL__", "__CALLBACK_URL__",
	"{OOB_URL}", "{oob_url}",
	"{CALLBACK_URL}", "{callback_url}",
}

var oobParamNames = map[string]bool{
	"url":          true,
	"uri":          true,
	"target":       true,
	"dest":         true,
	"destination":  true,
	"redirect":     true,
	"redirect_uri": true,
	"next":         true,
	"callback":     true,
	"callback_url": true,
	"webhook":      true,
	"webhook_url":  true,
	"endpoint":     true,
	"src":          true,
	"source":       true,
	"fetch":        true,
	"proxy":        true,
	"feed":         true,
	"image":        true,
	"img":          true,
	"link":         true,
	"ref":          true,
	"load":         true,
}

type oobCallbackHit struct {
	Method     string
	Path       string
	RemoteAddr string
}

func (s *Server) runOOBOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	proofReq, ok := s.buildProofRequest(f, bindings)
	if !ok {
		return OracleResult{
			Oracle:  "oob_callback",
			Verdict: OracleInconclusive,
			Summary: "no proof URL or HTTP binding for OOB verification",
		}
	}

	parsedTarget, err := url.Parse(strings.TrimSpace(proofReq.URL))
	if err != nil || (parsedTarget.Scheme != "http" && parsedTarget.Scheme != "https") || parsedTarget.Hostname() == "" {
		return OracleResult{
			Oracle:  "oob_callback",
			Verdict: OracleInconclusive,
			Summary: "invalid proof URL for OOB verification",
		}
	}

	internalTarget := isInternalOOBTarget(parsedTarget.Hostname())
	extBase := strings.TrimSpace(os.Getenv(oobEnvCallbackURL))
	if !internalTarget && extBase == "" {
		return OracleResult{
			Oracle:  "oob_callback",
			Verdict: OracleInconclusive,
			Summary: "public target requires ARTEX_OOB_CALLBACK_URL for out-of-band verification",
		}
	}

	if err := s.validateOracleURL(ctx, proofReq.URL); err != nil {
		return OracleResult{
			Oracle:  "oob_callback",
			Verdict: OracleInconclusive,
			Summary: err.Error(),
		}
	}

	if safety := traffic.ClassifyReplaySafety(proofReq.Method, proofReq.URL, proofReq.Headers, proofReq.Body, nil); !safety.Safe {
		return OracleResult{
			Oracle:  "oob_callback",
			Verdict: OracleInconclusive,
			Summary: fmt.Sprintf("%s: %s", traffic.ErrReplayUnsafe, safety.Reason),
		}
	}

	nonce, err := generateOOBNonce()
	if err != nil {
		return OracleResult{
			Oracle:  "oob_callback",
			Verdict: OracleInconclusive,
			Summary: err.Error(),
		}
	}

	callbackURL, hitCh, releaseOOB, err := acquireOOBWaiter(extBase, nonce)
	if err != nil {
		return OracleResult{
			Oracle:  "oob_callback",
			Verdict: OracleInconclusive,
			Summary: err.Error(),
		}
	}
	defer releaseOOB()

	mutatedReq := injectOOBCallback(proofReq, callbackURL)
	if isMutatingOracleMethod(mutatedReq.Method) {
		mutatedReq.RefreshCSRF = true
	}

	res, sendErr := s.oracleSend(ctx, mutatedReq)
	select {
	case hit := <-hitCh:
		return oobProvenResult(nonce, hit)
	default:
	}

	if sendErr != nil {
		if errors.Is(sendErr, traffic.ErrReplayUnsafe) {
			return OracleResult{Oracle: "oob_callback", Verdict: OracleInconclusive, Summary: sendErr.Error()}
		}
		if !isOOBTimeoutErr(sendErr) {
			return OracleResult{Oracle: "oob_callback", Verdict: OracleInconclusive, ControlsUsed: 1, Summary: sendErr.Error()}
		}
	}
	if res.AuthStale {
		return OracleResult{
			Oracle:       "oob_callback",
			Verdict:      OracleInconclusive,
			AuthStale:    true,
			ControlsUsed: 1,
			Summary:      "session expired during OOB verification",
		}
	}

	waitTimer := time.NewTimer(oobWaitTimeout)
	defer waitTimer.Stop()
	select {
	case hit := <-hitCh:
		return oobProvenResult(nonce, hit)
	case <-waitTimer.C:
		return OracleResult{
			Oracle:       "oob_callback",
			Verdict:      OracleInconclusive,
			ControlsUsed: 1,
			Summary:      "no OOB HTTP callback received within 3s timeout",
		}
	case <-ctx.Done():
		return OracleResult{
			Oracle:       "oob_callback",
			Verdict:      OracleInconclusive,
			ControlsUsed: 1,
			Summary:      "OOB verification canceled before callback arrived",
		}
	}
}

func oobProvenResult(nonce string, hit oobCallbackHit) OracleResult {
	return OracleResult{
		Oracle:       "oob_callback",
		Verdict:      OracleProven,
		PoE:          3,
		ControlsUsed: 1,
		Summary:      fmt.Sprintf("OOB HTTP callback verified with nonce %s (%s %s from %s)", nonce, hit.Method, hit.Path, hit.RemoteAddr),
	}
}

func generateOOBNonce() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("failed to generate OOB nonce: %w", err)
	}
	return "artex-oob-" + hex.EncodeToString(raw[:]), nil
}

func isInternalOOBTarget(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return intercept.IsNonPublicAddr(addr)
	}
	return false
}

func oobRequestContainsNonce(r *http.Request, body []byte, nonce string) bool {
	if strings.Contains(r.URL.RequestURI(), nonce) {
		return true
	}
	for _, vals := range r.Header {
		for _, v := range vals {
			if strings.Contains(v, nonce) {
				return true
			}
		}
	}
	return bytes.Contains(body, []byte(nonce))
}

func isOOBTimeoutErr(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func injectOOBCallback(req traffic.ReplayRequest, callbackURL string) traffic.ReplayRequest {
	out := req
	replaced := false

	if nextURL, ok := replaceOOBPlaceholders(req.URL, callbackURL); ok {
		out.URL = nextURL
		replaced = true
	}
	if len(req.Headers) > 0 {
		hdrs := make([]traffic.ReplayHeader, len(req.Headers))
		copy(hdrs, req.Headers)
		for i, h := range hdrs {
			if nextVal, ok := replaceOOBPlaceholders(h.Value, callbackURL); ok {
				hdrs[i].Value = nextVal
				replaced = true
			}
		}
		out.Headers = hdrs
	}
	if len(req.Body) > 0 {
		if nextBody, ok := replaceOOBPlaceholders(string(req.Body), callbackURL); ok {
			out.Body = []byte(nextBody)
			replaced = true
		}
	}
	if replaced {
		return out
	}

	if u, err := url.Parse(out.URL); err == nil {
		q := u.Query()
		if mutateOOBQueryValues(q, callbackURL) {
			u.RawQuery = q.Encode()
			out.URL = u.String()
			return out
		}
	}

	if len(out.Body) > 0 {
		ct := oobContentType(out.Headers)
		trimmed := bytes.TrimSpace(out.Body)
		if strings.Contains(ct, "application/json") || (len(trimmed) > 0 && trimmed[0] == '{') {
			var root any
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			dec.UseNumber()
			if dec.Decode(&root) == nil && mutateOOBJSON(root, callbackURL) {
				var buf bytes.Buffer
				enc := json.NewEncoder(&buf)
				enc.SetEscapeHTML(false)
				if enc.Encode(root) == nil {
					out.Body = bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
					return out
				}
			}
		}
		if strings.Contains(ct, "xml") || (len(trimmed) > 0 && trimmed[0] == '<') {
			bodyStr := string(out.Body)
			if xmlExternalEntityRE.MatchString(bodyStr) {
				out.Body = []byte(xmlExternalEntityRE.ReplaceAllString(bodyStr, "${1}"+callbackURL+"${3}"))
				return out
			}
		}
		if strings.Contains(ct, "application/x-www-form-urlencoded") || (ct == "" && bytes.ContainsRune(trimmed, '=') && trimmed[0] != '<') {
			if vals, err := url.ParseQuery(string(trimmed)); err == nil && mutateOOBQueryValues(vals, callbackURL) {
				out.Body = []byte(vals.Encode())
				return out
			}
		}
	}

	if u, err := url.Parse(out.URL); err == nil {
		q := u.Query()
		q.Set("url", callbackURL)
		u.RawQuery = q.Encode()
		out.URL = u.String()
	}
	return out
}

func replaceOOBPlaceholders(input, callbackURL string) (string, bool) {
	if input == "" {
		return input, false
	}
	out := input
	replaced := false
	for _, ph := range oobPlaceholders {
		if strings.Contains(out, ph) {
			out = strings.ReplaceAll(out, ph, callbackURL)
			replaced = true
		}
		escaped := url.QueryEscape(ph)
		if strings.Contains(out, escaped) {
			out = strings.ReplaceAll(out, escaped, url.QueryEscape(callbackURL))
			replaced = true
		}
	}
	return out, replaced
}

func mutateOOBQueryValues(vals url.Values, callbackURL string) bool {
	if len(vals) == 0 {
		return false
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for _, k := range keys {
		if oobParamNames[strings.ToLower(strings.TrimSpace(k))] {
			vals.Set(k, callbackURL)
			return true
		}
	}
	for _, k := range keys {
		for _, v := range vals[k] {
			if looksLikeHTTPURL(v) {
				vals.Set(k, callbackURL)
				return true
			}
		}
	}
	return false
}

func mutateOOBJSON(v any, callbackURL string) bool {
	switch node := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(node))
		for k := range node {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			val := node[k]
			if s, ok := val.(string); ok {
				if oobParamNames[strings.ToLower(strings.TrimSpace(k))] || looksLikeHTTPURL(s) {
					node[k] = callbackURL
					return true
				}
			}
		}
		for _, k := range keys {
			if mutateOOBJSON(node[k], callbackURL) {
				return true
			}
		}
	case []any:
		for _, item := range node {
			if mutateOOBJSON(item, callbackURL) {
				return true
			}
		}
	}
	return false
}

func looksLikeHTTPURL(s string) bool {
	ls := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(ls, "http://") || strings.HasPrefix(ls, "https://")
}

func oobContentType(headers []traffic.ReplayHeader) string {
	for _, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h.Name), "Content-Type") {
			return strings.ToLower(h.Value)
		}
	}
	return ""
}
