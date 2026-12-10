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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
)

const (
	oobWaitTimeout     = 3 * time.Second
	oobCallbackBodyCap = 64 * 1024
	oobEnvCallbackURL  = "ARTEX_OOB_CALLBACK_URL"
	oobEnvListenAddr   = "ARTEX_OOB_LISTEN_ADDR"
)

var oobInteractshWaitTimeout = 8 * time.Second

var (
	xmlExternalEntityRE = regexp.MustCompile(`(?i)(\b(?:SYSTEM|PUBLIC\s+["'][^"']*["'])\s+["'])(https?://[^"']+)(["'])`)
	embeddedHTTPURLRE   = regexp.MustCompile(`https?://[^\s"'` + "`" + `;&|<>()]+`)
	knownOOBHostRE      = regexp.MustCompile(`(?i)\b([a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:oast\.(?:pro|live|site|online|fun|me)|interact\.sh|interactsh\.com|burpcollaborator\.net|dnslog\.cn|ceye\.io))(?::\d+)?\b`)
	// sharedOOBServers multiplexes concurrent OOB checks sharing a fixed bind address.
	sharedOOBMu      sync.Mutex
	sharedOOBServers = map[string]*sharedOOBServer{}
	oobPlaceholders  = []string{
		"{{OOB_URL}}", "{{oob_url}}", "{{CALLBACK_URL}}", "{{callback_url}}", "{{CALLBACK}}", "{{callback}}",
		"{{COLLABORATOR}}", "{{collaborator}}", "{{INTERACTSH}}", "{{interactsh}}", "{{OAST}}", "{{oast}}",
		"${OOB_URL}", "${oob_url}", "${CALLBACK_URL}", "${callback_url}", "__OOB_URL__", "__CALLBACK_URL__",
		"{OOB_URL}", "{oob_url}", "{CALLBACK_URL}", "{callback_url}",
	}
	oobParamNames = map[string]bool{
		"url": true, "uri": true, "target": true, "dest": true, "destination": true, "redirect": true,
		"redirect_uri": true, "next": true, "callback": true, "callback_url": true, "webhook": true,
		"webhook_url": true, "endpoint": true, "src": true, "source": true, "fetch": true, "proxy": true,
		"feed": true, "image": true, "img": true, "link": true, "ref": true, "load": true,
	}
)

type oobCallbackHit struct{ Method, Path, RemoteAddr string }
type sharedOOBServer struct {
	addr     string
	ln       net.Listener
	srv      *http.Server
	mu       sync.Mutex
	waiters  map[string]chan oobCallbackHit
	refCount int
}

func newOOBHTTPServer(onReq func(*http.Request, []byte)) *http.Server {
	return &http.Server{
		ReadHeaderTimeout: 2 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(io.LimitReader(r.Body, oobCallbackBodyCap))
			onReq(r, body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}),
	}
}
func shutdownOOBServer(srv *http.Server, ln net.Listener) {
	shutCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
	_ = ln.Close()
}
func tryDeliverOOBHit(ch chan oobCallbackHit, r *http.Request, body []byte, nonce string) {
	if oobRequestContainsNonce(r, body, nonce) {
		select {
		case ch <- oobCallbackHit{r.Method, r.URL.RequestURI(), r.RemoteAddr}:
		default:
		}
	}
}

func acquireOOBWaiter(extBase, nonce string) (callbackURL string, hitCh chan oobCallbackHit, release func(), err error) {
	bindAddr := "127.0.0.1:0"
	var cbURL *url.URL
	if extBase != "" {
		if cbURL, err = url.Parse(extBase); err != nil || (cbURL.Scheme != "http" && cbURL.Scheme != "https") || cbURL.Hostname() == "" {
			return "", nil, nil, fmt.Errorf("invalid %s: %q", oobEnvCallbackURL, extBase)
		}
		if listenOverride := strings.TrimSpace(os.Getenv(oobEnvListenAddr)); listenOverride != "" {
			bindAddr = listenOverride
		} else if isLoopbackHost(cbURL.Hostname()) && cbURL.Port() != "" && cbURL.Port() != "0" {
			bindAddr = cbURL.Host
		} else if !isLoopbackHost(cbURL.Hostname()) {
			return "", nil, nil, fmt.Errorf("public %s (%s) requires %s so a reverse proxy/tunnel can forward callbacks to a known local port", oobEnvCallbackURL, extBase, oobEnvListenAddr)
		}
	}
	hitCh = make(chan oobCallbackHit, 1)
	if strings.HasSuffix(bindAddr, ":0") {
		ln, lErr := net.Listen("tcp", bindAddr)
		if lErr != nil {
			return "", nil, nil, fmt.Errorf("failed to bind OOB listener: %w", lErr)
		}
		srv := newOOBHTTPServer(func(r *http.Request, body []byte) { tryDeliverOOBHit(hitCh, r, body, nonce) })
		go func() { _ = srv.Serve(ln) }()
		if cbURL != nil {
			if isLoopbackHost(cbURL.Hostname()) && cbURL.Port() == "0" {
				cbURL.Host = ln.Addr().String()
			}
			callbackURL = strings.TrimRight(cbURL.String(), "/") + "/" + nonce
		} else {
			callbackURL = fmt.Sprintf("http://%s/%s", ln.Addr().String(), nonce)
		}
		return callbackURL, hitCh, func() { shutdownOOBServer(srv, ln) }, nil
	}
	sharedOOBMu.Lock()
	shared := sharedOOBServers[bindAddr]
	if shared == nil {
		ln, lErr := net.Listen("tcp", bindAddr)
		if lErr != nil {
			sharedOOBMu.Unlock()
			return "", nil, nil, fmt.Errorf("failed to bind OOB listener %s: %w", bindAddr, lErr)
		}
		shared = &sharedOOBServer{addr: bindAddr, ln: ln, waiters: map[string]chan oobCallbackHit{}}
		shared.srv = newOOBHTTPServer(func(r *http.Request, body []byte) {
			shared.mu.Lock()
			for n, ch := range shared.waiters {
				tryDeliverOOBHit(ch, r, body, n)
			}
			shared.mu.Unlock()
		})
		sharedOOBServers[bindAddr] = shared
		go func(s *sharedOOBServer) { _ = s.srv.Serve(s.ln) }(shared)
	}
	shared.mu.Lock()
	shared.waiters[nonce] = hitCh
	shared.refCount++
	shared.mu.Unlock()
	sharedOOBMu.Unlock()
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
			shutdownOOBServer(shared.srv, shared.ln)
			return
		}
		sharedOOBMu.Unlock()
	}
	return strings.TrimRight(cbURL.String(), "/") + "/" + nonce, hitCh, release, nil
}

func (s *Server) runOOBOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	proofReq, ok := s.buildProofRequest(f, bindings)
	if !ok {
		return oInc("oob_callback", 0, "no proof URL or HTTP binding for OOB verification")
	}
	parsedTarget, err := url.Parse(strings.TrimSpace(proofReq.URL))
	if err != nil || (parsedTarget.Scheme != "http" && parsedTarget.Scheme != "https") || parsedTarget.Hostname() == "" {
		return oInc("oob_callback", 0, "invalid proof URL for OOB verification")
	}
	extBase := strings.TrimSpace(os.Getenv(oobEnvCallbackURL))
	if !isInternalOOBTarget(parsedTarget.Hostname()) && extBase == "" {
		if f.TaskID != nil && *f.TaskID > 0 && s.m != nil && s.m.OOB() != nil {
			if err := s.validateOracleURL(ctx, proofReq.URL); err != nil {
				return oInc("oob_callback", 0, err.Error())
			}
			if safety := traffic.ClassifyReplaySafety(proofReq.Method, proofReq.URL, proofReq.Headers, proofReq.Body, nil); !safety.Safe {
				return oInc("oob_callback", 0, fmt.Sprintf("%s: %s", traffic.ErrReplayUnsafe, safety.Reason))
			}
			if res, ok := s.runInteractshOOBCheck(ctx, s.m.OOB(), f, proofReq); ok {
				return res
			}
		}
		return oInc("oob_callback", 0, "public target requires ARTEX_OOB_CALLBACK_URL for out-of-band verification")
	}
	if isInternalOOBTarget(parsedTarget.Hostname()) && s.isAuthorizedInternalOOBTarget(f, parsedTarget.Hostname()) {
		ctx = context.WithValue(ctx, oracleAuthorizedInternalHostCtxKey{}, strings.ToLower(strings.TrimSpace(parsedTarget.Hostname())))
	}
	if err := s.validateOracleURL(ctx, proofReq.URL); err != nil {
		return oInc("oob_callback", 0, err.Error())
	}
	if safety := traffic.ClassifyReplaySafety(proofReq.Method, proofReq.URL, proofReq.Headers, proofReq.Body, nil); !safety.Safe {
		return oInc("oob_callback", 0, fmt.Sprintf("%s: %s", traffic.ErrReplayUnsafe, safety.Reason))
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return oInc("oob_callback", 0, fmt.Sprintf("failed to generate OOB nonce: %v", err))
	}
	nonce := "artex-oob-" + hex.EncodeToString(raw[:])
	callbackURL, hitCh, releaseOOB, err := acquireOOBWaiter(extBase, nonce)
	if err != nil {
		return oInc("oob_callback", 0, err.Error())
	}
	defer releaseOOB()
	proven := func(hit oobCallbackHit) OracleResult {
		return oRes("oob_callback", OracleProven, 3, 1, fmt.Sprintf("OOB HTTP callback verified with nonce %s (%s %s from %s)", nonce, hit.Method, hit.Path, hit.RemoteAddr))
	}
	mutatedReq := injectOOBCallback(proofReq, callbackURL)
	if isMutatingOracleMethod(mutatedReq.Method) {
		mutatedReq.RefreshCSRF = true
	}
	res, sendErr := s.oracleSend(ctx, mutatedReq)
	select {
	case hit := <-hitCh:
		return proven(hit)
	default:
	}
	if sendErr != nil {
		if errors.Is(sendErr, traffic.ErrReplayUnsafe) {
			return oInc("oob_callback", 0, sendErr.Error())
		}
		if !isOOBTimeoutErr(sendErr) {
			return oInc("oob_callback", 1, sendErr.Error())
		}
	}
	if res.AuthStale {
		return oStale("oob_callback", 1, "session expired during OOB verification")
	}
	waitTimer := time.NewTimer(oobWaitTimeout)
	defer waitTimer.Stop()
	select {
	case hit := <-hitCh:
		return proven(hit)
	case <-waitTimer.C:
		return oInc("oob_callback", 1, "no OOB HTTP callback received within 3s timeout")
	case <-ctx.Done():
		return oInc("oob_callback", 1, "OOB verification canceled before callback arrived")
	}
}

// runInteractshOOBCheck executes the Interactsh OOB probe and retains the task
// poller when returning OracleInconclusive with a corrID for late reconciliation.
func (s *Server) runInteractshOOBCheck(ctx context.Context, oobMgr *OOBManager, f *db.DBFinding, proofReq traffic.ReplayRequest) (OracleResult, bool) {
	if s == nil || oobMgr == nil || f == nil || f.TaskID == nil || *f.TaskID <= 0 {
		return OracleResult{}, false
	}
	s.ensureOOBReconciler()
	wasActive := oobMgr.Status(*f.TaskID).Active
	taskStoppedOrMissing := true
	if s.m != nil {
		if t, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); ok && t != nil && !isTerminalStatus(t.lifecycleSnapshot().Status) {
			taskStoppedOrMissing = false
		}
	}
	corrID, fqdn, merr := oobMgr.MintInteractshOnly(ctx, *f.TaskID, 0, "finding-oracle", "", "", f.VulnClass)
	if merr != nil || fqdn == "" {
		if !wasActive {
			oobMgr.StopTask(*f.TaskID)
		}
		return OracleResult{}, false
	}
	keepPollerAlive := false
	if !wasActive && taskStoppedOrMissing {
		defer func() {
			if !keepPollerAlive {
				oobMgr.StopTask(*f.TaskID)
			}
		}()
	}
	mutatedReq := injectOOBCallback(proofReq, "http://"+fqdn)
	if isMutatingOracleMethod(mutatedReq.Method) {
		mutatedReq.RefreshCSRF = true
	}
	res, sendErr := s.oracleSend(ctx, mutatedReq)
	if sendErr != nil {
		if errors.Is(sendErr, traffic.ErrReplayUnsafe) {
			return oInc("oob_callback", 0, sendErr.Error()), true
		}
		if !isOOBTimeoutErr(sendErr) {
			return oInc("oob_callback", 1, sendErr.Error()), true
		}
	}
	if res.AuthStale {
		return oStale("oob_callback", 1, "session expired during OOB verification"), true
	}
	deadline := time.Now().Add(oobInteractshWaitTimeout)
	for time.Now().Before(deadline) {
		if hits, perr := oobMgr.Poll(ctx, *f.TaskID, corrID, true); perr == nil && len(hits) > 0 {
			h := hits[0]
			return oRes("oob_callback", OracleProven, 3, 1, fmt.Sprintf("OOB %s callback verified via Interactsh corr_id=%s from %s (%s)", h.Protocol, corrID, h.RemoteAddr, h.Summary)), true
		}
		select {
		case <-ctx.Done():
			return oInc("oob_callback", 1, "OOB verification canceled before callback arrived"), true
		case <-time.After(min(500*time.Millisecond, oobInteractshWaitTimeout)):
		}
	}
	keepPollerAlive = true
	resInc := oInc("oob_callback", 1, fmt.Sprintf("no OOB Interactsh callback received within %s timeout (corr_id=%s saved for late reconciliation)", oobInteractshWaitTimeout, corrID))
	resInc.OOBCorrID = corrID
	return resInc, true
}

func isInternalOOBTarget(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") {
		return true
	}
	addr, err := netip.ParseAddr(h)
	return err == nil && intercept.IsNonPublicAddr(addr)
}

func parseOOBInternalAddr(host string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(host), "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func (s *Server) isAuthorizedInternalOOBTarget(f *db.DBFinding, host string) bool {
	if f == nil || !isInternalOOBTarget(host) {
		return false
	}
	normHost := strings.ToLower(strings.TrimSpace(host))
	targetAddr, hasAddr := parseOOBInternalAddr(normHost)

	if s != nil && s.m != nil && s.m.assets != nil && f.TaskID != nil && *f.TaskID > 0 {
		if scopes, err := s.m.assets.ListTaskScope(*f.TaskID); err == nil {
			for _, sc := range scopes {
				if strings.EqualFold(strings.TrimSpace(sc.Source), "auto") {
					continue
				}
				if taskScopeAuthorizesInternalHost(sc, normHost, targetAddr, hasAddr) {
					return true
				}
			}
		}
	}

	if textAuthorizesInternalHost(f.TaskDescription, normHost, targetAddr, hasAddr) {
		return true
	}
	if s != nil && s.m != nil && f.TaskID != nil && *f.TaskID > 0 {
		if tk, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); ok && tk != nil {
			if textAuthorizesInternalHost(tk.Description, normHost, targetAddr, hasAddr) ||
				textAuthorizesInternalHost(tk.Goal, normHost, targetAddr, hasAddr) {
				return true
			}
		}
	}
	return false
}

func taskScopeAuthorizesInternalHost(sc db.TaskScope, normHost string, targetAddr netip.Addr, hasAddr bool) bool {
	switch sc.Kind {
	case "ip", "cidr":
		if !hasAddr {
			return false
		}
		for _, raw := range []string{sc.Net, sc.Value} {
			cand := strings.TrimSpace(raw)
			if cand == "" {
				continue
			}
			if pfx, err := netip.ParsePrefix(cand); err == nil && pfx.Contains(targetAddr) {
				return true
			}
			if h, _, err := net.SplitHostPort(cand); err == nil {
				cand = h
			}
			if a, ok := parseOOBInternalAddr(cand); ok && a == targetAddr {
				return true
			}
		}
	case "root_domain", "subdomain":
		for _, raw := range []string{sc.Domain, sc.Value} {
			cand := strings.TrimSpace(raw)
			if cand == "" {
				continue
			}
			if h, _, err := net.SplitHostPort(cand); err == nil {
				cand = h
			}
			cand = strings.TrimSuffix(strings.ToLower(cand), ".")
			if cand != "" && (normHost == cand || strings.HasSuffix(normHost, "."+cand)) {
				return true
			}
		}
	}
	return false
}

func textAuthorizesInternalHost(text, normHost string, targetAddr netip.Addr, hasAddr bool) bool {
	if strings.TrimSpace(text) == "" {
		return false
	}
	for _, raw := range evidenceURLRE.FindAllString(text, -1) {
		cleaned := strings.TrimRight(raw, ".,;:)]}'\"")
		u, err := url.Parse(cleaned)
		if err != nil {
			continue
		}
		uh := strings.ToLower(strings.TrimSpace(u.Hostname()))
		if uh == normHost {
			return true
		}
		if hasAddr {
			if a, ok := parseOOBInternalAddr(uh); ok && a == targetAddr {
				return true
			}
		}
	}
	fields := strings.FieldsFunc(text, func(r rune) bool {
		switch r {
		case ' ', '\t', '\r', '\n', ',', ';', '(', ')', '"', '\'', '`':
			return true
		}
		return false
	})
	for _, tok := range fields {
		cand := strings.TrimRight(strings.TrimSpace(tok), ".,;:")
		if cand == "" {
			continue
		}
		if hasAddr {
			if pfx, err := netip.ParsePrefix(cand); err == nil && pfx.Contains(targetAddr) {
				return true
			}
			if h, _, err := net.SplitHostPort(cand); err == nil {
				cand = h
			}
			if a, ok := parseOOBInternalAddr(cand); ok && a == targetAddr {
				return true
			}
			continue
		}
		if h, _, err := net.SplitHostPort(cand); err == nil {
			cand = h
		}
		cand = strings.TrimSuffix(strings.ToLower(cand), ".")
		if cand == normHost {
			return true
		}
	}
	return false
}

func oobRequestContainsNonce(r *http.Request, body []byte, nonce string) bool {
	if strings.Contains(r.URL.RequestURI(), nonce) || bytes.Contains(body, []byte(nonce)) {
		return true
	}
	for _, vals := range r.Header {
		for _, v := range vals {
			if strings.Contains(v, nonce) {
				return true
			}
		}
	}
	return false
}

func isOOBTimeoutErr(err error) bool {
	var netErr net.Error
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout())
}

func injectOOBCallback(req traffic.ReplayRequest, callbackURL string) traffic.ReplayRequest {
	out, replaced := req, false
	if nextURL, ok := replaceOOBPlaceholders(req.URL, callbackURL); ok {
		out.URL, replaced = nextURL, true
	}
	if len(req.Headers) > 0 {
		hdrs := append([]traffic.ReplayHeader(nil), req.Headers...)
		for i, h := range hdrs {
			if nextVal, ok := replaceOOBPlaceholders(h.Value, callbackURL); ok {
				hdrs[i].Value, replaced = nextVal, true
			}
		}
		out.Headers = hdrs
	}
	if len(req.Body) > 0 {
		if nextBody, ok := replaceOOBPlaceholders(string(req.Body), callbackURL); ok {
			out.Body, replaced = []byte(nextBody), true
		}
	}
	if replaced {
		return out
	}
	if u, err := url.Parse(out.URL); err == nil {
		if q := u.Query(); mutateOOBQueryValues(q, callbackURL) {
			u.RawQuery = q.Encode()
			out.URL = u.String()
			return out
		}
	}
	if len(out.Body) > 0 {
		ct, trimmed := strings.ToLower(headerValue(out.Headers, "Content-Type")), bytes.TrimSpace(out.Body)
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
		if (strings.Contains(ct, "xml") || (len(trimmed) > 0 && trimmed[0] == '<')) && xmlExternalEntityRE.MatchString(string(out.Body)) {
			out.Body = []byte(xmlExternalEntityRE.ReplaceAllString(string(out.Body), "${1}"+callbackURL+"${3}"))
			return out
		}
		if strings.Contains(ct, "application/x-www-form-urlencoded") || (ct == "" && bytes.ContainsRune(trimmed, '=') && trimmed[0] != '<') {
			if vals, err := url.ParseQuery(string(trimmed)); err == nil && mutateOOBQueryValues(vals, callbackURL) {
				out.Body = []byte(vals.Encode())
				return out
			}
		}
		if nextBody, ok := replaceEmbeddedOOBTarget(string(out.Body), callbackURL); ok {
			out.Body = []byte(nextBody)
			return out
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

func callbackHostOnly(callbackURL string) string {
	if u, err := url.Parse(strings.TrimSpace(callbackURL)); err == nil && u.Host != "" {
		return u.Host
	}
	return strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(callbackURL), "http://"), "https://")
}

func hasShellMetachar(s string) bool {
	return strings.ContainsAny(s, ";|`$\n\r") || strings.Contains(s, "&&") || strings.Contains(s, "||")
}

func replaceEmbeddedOOBTarget(val, callbackURL string) (string, bool) {
	if val == "" {
		return val, false
	}
	if embeddedHTTPURLRE.MatchString(val) && !looksLikeHTTPURL(val) {
		return embeddedHTTPURLRE.ReplaceAllString(val, callbackURL), true
	}
	if knownOOBHostRE.MatchString(val) {
		if cbHost := callbackHostOnly(callbackURL); cbHost != "" {
			if looksLikeHTTPURL(val) {
				return embeddedHTTPURLRE.ReplaceAllString(val, callbackURL), true
			}
			return knownOOBHostRE.ReplaceAllString(val, cbHost), true
		}
	}
	return val, false
}

func replaceOOBPlaceholders(input, callbackURL string) (string, bool) {
	if input == "" {
		return input, false
	}
	out, replaced := input, false
	for _, ph := range oobPlaceholders {
		if strings.Contains(out, ph) {
			out, replaced = strings.ReplaceAll(out, ph, callbackURL), true
		}
		if esc := url.QueryEscape(ph); strings.Contains(out, esc) {
			out, replaced = strings.ReplaceAll(out, esc, url.QueryEscape(callbackURL)), true
		}
	}
	return out, replaced
}

func mutateOOBQueryValues(vals url.Values, callbackURL string) bool {
	if len(vals) == 0 {
		return false
	}
	keys := oracleSortedKeys(vals)
	for _, k := range keys {
		for i, v := range vals[k] {
			if next, ok := replaceEmbeddedOOBTarget(v, callbackURL); ok {
				vals[k][i] = next
				return true
			}
		}
	}
	for _, k := range keys {
		if oobParamNames[strings.ToLower(strings.TrimSpace(k))] {
			hasMeta := false
			for _, v := range vals[k] {
				if hasShellMetachar(v) {
					hasMeta = true
					break
				}
			}
			if !hasMeta {
				vals.Set(k, callbackURL)
				return true
			}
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
		keys := oracleSortedKeys(node)
		for _, k := range keys {
			if s, ok := node[k].(string); ok {
				if next, replaced := replaceEmbeddedOOBTarget(s, callbackURL); replaced {
					node[k] = next
					return true
				}
			}
		}
		for _, k := range keys {
			if s, ok := node[k].(string); ok && oobParamNames[strings.ToLower(strings.TrimSpace(k))] && !hasShellMetachar(s) {
				node[k] = callbackURL
				return true
			}
		}
		for _, k := range keys {
			if s, ok := node[k].(string); ok && looksLikeHTTPURL(s) {
				node[k] = callbackURL
				return true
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

// ensureOOBReconciler registers an idempotent late-OOB reconciliation hook on
// the server's OOBManager so delayed callbacks automatically promote
// needs_review findings to verified (poe_level=3), trigger reporter, and wake planner.
func (s *Server) ensureOOBReconciler() {
	if s == nil || s.m == nil || s.m.OOB() == nil {
		return
	}
	s.m.OOB().RegisterInteractionHook("late_oob_reconcile", func(taskID int64, hits []db.OOBInteraction) {
		s.reconcileLateOOBHits(context.Background(), taskID, hits)
	})
}

// reconcileLateOOBHits promotes needs_review/candidate findings whose
// oracle_result.oob_corr_id matches a newly received OOB callback.
func (s *Server) reconcileLateOOBHits(ctx context.Context, taskID int64, hits []db.OOBInteraction) int {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 || len(hits) == 0 {
		return 0
	}
	seenCorr := map[string]db.OOBInteraction{}
	for _, h := range hits {
		cid := strings.TrimSpace(h.CorrID)
		if cid == "" {
			continue
		}
		if _, exists := seenCorr[cid]; !exists {
			seenCorr[cid] = h
		}
	}
	promotedCount := 0
	allowedFrom := []string{db.VerificationNeedsReview, db.VerificationCandidate}
	for corrID, hit := range seenCorr {
		findings, err := s.m.pg.FindFindingsPendingOOBReconcile(ctx, taskID, corrID)
		if err != nil || len(findings) == 0 {
			continue
		}
		for _, f := range findings {
			var cur OracleResult
			if len(f.OracleResult) > 0 {
				_ = json.Unmarshal(f.OracleResult, &cur)
			}
			cur.Class = firstNonEmpty(cur.Class, "oob")
			cur.Oracle = "oob_callback"
			cur.Verdict = OracleProven
			cur.PoE = 3
			cur.OOBCorrID = corrID
			cur.Summary = fmt.Sprintf("late OOB %s callback reconciled for corr_id=%s from %s (%s)", hit.Protocol, corrID, hit.RemoteAddr, hit.Summary)
			oracleRaw := cur.RawJSON()
			promoted, aErr := s.m.pg.ApplyFindingVerificationDecisionFrom(ctx, f.ID, allowedFrom, db.VerificationVerified, 3, cur.Summary, oracleRaw, "")
			if aErr != nil || !promoted {
				continue
			}
			promotedCount++
			_ = s.m.pg.RecordVerificationPipelineEvent(ctx, db.VerificationPipelineEvent{
				TaskID:     taskID,
				FindingID:  f.ID,
				Stage:      "oracle",
				OracleName: "oob_late_reconcile",
				VulnClass:  cur.Class,
				Verdict:    string(OracleProven),
				Reason:     cur.Summary,
			})
			var bindings []db.FindingTrafficBinding
			if ft, ftErr := s.m.pg.GetFindingTraffic(ctx, f.ID); ftErr == nil && ft != nil {
				bindings = ft.Bindings
			}
			s.recordFindingCoverageAuto(f, bindings, db.OutcomeReported, fmt.Sprintf("finding #%d late oob %s", f.ID, corrID), cur.Summary, "oracle")
			s.triggerReporterForVerifiedFinding(f.ID)
			s.notifyTaskFindingVerified(f)
			s.extractTaskLessonsAsync(taskID)
			s.m.wakeNotifier()
		}
	}
	return promotedCount
}
