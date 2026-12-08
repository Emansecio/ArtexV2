package traffic

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestReplayDeterministicExchangeIDAndSSEAttribution(t *testing.T) {
	tr, _, _ := startProxy(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/events" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: hello\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(srv.Close)

	// 1. Standard HTTP replay returns ExchangeID deterministically with zero polling.
	res, err := tr.Replay(t.Context(), ReplayRequest{
		Method:     http.MethodGet,
		URL:        srv.URL + "/deterministic",
		TaskID:     "55",
		SourceTool: "replay",
	})
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if !res.Recorded || res.ExchangeID == "" {
		t.Fatalf("Replay returned Recorded=%v ExchangeID=%q, want non-empty ID", res.Recorded, res.ExchangeID)
	}
	// Immediately readable via Get without sleeping.
	reqText, respText, err := tr.Get(res.ExchangeID)
	if err != nil || !strings.Contains(reqText, "/deterministic") || !strings.Contains(respText, `{"ok":true}`) {
		t.Fatalf("Get(%s) failed immediately after Replay: err=%v req=%q resp=%q", res.ExchangeID, err, reqText, respText)
	}
	var taskID, srcTool string
	var isReplay int
	if err := tr.DB().QueryRow(`SELECT task_id, is_replay, source_tool FROM exchanges WHERE id=?`, res.ExchangeID).Scan(&taskID, &isReplay, &srcTool); err != nil {
		t.Fatal(err)
	}
	if taskID != "55" || isReplay != 1 || srcTool != "replay" {
		t.Fatalf("DB attribution = (task=%q, replay=%d, src=%q)", taskID, isReplay, srcTool)
	}

	// 2. SSE replay never hangs on notifier and inherits task_id + is_replay.
	sseCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	sseRes, err := tr.Replay(sseCtx, ReplayRequest{
		Method:     http.MethodGet,
		URL:        srv.URL + "/events",
		TaskID:     "77",
		SourceTool: "replay",
	})
	if err != nil {
		t.Fatalf("SSE Replay: %v", err)
	}
	if sseRes.ExchangeID == "" {
		t.Fatalf("SSE Replay returned empty ExchangeID")
	}
	if err := tr.DB().QueryRow(`SELECT task_id, is_replay, source_tool FROM exchanges WHERE id=?`, sseRes.ExchangeID).Scan(&taskID, &isReplay, &srcTool); err != nil {
		t.Fatal(err)
	}
	if taskID != "77" || isReplay != 1 || srcTool != "replay" {
		t.Fatalf("SSE attribution = (task=%q, replay=%d, src=%q)", taskID, isReplay, srcTool)
	}
}

func TestRecordResultNotifierResolvesOnDropPaths(t *testing.T) {
	tr, s, _ := startProxy(t)

	// RequestError resolves flowMeta notifier without blocking.
	n1 := newRecordResultNotifier()
	f1 := withID(&mproxy.Flow{}, 101)
	s.markFlowMeta(f1, "1", true, "replay", n1)
	s.RequestError(f1, io.EOF)
	if id := <-n1.ch; id != "" {
		t.Fatalf("RequestError resolved %q, want empty", id)
	}

	// StreamResponseModifier (>5MiB) resolves flowMeta notifier without blocking.
	n2 := newRecordResultNotifier()
	f2 := withID(&mproxy.Flow{Stream: true}, 102)
	s.markFlowMeta(f2, "1", true, "replay", n2)
	_ = s.StreamResponseModifier(f2, strings.NewReader("big"))
	if id := <-n2.ch; id != "" {
		t.Fatalf("StreamResponseModifier resolved %q, want empty", id)
	}

	// sweepDoneMap eviction resolves notifier without blocking.
	n3 := newRecordResultNotifier()
	closedDone := make(chan struct{})
	close(closedDone)
	s.flowMeta.Store(flowKey{3}, flowAttribution{taskID: "1", isReplay: true, notifier: n3, done: closedDone})
	s.sweepFinished()
	if id := <-n3.ch; id != "" {
		t.Fatalf("sweepFinished eviction resolved %q, want empty", id)
	}

	// Double-resolve is a safe no-op.
	n3.Resolve("ignored")
	_ = tr
}

func TestReplayPreserveRawFramingAndDialContext(t *testing.T) {
	tr, _ := openTraffic(t)

	// Start a raw TCP server to inspect exact HTTP/1.1 bytes on the wire.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var rawCaptured string
	var capMu sync.Mutex
	doneSrv := make(chan struct{})
	go func() {
		defer close(doneSrv)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		br := bufio.NewReader(conn)
		var b strings.Builder
		for {
			line, err := br.ReadString('\n')
			b.WriteString(line)
			if line == "\r\n" || err != nil {
				break
			}
		}
		// Read the exact 5-byte chunked terminator "0\r\n\r\n"
		bodyBuf := make([]byte, 5)
		_, _ = io.ReadFull(br, bodyBuf)
		b.Write(bodyBuf)
		capMu.Lock()
		rawCaptured = b.String()
		capMu.Unlock()

		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 6\r\n\r\nraw-ok")
	}()

	var dialCalled atomic.Bool
	res, err := tr.Replay(t.Context(), ReplayRequest{
		Method: "POST",
		URL:    "http://" + ln.Addr().String() + "/smuggle",
		TaskID: "91",
		Headers: []ReplayHeader{
			{Name: "Content-Length", Value: "5"},
			{Name: "Transfer-Encoding", Value: "chunked"},
			{Name: "X-Case-Kept", Value: "yes"},
		},
		Body:               []byte("0\r\n\r\n"),
		PreserveRawFraming: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialCalled.Store(true)
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
		},
	})
	if err != nil {
		t.Fatalf("PreserveRawFraming Replay: %v", err)
	}
	<-doneSrv

	if !dialCalled.Load() {
		t.Fatal("custom DialContext was not called")
	}
	if res.Status != 200 || string(res.Body) != "raw-ok" || !res.Recorded || res.ExchangeID == "" {
		t.Fatalf("raw replay result = %+v", res)
	}
	capMu.Lock()
	wire := rawCaptured
	capMu.Unlock()
	for _, want := range []string{"POST /smuggle HTTP/1.1\r\n", "Content-Length: 5\r\n", "Transfer-Encoding: chunked\r\n", "X-Case-Kept: yes\r\n", "\r\n\r\n0\r\n\r\n"} {
		if !strings.Contains(wire, want) {
			t.Errorf("wire request missing %q; full wire:\n%q", want, wire)
		}
	}

	// Verify recorded in SQLite with task_id and source_tool.
	reqText, respText, err := tr.Get(res.ExchangeID)
	if err != nil || !strings.Contains(reqText, "/smuggle") || !strings.Contains(respText, "raw-ok") {
		t.Fatalf("Get(%s) err=%v req=%q resp=%q", res.ExchangeID, err, reqText, respText)
	}
}

func TestApplyStructuredReplayMutationsAndComputeDiff(t *testing.T) {
	baseReq := ExchangeSnapshot{
		Method: "POST",
		URL:    "https://api.example.test/v1/profile?debug=1&dropme=x",
		Headers: []ReplayHeader{
			{Name: "Content-Type", Value: "application/json"},
			{Name: "Content-Length", Value: "999"},
			{Name: "X-Remove", Value: "bye"},
			{Name: "X-Keep", Value: "orig"},
		},
		Body: []byte(`{"user":{"name":"alice","role":"user"},"bio":"hello"}`),
	}
	mutReq, err := ApplyStructuredReplayMutations(baseReq, StructuredReplayInput{
		SetQuery:    map[string]string{"mode": "admin"},
		DropQuery:   []string{"dropme"},
		SetHeaders:  map[string]string{"X-Keep": "updated", "X-New": "1"},
		DropHeaders: []string{"X-Remove"},
		JSONPatch:   map[string]any{"user.role": "admin", "extra.flag": true},
		BodyReplace: []BodyReplaceOp{{Find: "hello", Replace: "world"}},
	})
	if err != nil {
		t.Fatalf("ApplyStructuredReplayMutations: %v", err)
	}
	if !strings.Contains(mutReq.URL, "mode=admin") || !strings.Contains(mutReq.URL, "debug=1") || strings.Contains(mutReq.URL, "dropme") {
		t.Fatalf("mutated URL = %q", mutReq.URL)
	}
	var gotBody map[string]any
	if err := json.Unmarshal(mutReq.Body, &gotBody); err != nil {
		t.Fatalf("unmarshal mutated body %q: %v", mutReq.Body, err)
	}
	userObj := gotBody["user"].(map[string]any)
	if userObj["role"] != "admin" || gotBody["bio"] != "world" {
		t.Fatalf("mutated JSON body = %+v", gotBody)
	}
	for _, h := range mutReq.Headers {
		if strings.EqualFold(h.Name, "Content-Length") || strings.EqualFold(h.Name, "X-Remove") {
			t.Fatalf("unexpected header left after mutation: %+v", h)
		}
	}

	// Test ComputeReplayDiff across headers, JSON keys, reflection, error markers, and similarity.
	baseResp := ExchangeSnapshot{
		Status: 403,
		Headers: []ReplayHeader{
			{Name: "Content-Type", Value: "application/json"},
			{Name: "X-Old", Value: "1"},
			{Name: "Date", Value: "Mon, 01 Jan 2026 00:00:00 GMT"},
		},
		Body: []byte(`{"error":"forbidden","meta":{"v":1}}`),
	}
	newResp := ExchangeSnapshot{
		Status: 200,
		Headers: []ReplayHeader{
			{Name: "Content-Type", Value: "application/json; charset=utf-8"},
			{Name: "X-Echo", Value: "canary<x>"},
			{Name: "Date", Value: "Tue, 02 Jan 2026 00:00:00 GMT"},
		},
		Body: []byte(`{"data":{"secret":"s1","note":"canary&lt;x&gt; SQLSTATE[42000]"},"meta":{"v":2}}`),
	}
	diff := ComputeReplayDiff(baseReq, baseResp, newResp, []string{"canary<x>"})
	if !slices.Contains(diff.HeadersAdded, "X-Echo: canary<x>") ||
		!slices.Contains(diff.HeadersRemoved, "X-Old") ||
		!slices.Contains(diff.HeadersChanged, "Content-Type") {
		t.Fatalf("header diff unexpected: %+v", diff)
	}
	if !slices.Contains(diff.JSONKeysAdded, "data.secret") ||
		!slices.Contains(diff.JSONKeysRemoved, "error") ||
		!slices.Contains(diff.JSONKeysChanged, "meta.v") {
		t.Fatalf("json diff unexpected: %+v", diff)
	}
	if len(diff.Reflected) != 1 || !slices.Contains(diff.Reflected[0].Contexts, "body_html_escaped") || !slices.Contains(diff.Reflected[0].Contexts, "header:X-Echo") {
		t.Fatalf("reflection diff unexpected: %+v", diff.Reflected)
	}
	if !slices.Contains(diff.ErrorMarkers, "SQLSTATE") {
		t.Fatalf("error markers missing SQLSTATE: %+v", diff.ErrorMarkers)
	}
	if diff.LineSimilarity < 0 || diff.LineSimilarity > 1 {
		t.Fatalf("line_similarity out of bounds: %v", diff.LineSimilarity)
	}
}

type mockSessionInjector struct {
	mu           sync.Mutex
	token        string
	refreshCalls int
}

func (m *mockSessionInjector) ApplyProfile(_ context.Context, _ int64, profileName string, req *ReplayRequest) error {
	if profileName != "user_a" {
		return errors.New("unknown profile")
	}
	m.mu.Lock()
	tok := m.token
	m.mu.Unlock()
	filtered := req.Headers[:0]
	for _, h := range req.Headers {
		if !strings.EqualFold(h.Name, "Authorization") {
			filtered = append(filtered, h)
		}
	}
	req.Headers = append(filtered, ReplayHeader{Name: "Authorization", Value: "Bearer " + tok})
	return nil
}

func (m *mockSessionInjector) RefreshIfStale(_ context.Context, _ int64, _ string, respStatus int, _ []ReplayHeader, _ []byte) (bool, error) {
	if respStatus != http.StatusUnauthorized {
		return false, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.refreshCalls++
	m.token = "fresh-token"
	return true, nil
}

func TestTrafficReplayToolWithAutoRefreshAndDiff(t *testing.T) {
	tr, _, _ := startProxy(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fresh-token" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"expired"}`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true,"echo":`+string(body)+`}`)
	}))
	t.Cleanup(srv.Close)

	baseID := seedExchangeForTools(t, tr, "POST", srv.URL+"/api/profile", 403, "application/json",
		[]byte(`{"role":"user"}`), []byte(`{"error":"forbidden"}`), "33", "proxy", 1000)

	sess := &mockSessionInjector{token: "stale-token"}
	opts := ToolOptions{
		RunContextFrom: func(context.Context) (int64, int64) { return 33, 1 },
		Session:        sess,
	}

	input, _ := json.Marshal(StructuredReplayInput{
		FromID:    baseID,
		Profile:   "user_a",
		JSONPatch: map[string]any{"role": "admin"},
	})
	out, isErr := callToolWithOpts(t, tr, opts, t.Context(), "traffic_replay", string(input))
	if isErr {
		t.Fatalf("traffic_replay error: %s", out)
	}
	var resp struct {
		TrafficID      string     `json:"traffic_id"`
		BaselineID     string     `json:"baseline_id"`
		Recorded       bool       `json:"recorded"`
		AuthStale      bool       `json:"auth_stale"`
		AutoRefreshed  bool       `json:"auto_refreshed"`
		Status         int        `json:"status"`
		BaselineStatus int        `json:"baseline_status"`
		Diff           ReplayDiff `json:"diff"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("unmarshal traffic_replay output %q: %v", out, err)
	}
	if resp.TrafficID == "" || resp.BaselineID != baseID || !resp.Recorded || !resp.AutoRefreshed || resp.AuthStale {
		t.Fatalf("unexpected replay response: %+v", resp)
	}
	if resp.Status != 200 || resp.BaselineStatus != 403 {
		t.Fatalf("status=%d baseline=%d, want 200 vs 403", resp.Status, resp.BaselineStatus)
	}
	if !slices.Contains(resp.Diff.JSONKeysAdded, "echo.role") || !slices.Contains(resp.Diff.JSONKeysRemoved, "error") {
		t.Fatalf("unexpected diff: %+v", resp.Diff)
	}
	if sess.refreshCalls != 1 {
		t.Fatalf("refreshCalls = %d, want 1", sess.refreshCalls)
	}

	// Requesting a profile when SessionInjector is nil must fail closed without sending.
	failOut, isErr := callToolWithOpts(t, tr, ToolOptions{}, t.Context(), "traffic_replay", string(input))
	if !isErr || !strings.Contains(failOut, "session manager is unavailable") {
		t.Fatalf("expected fail-closed session error, got isErr=%v out=%q", isErr, failOut)
	}
}

func TestReplayPreserveRawFramingViaUpstreamCONNECT(t *testing.T) {
	tr, _ := openTraffic(t)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "via-connect")
	}))
	t.Cleanup(target.Close)

	// Minimal HTTP CONNECT proxy to verify dialRawTarget tunnels through t.upstream.
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	var sawConnect atomic.Bool
	go func() {
		conn, err := proxyLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil || req.Method != http.MethodConnect {
			return
		}
		sawConnect.Store(true)
		up, err := net.DialTimeout("tcp", req.Host, 5*time.Second)
		if err != nil {
			return
		}
		defer up.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _, _ = io.Copy(up, br) }()
		go func() { defer wg.Done(); _, _ = io.Copy(conn, up) }()
		wg.Wait()
	}()

	if err := tr.SetUpstreamProxy("http://" + proxyLn.Addr().String()); err != nil {
		t.Fatalf("SetUpstreamProxy: %v", err)
	}
	res, err := tr.Replay(t.Context(), ReplayRequest{
		Method:             http.MethodGet,
		URL:                target.URL + "/tls-raw",
		PreserveRawFraming: true,
	})
	if err != nil {
		t.Fatalf("Replay via upstream CONNECT: %v", err)
	}
	if !sawConnect.Load() {
		t.Fatal("upstream proxy never received CONNECT")
	}
	if res.Status != 200 || string(res.Body) != "via-connect" || !res.Recorded || res.ExchangeID == "" {
		t.Fatalf("unexpected CONNECT raw replay result: %+v", res)
	}
}

func TestReplayTargetGateEnforcementArgDecodeAndDeterministicDiff(t *testing.T) {
	tr, _, _ := startProxy(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/huge" {
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(bytes.Repeat([]byte("A"), libraryStreamBody+1024))
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)

	baseID := seedExchangeForTools(t, tr, "GET", srv.URL+"/ok", 200, "text/plain", nil, []byte("ok"), "9", "proxy", 1000)

	// 1. from_id-only traffic_replay with rejecting DialContext (both direct and CheckURL) must never hit origin.
	denyOpts := ToolOptions{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("blocked by pinned dialer")
		},
	}
	if out, isErr := callToolWithOpts(t, tr, denyOpts, t.Context(), "traffic_replay", `{"from_id":"`+baseID+`"}`); !isErr {
		t.Fatalf("expected rejecting DialContext to block from_id replay, got %q", out)
	}
	checkOpts := ToolOptions{
		CheckURL: func(_ context.Context, _ string, _ string) error {
			return errors.New("TARGET_RULE_BLOCKED: test")
		},
	}
	if out, isErr := callToolWithOpts(t, tr, checkOpts, t.Context(), "traffic_replay", `{"from_id":"`+baseID+`","preserve_raw_framing":true}`); !isErr || !strings.Contains(out, "TARGET_RULE_BLOCKED") {
		t.Fatalf("expected CheckURL to block replay, got isErr=%v out=%q", isErr, out)
	}
	if hits.Load() != 0 {
		t.Fatalf("blocked replays contacted origin server %d times", hits.Load())
	}

	// 2. Proxy replay >5MiB (not recorded) must return Recorded=false when ExchangeID=="".
	hugeRes, err := tr.Replay(t.Context(), ReplayRequest{Method: http.MethodGet, URL: srv.URL + "/huge"})
	if err != nil {
		t.Fatalf("Replay huge: %v", err)
	}
	if hugeRes.ExchangeID != "" || hugeRes.Recorded {
		t.Fatalf("expected unrecorded >5MiB response to report Recorded=false, got %+v", hugeRes)
	}

	// 3. decodeToolArgs must fail closed on wrong JSON field types (no dropped filters / fail-open booleans).
	if out, isErr := callToolWithOpts(t, tr, ToolOptions{}, t.Context(), "traffic_search", `{"host":"example.com","status":403}`); !isErr || !strings.Contains(out, "invalid arguments") {
		t.Fatalf("traffic_search accepted integer status: isErr=%v out=%q", isErr, out)
	}
	if out, isErr := callToolWithOpts(t, tr, ToolOptions{}, t.Context(), "traffic_replay", `{"from_id":"`+baseID+`","enforce_safety":"true"}`); !isErr || !strings.Contains(out, "invalid arguments") {
		t.Fatalf("traffic_replay accepted string enforce_safety: isErr=%v out=%q", isErr, out)
	}

	// 4. replayClient() reuses cached *http.Client across consecutive calls.
	c1, _, err := tr.replayClient()
	if err != nil {
		t.Fatal(err)
	}
	c2, _, err := tr.replayClient()
	if err != nil {
		t.Fatal(err)
	}
	if c1 != c2 {
		t.Fatalf("replayClient recreated client instead of reusing cached instance")
	}

	// 5. >500-key identical JSON bodies must diff deterministically with zero false additions/removals.
	obj := make(map[string]any, 600)
	for i := 0; i < 600; i++ {
		obj[fmt.Sprintf("key_%04d", i)] = i
	}
	rawJSON, _ := json.Marshal(obj)
	snap := ExchangeSnapshot{Status: 200, Body: rawJSON}
	for range 20 {
		d := ComputeReplayDiff(ExchangeSnapshot{URL: "https://ex.test/"}, snap, snap, nil)
		if len(d.JSONKeysAdded) != 0 || len(d.JSONKeysRemoved) != 0 || len(d.JSONKeysChanged) != 0 {
			t.Fatalf("non-deterministic JSON diff on identical 600-key body: %+v", d)
		}
	}
}

func TestReplayDiffNormalizesDynamicNoiseAndSuppressesBaselineOrReflectedErrors(t *testing.T) {
	baseBody := []byte(`{
		"timestamp": "2026-12-07T10:00:00Z",
		"epoch_ms": 1733565600123,
		"uuid": "550e8400-e29b-41d4-a716-446655440000",
		"session_hex": "0123456789abcdef0123456789abcdef",
		"csrf_token": "csrf-aaa-111",
		"nonce": "n-1",
		"trace_id": "t-1",
		"request_id": "r-1",
		"etag": "e-1",
		"status": "ok",
		"note": "baseline SQLite error: sqlite3"
	}`)
	newBody := []byte(`{
		"timestamp": "2026-12-07T10:05:12.456Z",
		"epoch_ms": 1733565912999,
		"uuid": "123e4567-e89b-12d3-a456-426614174000",
		"session_hex": "fedcba9876543210fedcba9876543210",
		"csrf_token": "csrf-bbb-222",
		"nonce": "n-2",
		"trace_id": "t-2",
		"request_id": "r-2",
		"etag": "e-2",
		"status": "ok",
		"note": "baseline SQLite error: sqlite3; echo SQLSTATE[42000]"
	}`)

	req := ExchangeSnapshot{
		Method: "GET",
		URL:    "https://ex.test/search?q=SQLSTATE%5B42000%5D",
	}
	diff := ComputeReplayDiff(
		req,
		ExchangeSnapshot{Status: 200, Body: baseBody},
		ExchangeSnapshot{Status: 200, Body: newBody},
		[]string{"SQLSTATE[42000]"},
	)

	// Only "note" actually changed; all dynamic noise keys/values must NOT appear in JSONKeysChanged.
	for _, noiseKey := range []string{"timestamp", "epoch_ms", "uuid", "session_hex", "csrf_token", "nonce", "trace_id", "request_id", "etag"} {
		if slices.Contains(diff.JSONKeysChanged, noiseKey) {
			t.Fatalf("dynamic noise key %q should not be flagged as changed: %+v", noiseKey, diff.JSONKeysChanged)
		}
	}
	// Baseline sqlite3 and request-reflected SQLSTATE[42000] must be suppressed from ErrorMarkers.
	if len(diff.ErrorMarkers) != 0 {
		t.Fatalf("expected baseline & reflected error markers to be suppressed, got %v", diff.ErrorMarkers)
	}

	// LineSimilarity ignores dynamic noise on HTML/text lines.
	l1 := []byte("ts=2026-12-07T10:00:00Z id=550e8400-e29b-41d4-a716-446655440000 tok=0123456789abcdef0123456789abcdef\n\"nonce\":\"abc\"\nhello")
	l2 := []byte("ts=2026-12-07T11:22:33Z id=123e4567-e89b-12d3-a456-426614174000 tok=fedcba9876543210fedcba9876543210\n\"nonce\":\"xyz\"\nhello")
	sim := computeLineSimilarity(l1, l2)
	if sim != 1.0 {
		t.Fatalf("computeLineSimilarity with only dynamic noise = %v, want 1.0", sim)
	}
}
