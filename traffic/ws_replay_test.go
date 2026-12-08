package traffic

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestSendWebSocketFramesAndStreamMessagesFiltered(t *testing.T) {
	tr, _ := openTraffic(t)
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			mt, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			_ = c.WriteMessage(mt, []byte("echo:"+string(msg)))
		}
	}))
	t.Cleanup(srv.Close)

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
	baseID := seedExchangeForTools(t, tr, "GET", wsURL, 101, "websocket", nil, nil, "15", "proxy", 1000)

	res, err := tr.SendWebSocketFrames(t.Context(), WSSendSpec{
		FromID: baseID,
		Frames: []WSFrameSpec{
			{Type: "text", Payload: "ping"},
			{Type: "text", Payload: "admin_action"},
		},
		ReadTimeoutMS: 300,
		TaskID:        "15",
	}, ToolOptions{})
	if err != nil {
		t.Fatalf("SendWebSocketFrames: %v", err)
	}
	if res.TrafficID == "" || res.SentCount != 2 || res.ReceivedCount != 2 {
		t.Fatalf("unexpected WSReplayResult: %+v", res)
	}
	if res.Replies[0].Payload != "echo:ping" || res.Replies[1].Payload != "echo:admin_action" {
		t.Fatalf("unexpected replies: %+v", res.Replies)
	}

	// Verify StreamMessagesFiltered filters by contains substring (skipping "ping").
	filtered, total, err := tr.StreamMessagesFiltered(res.TrafficID, "s2c", "admin_action", 0, 20)
	if err != nil {
		t.Fatalf("StreamMessagesFiltered: %v", err)
	}
	if total != 1 || len(filtered) != 1 || filtered[0].Payload != "echo:admin_action" {
		t.Fatalf("filtered = %+v (total=%d), want 1 admin_action echo", filtered, total)
	}

	// Fail-closed when profile requested with nil SessionInjector.
	if _, err := tr.SendWebSocketFrames(t.Context(), WSSendSpec{
		FromID:  baseID,
		Profile: "admin",
		Frames:  []WSFrameSpec{{Payload: "test"}},
	}, ToolOptions{}); err == nil {
		t.Fatal("expected fail-closed error when profile requested without SessionInjector")
	}

	// 1. Pre-dial frame validation: invalid 2nd frame must make 0 connections.
	var dialCount atomic.Int32
	checkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dialCount.Add(1)
	}))
	t.Cleanup(checkSrv.Close)
	badID := seedExchangeForTools(t, tr, "GET", "ws"+strings.TrimPrefix(checkSrv.URL, "http")+"/ws", 101, "websocket", nil, nil, "15", "proxy", 1001)
	if _, err := tr.SendWebSocketFrames(t.Context(), WSSendSpec{
		FromID: badID,
		Frames: []WSFrameSpec{{Type: "text", Payload: "ok"}, {Type: "invalid", Payload: "bad"}},
	}, ToolOptions{}); err == nil || dialCount.Load() != 0 {
		t.Fatalf("expected pre-dial validation rejection with 0 dials, err=%v dials=%d", err, dialCount.Load())
	}

	// 2. Context cancel interrupts read immediately (<500ms vs 5000ms read timeout).
	silentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		time.Sleep(3 * time.Second)
	}))
	t.Cleanup(silentSrv.Close)
	silentID := seedExchangeForTools(t, tr, "GET", "ws"+strings.TrimPrefix(silentSrv.URL, "http")+"/ws", 101, "websocket", nil, nil, "15", "proxy", 1002)
	cctx, ccancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
	defer ccancel()
	start := time.Now()
	_, _ = tr.SendWebSocketFrames(cctx, WSSendSpec{
		FromID:        silentID,
		Frames:        []WSFrameSpec{{Type: "text", Payload: "hi"}},
		ReadTimeoutMS: 5000,
	}, ToolOptions{})
	if elapsed := time.Since(start); elapsed > 700*time.Millisecond {
		t.Fatalf("cancel took %v, expected <700ms", elapsed)
	}

	// 3. 2048-byte baseline text & binary frame comparison must set MatchedBaseline=true.
	bigText := strings.Repeat("T", 2048)
	bigBin := make([]byte, 2048)
	for i := range bigBin {
		bigBin[i] = byte(i)
	}
	uLong, _ := url.Parse("https://example.test/ws-long")
	baseLongID, err := tr.recordStreamStart(
		requestView{method: http.MethodGet, url: uLong, proto: "HTTP/1.1", header: http.Header{}},
		responseView{status: http.StatusSwitchingProtocols},
		"websocket", nil, recordMeta{taskID: "15", sourceTool: "proxy"},
	)
	if err != nil || baseLongID == "" {
		t.Fatalf("recordStreamStart: %q %v", baseLongID, err)
	}
	stLong := &streamState{id: baseLongID, kind: "websocket"}
	tr.persistStream(stLong, []streamRow{
		{ts: 1, direction: "s2c", kind: wsText, size: len(bigText), payload: []byte(bigText), ctype: "text/plain"},
		{ts: 2, direction: "s2c", kind: wsBinary, size: len(bigBin), payload: bigBin, ctype: "application/octet-stream"},
	})
	tr.finishStream(stLong)

	longSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, uerr := upgrader.Upgrade(w, r, nil)
		if uerr != nil {
			return
		}
		defer c.Close()
		_, _, _ = c.ReadMessage()
		_ = c.WriteMessage(websocket.TextMessage, []byte(bigText))
		_ = c.WriteMessage(websocket.BinaryMessage, bigBin)
	}))
	t.Cleanup(longSrv.Close)
	_, _ = tr.DB().Exec(`UPDATE exchanges SET url=? WHERE id=?`, longSrv.URL+"/ws", baseLongID)
	longRes, err := tr.SendWebSocketFrames(t.Context(), WSSendSpec{
		FromID:        baseLongID,
		Frames:        []WSFrameSpec{{Type: "text", Payload: "go"}},
		ReadTimeoutMS: 500,
	}, ToolOptions{})
	if err != nil || len(longRes.Replies) != 2 || !longRes.Replies[0].MatchedBaseline || !longRes.Replies[1].MatchedBaseline {
		t.Fatalf("2048B baseline matching failed: res=%+v err=%v", longRes, err)
	}

	// 4. Upstream proxy honored by SendWebSocketFrames.
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	var sawConnect atomic.Bool
	go func() {
		conn, aerr := proxyLn.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		req, rerr := http.ReadRequest(br)
		if rerr == nil && req.Method == http.MethodConnect {
			sawConnect.Store(true)
		}
	}()
	tr2, _ := openTraffic(t)
	_ = tr2.SetUpstreamProxy("http://" + proxyLn.Addr().String())
	upID := seedExchangeForTools(t, tr2, "GET", "wss://ws-upstream.invalid/ws", 101, "websocket", nil, nil, "15", "proxy", 1003)
	_, _ = tr2.SendWebSocketFrames(t.Context(), WSSendSpec{
		FromID: upID,
		Frames: []WSFrameSpec{{Type: "text", Payload: "x"}},
	}, ToolOptions{})
	if !sawConnect.Load() {
		t.Fatal("SendWebSocketFrames bypassed SetUpstreamProxy")
	}
}
