package traffic

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/egress"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func TestRunRaceH2SinglePacketAndH1LastByte(t *testing.T) {
	tr, _ := openTraffic(t)

	// Local TLS server with HTTP/2 enabled that allows only 1 redemption.
	var redeemed atomic.Int32
	h2Srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if redeemed.Add(1) == 1 {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"redeemed":true,"proto":"`+r.Proto+`"}`)
			return
		}
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"error":"already_redeemed"}`)
	}))
	h2Srv.EnableHTTP2 = true
	h2Srv.StartTLS()
	t.Cleanup(h2Srv.Close)

	baseID := seedExchangeForTools(t, tr, "POST", h2Srv.URL+"/api/redeem", 200, "application/json",
		[]byte(`{"code":"SAVE10"}`), []byte(`{"redeemed":true}`), "12", "proxy", 1000)

	// 1. HTTP/2 single_packet_h2 strategy.
	reportH2, err := tr.RunRace(t.Context(), RaceSpec{
		Requests:     []StructuredReplayInput{{FromID: baseID}},
		RepeatSingle: 8,
		Strategy:     RaceSinglePacketH2,
		TimeoutSec:   10,
		TaskID:       "12",
	}, ToolOptions{})
	if err != nil {
		t.Fatalf("RunRace(single_packet_h2): %v", err)
	}
	if reportH2.StrategyUsed != RaceSinglePacketH2 || reportH2.TotalSent != 8 || reportH2.Errors != 0 {
		t.Fatalf("H2 report unexpected: %+v", reportH2)
	}
	if len(reportH2.Clusters) != 2 || !reportH2.RaceAnomalyDetected {
		t.Fatalf("expected 2 clusters (200 + 409) and anomaly=true, got %+v", reportH2.Clusters)
	}
	for _, c := range reportH2.Clusters {
		if c.SampleTrafficID == "" {
			t.Fatalf("cluster missing sample_traffic_id: %+v", c)
		}
	}

	// 2. HTTP/1.1 last_byte_h1 strategy against plain HTTP server.
	var h1Hits atomic.Int32
	h1Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if h1Hits.Add(1) <= 2 {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"ok":true}`)
			return
		}
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":"limit"}`)
	}))
	t.Cleanup(h1Srv.Close)

	baseH1 := seedExchangeForTools(t, tr, "POST", h1Srv.URL+"/api/claim", 200, "application/json",
		[]byte(`{"id":1}`), []byte(`{"ok":true}`), "12", "proxy", 1001)

	reportH1, err := tr.RunRace(t.Context(), RaceSpec{
		Requests:     []StructuredReplayInput{{FromID: baseH1}},
		RepeatSingle: 6,
		Strategy:     RaceLastByteH1,
		TimeoutSec:   10,
		TaskID:       "12",
	}, ToolOptions{})
	if err != nil {
		t.Fatalf("RunRace(last_byte_h1): %v", err)
	}
	if reportH1.StrategyUsed != RaceLastByteH1 || reportH1.TotalSent != 6 || reportH1.Errors != 0 {
		t.Fatalf("H1 report unexpected: %+v", reportH1)
	}
	if len(reportH1.Clusters) != 2 || !reportH1.RaceAnomalyDetected {
		t.Fatalf("expected 2 clusters in H1 burst, got %+v", reportH1.Clusters)
	}
}

func TestRaceRegressions(t *testing.T) {
	tr, _ := openTraffic(t)

	// 1. HTTPS last_byte_h1 cancel during handshake must be -race clean.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(tlsSrv.Close)
	tlsID := seedExchangeForTools(t, tr, "POST", tlsSrv.URL+"/tls", 200, "text/plain", []byte("hi"), []byte("ok"), "12", "proxy", 1002)
	cctx, ccancel := context.WithTimeout(t.Context(), 12*time.Millisecond)
	_, _ = tr.RunRace(cctx, RaceSpec{
		Requests:     []StructuredReplayInput{{FromID: tlsID}},
		RepeatSingle: 10,
		Strategy:     RaceLastByteH1,
		TimeoutSec:   5,
	}, ToolOptions{})
	ccancel()

	// 2. RaceParallel must enforce opts.DialContext (0 server hits on denying dialer).
	var parHits atomic.Int32
	parSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parHits.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(parSrv.Close)
	parID := seedExchangeForTools(t, tr, "GET", parSrv.URL+"/par", 200, "text/plain", nil, []byte("ok"), "12", "proxy", 1003)
	_, _ = tr.RunRace(t.Context(), RaceSpec{
		Requests:     []StructuredReplayInput{{FromID: parID}},
		RepeatSingle: 3,
		Strategy:     RaceParallel,
	}, ToolOptions{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("denied dialer")
		},
	})
	if parHits.Load() != 0 {
		t.Fatalf("RaceParallel bypassed opts.DialContext (%d server hits)", parHits.Load())
	}

	// 3. HTTP/2 single_packet_h2 with 20 KiB body chunks DATA frames within 16384 max frame size.
	bigH2Srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if len(b) != 20000 {
			http.Error(w, "bad len", 400)
			return
		}
		_, _ = io.WriteString(w, "big-ok")
	}))
	bigH2Srv.EnableHTTP2 = true
	bigH2Srv.Config.MaxHeaderBytes = 64 * 1024
	http2.ConfigureServer(bigH2Srv.Config, &http2.Server{MaxReadFrameSize: 16384})
	bigH2Srv.StartTLS()
	t.Cleanup(bigH2Srv.Close)
	bigID := seedExchangeForTools(t, tr, "POST", bigH2Srv.URL+"/big", 200, "text/plain", []byte(strings.Repeat("B", 20000)), []byte("big-ok"), "12", "proxy", 1004)
	bigRep, err := tr.RunRace(t.Context(), RaceSpec{
		Requests:     []StructuredReplayInput{{FromID: bigID}},
		RepeatSingle: 2,
		Strategy:     RaceSinglePacketH2,
		TimeoutSec:   10,
	}, ToolOptions{})
	if err != nil || bigRep.Errors != 0 || len(bigRep.Clusters) != 1 || bigRep.Clusters[0].Status != 200 {
		t.Fatalf("20KiB H2 single_packet_h2 failed: rep=%+v err=%v", bigRep, err)
	}

	// 4. buildHTTP1WireBytes strips Connection: keep-alive + CRLF header injection.
	u, _ := url.Parse("https://example.test/x")
	wire := string(buildHTTP1WireBytes(ReplayRequest{
		Method: "GET",
		URL:    u.String(),
		Headers: []ReplayHeader{
			{Name: "Connection", Value: "keep-alive"},
			{Name: "X-Ok", Value: "1"},
			{Name: "X-Bad", Value: "val\r\nInjected: 1"},
		},
	}, u))
	if strings.Contains(strings.ToLower(wire), "keep-alive") || !strings.Contains(wire, "Connection: close\r\n") || strings.Contains(wire, "Injected: 1") {
		t.Fatalf("buildHTTP1WireBytes unexpected output:\n%s", wire)
	}

	// 5. Straggler timeout in RunRace still records SampleTrafficID via parent ctx.
	var seq atomic.Int32
	releaseStrag := make(chan struct{})
	stragSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if seq.Add(1) == 1 {
			select {
			case <-releaseStrag:
			case <-r.Context().Done():
			case <-time.After(500 * time.Millisecond):
			}
		}
		_, _ = io.WriteString(w, "done")
	}))
	t.Cleanup(stragSrv.Close)
	t.Cleanup(func() { close(releaseStrag) })
	stragID := seedExchangeForTools(t, tr, "GET", stragSrv.URL+"/strag", 200, "text/plain", nil, []byte("done"), "12", "proxy", 1005)
	stragRep, err := tr.RunRace(t.Context(), RaceSpec{
		Requests:        []StructuredReplayInput{{FromID: stragID}},
		RepeatSingle:    3,
		Strategy:        RaceLastByteH1,
		TimeoutSec:      5,
		timeoutOverride: 120 * time.Millisecond,
	}, ToolOptions{})
	if err != nil || len(stragRep.Clusters) == 0 || stragRep.Clusters[0].SampleTrafficID == "" {
		t.Fatalf("straggler race missing SampleTrafficID: rep=%+v err=%v", stragRep, err)
	}
}

func TestRunRaceH2FlowControlWindowAndHeaderSanitization(t *testing.T) {
	tr, _ := openTraffic(t)

	// Borrow a self-signed cert cleanly from httptest.NewTLSServer.
	certSrv := httptest.NewTLSServer(http.NotFoundHandler())
	baseTLS := certSrv.TLS.Clone()
	certSrv.Close()
	baseTLS.NextProtos = []string{"h2"}

	startRawH2Server := func(t *testing.T, initialStreamWin uint32, connWinUpdate uint32) (string, *[]map[string]string, *sync.Mutex) {
		t.Helper()
		ln, err := tls.Listen("tcp", "127.0.0.1:0", baseTLS)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })

		var mu sync.Mutex
		var gotHeaders []map[string]string

		go func() {
			for {
				conn, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					preface := make([]byte, len(http2.ClientPreface))
					if _, err := io.ReadFull(c, preface); err != nil {
						return
					}
					fr := http2.NewFramer(c, c)
					fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
					fr.SetMaxReadFrameSize(16384)
					settings := []http2.Setting{{ID: http2.SettingMaxFrameSize, Val: 16384}}
					if initialStreamWin > 0 {
						settings = append(settings, http2.Setting{ID: http2.SettingInitialWindowSize, Val: initialStreamWin})
					}
					_ = fr.WriteSettings(settings...)
					if connWinUpdate > 0 {
						_ = fr.WriteWindowUpdate(0, connWinUpdate)
					}

					var hpackOut bytes.Buffer
					henc := hpack.NewEncoder(&hpackOut)
					_ = henc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
					respHdrBlock := append([]byte(nil), hpackOut.Bytes()...)

					for {
						f, ferr := fr.ReadFrame()
						if ferr != nil {
							return
						}
						switch frame := f.(type) {
						case *http2.SettingsFrame:
							if !frame.IsAck() {
								_ = fr.WriteSettingsAck()
							}
						case *http2.PingFrame:
							if !frame.IsAck() {
								_ = fr.WritePing(true, frame.Data)
							}
						case *http2.MetaHeadersFrame:
							hdrs := map[string]string{}
							for _, hf := range frame.Fields {
								hdrs[hf.Name] = hf.Value
							}
							mu.Lock()
							gotHeaders = append(gotHeaders, hdrs)
							mu.Unlock()
							if frame.StreamEnded() {
								_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: frame.StreamID, BlockFragment: respHdrBlock, EndHeaders: true, EndStream: true})
							}
						case *http2.DataFrame:
							if frame.StreamEnded() {
								_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: frame.StreamID, BlockFragment: respHdrBlock, EndHeaders: true, EndStream: true})
							}
						}
					}
				}(conn)
			}
		}()
		return "https://" + ln.Addr().String(), &gotHeaders, &mu
	}

	// 1. Server sends SETTINGS + connection WINDOW_UPDATE (+100000) + PING ACK.
	// 2 x 40 KiB bodies (80 KiB > default 65535) must succeed and sanitize headers.
	u1, hdrsPtr, hdrsMu := startRawH2Server(t, 0, 100000)
	baseID := seedExchangeForTools(t, tr, "POST", u1+"/bigwin", 200, "text/plain", []byte(strings.Repeat("Z", 40000)), []byte("ok"), "12", "proxy", 1006)
	rep, err := tr.RunRace(t.Context(), RaceSpec{
		Requests: []StructuredReplayInput{{
			FromID: baseID,
			SetHeaders: map[string]string{
				"Proxy-Authorization": "secret",
				"TE":                  "gzip",
				"X-Good":              "ok",
			},
		}, {
			FromID: baseID,
			SetHeaders: map[string]string{
				"TE":     "Trailers",
				"X-Good": "ok2",
			},
		}},
		Strategy:   RaceSinglePacketH2,
		TimeoutSec: 5,
	}, ToolOptions{})
	if err != nil || rep.Errors != 0 || len(rep.Clusters) != 1 || rep.Clusters[0].Status != 200 {
		t.Fatalf("H2 burst with connection WINDOW_UPDATE failed: rep=%+v err=%v", rep, err)
	}
	hdrsMu.Lock()
	captured := append([]map[string]string(nil), (*hdrsPtr)...)
	hdrsMu.Unlock()
	if len(captured) != 2 {
		t.Fatalf("expected 2 H2 requests received, got %d", len(captured))
	}
	for _, h := range captured {
		if _, has := h["proxy-authorization"]; has {
			t.Fatalf("proxy-authorization leaked on H2 wire: %+v", h)
		}
		if _, has := h[":custom"]; has {
			t.Fatalf("illegal pseudo-header leaked on H2 wire: %+v", h)
		}
		if _, has := h["x-bad"]; has {
			t.Fatalf("CRLF header leaked on H2 wire: %+v", h)
		}
	}
	if _, has := captured[0]["te"]; has {
		t.Fatalf("TE: gzip should be stripped on H2 wire: %+v", captured[0])
	}
	if captured[1]["te"] != "trailers" {
		t.Fatalf("TE: Trailers should normalize to lowercase trailers, got %q", captured[1]["te"])
	}

	// Direct runSinglePacketH2 call with illegal pseudo-header and CRLF value.
	resH2, h2Err := tr.runSinglePacketH2(t.Context(), []ReplayRequest{{
		Method: "GET",
		URL:    u1 + "/badhdr",
		Headers: []ReplayHeader{
			{Name: ":custom", Value: "bad"},
			{Name: "X-Bad", Value: "a\r\nb"},
			{Name: "X-Ok", Value: "good"},
		},
	}}, nil)
	if h2Err != nil || len(resH2) != 1 || resH2[0].err != nil || resH2[0].status != 200 {
		t.Fatalf("direct runSinglePacketH2 bad-header sanitization failed: res=%+v err=%v", resH2, h2Err)
	}
	hdrsMu.Lock()
	lastHdr := (*hdrsPtr)[len(*hdrsPtr)-1]
	hdrsMu.Unlock()
	if _, has := lastHdr[":custom"]; has {
		t.Fatalf("illegal pseudo-header leaked on H2 wire: %+v", lastHdr)
	}
	if _, has := lastHdr["x-bad"]; has {
		t.Fatalf("CRLF header leaked on H2 wire: %+v", lastHdr)
	}
	if lastHdr["x-ok"] != "good" {
		t.Fatalf("valid header missing after sanitization: %+v", lastHdr)
	}

	// 2. Burst exceeding SettingInitialWindowSize fails explicitly instead of tripping FLOW_CONTROL_ERROR.
	u2, _, _ := startRawH2Server(t, 32, 0)
	smallWinID := seedExchangeForTools(t, tr, "POST", u2+"/smallwin", 200, "text/plain", []byte(strings.Repeat("A", 128)), []byte("ok"), "12", "proxy", 1007)
	_, winErr := tr.RunRace(t.Context(), RaceSpec{
		Requests:     []StructuredReplayInput{{FromID: smallWinID}},
		RepeatSingle: 2,
		Strategy:     RaceSinglePacketH2,
		TimeoutSec:   5,
	}, ToolOptions{})
	if winErr == nil || !strings.Contains(winErr.Error(), "initial stream flow-control window") {
		t.Fatalf("expected initial stream window error, got %v", winErr)
	}

	// 3. Canceled ctx during initLoop returns context.Canceled promptly instead of resetting deadline.
	cancelLn, err := tls.Listen("tcp", "127.0.0.1:0", baseTLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cancelLn.Close() })
	go func() {
		c, aerr := cancelLn.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		preface := make([]byte, len(http2.ClientPreface))
		if _, rerr := io.ReadFull(c, preface); rerr != nil {
			return
		}
		fr := http2.NewFramer(c, c)
		_ = fr.WriteSettings()
		time.Sleep(time.Second)
	}()
	cCtx, cCancel := context.WithTimeout(t.Context(), 10*time.Second)
	go func() {
		time.Sleep(30 * time.Millisecond)
		cCancel()
	}()
	start := time.Now()
	_, cErr := tr.runSinglePacketH2(cCtx, []ReplayRequest{{
		Method: "GET",
		URL:    "https://" + cancelLn.Addr().String() + "/slow",
	}}, nil)
	if !errors.Is(cErr, context.Canceled) {
		t.Fatalf("expected context.Canceled after initLoop cancel, got %v (elapsed=%s)", cErr, time.Since(start))
	}
	if time.Since(start) > time.Second {
		t.Fatalf("runSinglePacketH2 blocked past canceled ctx (%s)", time.Since(start))
	}
}

func TestRunRaceParallelNoDeadlockWithLowHostLimit(t *testing.T) {
	tr, _, _ := startProxy(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)

	baseID := seedExchangeForTools(t, tr, "POST", srv.URL+"/redeem", 200, "text/plain", []byte("a=1"), []byte("ok"), "12", "proxy", 1000)

	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })

	for _, prof := range []egress.Profile{
		{Name: "test-limit-1", RPS: 100, Burst: 100, MaxPerHost: 1, MaxGlobal: 8},
		{Name: "test-limit-2", RPS: 100, Burst: 100, MaxPerHost: 2, MaxGlobal: 8},
	} {
		egress.SetProfile(prof)
		hits.Store(0)
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		rep, err := tr.RunRace(ctx, RaceSpec{
			Requests:     []StructuredReplayInput{{FromID: baseID}},
			RepeatSingle: 3,
			Strategy:     RaceParallel,
			TimeoutSec:   5,
			ForceUnsafe:  true,
		}, ToolOptions{})
		cancel()
		if err != nil {
			t.Fatalf("%s: RunRace(parallel) failed: %v", prof.Name, err)
		}
		if rep.StrategyUsed != RaceParallel || rep.TotalSent != 3 || rep.Errors != 0 || hits.Load() != 3 {
			t.Fatalf("%s: rep=%+v hits=%d, want 3/3 ok", prof.Name, rep, hits.Load())
		}
	}

	// Verify traffic_race tool schema exposes force_unsafe boolean property.
	var raceProps map[string]any
	for _, tl := range tr.Tools() {
		if tl.Name() == "traffic_race" {
			raceProps, _ = tl.InputSchema()["properties"].(map[string]any)
			break
		}
	}
	fu, _ := raceProps["force_unsafe"].(map[string]any)
	if fu == nil || fu["type"] != "boolean" {
		t.Fatalf("traffic_race schema missing boolean force_unsafe property: %+v", raceProps["force_unsafe"])
	}
}
