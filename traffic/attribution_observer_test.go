package traffic

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/egress"
)

func newProxyClient(t *testing.T, rawProxy, caPath string) *http.Client {
	t.Helper()
	pu, err := url.Parse(rawProxy)
	if err != nil {
		t.Fatalf("parse proxy %q: %v", rawProxy, err)
	}
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatalf("read CA: %v", err)
	}
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatalf("append CA failed")
	}
	tr := &http.Transport{
		Proxy:           http.ProxyURL(pu),
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func TestExchangeAttributionAndObserver(t *testing.T) {
	var mu sync.Mutex
	var leaked []string
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if v := r.Header.Get("Proxy-Authorization"); v != "" {
			leaked = append(leaked, "Proxy-Authorization="+v)
		}
		if v := r.Header.Get(replayNonceHeader); v != "" {
			leaked = append(leaked, replayNonceHeader+"="+v)
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"path":"`+r.URL.Path+`"}`)
	}))
	t.Cleanup(target.Close)

	tr, _, _ := startProxy(t)
	// Trust the httptest TLS server cert inside go-mitmproxy by keeping SslInsecure (already true in Open).
	var obsMu sync.Mutex
	observed := make(map[string]ObservedExchange)
	tr.SetObserver(func(ex ObservedExchange) {
		obsMu.Lock()
		observed[ex.URL] = ex
		obsMu.Unlock()
	})

	// Use "localhost" so go-mitmproxy issues a DNS SAN cert that verifies cleanly against the proxy CA.
	tlsBase := strings.Replace(target.URL, "127.0.0.1", "localhost", 1)

	// 1. Worker / agent attribution via artex-task (HTTPS CONNECT).
	cliTask := newProxyClient(t, egress.MarkProxyURLForTask(tr.ProxyAddr(), "42", false), tr.CACertPath())
	resp, err := cliTask.Get(tlsBase + "/from-task")
	if err != nil {
		t.Fatalf("GET /from-task: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	// 2. Bash attribution via upgraded artex-pace:task-42.
	cliPace := newProxyClient(t, egress.MarkProxyURL(egress.MarkProxyURLForTask(tr.ProxyAddr(), "77", false)), tr.CACertPath())
	resp2, err := cliPace.Get(tlsBase + "/from-pace")
	if err != nil {
		t.Fatalf("GET /from-pace: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	resp2.Body.Close()

	// 3. XSS/synthetic proxy replay attribution via artex-replay:task-19.
	cliReplay := newProxyClient(t, egress.MarkProxyURLReplay(tr.ProxyAddr(), "19"), tr.CACertPath())
	resp3, err := cliReplay.Get(tlsBase + "/from-proxy-replay")
	if err != nil {
		t.Fatalf("GET /from-proxy-replay: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp3.Body)
	resp3.Body.Close()

	// 4. Plain HTTP Target for Traffic.Replay with ApplyRules=false & ApplyRules=true.
	plainTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if v := r.Header.Get("Proxy-Authorization"); v != "" {
			leaked = append(leaked, "plain:Proxy-Authorization="+v)
		}
		if v := r.Header.Get(replayNonceHeader); v != "" {
			leaked = append(leaked, "plain:"+replayNonceHeader+"="+v)
		}
		mu.Unlock()
		_, _ = io.WriteString(w, `ok`)
	}))
	t.Cleanup(plainTarget.Close)

	if _, err := tr.Replay(context.Background(), ReplayRequest{
		Method: http.MethodGet, URL: plainTarget.URL + "/replay-bypass", TaskID: "31", ApplyRules: false,
	}); err != nil {
		t.Fatalf("Replay(bypass): %v", err)
	}
	if _, err := tr.Replay(context.Background(), ReplayRequest{
		Method: http.MethodGet, URL: plainTarget.URL + "/replay-rules", TaskID: "32", ApplyRules: true,
	}); err != nil {
		t.Fatalf("Replay(applyRules): %v", err)
	}

	// 5. RecordExternal attribution + observer delivery.
	if err := tr.RecordExternal(ExternalExchange{
		Method:          http.MethodPost,
		URL:             "http://ext.example.test/api/ext",
		Status:          201,
		TaskID:          "88",
		RequestHeaders:  map[string]string{"content-type": "application/json"},
		RequestBody:     `{"a":1}`,
		ResponseHeaders: map[string]string{"content-type": "application/json"},
		ResponseBody:    `{"ok":true}`,
	}); err != nil {
		t.Fatalf("RecordExternal: %v", err)
	}

	// Flush pending records and verify DB columns + Observer delivery.
	want := map[string]struct {
		taskID   string
		isReplay bool
	}{
		tlsBase + "/from-task":             {"42", false},
		tlsBase + "/from-pace":             {"77", false},
		tlsBase + "/from-proxy-replay":     {"19", true},
		plainTarget.URL + "/replay-bypass": {"31", true},
		plainTarget.URL + "/replay-rules":  {"32", true},
		"http://ext.example.test/api/ext":  {"88", false},
	}

	waitExchangeIDBySuffix(t, tr, "/api/ext")
	waitExchangeIDBySuffix(t, tr, "/replay-rules")

	rows, total, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1}, 0, 50)
	if err != nil {
		t.Fatalf("Page: %v", err)
	}
	if total < len(want) {
		t.Fatalf("total rows = %d, want >= %d", total, len(want))
	}
	seenRows := map[string]ExchangeMeta{}
	for _, r := range rows {
		seenRows[r.URL] = r
	}
	deadline := time.Now().Add(3 * time.Second)
	for rawURL, exp := range want {
		row, ok := seenRows[rawURL]
		if !ok {
			t.Fatalf("missing DB row for %s", rawURL)
		}
		if row.TaskID != exp.taskID || row.IsReplay != exp.isReplay {
			t.Errorf("row %s: got taskID=%q isReplay=%v, want taskID=%q isReplay=%v",
				rawURL, row.TaskID, row.IsReplay, exp.taskID, exp.isReplay)
		}
		for {
			obsMu.Lock()
			obs, okObs := observed[rawURL]
			obsMu.Unlock()
			if okObs {
				if obs.TaskID != exp.taskID || obs.IsReplay != exp.isReplay {
					t.Errorf("observed %s: got taskID=%q isReplay=%v, want taskID=%q isReplay=%v",
						rawURL, obs.TaskID, obs.IsReplay, exp.taskID, exp.isReplay)
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("observer never received %s", rawURL)
			}
			time.Sleep(15 * time.Millisecond)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(leaked) != 0 {
		t.Fatalf("internal proxy/replay headers leaked upstream: %v", leaked)
	}
}

func TestEnsureExchangeAttributionColumnsIdempotent(t *testing.T) {
	dir := t.TempDir()
	idxDir := filepath.Join(dir, "_index")
	if err := os.MkdirAll(idxDir, 0o755); err != nil {
		t.Fatal(err)
	}
	legacyDB, err := sql.Open("sqlite", filepath.Join(idxDir, "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacyDB.Exec(`CREATE TABLE exchanges (
		id TEXT PRIMARY KEY, ts INTEGER, host TEXT, method TEXT,
		url_template TEXT, url TEXT, status INTEGER, content_type TEXT,
		req_len INTEGER, resp_len INTEGER, path TEXT
	);
	INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
	VALUES('old-1',1,'old.local','GET','/','http://old.local/',200,'text/plain',0,0,'');`); err != nil {
		t.Fatal(err)
	}
	legacyDB.Close()

	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Open legacy traffic db: %v", err)
	}
	defer tr.Close()

	rows, total, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || total != 1 || len(rows) != 1 {
		t.Fatalf("Page after legacy migration: total=%d rows=%d err=%v", total, len(rows), err)
	}
	if rows[0].ID != "old-1" || rows[0].TaskID != "" || rows[0].IsReplay {
		t.Fatalf("migrated row = %+v", rows[0])
	}
}
