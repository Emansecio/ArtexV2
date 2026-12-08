package traffic

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func seedExchangeForTools(t *testing.T, tr *Traffic, method, rawURL string, status int, ct string, reqBody, respBody []byte, taskID, sourceTool string, ts int64) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	notifier := newRecordResultNotifier()
	tr.recordViewsWithMeta(
		requestView{
			method: method,
			url:    u,
			proto:  "HTTP/1.1",
			header: http.Header{"Content-Type": []string{"application/json"}},
			body:   reqBody,
		},
		responseView{
			status: status,
			header: http.Header{"Content-Type": []string{ct}},
			body:   respBody,
		},
		nil,
		recordMeta{
			taskID:     taskID,
			isReplay:   sourceTool == "replay",
			sourceTool: sourceTool,
			notifier:   notifier,
		},
	)
	id := <-notifier.ch
	if id == "" {
		t.Fatalf("failed to seed exchange %s %s", method, rawURL)
	}
	if ts > 0 {
		tr.flushPending()
		if _, err := tr.DB().Exec(`UPDATE exchanges SET ts=? WHERE id=?`, ts, id); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

func callToolWithOpts(t *testing.T, tr *Traffic, opts ToolOptions, ctx context.Context, name, input string) (string, bool) {
	t.Helper()
	for _, tool := range tr.ToolsWithOptions(opts) {
		if tool.Name() != name {
			continue
		}
		res, err := tool.Call(ctx, json.RawMessage(input), nil)
		if err != nil {
			t.Fatalf("%s call error: %v", name, err)
		}
		return res.Flatten(), res.IsError
	}
	t.Fatalf("tool %s not found", name)
	return "", true
}

func TestSearchExchangesCompositeFiltersAndExcludeStatic(t *testing.T) {
	tr, _ := openTraffic(t)
	seedExchangeForTools(t, tr, "GET", "https://app.example.test/static/app.css", 200, "text/css", nil, []byte("body{color:red}"), "10", "proxy", 100)
	seedExchangeForTools(t, tr, "GET", "https://app.example.test/static/logo.png", 200, "image/png", nil, []byte("\x89PNG"), "10", "proxy", 101)
	seedExchangeForTools(t, tr, "GET", "https://app.example.test/static/bundle.js", 200, "application/javascript", nil, []byte("console.log('api_secret_key')"), "10", "proxy", 102)
	seedExchangeForTools(t, tr, "POST", "https://app.example.test/api/v1/orders/1", 403, "application/json; charset=utf-8", []byte(`{"id":1}`), []byte(`{"error":"forbidden"}`), "10", "proxy", 103)
	seedExchangeForTools(t, tr, "POST", "https://app.example.test/api/v1/orders/2", 500, "application/json", []byte(`{"id":2}`), []byte(`{"error":"SQLSTATE[42000] syntax"}`), "10", "replay", 104)
	seedExchangeForTools(t, tr, "DELETE", "https://app.example.test/api/v1/orders/3", 204, "text/plain", nil, nil, "20", "proxy", 105)

	// Default exclude_static=true skips .css and .png, keeps .js and APIs.
	rows, total, err := tr.SearchExchanges(SearchFilter{Host: "app.example.test"})
	if err != nil {
		t.Fatalf("SearchExchanges default: %v", err)
	}
	if total != 4 || len(rows) != 4 {
		t.Fatalf("default exclude_static got total=%d len=%d, want 4", total, len(rows))
	}

	// exclude_static=false returns all 6 rows.
	exclFalse := false
	rowsAll, totalAll, err := tr.SearchExchanges(SearchFilter{Host: "app.example.test", ExcludeStatic: &exclFalse})
	if err != nil {
		t.Fatalf("SearchExchanges include static: %v", err)
	}
	if totalAll != 6 || len(rowsAll) != 6 {
		t.Fatalf("exclude_static=false got total=%d len=%d, want 6", totalAll, len(rowsAll))
	}

	// Status list mixing class + exact code.
	rowsStatus, totalStatus, err := tr.SearchExchanges(SearchFilter{Host: "app.example.test", Status: "403,5xx"})
	if err != nil {
		t.Fatalf("SearchExchanges status list: %v", err)
	}
	if totalStatus != 2 || len(rowsStatus) != 2 {
		t.Fatalf("status=403,5xx got total=%d len=%d, want 2", totalStatus, len(rowsStatus))
	}

	// RespMax = 0 pointer filters strictly to 0-byte responses.
	zero := int64(0)
	rowsEmpty, totalEmpty, err := tr.SearchExchanges(SearchFilter{Host: "app.example.test", RespMax: &zero})
	if err != nil {
		t.Fatalf("SearchExchanges resp_max=0: %v", err)
	}
	if totalEmpty != 1 || len(rowsEmpty) != 1 || rowsEmpty[0].Status != 204 {
		t.Fatalf("resp_max=0 got %+v (total=%d), want single 204 row", rowsEmpty, totalEmpty)
	}

	// Method + ContentType + SourceTool filter.
	rowsSrc, totalSrc, err := tr.SearchExchanges(SearchFilter{
		Host:        "app.example.test",
		Method:      "post",
		ContentType: "json",
		SourceTool:  "replay",
	})
	if err != nil {
		t.Fatalf("SearchExchanges composite: %v", err)
	}
	if totalSrc != 1 || len(rowsSrc) != 1 || rowsSrc[0].Status != 500 || rowsSrc[0].SourceTool != "replay" {
		t.Fatalf("composite got %+v (total=%d)", rowsSrc, totalSrc)
	}

	// Invalid status returns explicit error.
	if _, _, err := tr.SearchExchanges(SearchFilter{Host: "app.example.test", Status: "abc"}); err == nil {
		t.Fatal("expected error for invalid status filter")
	}

	// task_only=true works without host when RunContextFrom provides taskID.
	opts := ToolOptions{
		RunContextFrom: func(context.Context) (int64, int64) { return 20, 1 },
	}
	out, isErr := callToolWithOpts(t, tr, opts, context.Background(), "traffic_search", `{"task_only":true}`)
	if isErr {
		t.Fatalf("traffic_search task_only error: %s", out)
	}
	var parsed struct {
		TotalMatched int `json:"total_matched"`
		Rows         []struct {
			Method string `json:"method"`
			Status int    `json:"status"`
		} `json:"rows"`
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("unmarshal search tool output %q: %v", out, err)
	}
	if parsed.TotalMatched != 1 || len(parsed.Rows) != 1 || parsed.Rows[0].Method != "DELETE" {
		t.Fatalf("task_only output = %+v, want 1 DELETE row", parsed)
	}

	// task_only=false without host returns tool error.
	errOut, isErr := callToolWithOpts(t, tr, ToolOptions{}, context.Background(), "traffic_search", `{}`)
	if !isErr || !strings.Contains(errOut, "host") {
		t.Fatalf("expected missing host error, got isErr=%v out=%q", isErr, errOut)
	}

	// host + task_only=true with empty task_id must fail closed (never leak cross-task rows).
	if _, _, err := tr.SearchExchanges(SearchFilter{Host: "app.example.test", TaskOnly: true}); err == nil {
		t.Fatal("expected error when host is set and task_only=true has empty task_id")
	}
	errOut2, isErr2 := callToolWithOpts(t, tr, ToolOptions{}, context.Background(), "traffic_search", `{"host":"app.example.test","task_only":true}`)
	if !isErr2 || !strings.Contains(errOut2, "task_id") {
		t.Fatalf("expected task_id error for host+task_only without task_id, got isErr=%v out=%q", isErr2, errOut2)
	}
}

func TestAdditiveSchemaMigrationAddsColumnsAndTemplateIndex(t *testing.T) {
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
	VALUES('leg-1',1700000000,'legacy.test','GET','/api/x','https://legacy.test/api/x',200,'application/json',0,12,'');`); err != nil {
		t.Fatal(err)
	}
	_ = legacyDB.Close()

	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Open legacy DB: %v", err)
	}
	defer tr.Close()

	// Verify defaults on migrated row via PageFast.
	rows, total, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || total != 1 || len(rows) != 1 {
		t.Fatalf("Page after migration: total=%d len=%d err=%v", total, len(rows), err)
	}
	if rows[0].SourceTool != "proxy" || rows[0].HeadersOnly {
		t.Fatalf("migrated row defaults = %+v, want source_tool='proxy' headers_only=false", rows[0])
	}

	// Verify idx_ex_task_template index exists.
	var idxName string
	if err := tr.DB().QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND name='idx_ex_task_template'`).Scan(&idxName); err != nil {
		t.Fatalf("idx_ex_task_template missing: %v", err)
	}
}
