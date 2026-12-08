package analyzer

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

func TestCorroborate5xxEmitsOnRealDBMSErrorAndSuppressesReflectedPayload(t *testing.T) {
	// 1. Real MySQL 500 error (even gzip-compressed) emits sqli_5xx_corroboration.
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(`<html><body>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version near ''' at line 1</body></html>`))
	_ = zw.Close()

	res, ok := AnalyzeActive5xxDBMSError(traffic.ObservedExchange{
		ID:         "rep-mysql-500",
		TaskID:     "42",
		Host:       "shop.example",
		Method:     "GET",
		URL:        "https://shop.example/items?id='",
		Status:     500,
		IsReplay:   true,
		SourceTool: "fuzz",
		RespHeader: http.Header{"Content-Encoding": {"gzip"}},
		RespBody:   gz.Bytes(),
	})
	if !ok || len(res.Signals) != 1 {
		t.Fatalf("expected 1 corroboration signal, got ok=%v res=%+v", ok, res)
	}
	sig := res.Signals[0]
	if sig.Category != "sqli_5xx_corroboration" || sig.Metadata["dbms"] != "mysql" {
		t.Fatalf("unexpected signal: %+v", sig)
	}

	// 2. Real Postgres & Oracle & SQLite errors emit properly.
	for _, tc := range []struct {
		name string
		body string
		dbms string
	}{
		{"postgres", `ERROR: syntax error at or near "'" LINE 1: SELECT * FROM users`, "postgres"},
		{"oracle", `java.sql.SQLException: ORA-00933: SQL command not properly ended`, "oracle"},
		{"sqlite", `sqlite3.OperationalError: near "'": syntax error`, "sqlite"},
		{"mssql", `Microsoft OLE DB Provider for SQL Server error '80040e14'`, "mssql"},
	} {
		r, ok := AnalyzeActive5xxDBMSError(traffic.ObservedExchange{
			ID:       "rep-" + tc.name,
			TaskID:   "42",
			Host:     "api.example",
			Method:   "POST",
			URL:      "https://api.example/search",
			Status:   500,
			IsReplay: true,
			ReqBody:  []byte(`{"q":"'"}`),
			RespBody: []byte(tc.body),
		})
		if !ok || len(r.Signals) == 0 || r.Signals[0].Category != "sqli_5xx_corroboration" || r.Signals[0].Metadata["dbms"] != tc.dbms {
			t.Fatalf("%s: got ok=%v res=%+v", tc.name, ok, r)
		}
	}

	// 3. Reflected DBMS signature in URL query (URL-encoded), body, or header MUST be suppressed.
	if _, ok := AnalyzeActive5xxDBMSError(traffic.ObservedExchange{
		ID:       "rep-reflected-query",
		TaskID:   "42",
		Host:     "api.example",
		Method:   "GET",
		URL:      "https://api.example/echo?msg=You%20have%20an%20error%20in%20your%20SQL%20syntax",
		Status:   500,
		IsReplay: true,
		RespBody: []byte("Error echoing: You have an error in your SQL syntax"),
	}); ok {
		t.Fatal("expected reflected URL-encoded MySQL string to be suppressed")
	}

	if _, ok := AnalyzeActive5xxDBMSError(traffic.ObservedExchange{
		ID:       "rep-reflected-body",
		TaskID:   "42",
		Host:     "api.example",
		Method:   "POST",
		URL:      "https://api.example/echo",
		Status:   502,
		IsReplay: true,
		ReqBody:  []byte("payload=ORA-00933+SQLSTATE%5B42000%5D"),
		RespBody: []byte("Upstream failed: ORA-00933 and SQLSTATE[42000]"),
	}); ok {
		t.Fatal("expected reflected body Oracle/SQLSTATE strings to be suppressed")
	}

	if _, ok := AnalyzeActive5xxDBMSError(traffic.ObservedExchange{
		ID:        "rep-reflected-hdr",
		TaskID:    "42",
		Host:      "api.example",
		Method:    "GET",
		URL:       "https://api.example/echo",
		Status:    500,
		IsReplay:  true,
		ReqHeader: http.Header{"X-Probe": {"sqlite3.OperationalError"}},
		RespBody:  []byte("trace: sqlite3.OperationalError"),
	}); ok {
		t.Fatal("expected reflected header SQLite string to be suppressed")
	}
}

func TestCorroborate5xxIgnores200GoPanic(t *testing.T) {
	if res, ok := AnalyzeActive5xxDBMSError(traffic.ObservedExchange{
		ID:          "rep-200-panic",
		TaskID:      "42",
		Host:        "app.example",
		Method:      "GET",
		URL:         "https://app.example/api/debug",
		Status:      200,
		ContentType: "application/json",
		IsReplay:    true,
		RespBody:    []byte(`goroutine 1 [running]: panic`),
	}); ok {
		t.Fatalf("expected Status 200 Go panic on IsReplay to be ignored, got %+v", res)
	}

	// Also ignore non-replay 500 and generic non-DBMS 500.
	if _, ok := AnalyzeActive5xxDBMSError(traffic.ObservedExchange{
		ID:       "passive-500",
		TaskID:   "42",
		Host:     "app.example",
		Method:   "GET",
		URL:      "https://app.example/api/fail",
		Status:   500,
		IsReplay: false,
		RespBody: []byte(`You have an error in your SQL syntax`),
	}); ok {
		t.Fatal("expected IsReplay=false to be ignored by active 5xx corroborator")
	}
	if _, ok := AnalyzeActive5xxDBMSError(traffic.ObservedExchange{
		ID:       "rep-500-generic",
		TaskID:   "42",
		Host:     "app.example",
		Method:   "GET",
		URL:      "https://app.example/api/fail",
		Status:   500,
		IsReplay: true,
		RespBody: []byte(`goroutine 1 [running]: panic: nil pointer dereference`),
	}); ok {
		t.Fatal("expected generic 500 Go panic without DBMS error to be ignored")
	}
}
