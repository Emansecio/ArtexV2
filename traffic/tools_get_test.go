package traffic

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestRenderExchangeViewModesAndGrepOverBlob(t *testing.T) {
	reqRaw := "POST /api/items HTTP/1.1\nHost: api.example.test\nAuthorization: Bearer secret-jwt\nX-Request-Id: req-noise-123\nDate: Mon, 01 Jan 2026 00:00:00 GMT\nContent-Type: application/json\n\n{\"items\":[{\"id\":1,\"name\":\"a\"},{\"id\":2,\"name\":\"b\"},{\"id\":3,\"name\":\"c\"},{\"id\":4,\"name\":\"d\"}]}"
	respRaw := "HTTP 200\nContent-Type: application/json\nSet-Cookie: sid=abc; HttpOnly\nCF-RAY: 999-SJC\nServer-Timing: edge;dur=12\nETag: \"v1\"\nAccess-Control-Allow-Origin: *\n\n{\"users\":[{\"id\":1,\"role\":\"admin\"},{\"id\":2,\"role\":\"user\"},{\"id\":3,\"role\":\"guest\"}]}"

	// 1. Compact view strips infra headers, keeps auth/security headers, collapses JSON arrays.
	compact, err := RenderExchangeView(reqRaw, respRaw, GetOptions{View: GetViewCompact})
	if err != nil {
		t.Fatalf("RenderExchangeView(compact): %v", err)
	}
	for _, stripped := range []string{"X-Request-Id:", "Date:", "CF-RAY:", "Server-Timing:", "ETag:"} {
		if strings.Contains(compact, stripped) {
			t.Errorf("compact view kept noisy header %s:\n%s", stripped, compact)
		}
	}
	for _, kept := range []string{"Authorization: Bearer secret-jwt", "Set-Cookie: sid=abc; HttpOnly", "Access-Control-Allow-Origin: *", `"_array_len":4`, `"_array_len":3`, `"_sample_item"`} {
		if !strings.Contains(compact, kept) {
			t.Errorf("compact view missing %q:\n%s", kept, compact)
		}
	}

	// 2. Full view preserves all headers and full JSON arrays.
	full, err := RenderExchangeView(reqRaw, respRaw, GetOptions{View: GetViewFull})
	if err != nil {
		t.Fatalf("RenderExchangeView(full): %v", err)
	}
	for _, kept := range []string{"CF-RAY: 999-SJC", `"name":"d"`, `"role":"guest"`} {
		if !strings.Contains(full, kept) {
			t.Errorf("full view missing %q:\n%s", kept, full)
		}
	}

	// 3. Headers-only view omits bodies.
	hdrOnly, err := RenderExchangeView(reqRaw, respRaw, GetOptions{View: GetViewHeadersOnly})
	if err != nil {
		t.Fatalf("RenderExchangeView(headers_only): %v", err)
	}
	if strings.Contains(hdrOnly, `"items"`) || strings.Contains(hdrOnly, `"users"`) {
		t.Fatalf("headers_only view leaked body:\n%s", hdrOnly)
	}
	if !strings.Contains(hdrOnly, "Authorization: Bearer secret-jwt") || !strings.Contains(hdrOnly, "Set-Cookie: sid=abc") {
		t.Fatalf("headers_only view missing expected headers:\n%s", hdrOnly)
	}

	// 4. Server-side grep_regex across a spilled blob (> maxInlineBody) via traffic_get tool.
	tr, _ := openTraffic(t)
	needle := "CRITICAL_STACK_TRACE_TOKEN_7741"
	bigBody := []byte(strings.Repeat("padding-line-0123456789\n", maxInlineBody/24+500) + "ERROR: " + needle + " at line 42\n")
	u, _ := url.Parse("https://blob.example.test/debug")
	notifier := newRecordResultNotifier()
	tr.recordViewsWithMeta(
		requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{"Accept": []string{"text/plain"}}},
		responseView{status: 500, header: http.Header{"Content-Type": []string{"text/plain"}}, body: bigBody},
		nil,
		recordMeta{taskID: "5", notifier: notifier},
	)
	id := <-notifier.ch
	if id == "" {
		t.Fatal("failed to record blob exchange")
	}

	argsJSON, _ := json.Marshal(GetOptions{
		ID:           id,
		GrepRegex:    `CRITICAL_STACK_TRACE_TOKEN_\d+`,
		ContextChars: 40,
	})
	out, isErr := callToolWithOpts(t, tr, ToolOptions{}, context.Background(), "traffic_get", string(argsJSON))
	if isErr {
		t.Fatalf("traffic_get grep_regex error: %s", out)
	}
	if !strings.Contains(out, "=== RESPONSE MATCHES ===") || !strings.Contains(out, needle) {
		t.Fatalf("grep_regex over spilled blob did not return needle:\n%s", out)
	}
	if len(out) > 500 {
		t.Fatalf("grep_regex output unexpectedly large (%d chars), expected concise snippet", len(out))
	}

	// Invalid regex returns clean tool error.
	badOut, isErr := callToolWithOpts(t, tr, ToolOptions{}, context.Background(), "traffic_get", `{"id":"`+id+`","grep_regex":"[unclosed"}`)
	if !isErr || !strings.Contains(badOut, "invalid grep_regex") {
		t.Fatalf("expected invalid regex error, got isErr=%v out=%q", isErr, badOut)
	}

	// Zero *Traffic fails cleanly without panicking.
	zeroOut, isErr := callToolWithOpts(t, &Traffic{}, ToolOptions{}, context.Background(), "traffic_get", `{"id":"any"}`)
	if !isErr || !strings.Contains(zeroOut, "unavailable") {
		t.Fatalf("expected unavailable error on zero Traffic, got isErr=%v out=%q", isErr, zeroOut)
	}

	// 5. Spilled >256KiB text/JSON body must preserve @blob sha256 pointer in both compact and full views.
	bigJSON := `{"token":"` + strings.Repeat("A", maxInlineBody+2000) + `"}`
	notifier2 := newRecordResultNotifier()
	tr.recordViewsWithMeta(
		requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{}},
		responseView{status: 200, header: http.Header{"Content-Type": []string{"application/json"}}, body: []byte(bigJSON)},
		nil,
		recordMeta{taskID: "5", notifier: notifier2},
	)
	bigID := <-notifier2.ch
	for _, view := range []string{"compact", "full"} {
		outView, errView := callToolWithOpts(t, tr, ToolOptions{}, context.Background(), "traffic_get", `{"id":"`+bigID+`","view":"`+view+`"}`)
		if errView || !strings.Contains(outView, "@blob sha256:") {
			t.Fatalf("view=%s lost @blob sha256 pointer: isErr=%v len=%d", view, errView, len(outView))
		}
	}

	// 6. Minified 1MiB single-line response grep_regex output stays bounded (< 32 KiB).
	singleLine := strings.Repeat("x", 1024) + "secret=" + strings.Repeat("y", 1024*1024)
	grepOut, err := RenderExchangeView("GET / HTTP/1.1", "HTTP/1.1 200 OK\n\n"+singleLine, GetOptions{GrepRegex: "secret=.*"})
	if err != nil {
		t.Fatal(err)
	}
	if len(grepOut) > 32*1024 || !strings.Contains(grepOut, "[truncated]") {
		t.Fatalf("single-line grep_regex unbounded: len=%d", len(grepOut))
	}
}
