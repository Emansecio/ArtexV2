package traffic

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestDistillJSONPreservesSensitiveKeysAndCollapsesArrays(t *testing.T) {
	raw := []byte(`{
		"meta": {"total": 42, "trace": "abc-xyz-999", "ok": true},
		"users": [
			{
				"id": 7,
				"user_id": "usr_777",
				"role": "admin",
				"admin": true,
				"token": "tok_secret_123",
				"secret": "s3cr3t",
				"api_key": "k_live",
				"email": "alice@example.com",
				"auth": "bearer",
				"tenant": "acme",
				"displayName": "Alice Smith",
				"age": 31,
				"verified": false,
				"nested": {"a": {"b": {"c": {"d": {"e": {"f": "too-deep"}}}}}}
			},
			{"id": 8, "displayName": "Bob"},
			{"id": 9, "displayName": "Carol"}
		]
	}`)

	out := DistillBody("application/json", raw, "", 4000)

	for _, want := range []string{
		`"... +2 items"`,
		`"total":"int"`,
		`"trace":"string"`,
		`"ok":"bool"`,
		`"displayName":"string"`,
		`"age":"int"`,
		`"verified":"bool"`,
		`"id":7`,
		`"user_id":"usr_777"`,
		`"role":"admin"`,
		`"admin":true`,
		`"token":"tok_secret_123"`,
		`"secret":"s3cr3t"`,
		`"api_key":"k_live"`,
		`"email":"alice@example.com"`,
		`"auth":"bearer"`,
		`"tenant":"acme"`,
		`"..."`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("distilled JSON missing %q:\n%s", want, out)
		}
	}
	for _, stripped := range []string{"Alice Smith", "Bob", "Carol", "too-deep"} {
		if strings.Contains(out, stripped) {
			t.Fatalf("distilled JSON leaked non-sensitive/deep value %q:\n%s", stripped, out)
		}
	}
}

func TestDistillHTMLStripsNoiseExtractsFormsRoutesAndReflectionContexts(t *testing.T) {
	canary := "ARTEX_PROBE_9182"
	htmlBody := []byte(`<!doctype html>
<html>
<head>
  <title>Admin Portal</title>
  <style>body { color: red; background: #fff; } .huge-css { margin: 0; }</style>
  <script src="https://cdn.example.com/jquery-3.7.1.min.js"></script>
  <script src="/assets/app.js"></script>
</head>
<body>
  <!-- TODO: remove debug /api/internal/export -->
  <svg width="100" height="100"><circle cx="50" cy="50" r="40"/></svg>
  <form method="POST" action="/api/v1/profile">
    <input type="hidden" name="_csrf" value="csrf123">
    <input type="text" name="username" value="` + canary + `">
    <select name="role"><option>user</option></select>
  </form>
  <a href="/api/v1/users/me">Profile</a>
  <p>Welcome back, ` + canary + `</p>
  <script>
    const q = "` + canary + `";
    fetch("/api/v2/admin/audit");
  </script>
</body>
</html>`)

	out := DistillBody("text/html; charset=utf-8", htmlBody, canary, 4000)

	for _, want := range []string{
		"TITLE: Admin Portal",
		"attribute_input_value",
		"html_body_text",
		"script_inline",
		"form[POST /api/v1/profile]",
		"username(text)",
		"role(select)",
		"/api/v1/users/me",
		"/api/v2/admin/audit",
		"/assets/app.js",
		"TODO: remove debug /api/internal/export",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("distilled HTML missing %q:\n%s", want, out)
		}
	}
	for _, stripped := range []string{".huge-css", "<circle", "jquery-3.7.1.min.js"} {
		if strings.Contains(out, stripped) {
			t.Fatalf("distilled HTML kept stripped noise %q:\n%s", stripped, out)
		}
	}
}

func TestTrafficGetDistilledViewPreservesBlobTrailer(t *testing.T) {
	tr, _ := openTraffic(t)
	u, _ := url.Parse("https://distill.example.test/api/users")

	items := make([]map[string]any, 0, 10)
	for i := range 10 {
		items = append(items, map[string]any{
			"id":    i + 1,
			"email": "user@example.test",
			"bio":   strings.Repeat("lorem-ipsum-", 3000),
		})
	}
	bigJSON, _ := json.Marshal(map[string]any{"items": items})

	notifier := newRecordResultNotifier()
	tr.recordViewsWithMeta(
		requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{"Authorization": {"Bearer tok"}}},
		responseView{status: 200, header: http.Header{"Content-Type": {"application/json"}}, body: bigJSON},
		nil,
		recordMeta{taskID: "12", notifier: notifier},
	)
	id := <-notifier.ch
	if id == "" {
		t.Fatal("failed to record spilled JSON exchange")
	}

	out, isErr := callToolWithOpts(t, tr, ToolOptions{}, context.Background(), "traffic_get", `{"id":"`+id+`","view":"distilled"}`)
	if isErr {
		t.Fatalf("traffic_get distilled error: %s", out)
	}
	if !strings.Contains(out, "@blob sha256:") {
		t.Fatalf("distilled view lost @blob sha256 trailer:\n%s", out)
	}

	// Ensure existing compact/full/headers_only views still work alongside distilled.
	for _, v := range []string{"compact", "full", "headers_only", "distilled"} {
		resOut, resErr := callToolWithOpts(t, tr, ToolOptions{}, context.Background(), "traffic_get", `{"id":"`+id+`","view":"`+v+`"}`)
		if resErr || resOut == "" {
			t.Fatalf("view %s failed: err=%v out=%q", v, resErr, resOut)
		}
	}
}
