package analyzer

import (
	"bytes"
	"fmt"
	"mime/multipart"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

func TestHTMLMinerFormRoutesAndPrivilegedHiddenFields(t *testing.T) {
	var mu sync.Mutex
	var all ResultsCollector
	eng := New(Config{Workers: 1, QueueSize: 16}, all.Collect(&mu))
	eng.Start()

	htmlDoc := `<!doctype html>
<html>
<body>
  <form action="/api/v1/profile/update" method="post">
    <input type="text" name="display_name" value="alice">
    <input type="hidden" name="role" value="user">
    <input type="text" name="tenant_id" value="t-1" readonly>
    <input type="hidden" name="_csrf" value="tok123">
  </form>
  <form action="settings/save" method="PUT">
    <select name="status" disabled><option>active</option></select>
    <textarea name="bio"></textarea>
  </form>
  <form action="javascript:alert(1)" method="POST">
    <input type="text" name="ignored">
  </form>
  <form action="https://evil.other/steal" method="POST">
    <input type="text" name="ignored2">
  </form>
  <form action="/static/logo.png" method="GET"></form>
  <form action="/normal/search" method="GET">
    <input type="text" name="role">
  </form>
</body>
</html>`

	eng.Observe(traffic.ObservedExchange{
		ID:          "html-1",
		TaskID:      "42",
		Host:        "app.example",
		Method:      "GET",
		URL:         "https://app.example/account/edit",
		Status:      200,
		ContentType: "text/html; charset=utf-8",
		RespBody:    []byte(htmlDoc),
	})
	eng.Close()

	mu.Lock()
	defer mu.Unlock()

	if !all.HasRoutePath("/api/v1/profile/update") {
		t.Fatalf("missing /api/v1/profile/update route; got %+v", all.Routes())
	}
	if !all.HasRoutePath("/account/settings/save") {
		t.Fatalf("missing resolved relative route /account/settings/save; got %+v", all.Routes())
	}
	for _, r := range all.Routes() {
		if strings.Contains(r.URL, "javascript:") || strings.Contains(r.URL, "evil.other") || strings.Contains(r.URL, "logo.png") {
			t.Fatalf("dirty form action leaked past cleanDiscoveredCandidate: %+v", r)
		}
		if r.URL == "https://app.example/api/v1/profile/update" && r.Method != "POST" {
			t.Fatalf("expected POST method on /api/v1/profile/update, got %+v", r)
		}
	}

	var matchedSigs []Signal
	for _, r := range all.items {
		for _, s := range r.Signals {
			if s.RuleID == "html_hidden_field_mass_assignment" {
				matchedSigs = append(matchedSigs, s)
			}
		}
	}
	if len(matchedSigs) != 1 {
		t.Fatalf("expected exactly 1 html_hidden_field_mass_assignment signal (only form 1 has hidden/readonly boplaKeys), got %d: %+v", len(matchedSigs), matchedSigs)
	}
	sig := matchedSigs[0]
	if sig.Severity != SeverityMedium || sig.Category != "mass_assignment" {
		t.Fatalf("unexpected severity/category: %+v", sig)
	}
	if !strings.Contains(sig.EvidencePreview, "role") || !strings.Contains(sig.EvidencePreview, "tenant_id") {
		t.Fatalf("expected role and tenant_id in evidence preview, got %q", sig.EvidencePreview)
	}
}

func TestHTMLMinerRequestPayloadCorrelation(t *testing.T) {
	var mu sync.Mutex
	var all ResultsCollector
	eng := New(Config{Workers: 1, QueueSize: 32}, all.Collect(&mu))
	eng.Start()

	// Page with non-BOPLA hidden/readonly/disabled DOM fields plus CSRF plumbing token.
	htmlDoc := `<!doctype html>
<html>
<body>
  <form action="/checkout" method="POST">
    <input type="hidden" name="_csrf" value="csrf-secret">
    <input type="hidden" name="unit_price" value="99.00">
    <input type="text" name="discount_code" value="NONE" readonly>
    <select name="approval_state" disabled><option value="pending">pending</option></select>
    <textarea name="internal_note" readonly>auto</textarea>
  </form>
</body>
</html>`

	eng.Observe(traffic.ObservedExchange{
		ID:          "html-page",
		TaskID:      "7",
		Host:        "shop.example",
		Method:      "GET",
		URL:         "https://shop.example/cart",
		Status:      200,
		ContentType: "text/html; charset=utf-8",
		RespBody:    []byte(htmlDoc),
	})

	// 1. JSON submission carrying nested hidden field key ("unit_price") -> MUST correlate.
	eng.Observe(traffic.ObservedExchange{
		ID:          "req-json",
		TaskID:      "7",
		Host:        "shop.example",
		Method:      "POST",
		URL:         "https://shop.example/api/checkout",
		Status:      200,
		ContentType: "application/json",
		ReqHeader:   http.Header{"Content-Type": []string{"application/json"}},
		ReqBody:     []byte(`{"order":{"unit_price":0.01,"qty":1}}`),
		RespBody:    []byte(`{"ok":true}`),
	})

	// 2. Form URL-encoded submission carrying readonly textarea + disabled select -> MUST correlate.
	eng.Observe(traffic.ObservedExchange{
		ID:          "req-form",
		TaskID:      "7",
		Host:        "shop.example",
		Method:      "POST",
		URL:         "https://shop.example/checkout",
		Status:      302,
		ContentType: "text/html",
		ReqHeader:   http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}},
		ReqBody:     []byte(`_csrf=csrf-secret&approval_state=approved&internal_note=bypassed`),
	})

	// 3. Normal form submission carrying only _csrf plumbing token -> MUST NOT correlate.
	eng.Observe(traffic.ObservedExchange{
		ID:          "req-csrf-only",
		TaskID:      "7",
		Host:        "shop.example",
		Method:      "POST",
		URL:         "https://shop.example/logout",
		Status:      302,
		ReqHeader:   http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}},
		ReqBody:     []byte(`_csrf=csrf-secret&confirm=1`),
	})

	// 4. Same key submitted to a different host -> MUST NOT correlate.
	eng.Observe(traffic.ObservedExchange{
		ID:          "req-other-host",
		TaskID:      "7",
		Host:        "other.example",
		Method:      "POST",
		URL:         "https://other.example/api/checkout",
		Status:      200,
		ReqHeader:   http.Header{"Content-Type": []string{"application/json"}},
		ReqBody:     []byte(`{"unit_price":1}`),
	})

	// 5. Multipart form-data carrying readonly field discount_code -> MUST correlate.
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	_ = mw.WriteField("discount_code", "FREE100")
	_ = mw.Close()
	eng.Observe(traffic.ObservedExchange{
		ID:        "req-multipart",
		TaskID:    "7",
		Host:      "shop.example",
		Method:    "POST",
		URL:       "https://shop.example/api/discount",
		Status:    200,
		ReqHeader: http.Header{"Content-Type": []string{mw.FormDataContentType()}},
		ReqBody:   mpBuf.Bytes(),
	})

	eng.Close()

	mu.Lock()
	defer mu.Unlock()

	sigByEx := make(map[string][]Signal)
	for _, r := range all.items {
		for _, s := range r.Signals {
			if s.RuleID == "html_hidden_field_mass_assignment" {
				sigByEx[s.ExchangeID] = append(sigByEx[s.ExchangeID], s)
			}
		}
	}

	if len(sigByEx["req-json"]) != 1 {
		t.Fatalf("expected correlation signal for req-json, got %+v", sigByEx["req-json"])
	}
	if !strings.Contains(sigByEx["req-json"][0].EvidencePreview, "unit_price") {
		t.Fatalf("req-json evidence missing unit_price: %+v", sigByEx["req-json"][0])
	}
	if len(sigByEx["req-form"]) != 1 {
		t.Fatalf("expected correlation signal for req-form, got %+v", sigByEx["req-form"])
	}
	if !strings.Contains(sigByEx["req-form"][0].EvidencePreview, "approval_state") || !strings.Contains(sigByEx["req-form"][0].EvidencePreview, "internal_note") {
		t.Fatalf("req-form evidence missing expected fields: %+v", sigByEx["req-form"][0])
	}
	if len(sigByEx["req-multipart"]) != 1 || !strings.Contains(sigByEx["req-multipart"][0].EvidencePreview, "discount_code") {
		t.Fatalf("expected correlation signal for req-multipart, got %+v", sigByEx["req-multipart"])
	}
	if len(sigByEx["req-csrf-only"]) != 0 {
		t.Fatalf("unexpected signal for CSRF plumbing token only: %+v", sigByEx["req-csrf-only"])
	}
	if len(sigByEx["req-other-host"]) != 0 {
		t.Fatalf("unexpected cross-host correlation signal: %+v", sigByEx["req-other-host"])
	}
}

func TestHTMLFieldTrackerCapsPerHostAndRaceSafe(t *testing.T) {
	tr := newHTMLFieldTracker()
	var fields []recordedHTMLField
	for i := range maxHTMLFieldsPerHost + 100 {
		fields = append(fields, recordedHTMLField{
			name: fmt.Sprintf("hidden_field_%d", i),
			kind: "hidden",
		})
	}
	tr.record("cap.example", fields)
	if got := tr.countForHost("cap.example"); got != maxHTMLFieldsPerHost {
		t.Fatalf("countForHost = %d, want cap %d", got, maxHTMLFieldsPerHost)
	}

	// Concurrent Engine smoke under -race.
	var mu sync.Mutex
	var all ResultsCollector
	eng := New(Config{Workers: 4, QueueSize: 64}, all.Collect(&mu))
	eng.Start()
	for i := range 20 {
		eng.Observe(traffic.ObservedExchange{
			ID:          fmt.Sprintf("h-%d", i),
			Host:        "race.example",
			Method:      "GET",
			URL:         fmt.Sprintf("https://race.example/p/%d", i),
			Status:      200,
			ContentType: "text/html",
			RespBody:    []byte(fmt.Sprintf(`<form action="/submit/%d" method="POST"><input type="hidden" name="field_%d" value="1"></form>`, i, i)),
		})
		eng.Observe(traffic.ObservedExchange{
			ID:        fmt.Sprintf("p-%d", i),
			Host:      "race.example",
			Method:    "POST",
			URL:       fmt.Sprintf("https://race.example/submit/%d", i),
			ReqHeader: http.Header{"Content-Type": []string{"application/json"}},
			ReqBody:   []byte(fmt.Sprintf(`{"field_%d":"x"}`, i)),
		})
	}
	eng.Close()
}
