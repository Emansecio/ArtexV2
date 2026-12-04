package traffic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestReplayCSRFFormAndHeaderRefresh(t *testing.T) {
	var tokenSeq atomic.Int32
	var getAuthSeen, getCookieSeen string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/form":
			getAuthSeen = r.Header.Get("Authorization")
			getCookieSeen = r.Header.Get("Cookie")
			n := tokenSeq.Add(1)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = fmt.Fprintf(w, `<html><head><meta name="csrf-token" content="meta-fresh-%d"></head><body><form method="post"><input type="hidden" name="_csrf" value="form-fresh-%d"></form></body></html>`, n, n)
		case "/submit":
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"header_csrf": r.Header.Get("X-CSRF-Token"),
				"body":        string(body),
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	tr, _, _ := startProxy(t)
	res, err := tr.Replay(t.Context(), ReplayRequest{
		Method:        http.MethodPost,
		URL:           srv.URL + "/submit",
		CSRFSourceURL: srv.URL + "/form",
		RefreshCSRF:   true,
		EnforceSafety: true,
		Headers: []ReplayHeader{
			{Name: "Authorization", Value: "Bearer secret-jwt"},
			{Name: "Cookie", Value: "session=sess-1"},
			{Name: "X-CSRF-Token", Value: "stale-meta"},
			{Name: "Content-Type", Value: "application/x-www-form-urlencoded"},
		},
		Body: []byte("_csrf=stale-form&item=widget"),
	})
	if err != nil {
		t.Fatalf("Replay failed: %v", err)
	}
	if res.Status != http.StatusOK {
		t.Fatalf("expected 200, got %d", res.Status)
	}
	if getAuthSeen != "Bearer secret-jwt" || getCookieSeen != "session=sess-1" {
		t.Fatalf("GET did not forward auth/cookie headers: auth=%q cookie=%q", getAuthSeen, getCookieSeen)
	}

	var got struct {
		HeaderCSRF string `json:"header_csrf"`
		Body       string `json:"body"`
	}
	if err := json.Unmarshal(res.Body, &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got.HeaderCSRF != "meta-fresh-1" {
		t.Fatalf("expected X-CSRF-Token=meta-fresh-1, got %q", got.HeaderCSRF)
	}
	vals, err := url.ParseQuery(got.Body)
	if err != nil {
		t.Fatalf("parse form body: %v", err)
	}
	if vals.Get("_csrf") != "form-fresh-1" || vals.Get("item") != "widget" {
		t.Fatalf("expected _csrf=form-fresh-1 and item=widget, got %v", vals)
	}
}

func TestReplayCSRFJSONAndSetCookieFallbackToReqURL(t *testing.T) {
	var seenCookie, seenXSRF, seenBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			http.SetCookie(w, &http.Cookie{Name: "XSRF-TOKEN", Value: "cookie-fresh-77", Path: "/"})
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><input name="authenticity_token" value="auth-fresh-77"></html>`))
		case http.MethodPost:
			b, _ := io.ReadAll(r.Body)
			seenCookie = r.Header.Get("Cookie")
			seenXSRF = r.Header.Get("X-XSRF-Token")
			seenBody = string(b)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()

	req := ReplayRequest{
		Method:      http.MethodPost,
		URL:         srv.URL + "/api/items",
		RefreshCSRF: true,
		Headers: []ReplayHeader{
			{Name: "Cookie", Value: "session=s1; XSRF-TOKEN=stale-cookie"},
			{Name: "X-XSRF-Token", Value: "stale-xsrf"},
			{Name: "Content-Type", Value: "application/json"},
		},
		Body: []byte(`{"authenticity_token":"stale-auth","nested":{"csrf_token":"stale-nested"},"id":9007199254740993,"url":"http://example.com/?a=1&b=2"}`),
	}
	updated := RefreshReplayCSRF(context.Background(), req, srv.Client())
	// Send using updated request to verify exact wire payload.
	httpReq, err := http.NewRequestWithContext(context.Background(), updated.Method, updated.URL, strings.NewReader(string(updated.Body)))
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range updated.Headers {
		httpReq.Header.Add(h.Name, h.Value)
	}
	resp, err := srv.Client().Do(httpReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	if seenCookie != "session=s1; XSRF-TOKEN=cookie-fresh-77" {
		t.Fatalf("unexpected Cookie header: %q", seenCookie)
	}
	if seenXSRF != "cookie-fresh-77" {
		t.Fatalf("unexpected X-XSRF-Token header: %q", seenXSRF)
	}
	if !strings.Contains(seenBody, `"authenticity_token":"auth-fresh-77"`) {
		t.Fatalf("expected refreshed authenticity_token in JSON body, got %s", seenBody)
	}
	if !strings.Contains(seenBody, `9007199254740993`) {
		t.Fatalf("expected 64-bit int preserved in JSON body, got %s", seenBody)
	}
	if !strings.Contains(seenBody, `http://example.com/?a=1&b=2`) {
		t.Fatalf("expected unescaped URL preserved in JSON body, got %s", seenBody)
	}
	if !strings.Contains(seenBody, `"csrf_token":"auth-fresh-77"`) {
		t.Fatalf("expected nested csrf_token refreshed via fallback, got %s", seenBody)
	}
}

func TestReplayCSRFFailOpenAndSafetyGuards(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/error":
			w.WriteHeader(http.StatusInternalServerError)
		case "/no-token":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body>hello</body></html>`))
		case "/login":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><form action="/login"><input type="password" name="pw"><input type="hidden" name="_csrf" value="login-only"></form>Sign in</body></html>`))
		case "/slow":
			time.Sleep(200 * time.Millisecond)
			_, _ = w.Write([]byte(`<input name="_csrf" value="late">`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	orig := ReplayRequest{
		Method:      http.MethodPost,
		URL:         srv.URL + "/submit",
		RefreshCSRF: true,
		Headers: []ReplayHeader{
			{Name: "X-CSRF-Token", Value: "keep-me"},
			{Name: "Content-Type", Value: "application/x-www-form-urlencoded"},
		},
		Body: []byte("_csrf=keep-body&k=v"),
	}

	for _, path := range []string{"/error", "/no-token", "/login"} {
		req := orig
		req.CSRFSourceURL = srv.URL + path
		got := RefreshReplayCSRF(context.Background(), req, srv.Client())
		if got.Headers[0].Value != "keep-me" || string(got.Body) != "_csrf=keep-body&k=v" {
			t.Fatalf("path %s should fail open and keep original request, got headers=%+v body=%q", path, got.Headers, string(got.Body))
		}
	}

	// Short context deadline fails open cleanly.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	slowReq := orig
	slowReq.CSRFSourceURL = srv.URL + "/slow"
	gotSlow := RefreshReplayCSRF(ctx, slowReq, srv.Client())
	if gotSlow.Headers[0].Value != "keep-me" || string(gotSlow.Body) != "_csrf=keep-body&k=v" {
		t.Fatalf("slow fetch should fail open, got %+v", gotSlow)
	}

	// EnforceSafety blocks unsafe CSRFSourceURL before issuing GET.
	beforeHits := hits.Load()
	unsafeSource := orig
	unsafeSource.EnforceSafety = true
	unsafeSource.CSRFSourceURL = srv.URL + "/logout"
	gotUnsafeSrc := RefreshReplayCSRF(context.Background(), unsafeSource, srv.Client())
	if hits.Load() != beforeHits {
		t.Fatalf("EnforceSafety should block GET to /logout")
	}
	if gotUnsafeSrc.Headers[0].Value != "keep-me" {
		t.Fatalf("expected original request unchanged when CSRFSourceURL blocked")
	}

	// EnforceSafety blocks unsafe replay target before CSRF refresh or send.
	tr, _, _ := startProxy(t)
	beforeHits = hits.Load()
	_, err := tr.Replay(context.Background(), ReplayRequest{
		Method:        http.MethodPost,
		URL:           srv.URL + "/oauth/token",
		CSRFSourceURL: srv.URL + "/no-token",
		RefreshCSRF:   true,
		EnforceSafety: true,
		Headers:       []ReplayHeader{{Name: "X-CSRF-Token", Value: "old"}},
		Body:          []byte("grant_type=refresh_token"),
	})
	if !errors.Is(err, ErrReplayUnsafe) {
		t.Fatalf("expected ErrReplayUnsafe, got %v", err)
	}
	if hits.Load() != beforeHits {
		t.Fatalf("expected zero network hits when EnforceSafety rejects main request")
	}
}

func TestReplayCSRFNonceAndMetaVariants(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><meta name="xsrf-token" content="xsrf-9"><input name="nonce" value="nonce-9"><input name="__RequestVerificationToken" value="rvt-9"></html>`))
	}))
	defer srv.Close()

	req := ReplayRequest{
		Method:        http.MethodPost,
		URL:           srv.URL + "/action",
		CSRFSourceURL: srv.URL + "/page",
		RefreshCSRF:   true,
		Headers: []ReplayHeader{
			{Name: "X-XSRF-Token", Value: "old-xsrf"},
			{Name: "Content-Type", Value: "application/x-www-form-urlencoded"},
		},
		Body: []byte("nonce=old-nonce&__RequestVerificationToken=old-rvt"),
	}
	got := RefreshReplayCSRF(context.Background(), req, srv.Client())
	if got.Headers[0].Value != "xsrf-9" {
		t.Fatalf("expected X-XSRF-Token=xsrf-9, got %q", got.Headers[0].Value)
	}
	vals, err := url.ParseQuery(string(got.Body))
	if err != nil {
		t.Fatal(err)
	}
	if vals.Get("nonce") != "nonce-9" || vals.Get("__RequestVerificationToken") != "rvt-9" {
		t.Fatalf("unexpected form tokens: %v", vals)
	}
}
