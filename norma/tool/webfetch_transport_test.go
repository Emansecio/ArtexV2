package tool

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

type stubRoundTripper struct{}

func (stubRoundTripper) RoundTrip(*http.Request) (*http.Response, error) { return nil, nil }

func TestNewFetchClientTransportTimeouts(t *testing.T) {
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	_ = os.WriteFile(caPath, []byte("not-a-cert"), 0o600)

	checkTransport := func(t *testing.T, cfg WebFetchConfig) {
		t.Helper()
		c := newFetchClient(cfg)
		tr, ok := c.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("%+v: want *http.Transport, got %T", cfg, c.Transport)
		}
		if tr.IdleConnTimeout <= 0 {
			t.Errorf("%+v: IdleConnTimeout = %v, want > 0", cfg, tr.IdleConnTimeout)
		}
		if tr.TLSHandshakeTimeout <= 0 {
			t.Errorf("%+v: TLSHandshakeTimeout = %v, want > 0", cfg, tr.TLSHandshakeTimeout)
		}
		if tr.ExpectContinueTimeout <= 0 {
			t.Errorf("%+v: ExpectContinueTimeout = %v, want > 0", cfg, tr.ExpectContinueTimeout)
		}
		if tr.MaxIdleConns <= 0 {
			t.Errorf("%+v: MaxIdleConns = %d, want > 0", cfg, tr.MaxIdleConns)
		}
		if !tr.ForceAttemptHTTP2 {
			t.Errorf("%+v: ForceAttemptHTTP2 = false, want true", cfg)
		}
	}

	for _, cfg := range []WebFetchConfig{
		{Proxy: "http://127.0.0.1:1"},
		{InsecureTLS: true},
		{CACert: caPath},
	} {
		checkTransport(t, cfg)
	}

	// Verify fallback when http.DefaultTransport is not *http.Transport.
	orig := http.DefaultTransport
	http.DefaultTransport = stubRoundTripper{}
	t.Cleanup(func() { http.DefaultTransport = orig })
	checkTransport(t, WebFetchConfig{Proxy: "http://127.0.0.1:1"})
}

func TestWebSearchProbeDisablesKeepAlives(t *testing.T) {
	var gotConnClose bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Close || r.Header.Get("Connection") == "close" {
			gotConnClose = true
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"content":[{"type":"text","text":"[]"}]}`))
	}))
	defer srv.Close()

	// Use deepseek backend pointing at srv.URL with InsecureTLS so WebSearchProbe
	// builds a dedicated *http.Transport and hits srv directly over plain HTTP.
	_, _ = WebSearchProbe(context.Background(), WebSearchConfig{
		Backend:         "deepseek",
		DeepSeekAPIKey:  "test-key",
		DeepSeekBaseURL: srv.URL,
		DeepSeekModel:   "deepseek-chat",
		InsecureTLS:     true,
	}, "test query", 1)
	if !gotConnClose {
		t.Fatalf("expected WebSearchProbe dedicated transport to disable keep-alives (Connection: close)")
	}
}
