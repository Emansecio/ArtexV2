package agent

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// fakeRT records the request it saw and returns a minimal 200 response.
type fakeRT struct{ seen *http.Request }

func (f *fakeRT) RoundTrip(req *http.Request) (*http.Response, error) {
	f.seen = req
	return &http.Response{
		StatusCode: 200,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("")),
	}, nil
}

func newReq(ctx context.Context) *http.Request {
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://api.example.com/v1/messages", strings.NewReader("{}"))
	return req
}

func TestSessionHeaderInjectedFromContext(t *testing.T) {
	base := &fakeRT{}
	rt := quotaAwareTransport{base: base, sessionHeaderKey: "x-session-id"}
	ctx := transcript.WithSessionID(context.Background(), "conv-42")
	if _, err := rt.RoundTrip(newReq(ctx)); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if got := base.seen.Header.Get("x-session-id"); got != "conv-42" {
		t.Fatalf("x-session-id = %q, want conv-42", got)
	}
}

func TestSessionHeaderSkippedWhenKeyEmpty(t *testing.T) {
	base := &fakeRT{}
	rt := quotaAwareTransport{base: base} // no key configured
	ctx := transcript.WithSessionID(context.Background(), "conv-42")
	if _, err := rt.RoundTrip(newReq(ctx)); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	// The header name is whatever the user would have set; with no key, nothing
	// session-related is added. Assert the common key stays absent.
	if got := base.seen.Header.Get("x-session-id"); got != "" {
		t.Fatalf("unexpected session header %q with empty key", got)
	}
}

func TestSessionHeaderSkippedWhenNoSessionID(t *testing.T) {
	base := &fakeRT{}
	rt := quotaAwareTransport{base: base, sessionHeaderKey: "x-session-id"}
	// Context carries no session id (transcript persistence off).
	if _, err := rt.RoundTrip(newReq(context.Background())); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if got := base.seen.Header.Get("x-session-id"); got != "" {
		t.Fatalf("x-session-id = %q, want empty when no session id on context", got)
	}
}

func TestOpenCodeDefaultSessionHeader(t *testing.T) {
	var seen http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","choices":[{"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}]}`))
	}))
	defer srv.Close()

	for _, tc := range []struct {
		name       string
		cfg        Config
		ctx        context.Context
		wantHeader string
		wantExact  string
	}{
		{
			name:       "opencode-go with context session",
			cfg:        Config{Format: FormatOpenCodeGo, BaseURL: srv.URL, APIKey: "k", Model: "hungerg-free"},
			ctx:        transcript.WithSessionID(context.Background(), "exp1-worker"),
			wantHeader: DefaultOpenCodeSessionHeader,
			wantExact:  "exp1-worker",
		},
		{
			name:       "opencode-go without context session uses fallback",
			cfg:        Config{Format: FormatOpenCodeGo, BaseURL: srv.URL, APIKey: "k", Model: "hungerg-free"},
			ctx:        context.Background(),
			wantHeader: DefaultOpenCodeSessionHeader,
		},
		{
			name:       "opencode-zen defaults to x-opencode-session",
			cfg:        Config{Format: FormatOpenCodeZen, BaseURL: srv.URL, APIKey: "k", Model: "claude-sonnet-4-6"},
			ctx:        transcript.WithSessionID(context.Background(), "zen-42"),
			wantHeader: DefaultOpenCodeSessionHeader,
			wantExact:  "zen-42",
		},
		{
			name:       "explicit SessionHeaderKey override wins",
			cfg:        Config{Format: FormatOpenCodeGo, BaseURL: srv.URL, APIKey: "k", Model: "hungerg-free", SessionHeaderKey: "x-custom-session"},
			ctx:        transcript.WithSessionID(context.Background(), "custom-7"),
			wantHeader: "x-custom-session",
			wantExact:  "custom-7",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen = nil
			prov, err := tc.cfg.NewProvider()
			if err != nil {
				t.Fatalf("NewProvider: %v", err)
			}
			if _, _, _, err := prov.Complete(tc.ctx, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}}); err != nil {
				t.Fatalf("Complete: %v", err)
			}
			got := seen.Get(tc.wantHeader)
			if tc.wantExact != "" && got != tc.wantExact {
				t.Fatalf("%s = %q, want %q", tc.wantHeader, got, tc.wantExact)
			}
			if tc.wantExact == "" && got == "" {
				t.Fatalf("%s was empty, want non-empty fallback session id", tc.wantHeader)
			}
		})
	}
	if !isOpenCodeEndpoint(llm.FormatOpenAI, "https://opencode.ai/zen/go/v1") {
		t.Fatal("expected opencode.ai URL to be detected as OpenCode endpoint")
	}
}
