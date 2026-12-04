package traffic

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

func TestClassifyReplaySafetyAndAuthStale(t *testing.T) {
	unsafeCases := []struct {
		name        string
		method      string
		url         string
		reqHeaders  []ReplayHeader
		body        []byte
		respHeaders []ReplayHeader
	}{
		{
			name:   "logout path",
			method: http.MethodPost,
			url:    "https://app.example/api/logout",
		},
		{
			name:   "oauth token exchange",
			method: http.MethodPost,
			url:    "https://auth.example/oauth/token",
		},
		{
			name:   "authorization_code grant in form",
			method: http.MethodPost,
			url:    "https://app.example/callback",
			reqHeaders: []ReplayHeader{
				{Name: "Content-Type", Value: "application/x-www-form-urlencoded"},
			},
			body: []byte("grant_type=authorization_code&code=abc"),
		},
		{
			name:   "refresh_token in json",
			method: http.MethodPost,
			url:    "https://app.example/api/session",
			reqHeaders: []ReplayHeader{
				{Name: "Content-Type", Value: "application/json"},
			},
			body: []byte(`{"refresh_token":"rt-123"}`),
		},
		{
			name:   "prior response rotated session cookie",
			method: http.MethodPost,
			url:    "https://app.example/api/profile",
			respHeaders: []ReplayHeader{
				{Name: "Set-Cookie", Value: "session_id=xyz; HttpOnly; Path=/"},
			},
		},
	}

	for _, tc := range unsafeCases {
		v := ClassifyReplaySafety(tc.method, tc.url, tc.reqHeaders, tc.body, tc.respHeaders)
		if v.Safe {
			t.Errorf("%s: expected Safe=false, got %+v", tc.name, v)
		}
	}

	safe := ClassifyReplaySafety(http.MethodPost, "https://app.example/api/items/42",
		[]ReplayHeader{{Name: "X-CSRF-Token", Value: "t1"}, {Name: "Content-Type", Value: "application/json"}},
		[]byte(`{"title":"test","_csrf":"abc"}`),
		nil,
	)
	if !safe.Safe {
		t.Fatalf("expected normal item update with CSRF to be Safe=true, got %+v", safe)
	}
	if len(safe.SingleUseFields) < 2 {
		t.Fatalf("expected rotating CSRF fields extracted, got %+v", safe.SingleUseFields)
	}

	// EnforceSafety rejects unsafe replay before hitting network or proxy.
	var tr *Traffic
	_, err := tr.Replay(context.Background(), ReplayRequest{
		Method:        http.MethodPost,
		URL:           "https://app.example/oauth/token",
		Body:          []byte("grant_type=refresh_token"),
		EnforceSafety: true,
	})
	if !errors.Is(err, ErrReplayUnsafe) {
		t.Fatalf("expected ErrReplayUnsafe, got %v", err)
	}

	if !IsAuthStale(401, nil, nil) {
		t.Error("expected 401 -> AuthStale=true")
	}
	if !IsAuthStale(302, []ReplayHeader{{Name: "Location", Value: "https://app.example/login?next=/"}}, nil) {
		t.Error("expected redirect to /login -> AuthStale=true")
	}
	if !IsAuthStale(200, nil, []byte(`<html><body><form action="/login"><input type="password"/></form>Sign in</body></html>`)) {
		t.Error("expected HTML login form -> AuthStale=true")
	}
	if IsAuthStale(200, nil, []byte(`{"id":42,"email":"victim@example.com"}`)) {
		t.Error("unexpected AuthStale=true on JSON payload")
	}
}

func TestClassifyReplaySafetyInvariantCounterexamples(t *testing.T) {
	cases := []struct {
		name    string
		method  string
		rawURL  string
		headers []ReplayHeader
		body    []byte
	}{
		{"case-insensitive grant_type body", http.MethodPost, "https://app.example/token", []ReplayHeader{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}, []byte("Grant_Type=refresh_token")},
		{"HPP second grant_type value", http.MethodPost, "https://app.example/token", []ReplayHeader{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}, []byte("grant_type=client_credentials&grant_type=refresh_token")},
		{"malformed percent escape partial form", http.MethodPost, "https://app.example/api/exchange", []ReplayHeader{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}, []byte("note=100%&refresh_token=rt_live_123")},
		{"nested JSON single-use token", http.MethodPost, "https://app.example/graphql", []ReplayHeader{{Name: "Content-Type", Value: "application/json"}}, []byte(`{"query":"mutation{refresh}","variables":{"refresh_token":"rt_123","grant_type":"refresh_token"}}`)},
		{"matrix param logout path", http.MethodPost, "https://app.example/logout;jsessionid=ABC123", nil, nil},
	}
	for _, tc := range cases {
		v := ClassifyReplaySafety(tc.method, tc.rawURL, tc.headers, tc.body, nil)
		if v.Safe {
			t.Errorf("%s: expected Safe=false, got %+v", tc.name, v)
		}
	}
}
