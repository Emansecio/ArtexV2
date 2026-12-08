package mcphttp

import (
	"net/url"
	"testing"
	"testing/quick"
)

// Property tests for historical bug fixes in mcphttp:
// - 7cd9faf: Legacy SSE endpoint same-origin confinement (scheme, host, effective port)

func TestProperty_SameOriginBlocksCrossOriginEndpoints(t *testing.T) {
	base, err := url.Parse("https://mcp.internal.example/sse")
	if err != nil {
		t.Fatal(err)
	}
	// Default port equivalence (443 == "") must hold.
	same443, _ := url.Parse("https://mcp.internal.example:443/messages")
	if !sameOrigin(base, same443) {
		t.Fatal("sameOrigin rejected explicit default port 443")
	}
	// Cross-scheme, cross-host, cross-port must always be rejected.
	bad := []string{
		"http://mcp.internal.example/messages",
		"https://mcp.internal.example:8443/messages",
		"https://evil.example/messages",
		"https://mcp.internal.example.evil.example/messages",
	}
	for _, raw := range bad {
		u, _ := url.Parse(raw)
		if sameOrigin(base, u) {
			t.Fatalf("commit 7cd9faf property violated: cross-origin %q accepted", raw)
		}
	}

	prop := func(path string) bool {
		if path == "" {
			return true
		}
		ref, err := url.Parse(path)
		if err != nil {
			return true
		}
		resolved := base.ResolveReference(ref)
		if resolved.Scheme != base.Scheme || resolved.Hostname() != base.Hostname() {
			return !sameOrigin(base, resolved)
		}
		return true
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 300}); err != nil {
		t.Fatalf("commit 7cd9faf property violated: %v", err)
	}
}

func FuzzMCPSSEEndpointSameOrigin(f *testing.F) {
	base, _ := url.Parse("https://mcp.example.com:8443/sse")
	f.Add("/messages?id=1")
	f.Add("//evil.com/messages")
	f.Add("http://mcp.example.com:8443/messages")
	f.Add("https://user@evil.com/messages")
	f.Fuzz(func(t *testing.T, candidate string) {
		ref, err := url.Parse(candidate)
		if err != nil {
			return
		}
		abs := base.ResolveReference(ref)
		if sameOrigin(base, abs) {
			if abs.Scheme != "https" || abs.Hostname() != "mcp.example.com" || abs.Port() != "8443" {
				t.Fatalf("sameOrigin allowed cross-origin %q from candidate %q", abs.String(), candidate)
			}
		}
	})
}
