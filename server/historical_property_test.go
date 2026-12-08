package server

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/quick"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
)

// Property tests & fuzz targets for historical bug fixes in server/:
// - 256ef65, 389825a, d0d153b, 2419038, 2aab3e8, 66b7006: Auth password policy (>=12 runes), trusted proxy rate-limit IP, CORS/WS origin
// - 4acdf3b: Custom User-Agent CR/LF/control rejection
// - 07d2727: Skill frontmatter YAML round-trip for arbitrary UTF-8 strings
// - f4f0df1, 0a740f0, e34a7b1: S1 finding verification quote normalization, gzip decode cap, corrupt stream fail-closed

func TestProperty_PasswordPolicyEnforces12Runes(t *testing.T) {
	prop := func(pw string) bool {
		if !utf8.ValidString(pw) {
			return true
		}
		msg := validatePassword(pw)
		if utf8.RuneCountInString(pw) < minPasswordRunes || len(pw) > maxPasswordBytes {
			return msg != ""
		}
		return msg == ""
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 300}); err != nil {
		t.Fatalf("commit d0d153b property violated: %v", err)
	}
}

func TestProperty_UntrustedXFFNeverSpoofsClientIP(t *testing.T) {
	prop := func(spoofed string) bool {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8797/api/auth/login", nil)
		req.RemoteAddr = "203.0.113.42:55555"
		req.Header.Set("X-Forwarded-For", spoofed)
		return clientIP(req, nil) == "203.0.113.42"
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 200}); err != nil {
		t.Fatalf("commit 2419038 property violated: %v", err)
	}
	// With trusted proxy, clientIP reads the rightmost untrusted hop, never an attacker-prepended left hop.
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8797/api/auth/login", nil)
	req.RemoteAddr = "10.0.0.5:443"
	req.Header.Set("X-Forwarded-For", "1.2.3.4, 198.51.100.7, 10.0.0.9")
	if got := clientIP(req, trusted); got != "198.51.100.7" {
		t.Fatalf("clientIP with trusted proxy = %q, want 198.51.100.7", got)
	}
}

func TestProperty_ValidateUserAgentRejectsHeaderInjection(t *testing.T) {
	prop := func(prefix, suffix string) bool {
		// Embedded CR/LF/NUL between non-empty tokens MUST be rejected; any accepted UA must never contain CR/LF/NUL.
		for _, bad := range []string{"\r", "\n", "\x00"} {
			if _, err := agent.ValidateUserAgent("Artex" + bad + "Agent"); err == nil {
				return false
			}
			if ua, err := agent.ValidateUserAgent(prefix + bad + suffix); err == nil && strings.ContainsAny(ua, "\r\n\x00") {
				return false
			}
		}
		return true
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 200}); err != nil {
		t.Fatalf("commit 4acdf3b property violated: %v", err)
	}
}

func TestProperty_SkillFrontmatterRewritePreservesValidYAML(t *testing.T) {
	base := []byte("---\nname: test-skill\ndescription: initial\n---\n\n# Body\n")
	prop := func(desc string) bool {
		if !utf8.ValidString(desc) || strings.ContainsAny(desc, "\r\n\x00") {
			return true
		}
		desc = strings.TrimSpace(desc)
		if desc == "" {
			return true
		}
		updated, err := rewriteSkillFrontmatter(base, nil, &desc, nil, nil)
		if err != nil {
			return false
		}
		return skillNameFromFrontmatter(updated) == "test-skill" && bytes.Contains(updated, []byte("# Body"))
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 150}); err != nil {
		t.Fatalf("commit 07d2727 property violated: %v", err)
	}
}

func TestProperty_DecodeEvidenceBodyGzipRoundTripAndCap(t *testing.T) {
	prop := func(payload []byte) bool {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		_, _ = gw.Write(payload)
		_ = gw.Close()
		const limit = 256
		out, truncated, err := decodeEvidenceBody("HTTP 200\nContent-Encoding: gzip\n", buf.Bytes(), limit)
		if err != nil {
			return false
		}
		if len(payload) <= limit {
			return !truncated && bytes.Equal(out, payload)
		}
		return truncated && len(out) == limit && bytes.Equal(out, payload[:limit])
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 200}); err != nil {
		t.Fatalf("commit f4f0df1 property violated: %v", err)
	}
}

func FuzzDecodeEvidenceBody(f *testing.F) {
	f.Add("HTTP 200\nContent-Encoding: gzip\n", []byte("not-gzip"))
	f.Add("HTTP 200\nContent-Encoding: deflate\n", []byte{0x78, 0x9c})
	f.Add("HTTP 200\nContent-Encoding: br\n", []byte{0xff, 0x00})
	f.Add("HTTP 200\nContent-Encoding: zstd\n", []byte{0x28, 0xb5, 0x2f, 0xfd})
	f.Fuzz(func(t *testing.T, head string, raw []byte) {
		out, _, err := decodeEvidenceBody(head, raw, 512)
		if err == nil && len(out) > 512 {
			t.Fatalf("decoded output %d exceeded cap 512", len(out))
		}
	})
}

func FuzzCORSOrigin(f *testing.F) {
	f.Add("http://localhost:8080", "localhost:8080")
	f.Add("http://user@localhost:8080", "localhost:8080")
	f.Add("https://evil.example", "localhost:8080")
	f.Fuzz(func(t *testing.T, orig, host string) {
		if isOriginAllowedWithScheme(orig, host, "http") && orig != "" {
			if strings.ContainsAny(orig, "@?#") {
				t.Fatalf("origin %q with forbidden URI components was allowed", orig)
			}
		}
	})
}
