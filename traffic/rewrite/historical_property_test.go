package rewrite

import (
	"testing"
	"testing/quick"
)

// Property tests & fuzz targets for historical bug fixes in traffic/rewrite/:
// - 8474131, 97f081e: Rewrite URL & header safety (no scheme/host hijack, bounded expansion)

func TestProperty_ParsePathQueryNeverAllowsExternalHost(t *testing.T) {
	prop := func(host, p string) bool {
		if host == "" {
			return true
		}
		for _, bad := range []string{"//" + host + "/" + p, "http://" + host + "/" + p, "https://" + host + "/" + p} {
			if _, ok := parsePathQuery(bad); ok {
				return false
			}
		}
		return true
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 200}); err != nil {
		t.Fatalf("parsePathQuery host-isolation property violated: %v", err)
	}
}

func FuzzRewriteParsePathQuery(f *testing.F) {
	f.Add("//evil.example/pwn")
	f.Add("/safe/path?a=1")
	f.Fuzz(func(t *testing.T, raw string) {
		u, ok := parsePathQuery(raw)
		if ok && (u.Host != "" || u.Scheme != "" || (len(u.Path) >= 2 && u.Path[0] == '/' && u.Path[1] == '/')) {
			t.Fatalf("parsePathQuery(%q) returned unsafe URL %+v", raw, u)
		}
	})
}
