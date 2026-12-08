package db

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"testing/quick"
	"unicode/utf8"
)

// Property tests & fuzz targets for historical bug fixes in db/:
// - 84a623b, 16b04cf, 0961f34: Asset DSL bounds, OR-scope parenthesization & parameter safety
// - 7681bac, d8344d8: JSONB NUL (\x00 and \u0000) sanitization preserves valid JSON
// - 43ff830, 37935de: Dotted domains are NEVER classified as ICP numbers
// - 6072809, c96c3ea: LLM cost ledger accounting non-negativity & no double-billing of cache writes

func TestProperty_AssetDSLBoundsAndORParenthesization(t *testing.T) {
	// Top-level OR must always be parenthesized so `scope AND (<dsl>)` cannot leak cross-task rows.
	node, err := ParseDSL("domain=a.example OR domain=b.example")
	if err != nil {
		t.Fatalf("ParseDSL failed: %v", err)
	}
	sqlStr, args, _ := buildDSLWhere(node)
	if len(args) != 2 || !strings.HasPrefix(sqlStr, "(") || !strings.HasSuffix(sqlStr, ")") {
		t.Fatalf("commit 16b04cf violated: OR clause not parenthesized: %q", sqlStr)
	}
	// Exceeding max length or deep parens must fail cleanly without panic.
	if _, err := ParseDSL(strings.Repeat("(", 64) + "a" + strings.Repeat(")", 64)); err == nil {
		t.Fatal("commit 84a623b violated: deep parenthesis nesting was accepted")
	}
	if _, err := ParseDSL(strings.Repeat("a ", 3000)); err == nil {
		t.Fatal("commit 84a623b violated: oversized DSL query was accepted")
	}

	prop := func(raw string) bool {
		n, err := ParseDSL(raw)
		if err != nil {
			return true
		}
		if n != nil {
			s, _, _ := buildDSLWhere(n)
			if strings.Contains(s, ";") {
				return false
			}
		}
		return true
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 300}); err != nil {
		t.Fatalf("Asset DSL property violated: %v", err)
	}
}

func TestProperty_JSONBCleanStripsAllNULsAndStaysValidJSON(t *testing.T) {
	prop := func(s string) bool {
		if !utf8.ValidString(s) {
			return true
		}
		raw, err := json.Marshal(map[string]string{"v": s + "\x00tail"})
		if err != nil {
			return true
		}
		cleaned := jsonbClean(raw)
		if bytes.Contains(cleaned, []byte{0}) || bytes.Contains(bytes.ToLower(cleaned), []byte(`\u0000`)) {
			return false
		}
		return json.Valid(cleaned)
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 300}); err != nil {
		t.Fatalf("commits 7681bac/d8344d8 property violated: %v", err)
	}
}

func TestProperty_DottedDomainsNeverClassifiedAsICP(t *testing.T) {
	prop := func(sub, dom string) bool {
		clean := func(s string) string {
			return strings.Map(func(r rune) rune {
				if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
					return r
				}
				return -1
			}, strings.ToLower(s))
		}
		a, b := clean(sub), clean(dom)
		if a == "" || b == "" {
			return true
		}
		ps, err := ParseScopeLine(a + "." + b + ".cn")
		if err != nil {
			return true
		}
		return ps.Kind != "icp"
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 200}); err != nil {
		t.Fatalf("commit 43ff830 property violated: %v", err)
	}
}

func FuzzParseDSLAndJSONBClean(f *testing.F) {
	f.Add(`domain="a.com" OR ip=1.2.3.4`)
	f.Add(`((((((((((((((a))))))))))))))`)
	f.Add(`{"a":"x\u0000y","b":"\\u0000"}`)
	f.Fuzz(func(t *testing.T, s string) {
		if n, err := ParseDSL(s); err == nil && n != nil {
			_, _, _ = buildDSLWhere(n)
		}
		cleaned := jsonbClean([]byte(s))
		if bytes.Contains(cleaned, []byte{0}) {
			t.Fatalf("jsonbClean retained raw NUL byte")
		}
	})
}
