package intercept

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"testing/quick"
)

// Property tests & fuzz targets for historical bug fixes in intercept/:
// - bbdb064, 0258a05, da00bf7, 8f0b73f, 02a67bf: Compound & wrapped shell argv decomposition (no bypass under wrappers/chains)
// - eddc4ba, 9481b8e, b7d30f1, 2b76964, 03ac44b: LLM judge ParseVerdict fail-closed invariant

func TestProperty_CompoundWrappersNeverBypassArgvDeny(t *testing.T) {
	forbidden := []string{"rm"}
	wrappers := []string{
		"env FOO=1 %s",
		"env -S '%s'",
		"timeout 10 %s",
		"nice -n 5 %s",
		"sudo %s",
		"sh -c '%s'",
		"bash -c '%s'",
		"xargs -l %s",
		"find /tmp -exec %s {} \\;",
		"parallel %s ::: a b",
		"echo ok && %s",
		"false || %s",
		"true; %s",
		"echo hi | %s",
	}
	prop := func(arg string) bool {
		// Sanitize arg to simple safe token so wrapper quoting stays syntactically valid.
		clean := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '/' || r == '_' || r == '.' {
				return r
			}
			return -1
		}, arg)
		if clean == "" {
			clean = "target"
		}
		baseCmd := "rm -rf /tmp/" + clean
		for _, w := range wrappers {
			cmd := fmt.Sprintf(w, baseCmd)
			input, _ := json.Marshal(map[string]string{"command": cmd})
			if !argvCompoundMatches(forbidden, "Bash", input) {
				t.Logf("wrapper bypassed deny: %q", cmd)
				return false
			}
		}
		return true
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 50}); err != nil {
		t.Fatalf("commits bbdb064/0258a05/da00bf7/8f0b73f/02a67bf property violated: %v", err)
	}
}

func TestProperty_ParseVerdictFailClosedOnMalformedOrExplicitDeny(t *testing.T) {
	// Malformed or truncated JSON must NEVER resolve to allow.
	malformed := []string{
		"",
		"not json at all",
		`{"decision":"allow"`,
		"```json\n{\"decision\":\"allow\"\n```",
		`{"decision":"deny","reason":"dangerous"}`,
		"```json\n{\"decision\":\"DENY\",\"reason\":\"blocked\"}\n```",
		`{"decision":"unknown"}`,
	}
	for _, raw := range malformed {
		v := ParseVerdict(raw)
		if strings.EqualFold(v.Action, "allow") {
			t.Fatalf("commits eddc4ba/9481b8e/b7d30f1 property violated: ParseVerdict(%q) allowed!", raw)
		}
	}
	// Arbitrary random strings without valid allow JSON never resolve to allow.
	prop := func(raw string) bool {
		if strings.Contains(strings.ToLower(raw), "allow") {
			return true
		}
		v := ParseVerdict(raw)
		return !strings.EqualFold(v.Action, "allow")
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 300}); err != nil {
		t.Fatalf("ParseVerdict fail-closed property violated: %v", err)
	}
}

func FuzzExtractAndMatchBashArgv(f *testing.F) {
	f.Add(`env -S 'sh -c "rm -rf /"'`)
	f.Add(`find . -exec rm {} +`)
	f.Add(`parallel ::: rm echo`)
	f.Add(`$(rm -rf /)`)
	f.Fuzz(func(t *testing.T, cmd string) {
		input, _ := json.Marshal(map[string]string{"command": cmd})
		// Must never panic on arbitrary shell input.
		_ = argvCompoundMatches([]string{"rm"}, "Bash", input)
	})
}

func FuzzParseVerdict(f *testing.F) {
	f.Add(`{"decision":"deny","reason":"nope"}`)
	f.Add("```json\n{\"decision\":\"deny\"}\n```")
	f.Add(`{"decision":"allow"`)
	f.Fuzz(func(t *testing.T, text string) {
		v := ParseVerdict(text)
		if strings.EqualFold(v.Action, "allow") && !strings.Contains(strings.ToLower(text), "allow") {
			t.Fatalf("ParseVerdict allowed input without 'allow': %q -> %+v", text, v)
		}
	})
}
