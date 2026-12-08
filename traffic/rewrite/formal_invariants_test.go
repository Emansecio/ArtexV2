package rewrite

import (
	"errors"
	"strings"
	"testing"
)

func TestFormalInvariantRegexNFAComplexityGuard(t *testing.T) {
	complexityPatterns := []struct {
		name string
		pat  string
	}{
		{"repeated_500_x25", strings.Repeat("a{500}", 25)},
		{"alt_repeat_explosion", `(ab|cd|ef|gh){1000}(ij|kl|mn|op){1000}`},
		{"deep_nesting", strings.Repeat("(", 70) + "a" + strings.Repeat(")", 70)},
	}
	okAction := setHeader("X-Test", "1")

	for _, tc := range complexityPatterns {
		t.Run("matcher_url_"+tc.name, func(t *testing.T) {
			err := Validate(rule(1, PhaseRequest, 0, Matchers{URLRegex: tc.pat}, okAction))
			if !errors.Is(err, ErrRegexComplexity) {
				t.Fatalf("URLRegex(%s) err = %v, want ErrRegexComplexity", tc.name, err)
			}
		})
		t.Run("matcher_body_"+tc.name, func(t *testing.T) {
			err := Validate(rule(2, PhaseRequest, 0, Matchers{BodyRegex: tc.pat}, okAction))
			if !errors.Is(err, ErrRegexComplexity) {
				t.Fatalf("BodyRegex(%s) err = %v, want ErrRegexComplexity", tc.name, err)
			}
		})
		t.Run("matcher_header_"+tc.name, func(t *testing.T) {
			err := Validate(rule(3, PhaseRequest, 0, Matchers{Headers: []HeaderMatcher{{Name: "X-A", ValueRegex: tc.pat}}}, okAction))
			if !errors.Is(err, ErrRegexComplexity) {
				t.Fatalf("Headers.ValueRegex(%s) err = %v, want ErrRegexComplexity", tc.name, err)
			}
		})
		t.Run("action_replace_body_"+tc.name, func(t *testing.T) {
			err := Validate(rule(4, PhaseRequest, 0, Matchers{}, Action{Type: ActionReplaceBody, Regex: tc.pat, Value: "x"}))
			if !errors.Is(err, ErrRegexComplexity) {
				t.Fatalf("ActionReplaceBody(%s) err = %v, want ErrRegexComplexity", tc.name, err)
			}
		})
	}

	for _, bad := range []string{`a{1000}{1000}`, `((a{100}){100}){10}`} {
		if err := Validate(rule(5, PhaseRequest, 0, Matchers{URLRegex: bad}, okAction)); err == nil {
			t.Fatalf("Validate accepted pathological pattern %q", bad)
		}
	}
}

func TestFormalInvariantParsePathQueryRejectsSchemeRelative(t *testing.T) {
	rejected := []string{
		"//evil.example/path",
		"//evil.example",
		"//evil.example:8080/a?b=1",
		"//user:pass@evil.example/x",
		"///triple/slash",
		"http://evil.example/path",
		"relative/path",
		"",
	}
	for _, s := range rejected {
		if u, ok := parsePathQuery(s); ok {
			t.Errorf("parsePathQuery(%q) unexpectedly accepted: %+v", s, u)
		}
		if err := Validate(rule(1, PhaseRequest, 0, Matchers{}, Action{Type: ActionSetPathQuery, Value: s})); err == nil {
			t.Errorf("Validate(ActionSetPathQuery=%q) unexpectedly accepted", s)
		}
	}

	accepted := []string{
		"/",
		"/api/v1/items",
		"/api/v1/items?a=1&b=2",
		"/hello%20world?",
	}
	for _, s := range accepted {
		if _, ok := parsePathQuery(s); !ok {
			t.Errorf("parsePathQuery(%q) unexpectedly rejected", s)
		}
	}

	// Runtime counterexample: ActionReplaceURL producing "//evil.example/pwn" must
	// fail open with ErrClassInvalidURL instead of silently stripping the host.
	var errLog ErrorLog
	set := compile(t, Options{Errors: &errLog},
		rule(7, PhaseRequest, 0, Matchers{}, Action{Type: ActionReplaceURL, Regex: `^/v1`, Value: `//evil.example`}),
	)
	in := Input{Request: request("GET", "https://good.example/v1/items", nil, "")}
	res := set.Apply(PhaseRequest, in)
	if res.Changed {
		t.Fatalf("scheme-relative replace_url unexpectedly mutated request: %s", res.Request.URL)
	}
	if res.Request.URL.String() != "https://good.example/v1/items" {
		t.Fatalf("request URL altered on failure: %s", res.Request.URL)
	}
	if len(res.Lines) != 1 || res.Lines[0].Outcome != OutcomeError || res.Lines[0].Reason != ErrClassInvalidURL {
		t.Fatalf("trace lines = %+v, want single error/%s", res.Lines, ErrClassInvalidURL)
	}
	if le, ok := errLog.Get(7); !ok || le.Class != ErrClassInvalidURL {
		t.Fatalf("ErrorLog(7) = (%+v, %v), want %s", le, ok, ErrClassInvalidURL)
	}
}
