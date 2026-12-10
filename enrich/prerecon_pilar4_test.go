package enrich

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

func TestPreReconBootstrapRunsTLSXNaabuAndGAUWithCapsAndGate(t *testing.T) {
	called := map[string]int{}
	mockRunner := func(_ context.Context, tool string, _ []string, _ []string) ([]string, error) {
		called[tool]++
		switch tool {
		case "subfinder":
			return []string{"app.example.test"}, nil
		case "dnsx":
			return []string{"app.example.test"}, nil
		case "tlsx":
			return []string{"san.example.test, other.external.test"}, nil
		case "naabu":
			return []string{"192.0.2.10:8443"}, nil
		case "httpx":
			return []string{"https://app.example.test", "https://san.example.test", "https://192.0.2.10:8443"}, nil
		case "katana":
			return []string{"https://app.example.test/home"}, nil
		case "gau":
			return []string{
				"https://app.example.test/search?q=1",
				"https://app.example.test/no-params",
				"https://evil.other.test/leak?x=1",
			}, nil
		}
		return nil, nil
	}

	eng := &Engine{}
	seeds := []BootstrapSeed{
		{Kind: "root_domain", Value: "example.test"},
		{Kind: "ip", Value: "192.0.2.10"},
	}
	targets := eng.BootstrapPreReconTargets(context.Background(), 0, seeds, mockRunner)
	for _, tool := range []string{"tlsx", "naabu", "gau"} {
		if called[tool] == 0 {
			t.Fatalf("expected bootstrap to invoke %q, called=%+v", tool, called)
		}
	}
	var sawSAN, sawNaabu, sawGAU bool
	for _, tgt := range targets {
		if strings.Contains(tgt.URL, "san.example.test") {
			sawSAN = true
		}
		if strings.Contains(tgt.URL, "192.0.2.10:8443") {
			sawNaabu = true
		}
		if strings.Contains(tgt.URL, "/search?q=1") {
			sawGAU = true
		}
		if strings.Contains(tgt.URL, "evil.other.test") {
			t.Fatalf("out-of-scope gau URL leaked: %s", tgt.URL)
		}
	}
	if !sawSAN || !sawNaabu || !sawGAU {
		t.Fatalf("missing expected targets: san=%v naabu=%v gau=%v targets=%+v", sawSAN, sawNaabu, sawGAU, targets)
	}

	// Fail-closed when intercept gate is on.
	gatedCtx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "42", Enabled: func() bool { return true }})
	gated := eng.BootstrapPreReconTargets(gatedCtx, 0, seeds, mockRunner)
	if len(gated) != 0 {
		t.Fatalf("expected 0 targets when intercept gate is on, got %+v", gated)
	}
}
