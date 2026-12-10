package enrich

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/bountyscope"
)

func TestPreReconBootstrapDropsOutOfScopeAndPrioritizesPaidCriticalFirst(t *testing.T) {
	idx := bountyscope.NewIndex()
	idx.LoadPrograms([]*bountyscope.Program{
		{
			Platform:       bountyscope.PlatformHackerOne,
			Handle:         "acme",
			Name:           "Acme Corp",
			URL:            "https://hackerone.com/acme",
			OffersBounties: true,
			InScope: []bountyscope.TargetEntry{
				{Raw: "docs.acme.com", EligibleForBounty: false, MaxSeverity: "low"},
				{Raw: "*.acme.com", EligibleForBounty: true, MaxSeverity: "medium"},
				{Raw: "api.acme.com", EligibleForBounty: true, MaxSeverity: "high"},
				{Raw: "payments.acme.com", EligibleForBounty: true, MaxSeverity: "critical"},
			},
			OutOfScope: []bountyscope.TargetEntry{
				{Raw: "status.acme.com"},
				{Raw: "*.sandbox.acme.com"},
			},
		},
	})

	var gotTaskID int64
	eval := func(taskID int64, hostOrURL string) ScopeDecision {
		gotTaskID = taskID
		m := idx.EvaluateHost(hostOrURL)
		if !m.Matched {
			return ScopeDecision{}
		}
		return ScopeDecision{
			OutOfScope:        m.Status == bountyscope.StatusOutOfScope,
			EligibleForBounty: m.EligibleForBounty,
			Priority:          m.PriorityScore,
		}
	}

	var httpxStdin, katanaStdin []string
	mockRunner := func(_ context.Context, tool string, _ []string, stdin []string) ([]string, error) {
		switch tool {
		case "subfinder":
			return []string{
				"docs.acme.com",
				"status.acme.com",
				"dev.sandbox.acme.com",
				"portal.acme.com",
				"api.acme.com",
				"payments.acme.com",
			}, nil
		case "dnsx":
			return stdin, nil
		case "tlsx":
			return []string{"qa.sandbox.acme.com, billing.acme.com"}, nil
		case "httpx":
			httpxStdin = slices.Clone(stdin)
			var urls []string
			for _, h := range stdin {
				urls = append(urls, "https://"+h)
			}
			return urls, nil
		case "katana":
			katanaStdin = slices.Clone(stdin)
			return []string{
				"https://payments.acme.com/checkout",
				"https://status.acme.com/leak",
			}, nil
		case "gau":
			return []string{
				"https://api.acme.com/v1/users?id=1",
				"https://dev.sandbox.acme.com/debug?x=1",
			}, nil
		}
		return nil, nil
	}

	eng := &Engine{}
	eng.SetScopeEvaluator(eval)
	t.Cleanup(func() { eng.SetScopeEvaluator(nil) })

	targets := eng.BootstrapPreReconTargets(context.Background(), 77, []BootstrapSeed{
		{Kind: "root_domain", Value: "acme.com"},
	}, mockRunner)
	if gotTaskID != 77 {
		t.Fatalf("expected taskID 77 propagated to ScopeEvaluator, got %d", gotTaskID)
	}

	// Verify out_of_scope hosts never reached httpx or katana.
	for _, banned := range []string{"status.acme.com", "dev.sandbox.acme.com", "qa.sandbox.acme.com"} {
		if slices.Contains(httpxStdin, banned) {
			t.Fatalf("out_of_scope host %q leaked into httpx stdin: %v", banned, httpxStdin)
		}
		for _, k := range katanaStdin {
			if strings.Contains(k, banned) {
				t.Fatalf("out_of_scope host %q leaked into katana stdin: %v", banned, katanaStdin)
			}
		}
		for _, tgt := range targets {
			if strings.Contains(tgt.URL, banned) {
				t.Fatalf("out_of_scope host %q leaked into final targets: %+v", banned, targets)
			}
		}
	}

	// Verify paid critical/high sorted before medium wildcard and VDP docs.
	if len(httpxStdin) < 4 {
		t.Fatalf("expected >=4 hosts in httpx stdin, got %v", httpxStdin)
	}
	if httpxStdin[0] != "payments.acme.com" || httpxStdin[1] != "api.acme.com" {
		t.Fatalf("expected payments.acme.com (critical) then api.acme.com (high) first in httpx, got %v", httpxStdin)
	}
	if httpxStdin[len(httpxStdin)-1] != "docs.acme.com" {
		t.Fatalf("expected VDP docs.acme.com last in httpx, got %v", httpxStdin)
	}
	if len(katanaStdin) < 2 || !strings.Contains(katanaStdin[0], "payments.acme.com") || !strings.Contains(katanaStdin[1], "api.acme.com") {
		t.Fatalf("expected paid critical/high first in katana seeds, got %v", katanaStdin)
	}

	// Verify SetScopeEvaluator(nil) cleanly disables filtering.
	eng.SetScopeEvaluator(nil)
	var unfilteredHTTPX []string
	mockUnfiltered := func(_ context.Context, tool string, _ []string, stdin []string) ([]string, error) {
		switch tool {
		case "subfinder":
			return []string{"status.acme.com"}, nil
		case "dnsx":
			return stdin, nil
		case "httpx":
			unfilteredHTTPX = slices.Clone(stdin)
			return []string{"https://status.acme.com"}, nil
		}
		return nil, nil
	}
	_ = eng.BootstrapPreReconTargets(context.Background(), 0, []BootstrapSeed{
		{Kind: "root_domain", Value: "acme.com"},
	}, mockUnfiltered)
	if !slices.Contains(unfilteredHTTPX, "status.acme.com") {
		t.Fatalf("expected nil scope evaluator to pass hosts through unchanged, got %v", unfilteredHTTPX)
	}
}
