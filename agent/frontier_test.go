package agent

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestBuildFrontierEmpty(t *testing.T) {
	hyps, cf := BuildFrontier(FrontierInput{})
	if len(hyps) != 0 || cf != nil {
		t.Fatalf("empty input: hyps=%+v cf=%+v, want nil nil", hyps, cf)
	}
	hyps, cf = BuildFrontierFromOverview(nil, nil, nil)
	if len(hyps) != 0 || cf != nil {
		t.Fatalf("nil overview: hyps=%+v cf=%+v, want nil nil", hyps, cf)
	}
}

func TestBuildFrontierCrossesSignalsDeterministicTop8AndClosedSkip(t *testing.T) {
	ledger := db.BuildCoverageLedger(
		[]db.CoverageEntry{
			{Surface: "/api/closed", RiskArea: "cors", Outcome: db.OutcomeNoIssueFound, Evidence: "fact #4"},
			{Surface: "/api/profile/{id}", RiskArea: "idor", Outcome: db.OutcomeNeedsFollowUp},
		},
		[]string{"idor", "bfla", "graphql_authz", "cors", "open_redirect", "sqli"},
		db.CoverageCompleteness{},
	)
	surface := &TrafficSurfaceSummary{
		Hosts:           []string{"app.example.test", "api.example.test"},
		UniqueTemplates: 8,
		Routes: []TrafficSurfaceRoute{
			{Host: "app.example.test", Method: "GET", URLTemplate: "/api/admin/users/{id}", Statuses: []int{200}, Hits: 5},
			{Host: "api.example.test", Method: "POST", URLTemplate: "/graphql", Statuses: []int{200}, Hits: 4},
			{Host: "app.example.test", Method: "POST", URLTemplate: "/api/checkout/coupon", Statuses: []int{200}, Hits: 2},
			{Host: "app.example.test", Method: "POST", URLTemplate: "/files/upload", Statuses: []int{200}, Hits: 2},
			{Host: "app.example.test", Method: "GET", URLTemplate: "/oauth/callback?redirect_uri=x", Statuses: []int{302}, Hits: 1},
			{Host: "app.example.test", Method: "POST", URLTemplate: "/api/webhook/preview", Statuses: []int{200}, Hits: 1},
		},
	}
	sessions := []TrafficSessionSummary{
		{Name: "alice", Role: "user", Domain: "app.example.test", Status: "valid"},
		{Name: "bob", Role: "admin", Domain: "app.example.test", Status: "valid"},
	}
	signals := []map[string]any{
		{"rule_id": "cors_credentialed_origin_reflection", "category": "cors", "severity": "high", "host": "app.example.test", "method": "GET", "url_template": "/api/closed", "title": "Closed CORS route"},
		{"rule_id": "cors_credentialed_origin_reflection", "category": "cors", "severity": "high", "host": "api.example.test", "method": "GET", "url_template": "/api/me", "title": "Credentialed CORS reflects untrusted origin"},
		{"rule_id": "sqli_error_dbms", "category": "sqli", "severity": "high", "host": "app.example.test", "method": "GET", "url_template": "/search", "title": "PostgreSQL syntax error"},
	}
	techHints := buildTechKBHints([]string{"GraphQL", "Apache Solr 8.11.1", "Next.js 14.2.0"})

	inA := FrontierInput{
		Surface:        surface,
		Sessions:       sessions,
		PassiveSignals: signals,
		TechHints:      techHints,
		Ledger:         ledger,
	}
	hypsA, cf := BuildFrontier(inA)
	if len(hypsA) != maxHypothesisQueue {
		t.Fatalf("len(hypsA)=%d, want cap %d (%+v)", len(hypsA), maxHypothesisQueue, hypsA)
	}
	if cf == nil || cf.TotalEntries != 2 || cf.TotalGaps == 0 {
		t.Fatalf("unexpected coverage_frontier: %+v", cf)
	}
	if !reflect.DeepEqual(cf.CoveredClasses, []string{"cors"}) {
		t.Fatalf("covered_classes=%v, want [cors]", cf.CoveredClasses)
	}
	if len(cf.FollowUpSurfaces) != 1 || cf.FollowUpSurfaces[0] != "/api/profile/{id} (idor)" {
		t.Fatalf("follow_up_surfaces=%v", cf.FollowUpSurfaces)
	}

	// Closed (surface, risk_class) pair (/api/closed, cors) must be excluded, and no mangled secrag fragments leak.
	for _, h := range hypsA {
		if h.Surface == "/api/closed" && h.RiskClass == "cors" {
			t.Fatalf("closed ledger entry leaked into hypothesis_queue: %+v", h)
		}
		for _, bad := range []string{"mcp__secrag__", "ecosystem=", `")`, "14.2.2", "8.11.11"} {
			if strings.Contains(h.Rationale, bad) {
				t.Fatalf("secrag tool instruction or mangled fragment %q leaked into hypothesis rationale: %+v", bad, h)
			}
		}
		if strings.Count(h.Rationale, `"`)%2 != 0 {
			t.Fatalf("unmatched quote in hypothesis rationale: %+v", h)
		}
	}

	// Reversed route/signal order produces byte-identical deterministic top-8 queue.
	revRoutes := append([]TrafficSurfaceRoute(nil), surface.Routes...)
	for i, j := 0, len(revRoutes)-1; i < j; i, j = i+1, j-1 {
		revRoutes[i], revRoutes[j] = revRoutes[j], revRoutes[i]
	}
	revSigs := append([]map[string]any(nil), signals...)
	for i, j := 0, len(revSigs)-1; i < j; i, j = i+1, j-1 {
		revSigs[i], revSigs[j] = revSigs[j], revSigs[i]
	}
	inB := inA
	inB.Surface = &TrafficSurfaceSummary{Hosts: surface.Hosts, UniqueTemplates: surface.UniqueTemplates, Routes: revRoutes}
	inB.PassiveSignals = revSigs
	hypsB, _ := BuildFrontier(inB)
	if !reflect.DeepEqual(hypsA, hypsB) {
		t.Fatalf("BuildFrontier is non-deterministic:\nA=%+v\nB=%+v", hypsA, hypsB)
	}
}

func TestBuildFrontierBountyHookAndOpenIntentDeprioritization(t *testing.T) {
	surface := &TrafficSurfaceSummary{
		Hosts: []string{"vdp.example.test", "paid.example.test"},
		Routes: []TrafficSurfaceRoute{
			{Host: "vdp.example.test", Method: "GET", URLTemplate: "/api/users/{id}", Statuses: []int{200}},
			{Host: "paid.example.test", Method: "GET", URLTemplate: "/api/users/{id}", Statuses: []int{200}},
		},
	}
	sessions := []TrafficSessionSummary{
		{Name: "u1", Role: "user", Status: "valid"},
		{Name: "u2", Role: "admin", Status: "valid"},
	}

	// 1. Func hook promotes paid.example.test above vdp.example.test.
	hyps, _ := BuildFrontier(FrontierInput{
		Surface:  surface,
		Sessions: sessions,
		BountyEligibleHost: func(host string) bool {
			return host == "paid.example.test"
		},
	})
	if len(hyps) < 2 {
		t.Fatalf("expected >=2 hypotheses, got %+v", hyps)
	}
	if hyps[0].Host != "paid.example.test" || !hyps[0].BountyEligible {
		t.Fatalf("expected bounty-eligible host ranked first, got %+v", hyps[0])
	}
	if hyps[0].Score != hyps[1].Score+bountyPriorityBonus {
		t.Fatalf("expected +%d bounty bonus: paid=%d vdp=%d", bountyPriorityBonus, hyps[0].Score, hyps[1].Score)
	}

	// 2. Map hook works identically.
	hypsMap, _ := BuildFrontier(FrontierInput{
		Surface:           surface,
		Sessions:          sessions,
		BountyEligibleMap: map[string]bool{"PAID.EXAMPLE.TEST": true},
	})
	if !reflect.DeepEqual(hyps, hypsMap) {
		t.Fatalf("map hook mismatch: func=%+v map=%+v", hyps, hypsMap)
	}

	// 3. Open intent covering paid.example.test idor deprioritizes it below uncovered vdp.example.test.
	hypsDeprio, _ := BuildFrontier(FrontierInput{
		Surface:        surface,
		Sessions:       sessions,
		OpenIntentText: []string{"Test IDOR on paid.example.test /api/users/{id}"},
		BountyEligibleHost: func(host string) bool {
			return host == "paid.example.test"
		},
	})
	if hypsDeprio[0].Host != "vdp.example.test" {
		t.Fatalf("expected already-covered paid intent to be deprioritized below uncovered vdp, got %+v", hypsDeprio)
	}
}

func TestBuildFrontierFromOverviewDoesNotMutateInput(t *testing.T) {
	ov := map[string]any{
		"traffic_surface_summary": &TrafficSurfaceSummary{
			Hosts:  []string{"api.example.test"},
			Routes: []TrafficSurfaceRoute{{Host: "api.example.test", Method: "POST", URLTemplate: "/graphql"}},
		},
		"traffic_sessions": []TrafficSessionSummary{{Name: "u1", Role: "user", Status: "valid"}},
		"open_intents":     []map[string]any{{"id": 1, "summary": "probe homepage"}},
	}
	ledger := db.BuildCoverageLedger(nil, []string{"graphql_authz"}, db.CoverageCompleteness{})
	hyps, cf := BuildFrontierFromOverview(ov, ledger, nil)
	if len(hyps) == 0 || hyps[0].RiskClass != "graphql_authz" {
		t.Fatalf("expected graphql_authz top hypothesis, got %+v", hyps)
	}
	if cf == nil || !reflect.DeepEqual(cf.Unexamined, []string{"graphql_authz"}) {
		t.Fatalf("unexpected coverage_frontier: %+v", cf)
	}
	if _, exists := ov["hypothesis_queue"]; exists {
		t.Fatal("BuildFrontierFromOverview must not mutate input map")
	}

	// Tech-hint-only versioned hypothesis keeps clean rationale without mangled semver/secrag fragments.
	hypsTech, _ := BuildFrontier(FrontierInput{
		TechHints: buildTechKBHints([]string{"Next.js 14.2.0"}),
	})
	wantRat := "Check Next.js middleware auth bypass, /_next/image SSRF, and __NEXT_DATA__/RSC leakage playbooks."
	if len(hypsTech) != 1 || hypsTech[0].Rationale != wantRat {
		t.Fatalf("unexpected tech hypothesis rationale:\n got: %+v\nwant rationale: %q", hypsTech, wantRat)
	}
}
