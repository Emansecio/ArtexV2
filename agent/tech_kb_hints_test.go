package agent

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestTechKBHintsMappingDedupCapAndBoundaries(t *testing.T) {
	if got := buildTechKBHints(nil); got != nil {
		t.Fatalf("expected nil for empty input, got %+v", got)
	}
	if got := buildTechKBHints([]string{"JavaScript", "guardrails", "expression", "newspage", "unknown-stack"}); got != nil {
		t.Fatalf("expected nil for boundary non-matches, got %+v", got)
	}

	// Verify all 15 documented technologies match individually (including noisy server headers).
	cases := []struct {
		raw  string
		want string
	}{
		{"Next.js 14.2.0", "Next.js"},
		{"NuxtJS", "Nuxt.js"},
		{"Angular", "Angular"},
		{"Laravel", "Laravel"},
		{"Django", "Django"},
		{"PHP/8.2.12", "PHP"},
		{"Java/Servlet", "Java/Servlet"},
		{"Express", "Express"},
		{"Spring Boot 3.2", "Spring"},
		{"GraphQL", "GraphQL"},
		{"nginx/1.24.0 (Ubuntu)", "nginx"},
		{"Apache/2.4.57 (Debian)", "Apache"},
		{"Microsoft-IIS/10.0", "IIS"},
		{"WordPress 6.5", "WordPress"},
		{"Ruby on Rails", "Rails"},
	}
	for _, tc := range cases {
		got := buildTechKBHints([]string{tc.raw})
		if len(got) != 1 || got[0].Technology != tc.want {
			t.Fatalf("buildTechKBHints(%q) = %+v, want technology=%q", tc.raw, got, tc.want)
		}
		if got[0].KBTool == "" || got[0].Query == "" || got[0].Focus == "" || got[0].Rationale == "" {
			t.Fatalf("incomplete hint for %q: %+v", tc.raw, got[0])
		}
	}

	// Deduplication + 8-entry cap + deterministic output regardless of input order.
	many := []string{
		"nginx/1.24.0", "nginx", "OpenResty",
		"Apache/2.4.57 (Debian) PHP/8.2.12",
		"Next.js", "Nuxt.js", "Angular", "Laravel", "Django",
		"Spring", "Express", "Rails", "GraphQL", "WordPress",
		"IIS", "Java/Servlet",
	}
	a := buildTechKBHints(many)
	if len(a) != maxTechKBHints {
		t.Fatalf("expected cap %d, got %d (%+v)", maxTechKBHints, len(a), a)
	}
	seen := make(map[string]bool)
	for _, h := range a {
		if seen[h.Technology] {
			t.Fatalf("duplicate technology %q in %+v", h.Technology, a)
		}
		seen[h.Technology] = true
	}

	reversed := make([]string, len(many))
	for i := range many {
		reversed[i] = many[len(many)-1-i]
	}
	b := buildTechKBHints(reversed)
	if len(a) != len(b) {
		t.Fatalf("non-deterministic length: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("non-deterministic order at %d: %+v vs %+v", i, a[i], b[i])
		}
	}
}

func TestTechKBHintsComputeGraphOverviewAndEnvelope(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	stamp := time.Now().UnixNano()
	domain := fmt.Sprintf("tech-kb-%d.invalid", stamp)
	task, err := d.CreateTask(fmt.Sprintf("tech-kb-hints-%d", stamp), "test "+domain, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE domain=$1 OR root_domain=$1`, domain)
	})

	tsx := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	tsx.SetTaskID(task.ID)
	tsx.SetAssetStore(d.Assets(), d.Companies())

	// Omit key when task has no asset technologies.
	emptyOv := tsx.computeGraphOverviewData("", "")
	if v, exists := emptyOv["tech_kb_hints"]; exists {
		t.Fatalf("tech_kb_hints should be omitted when empty, got %#v", v)
	}

	// Upsert service assets carrying technologies (including duplicates across URLs).
	if _, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:          fmt.Sprintf("https://%s/", domain),
		Technologies: []string{"Next.js", "nginx/1.24.0"},
		TaskID:       task.ID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:          fmt.Sprintf("https://%s/graphql", domain),
		Technologies: []string{"nginx", "GraphQL"},
		TaskID:       task.ID,
	}); err != nil {
		t.Fatal(err)
	}

	ov := tsx.computeGraphOverviewData("", "")
	hints, ok := ov["tech_kb_hints"].([]TechKBHint)
	if !ok || len(hints) != 3 {
		t.Fatalf("tech_kb_hints = %#v, want 3 deduplicated TechKBHint entries", ov["tech_kb_hints"])
	}
	gotTechs := map[string]bool{}
	for _, h := range hints {
		gotTechs[h.Technology] = true
	}
	for _, want := range []string{"Next.js", "GraphQL", "nginx"} {
		if !gotTechs[want] {
			t.Fatalf("missing %q in tech_kb_hints: %+v", want, hints)
		}
	}

	env := newDataEnvelope()
	rendered := renderOverviewSections(ov, env)
	if !strings.Contains(rendered, dataOpenPrefix+env.nonce+" field=tech_kb_hints]]") {
		t.Fatalf("tech_kb_hints missing ARTEX_DATA frame: %q", rendered)
	}
	inside, outside := splitFrames(t, rendered, env.nonce)
	if !strings.Contains(inside, "Next.js middleware bypass") || strings.Contains(outside, "Next.js middleware bypass") {
		t.Fatalf("tech_kb_hints payload not strictly inside ARTEX_DATA frame: inside=%q outside=%q", inside, outside)
	}
}

func TestTechKBHintsVersionedPackageExtraSignalsAndWorkerScope(t *testing.T) {
	// 1. Versioned framework enriches existing rule with package/version/ecosystem while keeping 1 entry.
	nextHints := buildTechKBHints([]string{"Next.js 14.2.0"})
	if len(nextHints) != 1 || nextHints[0].Package != "next" || nextHints[0].Version != "14.2.0" || nextHints[0].Ecosystem != "npm" {
		t.Fatalf("expected versioned Next.js package metadata, got %+v", nextHints)
	}

	// Alias-scoped package matching prevents FastAPI/AngularJS/Spring versions from misattributing to flask/@angular/core/spring-boot.
	fastAPIHints := buildTechKBHints([]string{"FastAPI 0.109.0"})
	if len(fastAPIHints) != 2 || fastAPIHints[0].Technology != "Flask/FastAPI" || fastAPIHints[0].Package != "" ||
		fastAPIHints[1].Package != "fastapi" || fastAPIHints[1].Version != "0.109.0" || fastAPIHints[1].Ecosystem != "pypi" {
		t.Fatalf("expected FastAPI version to map to fastapi (not flask), got %+v", fastAPIHints)
	}
	angJSHints := buildTechKBHints([]string{"AngularJS 1.7.9"})
	if len(angJSHints) != 2 || angJSHints[0].Technology != "Angular" || angJSHints[0].Package != "" ||
		angJSHints[1].Package != "angular" || angJSHints[1].Version != "1.7.9" || angJSHints[1].Ecosystem != "npm" {
		t.Fatalf("expected AngularJS version to map to angular (not @angular/core), got %+v", angJSHints)
	}
	springHints := buildTechKBHints([]string{"Spring 5.3.20"})
	if len(springHints) != 1 || springHints[0].Technology != "Spring" || springHints[0].Package != "" {
		t.Fatalf("expected generic Spring version not to misattribute to spring-boot, got %+v", springHints)
	}

	// 2. Standalone versioned library emits dedicated kb_check_package hint.
	jqHints := buildTechKBHints([]string{"jQuery 3.5.1"})
	if len(jqHints) != 1 || jqHints[0].KBTool != "mcp__secrag__kb_check_package" || jqHints[0].Package != "jquery" || jqHints[0].Version != "3.5.1" {
		t.Fatalf("expected standalone jQuery kb_check_package hint, got %+v", jqHints)
	}

	// 3. Extra signals (ServiceName, OpenPorts, endpoint URL, passive signals) produce hints.
	assets := []*db.Asset{
		{Type: "service", ServiceName: "Keycloak SSO", URL: "https://sso.invalid"},
		{Type: "ip", IP: "10.0.0.5", OpenPorts: []map[string]any{{"port": 6379, "service": "redis"}}},
		{Type: "endpoint", URL: "https://api.invalid/graphql"},
	}
	assetHints := buildTechKBHintsForAssets(assets)
	gotSet := map[string]bool{}
	for _, h := range assetHints {
		gotSet[h.Technology] = true
	}
	for _, want := range []string{"OAuth/OIDC/SAML", "Datastores", "GraphQL"} {
		if !gotSet[want] {
			t.Fatalf("expected extra signal hint %q, got %+v", want, assetHints)
		}
	}

	merged := mergeTechKBHintsFromPassiveSignals(assetHints, []db.PassiveSignal{{Category: "grpc", Title: "gRPC reflection enabled"}})
	foundGRPC := false
	for _, h := range merged {
		if h.Technology == "gRPC" {
			foundGRPC = true
			break
		}
	}
	if !foundGRPC {
		t.Fatalf("expected passive signal to add gRPC hint, got %+v", merged)
	}

	// 4. sliceWorkerOverviewData scopes tech_kb_hints to intentAssets when KB is enabled, and omits it when suppressed.
	data := map[string]any{
		"tech_kb_hints": []TechKBHint{{Technology: "WordPress"}, {Technology: "Next.js"}},
	}
	scoped := sliceWorkerOverviewData(data, &db.Node{ID: 1, Kind: db.KindIntent}, nil, []*db.Asset{{Type: "service", Technologies: []string{"jQuery 3.5.1"}}})
	sh, ok := scoped["tech_kb_hints"].([]TechKBHint)
	if !ok || len(sh) != 1 || sh[0].Package != "jquery" {
		t.Fatalf("expected intent-scoped jQuery hint, got %#v", scoped["tech_kb_hints"])
	}
	suppressed := sliceWorkerOverviewData(map[string]any{}, &db.Node{ID: 1, Kind: db.KindIntent}, nil, []*db.Asset{{Type: "service", Technologies: []string{"jQuery 3.5.1"}}})
	if _, exists := suppressed["tech_kb_hints"]; exists {
		t.Fatalf("expected tech_kb_hints to remain suppressed when absent from data, got %#v", suppressed["tech_kb_hints"])
	}

	// 5. overviewCache cacheKey separates kbDisabled=true from kbDisabled=false.
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	stamp := time.Now().UnixNano()
	domain := fmt.Sprintf("kb-cache-%d.invalid", stamp)
	task, err := d.CreateTask(fmt.Sprintf("kb-cache-%d", stamp), "test "+domain, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE domain=$1 OR root_domain=$1`, domain)
	})
	if _, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:          "https://" + domain + "/",
		Technologies: []string{"Next.js"},
		TaskID:       task.ID,
	}); err != nil {
		t.Fatal(err)
	}
	tsEnabled := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	tsEnabled.SetTaskID(task.ID)
	tsEnabled.SetAssetStore(d.Assets(), d.Companies())
	tsEnabled.SetKBEnabled(true)

	tsDisabled := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	tsDisabled.SetTaskID(task.ID)
	tsDisabled.SetAssetStore(d.Assets(), d.Companies())
	tsDisabled.SetKBEnabled(false)

	ovOn := tsEnabled.graphOverviewData()
	ovOff := tsDisabled.graphOverviewData()
	if _, ok := ovOn["tech_kb_hints"]; !ok {
		t.Fatal("expected tech_kb_hints when KB enabled")
	}
	if _, ok := ovOff["tech_kb_hints"]; ok {
		t.Fatal("expected tech_kb_hints suppressed when KB disabled (cacheKey must separate kbDisabled)")
	}
}
