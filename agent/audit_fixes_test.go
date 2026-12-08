package agent

import (
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/compaction"
)

func TestP013PlannerHasListTaskCredentialsAndAutoHasNoReportFinding(t *testing.T) {
	ts := NewToolSet(nil, "")
	var plannerNames []string
	for _, tool := range ts.PlannerTools() {
		plannerNames = append(plannerNames, tool.Name())
	}
	if !slices.Contains(plannerNames, "list_task_credentials") {
		t.Fatalf("PlannerTools() missing list_task_credentials: %v", plannerNames)
	}

	globalNames := map[string]bool{}
	for _, tool := range ts.GlobalDomainTools() {
		globalNames[tool.Name()] = true
	}
	for _, want := range []string{"insert_assets", "add_company_scope", "list_assets", "list_companies"} {
		if !globalNames[want] {
			t.Errorf("GlobalDomainTools() missing %q", want)
		}
	}
	for _, forbid := range []string{"report_finding", "list_task_credentials", "record_fact", "node_detail", "add_intent"} {
		if globalNames[forbid] {
			t.Errorf("GlobalDomainTools() must not include task-scoped tool %q", forbid)
		}
	}

	for _, seed := range BuiltinToolSeeds() {
		if seed.Key == "report_finding" && slices.Contains(seed.Agents, "auto") {
			t.Fatalf("BuiltinToolSeeds() must not bind report_finding to auto: %v", seed.Agents)
		}
		if seed.Key == "list_task_credentials" && !slices.Contains(seed.Agents, "planner") {
			t.Fatalf("BuiltinToolSeeds() must bind list_task_credentials to planner: %v", seed.Agents)
		}
	}
}

func TestP014InsertAssetsPreservesIPOnEndpointAndOtherService(t *testing.T) {
	ep := buildEndpointReq(assetInputItem{
		Type:   "endpoint",
		URL:    "https://api.example.com/v1/users",
		Method: "GET",
		IP:     " 203.0.113.10 ",
	}, 42)
	if ep.IP != "203.0.113.10" || ep.TaskID != 42 {
		t.Fatalf("buildEndpointReq dropped IP: %+v", ep)
	}

	epSvc := buildEndpointReq(assetInputItem{
		Type:      "endpoint",
		URL:       "https://api.example.com/v1/users",
		Method:    "POST",
		ServiceIP: "198.51.100.5",
		IP:        "203.0.113.10",
	}, 7)
	if epSvc.IP != "198.51.100.5" {
		t.Fatalf("buildEndpointReq should prefer ServiceIP when set: %+v", epSvc)
	}

	svc := buildOtherServiceReq(assetInputItem{
		Type:        "service",
		ServiceName: "redis",
		Port:        6379,
		ServiceIP:   "198.51.100.9",
	}, 9)
	if svc.IP != "198.51.100.9" || svc.Port != 6379 || svc.ServiceName != "redis" {
		t.Fatalf("buildOtherServiceReq dropped ServiceIP: %+v", svc)
	}
}

func TestP015PentestPromptDoesNotInstructUnboundTools(t *testing.T) {
	pentestPrompt := BuiltinPromptSeeds()["pentest"]
	for _, unbound := range []string{
		"report_finding",
		"list_findings",
		"list_task_findings",
		"ask_operator",
		"record_fact",
	} {
		if strings.Contains(pentestPrompt, unbound) {
			t.Errorf("pentestDefaultTmpl still references unbound tool %q", unbound)
		}
	}
}

func TestP016PlannerPromptParentIDsExcludesIntents(t *testing.T) {
	plannerPrompt := BuiltinPromptSeeds()["planner"]
	if strings.Contains(plannerPrompt, "upstream intent/finding") {
		t.Fatal("plannerDefaultTmpl still instructs passing upstream intent IDs in parent_ids")
	}
	if !strings.Contains(plannerPrompt, "confirmed fact or finding node IDs") || !strings.Contains(plannerPrompt, "never upstream intent") {
		t.Fatal("plannerDefaultTmpl missing clear fact/finding-only parent_ids guidance")
	}
}

func TestP107SummaryProviderEnvFallbackAndAnthropicOAuthRejection(t *testing.T) {
	t.Cleanup(func() { SetSummaryEnvFallback(nil) })

	// Clear process env (simulating ScrubSecretEnv) and supply credentials via fallback.
	t.Setenv("ARTEX_SUMMARY_LLM_MODEL", "claude-3-5-haiku-latest")
	t.Setenv("ARTEX_SUMMARY_LLM_PROVIDER", "anthropic")
	t.Setenv("ARTEX_SUMMARY_LLM_API_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "")

	SetSummaryEnvFallback(nil)
	if p, _, ok := SummaryProviderFromEnv(); ok || p != nil {
		t.Fatalf("expected resolution to fail without API key or fallback, got ok=%v", ok)
	}

	SetSummaryEnvFallback(func(k string) string {
		if k == "ANTHROPIC_API_KEY" {
			return "sk-fallback-test"
		}
		return ""
	})
	p, model, ok := SummaryProviderFromEnv()
	if !ok || p == nil || model != "claude-3-5-haiku-latest" {
		t.Fatalf("expected summary provider from fallback, got ok=%v model=%q prov=%v", ok, model, p)
	}

	// anthropic-oauth must be rejected cleanly and must NOT silently use ANTHROPIC_API_KEY.
	t.Setenv("ARTEX_SUMMARY_LLM_PROVIDER", "anthropic-oauth")
	if p2, _, ok2 := SummaryProviderFromEnv(); ok2 || p2 != nil {
		t.Fatalf("expected anthropic-oauth to be rejected in summary provider, got ok=%v", ok2)
	}
}

func TestP128WorkerOverviewOmitsTechKBHintsWhenDisabled(t *testing.T) {
	ov := map[string]any{
		"task":          map[string]any{"description": "audit target"},
		"tech_kb_hints": []TechKBHint{{Technology: "Next.js", KBTool: "mcp__secrag__kb_search", Query: "nextjs"}},
	}
	// Simulating worker.go: when KnowledgeBaseGuidance == "", tech_kb_hints is deleted before rendering.
	delete(ov, "tech_kb_hints")
	rendered := renderWorkerGraphOverviewForIntent(ov, newDataEnvelope(), nil, nil, nil, false)
	if strings.Contains(rendered, "field=tech_kb_hints") || strings.Contains(rendered, "mcp__secrag__kb_search") {
		t.Fatalf("expected tech_kb_hints omitted when disabled, got %q", rendered)
	}

	ts := NewToolSet(nil, "")
	ts.SetKBEnabled(false)
	if !ts.kbDisabled {
		t.Fatal("expected SetKBEnabled(false) to mark kbDisabled=true")
	}
}

func TestP129WorkerShellListNotGhostShellStart(t *testing.T) {
	if slices.Contains(workerDeferredBuiltins, "shell_start") {
		t.Fatalf("workerDeferredBuiltins still contains ghost tool shell_start: %v", workerDeferredBuiltins)
	}
	if !slices.Contains(workerDeferredBuiltins, "shell_list") {
		t.Fatalf("workerDeferredBuiltins missing shell_list: %v", workerDeferredBuiltins)
	}
	if slices.Contains(workerWrapupDisabledTools, "shell_start") {
		t.Fatalf("workerWrapupDisabledTools still contains ghost tool shell_start: %v", workerWrapupDisabledTools)
	}
	if !slices.Contains(workerWrapupDisabledTools, "shell_list") {
		t.Fatalf("workerWrapupDisabledTools missing shell_list: %v", workerWrapupDisabledTools)
	}
}

func TestP133NoaCompactionRefundsKBBudget(t *testing.T) {
	for _, kind := range []string{"noa_reactive", "noa_compress"} {
		t.Run(kind, func(t *testing.T) {
			dedup := newKBReadDedup()
			dedup.mark(kbReadKey{DocID: 3, SectionID: 4, Offset: 0}, 5500, true)
			budget := newKBCallBudget(10)
			for i := 0; i < 6; i++ {
				budget.tryAcquire()
			}
			cfg := &compaction.Config{}
			attachKBCompactionResetWithBudget(cfg, dedup, budget)
			cfg.OnCompact(kind)
			if dedup.covered(kbReadKey{DocID: 3, SectionID: 4, Offset: 0}, 5500) {
				t.Fatalf("expected dedup reset on %s", kind)
			}
			if got := budget.used.Load(); got != 2 {
				t.Fatalf("expected 4 calls refunded on %s (6 -> 2), got %d", kind, got)
			}
		})
	}
}
