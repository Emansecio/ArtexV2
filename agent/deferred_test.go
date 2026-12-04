package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func TestDeferredSystem_NoGlobal(t *testing.T) {
	// No global MCP names → plain single-segment system, no cache boundary.
	sys, boundary := deferredSystem("SYS", DeferredInfo{})
	if len(sys) != 1 || sys[0] != "SYS" || boundary != 0 {
		t.Fatalf("expected [SYS],0 — got %v,%d", sys, boundary)
	}
}

func TestDeferredSystem_WithGlobal(t *testing.T) {
	def := DeferredInfo{
		Deferred:    []string{"mcp__browser__navigate", "mcp__browser__click"},
		GlobalNames: []string{"mcp__browser__navigate", "mcp__browser__click"},
	}
	sys, boundary := deferredSystem("SYS", def)
	if len(sys) != 2 || sys[0] != "SYS" {
		t.Fatalf("expected [SYS, block], got %v", sys)
	}
	if !strings.Contains(sys[1], "<available-deferred-tools>") ||
		!strings.Contains(sys[1], "mcp__browser__navigate") {
		t.Fatalf("block missing names:\n%s", sys[1])
	}
	if boundary != len(sys) {
		t.Fatalf("boundary=%d want %d (whole prompt cached)", boundary, len(sys))
	}
}

func TestDeferredSystem_GatedNotInBlock(t *testing.T) {
	// A skill-gated server's tools are deferred but NOT in the global block.
	def := DeferredInfo{
		Deferred:    []string{"mcp__browser__navigate", "mcp__secret__do"},
		GlobalNames: []string{"mcp__browser__navigate"}, // secret gated → excluded
	}
	sys, _ := deferredSystem("SYS", def)
	if strings.Contains(sys[1], "mcp__secret__do") {
		t.Fatalf("gated tool must not appear in global block:\n%s", sys[1])
	}
	if !strings.Contains(sys[1], "mcp__browser__navigate") {
		t.Fatal("global tool should appear in block")
	}
}

func TestSeedUnlockFromHistory(t *testing.T) {
	skillCall := func(name string) llm.ContentBlock {
		return llm.ContentBlock{Type: llm.BlockToolUse, Name: "Skill", Input: json.RawMessage(`{"name":"` + name + `"}`)}
	}
	msgs := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{skillCall("browsing")}},
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			{Type: llm.BlockToolUse, Name: "Bash", Input: json.RawMessage(`{}`)}, // ignored
			skillCall("recon"),
		}},
		llm.SkillInvocationMessage("scopesentry", "/skills/scopesentry", "use scopesentry"),
	}
	var got []string
	seedUnlockFromHistory(msgs, func(name string) { got = append(got, name) })
	if strings.Join(got, ",") != "browsing,recon,scopesentry" {
		t.Fatalf("unlocked=%v want [browsing recon scopesentry]", got)
	}
	seedUnlockFromHistory(msgs, nil) // nil → no-op, no panic
}

// TestUnlockGatingFlow mirrors what OnInvoke / seedUnlockFromHistory do: a gated
// tool starts locked and becomes callable only after its skill unlocks it.
func TestUnlockGatingFlow(t *testing.T) {
	serverTools := map[string][]string{"secret": {"mcp__secret__do"}}
	unlock := actool.NewUnlockSet("mcp__browser__navigate") // global only
	unlockSkill := func(name string) {
		if name == "unlock-secret" {
			unlock.Add(serverTools["secret"]...)
		}
	}
	if unlock.Has("mcp__secret__do") {
		t.Fatal("gated tool should start locked")
	}
	unlockSkill("unlock-secret")
	if !unlock.Has("mcp__secret__do") {
		t.Fatal("gated tool should be unlocked after skill load")
	}
}

func TestKnowledgeBaseGuidance(t *testing.T) {
	dummyNoKB := []actool.CoreTool{
		actool.Build(actool.Spec{Name: "Bash", Description: "shell"}),
	}
	if got := knowledgeBaseGuidance(dummyNoKB, nil, nil); got != "" {
		t.Fatalf("expected empty guidance without secrag tool, got %q", got)
	}

	dummyWithKB := append(dummyNoKB, actool.Build(actool.Spec{
		Name:        "mcp__secrag__kb_search",
		Description: "search kb",
	}))
	if got := knowledgeBaseGuidance(dummyWithKB, []string{"mcp__secrag__kb_search"}, nil); got != "" {
		t.Fatalf("expected empty guidance when secrag is deferred/skill-gated, got %q", got)
	}
	if got := knowledgeBaseGuidance(dummyWithKB, []string{"mcp__secrag__kb_search"}, []string{"mcp__secrag__kb_search"}); !strings.Contains(got, "SearchExtraTools") || !strings.Contains(got, "ExecuteExtraTool") {
		t.Fatalf("expected compact deferred guidance for direct-visible deferred roles (e.g. auto), got %q", got)
	}
	got := knowledgeBaseGuidance(dummyWithKB, nil, nil)
	if !strings.Contains(got, "<knowledge-base-guidance>") ||
		!strings.Contains(got, "mcp__secrag__kb_lookup_cve") ||
		!strings.Contains(got, "mcp__secrag__kb_check_package") ||
		!strings.Contains(got, "GHSA") ||
		!strings.Contains(got, `focus="mobile"`) ||
		!strings.Contains(got, "artex-playbooks") ||
		!strings.Contains(got, "Skip KB") {
		t.Fatalf("expected knowledge-base guidance block with GHSA, kb_check_package, mobile focus, artex-playbooks, and anti-spam discipline, got:\n%s", got)
	}
	if len(got) >= 1800 {
		t.Fatalf("knowledgeBaseGuidanceBlock grew too large: %d chars (want < 1800)", len(got))
	}
	if !toolRAGCore["mcp__secrag__kb_check_package"] {
		t.Fatal("toolRAGCore must include mcp__secrag__kb_check_package")
	}
	if toolRAGCore["mcp__secrag__kb_stats"] {
		t.Fatal("toolRAGCore must not pin deferred mcp__secrag__kb_stats")
	}
	for _, noisy := range []string{"Metasploit", "Exploit-DB", "PayloadsAllTheThings", "Stratus Red Team"} {
		if strings.Contains(got, noisy) {
			t.Fatalf("knowledgeBaseGuidance should avoid high-false-positive keyword %q", noisy)
		}
	}

	// Verify deferredSystem and assembleWorkerSystem both include KnowledgeBaseGuidance
	// in the cached static prefix.
	def := DeferredInfo{KnowledgeBaseGuidance: got}
	sys, _ := deferredSystem("BASE", def)
	if !strings.Contains(sys[0], "<knowledge-base-guidance>") {
		t.Fatalf("deferredSystem missing KB guidance: %v", sys)
	}
	wsys, boundary := assembleWorkerSystem("STATIC", "DYNAMIC", def, true)
	if boundary != 1 || !strings.Contains(wsys[0], "<knowledge-base-guidance>") || strings.Contains(wsys[1], "<knowledge-base-guidance>") {
		t.Fatalf("assembleWorkerSystem should keep KB guidance in static cached segment: %v (boundary=%d)", wsys, boundary)
	}
	staticMode := workerModeGuidance(IntentModeStaticAnalysis)
	if !strings.Contains(staticMode, "kb_check_package") || !strings.Contains(staticMode, `focus="whitebox"`) {
		t.Fatalf("static_analysis mode guidance should mention kb_check_package + whitebox focus: %q", staticMode)
	}
}
