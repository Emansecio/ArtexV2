package agent

import (
	"encoding/json"
	"os"
	"slices"
	"strings"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func renderDegradedMCPBlock(degraded map[string]string) string {
	if len(degraded) == 0 {
		return ""
	}
	names := make([]string, 0, len(degraded))
	for name := range degraded {
		names = append(names, name)
	}
	slices.Sort(names)
	var b strings.Builder
	b.WriteString("\n\n<mcp-status>\nSome enabled MCP servers are temporarily unavailable for this turn (skip searching for their tools and continue with available tools):\n")
	for _, name := range names {
		reason := strings.TrimSpace(degraded[name])
		if len(reason) > 160 {
			reason = reason[:160] + "..."
		}
		b.WriteString("- " + name + ": " + reason + "\n")
	}
	b.WriteString("</mcp-status>")
	return b.String()
}

func bountyScopeGuidance(globalNames []string) string {
	if slices.Contains(globalNames, "bounty_program_lookup") {
		return "\n\n<bounty-scope-guidance>\nOffline bug bounty catalog (read-only, zero external traffic; deferred): load bounty_program_lookup via SearchExtraTools(query=\"select:bounty_program_lookup\") to check whether a discovered public host/domain is in_scope, out_of_scope, or eligible_for_bounty.\n</bounty-scope-guidance>"
	}
	return ""
}

// deferredSystem builds system-prompt segments and cache boundary from DeferredInfo.
func deferredSystem(sysText string, def DeferredInfo) ([]string, int) {
	sysText += def.FindingGuidance + def.KnowledgeBaseGuidance + def.TrafficSuiteGuidance + bountyScopeGuidance(def.GlobalNames)
	block := actool.RenderDeferredToolsBlockWithMeta(def.GlobalNames, def.ServerInstructions)
	degraded := strings.TrimPrefix(renderDegradedMCPBlock(def.DegradedMCPs), "\n\n")
	switch {
	case block == "" && degraded == "":
		return []string{sysText}, 0
	case block == "":
		return []string{sysText, degraded}, 1
	case degraded == "":
		return []string{sysText, block}, 2
	default:
		return []string{sysText, block, degraded}, 2
	}
}

const knowledgeBaseDeferredGuidanceBlock = `

<knowledge-base-guidance>
Offline secrag MCP (read-only, zero target traffic; deferred): mcp__secrag__kb_check_package (SemVer vs GHSA/OSV/CVE), mcp__secrag__kb_lookup_cve, mcp__secrag__kb_search, mcp__secrag__kb_read_section. Load via SearchExtraTools(query="select:mcp__secrag__kb_check_package,mcp__secrag__kb_search,mcp__secrag__kb_lookup_cve,mcp__secrag__kb_read_section") + ExecuteExtraTool when checking library versions, CVEs, or complex attack surfaces.
</knowledge-base-guidance>`

const knowledgeBaseGuidanceBlock = `

<knowledge-base-guidance>
Offline security KB (secrag MCP, read-only, zero target traffic; writeups, RFCs, OWASP, Semgrep, GHSA/OSV/CVE/KEV+EPSS, source="artex-playbooks"):
- mcp__secrag__kb_check_package: SemVer check vs GHSA/OSV/CVE + KEV/EPSS.
- mcp__secrag__kb_lookup_cve: exact CVE/GHSA/OSV lookup + writeups.
- mcp__secrag__kb_search: hybrid search (playbooks/writeups prioritized; focus="bounty", focus="cloud", focus="mobile", focus="ad", focus="whitebox").
- mcp__secrag__kb_read_section: read section text (section_id=0 for outline).
Triggers: library version -> kb_check_package first; stuck on WAF/CSP/auth/parser -> 1 focused kb_search; complex stacks (OAuth/SAML/JWT, GraphQL/gRPC, desync/race, DOM, IAM/K8s, AD, mobile) -> playbooks; source/JS review -> kb_check_package + kb_search(..., focus="whitebox").
Rules: Skip KB for routine recon (max 1-2 searches + 1-2 section reads/subtask); concise English keywords only (no target hosts/IPs/secrets); never report findings without live/code proof (source="third_party_intel" for leads).
</knowledge-base-guidance>`

func knowledgeBaseGuidance(tools []actool.CoreTool, deferred, globalNames []string) string {
	const key = "mcp__secrag__kb_search"
	if !slices.ContainsFunc(tools, func(t actool.CoreTool) bool { return t.Name() == key }) {
		return ""
	}
	if !slices.Contains(deferred, key) {
		return knowledgeBaseGuidanceBlock
	}
	if slices.Contains(globalNames, key) {
		return knowledgeBaseDeferredGuidanceBlock
	}
	return ""
}

var trafficSuiteBeyondBaseline = []string{
	"traffic_sitemap",
	"traffic_replay",
	"traffic_session",
	"traffic_auth_matrix",
	"traffic_oob",
	"traffic_race",
	"traffic_fuzz",
	"traffic_rewrite_rule",
	"traffic_ws_send",
	"traffic_token_entropy",
	"traffic_signals",
}

func isTrafficSuiteBeyondBaseline(name string) bool {
	return slices.Contains(trafficSuiteBeyondBaseline, name)
}

func trafficSuiteGuidance(tools []actool.CoreTool, deferred, globalNames []string) string {
	present := make(map[string]bool, len(tools))
	for _, t := range tools {
		present[t.Name()] = true
	}
	isDeferred := func(name string) bool { return slices.Contains(deferred, name) }
	isGlobal := func(name string) bool { return slices.Contains(globalNames, name) }
	eager := func(name string) bool { return present[name] && !isDeferred(name) }
	deferredVisible := func(name string) bool { return present[name] && isDeferred(name) && isGlobal(name) }
	usable := func(name string) bool { return eager(name) || deferredVisible(name) }

	hasBeyondBaseline := false
	for _, name := range trafficSuiteBeyondBaseline {
		if usable(name) {
			hasBeyondBaseline = true
			break
		}
	}
	if !hasBeyondBaseline {
		return ""
	}

	var b strings.Builder
	b.WriteString("\n\n<traffic-suite-guidance>\nNative Traffic Suite (prefer over curl/Python HTTP scripts for captured hosts):")

	// Recon line adapted to bound recon tools.
	var reconParts []string
	if usable("traffic_sitemap") {
		reconParts = append(reconParts, "traffic_sitemap (deduped routes first)")
	}
	if usable("traffic_search") {
		reconParts = append(reconParts, "traffic_search (filters, excludes static)")
	}
	if usable("traffic_get") {
		reconParts = append(reconParts, `traffic_get(id, view="compact"|"distilled"|"full", reflect_query, grep_regex)`)
	}
	if len(reconParts) > 0 {
		b.WriteString("\n- Recon: ")
		b.WriteString(strings.Join(reconParts, " -> "))
		b.WriteByte('.')
	}

	if usable("traffic_replay") {
		b.WriteString("\n- Replay: traffic_replay(from_id, ...) handles Content-Length, cookies, refresh_csrf, auth_stale recovery, ReplayDiff, and records exchange ID.")
	}

	switch {
	case usable("traffic_session") && usable("traffic_auth_matrix"):
		b.WriteString("\n- Auth/BAC: manage roles with traffic_session(upsert|capture_from_traffic|verify|refresh); batch-test IDOR/BOLA with traffic_auth_matrix.")
	case usable("traffic_session"):
		b.WriteString("\n- Auth sessions: manage roles with traffic_session(upsert|capture_from_traffic|verify|refresh).")
	case usable("traffic_auth_matrix"):
		b.WriteString("\n- Auth/BAC: batch-test IDOR/BOLA across roles with traffic_auth_matrix.")
	}

	if usable("traffic_oob") {
		if usable("traffic_replay") || usable("traffic_fuzz") || usable("traffic_race") || usable("traffic_ws_send") {
			b.WriteString("\n- OOB/Blind (SSRF/XXE/XSS/RCE): traffic_oob(action=\"mint\") before payloads, then poll (late hits surface in graph_overview).")
		} else {
			b.WriteString("\n- OOB monitoring: traffic_oob(action=\"poll\"|\"status\") to inspect captured callbacks (mint is for active workers).")
		}
	}

	type toolHint struct {
		name string
		desc string
		spec bool
	}
	extraHints := []toolHint{
		{name: "traffic_race", desc: "traffic_race (H2/H1 race)", spec: true},
		{name: "traffic_fuzz", desc: `traffic_fuzz (Sniper/ClusterBomb, preset="auto", wordlist)`, spec: true},
		{name: "traffic_rewrite_rule", desc: "traffic_rewrite_rule (task Match&Replace/HookVM)", spec: true},
		{name: "traffic_ws_send", desc: "traffic_ws_send (WS replay)", spec: true},
		{name: "traffic_token_entropy", desc: "traffic_token_entropy (Shannon/FIPS)", spec: true},
		{name: "traffic_blob", desc: "traffic_blob (blobs)", spec: false},
		{name: "traffic_messages", desc: "traffic_messages (WS/SSE)", spec: false},
		{name: "traffic_signals", desc: "traffic_signals (passive/replay signals + OpenAPI call_templates)", spec: false},
	}
	var eagerSpec, deferredList []string
	for _, h := range extraHints {
		switch {
		case deferredVisible(h.name):
			deferredList = append(deferredList, h.desc)
		case h.spec && eager(h.name):
			eagerSpec = append(eagerSpec, h.desc)
		}
	}
	if len(eagerSpec) > 0 {
		b.WriteString("\n- Specialized: ")
		b.WriteString(strings.Join(eagerSpec, ", "))
		b.WriteByte('.')
	}
	if len(deferredList) > 0 {
		b.WriteString("\n- Deferred (SearchExtraTools query=\"select:...\"): ")
		b.WriteString(strings.Join(deferredList, ", "))
		b.WriteByte('.')
	}
	if usable("mcp__browser__browser_evaluate") {
		b.WriteString("\n- Browser client intel: call mcp__browser__browser_evaluate with \"window.__ARTEX_CLIENT_INTEL__?.summary()\" to inspect captured SPA routes, postMessage listeners, CSP meta tags, and storage key names.")
	}

	b.WriteString("\n</traffic-suite-guidance>")
	return b.String()
}

// seedUnlockFromHistory replays prior Skill() calls so skill-gated MCPs stay unlocked on resume.
func seedUnlockFromHistory(msgs []llm.Message, unlockSkill func(string)) {
	if unlockSkill == nil {
		return
	}
	for _, m := range msgs {
		if name, ok := llm.SkillInvocationName(m); ok {
			unlockSkill(name)
		}
		for _, b := range m.ToolUses() {
			if b.Name != "Skill" {
				continue
			}
			var in struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(b.Input, &in) == nil && in.Name != "" {
				unlockSkill(in.Name)
			}
		}
	}
}

func deferBuiltinToolsEnabled() bool { return !isFalsy(os.Getenv("ARTEX_DEFER_BUILTIN_TOOLS")) }

func deferBuiltinTools(tools []actool.CoreTool, def DeferredInfo, names []string) DeferredInfo {
	if !deferBuiltinToolsEnabled() || len(names) == 0 {
		return def
	}
	present := make(map[string]bool, len(tools)+4)
	for _, t := range tools {
		present[t.Name()] = true
	}
	if !actool.BackgroundTasksDisabled() {
		for _, bg := range []string{"Monitor", "TaskList", "TaskStop", "TaskOutput"} {
			present[bg] = true
		}
	}
	for _, name := range names {
		if !present[name] {
			continue
		}
		if !slices.Contains(def.Deferred, name) {
			def.Deferred = append(def.Deferred, name)
		}
		if !slices.Contains(def.GlobalNames, name) {
			def.GlobalNames = append(def.GlobalNames, name)
		}
		if def.Unlock != nil {
			def.Unlock.Add(name)
		}
	}
	return def
}
