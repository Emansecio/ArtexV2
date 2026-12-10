package agent

// pentestCompactPrompt is the ARTEX-specialized AutoCompact summarization prompt.
// It replaces Norma's generic coding summary prompt with a security-testing
// structure so compacted worker/planner/chat runs preserve targets, endpoints,
// credentials, traffic IDs, ruled-out hypotheses, and spilled output paths
// while staying concise.
const pentestCompactPrompt = `CRITICAL: Respond with TEXT ONLY. Do NOT call any tools.

- Do NOT use Bash, Read, WebFetch, or ANY other tool.
- You already have all context in the conversation above.
- Output plain text only: a concise <summary> block.

Summarize this authorized security-assessment session so execution can continue accurately without repeating work. Preserve exact hostnames, URLs, endpoints, parameter names, credentials/tokens, node IDs, traffic IDs, and local/spill file paths. Omit boilerplate and verbose raw outputs.

Output <summary>...</summary> directly with these exact sections:

1. Active Intent / Goal & Authorized Scope:
   - Exact intent or operator request, intent_id (if any), and any active operation constraints.
2. Confirmed Targets, Endpoints, Parameters & Tech Stack:
   - Concrete hosts, ports, URLs, HTTP methods, parameters, frameworks, versions, and defenses (WAF/auth/rate-limit).
3. Credentials, Tokens, Cookies, Sessions, OOB, Rewrites & Key Traffic IDs:
   - Valid/invalid accounts, named traffic_session profiles/roles (and status), JWTs/cookies/API keys (or where stored), pending traffic_oob corr_id/FQDN mappings (with origin traffic_id/param), active traffic_rewrite_rule IDs, and relevant key traffic_id / blob hashes.
4. Findings & Facts (Persisted vs. Pending):
   - What has already been written via record_fact / insert_assets / report_finding (with IDs if known), and what was observed but NOT yet persisted.
5. Tested & Ruled-Out Hypotheses:
   - Verification hypotheses, test inputs, endpoints already checked (with exact outcomes), and concrete local KB intelligence consulted: exact CVE/GHSA/OSV IDs, CISA KEV / EPSS scores, affected/fixed package version ranges from kb_check_package, doc_id:section_id refs, and specific playbook techniques so nothing is lost or repeated.
6. Local Artifacts & Spilled Output Files:
   - Scripts/files written in the run directory and any <persisted-output> spill file paths worth referencing.
7. Exact Next Step:
   - The single immediate next action to continue the active intent.

REMINDER: Do NOT call any tools. Output only <summary>...</summary>.`

// artexCompactableTools lists ARTEX domain read tools whose older tool_result
// payloads are safe for MicroCompact to clear (they can always be re-queried).
var artexCompactableTools = []string{
	"traffic_get",
	"traffic_search",
	"traffic_sitemap",
	"traffic_blob",
	"traffic_messages",
	"traffic_token_entropy",
	"list_assets",
	"graph_overview",
	"node_detail",
	"list_findings",
	"list_facts",
	"list_untested_assets",
	"expand_digest",
	"get_worker_trace",
	"get_worker_output",
	"search_all_worker_traces",
	"list_task_credentials",
	"list_companies",
	"list_planted_artifacts",
	"list_goals",
	"list_llm_profiles",
	"inspect_subagent",
	"traffic_signals",
	"bounty_program_lookup",
	"LS",
	"TodoWrite",
	"TaskOutput",
	"shell_read",
	"shell_send",
	// Orchestration read tools (Auto/Planner/Reporter) — re-queryable payloads.
	"get_task_graph",
	"list_task_findings",
	"get_task_worker_trace",
	"list_task_worker_traces",
	"search_task_worker_traces",
	"get_task_node_detail",
	"get_finding_traffic",
	"get_finding_retest_context",
	"list_tasks",
	// Local offline knowledge base (secrag MCP): re-queryable reference outputs.
	"mcp__secrag__kb_search",
	"mcp__secrag__kb_read_section",
	"mcp__secrag__kb_lookup_cve",
	"mcp__secrag__kb_check_package",
	"mcp__secrag__kb_stats",
}
