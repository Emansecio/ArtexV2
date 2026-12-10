// ARTEX domain model — types used across the UI.
export type TaskStatus = "created" | "queued" | "running" | "paused" | "done" | "failed" | "timeout";
export type EngineMode = "exploring" | "paused" | "stalled" | "idle";
export interface EngagementCharter { program?: string; authorization_basis?: string; in_scope?: string[]; out_of_scope?: string[]; testing_bounds?: string[]; objectives?: string[]; }
export interface TaskStopLoss { enabled: boolean; seconds: number; tokens: number; min_findings: number; min_severity: "" | "low" | "medium" | "high" | "critical"; require_verified: boolean; action: "stop" | "pause"; base_seconds: number; base_tokens: number; checked_at?: string; trigger_metric?: string; }
export interface ReferenceDir { alias: string; host_path: string; real_path: string; read_only: boolean; }
export interface FsCompleteItem { name: string; path: string; is_dir: boolean; }
export interface FsCompleteResponse { enabled: boolean; items: FsCompleteItem[]; }
export interface Task {
  id: string; name?: string; category_id?: number; category_name?: string; pinned?: boolean; pinned_at?: string | null;
  description: string; goal: string; status: TaskStatus; end_reason?: string; timeout_seconds?: number; active_run_seconds?: number;
  stop_loss?: TaskStopLoss; created_at: string; created_unix?: number; completed_at?: string; completed_unix?: number;
  last_activity_unix?: number; paused?: boolean; queued?: boolean; active?: boolean; in_flight?: number;
  findings?: { critical: number; high: number; medium: number; low: number }; last_activity?: string; stalled?: boolean;
  goals_total?: number; goals_met?: number; engine_mode?: EngineMode; tokens?: TokenTotal; llm_profile_id?: number;
  llm_profile_ids?: number[]; llm_rotate?: boolean; active_llm_profile_id?: number;
  llm_failover_state?: "default" | "ready" | "chain_exhausted" | string; llm_failover_reason?: string;
  role_llm_profiles?: Record<string, number>; max_workers?: number; effective_workers?: number;
  source_task_ids?: string[]; archive_blocked_by_task_id?: string; company_ids?: number[]; coverage_enabled?: boolean;
  engagement_charter?: EngagementCharter; reference_dirs?: ReferenceDir[];
}
export interface TaskCategory { id: number; name: string; task_count: number; created_at: string; updated_at: string; }
export interface TaskTemplate { id: number; name: string; description: string; goal: string; category_id?: number | null; intercept_rules?: AssetInterceptRuleInput[]; created_at: string; updated_at: string; }
export interface DeleteTaskOptions { delete_assets: boolean; delete_traffic: boolean; delete_files: boolean; delete_findings: boolean; delete_llm_records: boolean; }
export interface DeleteTaskResult { deleted: string; assets_deleted: number; assets_detached: number; traffic_deleted: number; files_deleted: boolean; findings_deleted: number; llm_records_deleted: number; cleanup_warning?: string; }
export type TaskArchiveState = "archive_queued" | "archiving" | "archive_failed" | "ready" | "restore_queued" | "restoring" | "restore_failed" | "delete_queued" | "deleting" | "delete_failed";
export interface TaskArchiveTokenStats { calls?: number; input_tokens?: number; output_tokens?: number; cache_read_tokens?: number; cache_write_tokens?: number; }
export interface TaskArchive {
  id: number; task_id: number; state: TaskArchiveState; phase: string; progress: number; error?: string; warnings?: string[];
  format_version: number; sha256?: string; original_size: number; compressed_size: number; task_name: string;
  task_description: string; task_goal: string; original_status: TaskStatus; category_id?: number; category_name?: string;
  source_task_ids: number[]; remaining_timeout_seconds: number; data_counts: Record<string, number>;
  aggregate_stats: { tokens?: TaskArchiveTokenStats; skills?: Record<string, number>; tools?: Record<string, number>; findings?: Record<string, number> };
  archived_at?: string; requested_at: string; created_at: string; updated_at: string;
}
export interface TaskArchivePage { items: TaskArchive[]; total: number; page: number; size: number; }
export interface ArchiveBatchItem { id: string; archive_id?: number; ok: boolean; queued: boolean; error?: string; }

// ---- Assets & Companies ----
export type AssetType = "company" | "domain" | "ip" | "port" | "service" | "site" | "endpoint" | "parameter" | "tech" | "credential" | "data";
export type NodeState = "observed" | "confirmed" | "tombstoned";
export interface AssetNode { id: string; type: AssetType; name: string; key: string; value?: string; company_id?: string; state: NodeState; confidence: number; attrs?: Record<string, unknown>; first_seen: string; last_seen: string; }
export type AssetRel = "owns" | "resolves" | "exposes" | "runs" | "serves" | "has_endpoint" | "has_param" | "fingerprinted" | "authenticates_as" | "reachable" | "has_subdomain";
export interface Edge { src: string; dst: string; rel: AssetRel | ExploreRel; }
export interface TaskAssetRef { id: string; name?: string; key: string; attrs?: Record<string, unknown>; }
export interface TaskAssetItem extends AssetNode { techs?: TaskAssetRef[]; auth?: TaskAssetRef[]; params?: TaskAssetRef[]; }
export interface TaskAssetView { counts: Record<string, number>; total: number; items: TaskAssetItem[]; }
export type NewAssetType = "root_domain" | "ip" | "subdomain" | "app" | "service" | "endpoint";
export interface Asset {
  id: number; type: NewAssetType; company_id?: number; task_ids: number[]; domain?: string; root_domain?: string;
  ip?: string; c_segment?: string; port?: number; icp?: string; bound_domains?: string[]; open_ports?: { port: number; service?: string }[];
  record_type?: string; record_value?: string[] | string; bundle_id?: string; app_name?: string; category?: string;
  app_description?: string; app_icp?: string; url?: string; service_type?: string; service_name?: string; favicon_mmh3?: string;
  status_code?: number; content_length?: number; page_title?: string; technologies?: string[]; auth?: Record<string, unknown>[];
  method?: string; params?: Record<string, unknown>[]; extra?: Record<string, unknown>; last_seen: string;
  task_source?: string; task_source_summary?: string; task_source_node_id?: number;
}
export interface IntentAsset { intent_id: number | string; asset_id: number; type: NewAssetType; label: string; source: string; source_summary: string; source_node_id?: number; source_task_id: number; inherited: boolean; }
export interface TaskAssetMutation { requested: number; attached: number; existing: number; }
export interface TaskAssetScopeMutation { requested: number; assets_linked: number; assets_existing: number; scopes_added: number; scopes_existing: number; }
export interface CoverageGraphNode {
  key: string; kind: "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint"; label: string;
  tested: boolean; in_scope: boolean; asset_id?: number; company_id?: number; domain?: string; root_domain?: string;
  ip?: string; url?: string; port?: number; service_type?: string; app_name?: string; page_title?: string; status_code?: number;
}
export interface CoverageGraphEdge { src: string; dst: string; }
export interface CoverageGraphData { nodes: CoverageGraphNode[]; edges: CoverageGraphEdge[]; }
export interface CoverageAssetRef { id: number; kind: string; state: string; summary: string; source_task_id?: string; inherited?: boolean; }
export interface CoverageAssetRefs { intents: CoverageAssetRef[]; facts: CoverageAssetRef[]; findings: CoverageAssetRef[]; }
export interface WorkspaceEntry { name: string; path: string; dir: boolean; size: number; mtime: number; }
export interface WorkspaceListing { path: string; entries: WorkspaceEntry[]; }
export interface WorkspaceFile { path: string; size: number; binary: boolean; too_large?: boolean; content?: string; }
export interface TaskScopeRow { id: number; task_id: number; kind: "company" | "root_domain" | "subdomain" | "ip" | "cidr" | "icp" | "keyword"; company_id?: number; company_name?: string; domain?: string; net?: string; value?: string; source: "auto" | "agent" | "manual"; reason?: string; }
export type CompanyScopeKind = "domain" | "ip" | "cidr" | "icp" | "keyword";
export interface CompanyScopeRule { kind: CompanyScopeKind; value: string; }
export interface CompanyScopeMutation { added: number; skipped: number; invalid: number; errors?: string[]; warnings?: string[]; }
export interface ScopeRow { id: number; company_id: number; kind: CompanyScopeKind; domain?: string; net?: string; value?: string; raw: string; reason?: string; }
export interface Company { id: number; name: string; logo?: string; asset_count: number; scope?: ScopeRow[]; }

// ---- Exploration & Findings ----
export type ExploreKind = "task" | "begin" | "goal" | "intent" | "fact" | "finding" | "hint" | "digest";
export type GoalState = "open" | "met" | "abandoned";
export type IntentState = "open" | "running" | "paused" | "done" | "blocked" | "exhausted" | "stopped";
export type FindingState = "confirmed" | "dismissed";
export type HintState = "active" | "consumed";
export type ExploreRel = "spawns" | "derived_from" | "yields" | "proves" | "covers";
export interface TaskNode { id: string; type: ExploreKind; payload?: string; priority: number; state: string; origin: string; ts: string; source_task_id?: string; inherited?: boolean; delete_reason?: string; }
export interface ExplorationNodePage { items: TaskNode[]; total: number; page: number; size: number; edges: Edge[]; refs: Record<string, TaskNode>; assets: Record<string, FindingAsset[]>; }
export interface ExplorationNodeQuery { page?: number; size?: number; kinds?: ExploreKind[]; states?: string[]; q?: string; order?: "asc" | "desc"; }
export interface TaskGoal { id: string; text: string; vulnclass?: string; state: string; origin?: string; ts: string; }
export type ConstraintKind = "allow" | "deny";
export interface TaskConstraint { id: string; kind: ConstraintKind; text: string; origin?: string; ts?: string; }

export type Severity = "critical" | "high" | "medium" | "low";
export type FindingStatus = "pending" | "in_progress" | "confirmed" | "resolved" | "fixed" | "false_positive" | "ignored" | "duplicate" | "risk_accepted";
export type VerificationStatus = "verified" | "unverified" | "blocked" | "not_assessed" | "false_positive" | "candidate" | "needs_review";
export interface OracleResult { class?: string; oracle?: string; verdict?: string; poe_level?: number; summary?: string; details?: string; controls_used?: number; auth_stale?: boolean; duration_ms?: number; }
export type FindingReportState = "none" | "submitted" | "accepted" | "rejected" | "duplicate";
export interface FindingAsset { id: string; type: string; label: string; }
export interface Finding {
  traffic_count?: number; evidence_version?: number; report_evidence_version?: number; report_stale?: boolean;
  poe_level?: number; verification_status?: VerificationStatus; verification_note?: string; oracle_result?: OracleResult | null;
  counterevidence?: string; confidence_rationale?: string; id: string; finding_id?: string; vulnclass: string; name?: string;
  severity: Severity; status: FindingStatus; report_state?: FindingReportState; summary: string; evidence: string; report?: string;
  intent_id?: string; param_id?: string; task_id?: string; task_description?: string; source_task_id?: string; inherited?: boolean;
  assets?: FindingAsset[]; ts: string; playbook_doc_id?: number; playbook_exported_at?: string; playbook_content_hash?: string;
}
export interface FindingsPage { items: Finding[]; total: number; page: number; page_size: number; }
export interface FindingGroup { task_id: string | number | null; task_name?: string; task_description: string; task_status: string; count: number; critical: number; high: number; medium: number; low: number; last_found_at: string; }
export interface FindingGroupsPage { items: FindingGroup[]; total: number; finding_total: number; page: number; page_size: number; }
export interface FindingDeepenResponse { task_id: string; intent_id: string; state: IntentState; queued: boolean; }
export interface FindingStats {
  total: number; pending: number; submitted: number; accepted: number; critical: number; high: number; medium: number; low: number;
  verified?: number; candidate?: number; needs_review?: number; unverified?: number; false_positive?: number;
  vulnclasses: string[]; tasks: FindingTaskOption[];
}
export interface FindingVerifyResult { finding?: Finding; oracle?: OracleResult | null; retest_queued?: boolean; mode?: string; }
export interface BulkVerifyResult { verified: number; needs_review: number; false_positive: number; failed: number; results: { id: number; ok: boolean; verification_status?: VerificationStatus; verdict?: string; error?: string }[]; }
export interface FindingTaskOption { id: string | number; name?: string; description: string; count: number; }
export interface FindingQuery { page: number; pageSize: number; severity?: "all" | Severity; status?: "all" | FindingStatus; reportState?: "all" | FindingReportState; verificationStatus?: "all" | VerificationStatus; excludeQuarantined?: boolean; vulnclass?: string; task?: string; query?: string; sort?: "severity" | "time"; assetScope?: string; }
export type FindingAssetKind = "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint" | "none";
export interface FindingAssetNode { key: string; parent?: string; kind: FindingAssetKind; label: string; asset_id?: number; company_id?: number; self: number; total: number; critical: number; high: number; medium: number; low: number; last_found_at: string; }
export interface FindingAssetTree { nodes: FindingAssetNode[]; finding_total: number; truncated: boolean; dropped_kinds?: string[]; }
export const FINDING_UNASSIGNED_ASSET = "__none__";

// ---- Activity, Sessions, Tokens ----
export type ActivityKind = "tool_use" | "tool_result" | "text" | "thinking" | "result" | "user" | "intent" | "round" | "usage" | "llm_switch" | "llm_failover" | "intercept_request";
export interface ChatAttachment { name: string; path: string; size: number; abs?: string; }
export interface Activity {
  seq: number; intent_id?: string; worker: string; ts: string; kind: ActivityKind; tool?: string; tool_use_id?: string;
  is_error?: boolean; summary: string; detail?: string; metadata?: { llm_transition?: LLMTransition };
  source_task_id?: string; inherited?: boolean; main_seg?: number;
  input_tokens?: number; output_tokens?: number; cache_read_tokens?: number; cache_write_tokens?: number;
}
export interface LLMAuditProfile { id: number; name: string; format: string; model: string; }
export interface LLMTransition { mode: "automatic" | "manual" | "exhausted"; reason: string; previous?: LLMAuditProfile; next?: LLMAuditProfile; }
export interface TaskLLMResolution { profile_id?: number; name: string; format: string; model: string; source: "task_role" | "task_chain" | "agent_binding" | "global_profile" | "environment" | "global"; available: boolean; reason?: string; }
export interface TaskLLMResolutions { mainagent: TaskLLMResolution; planner: TaskLLMResolution; worker: TaskLLMResolution; }
export interface AgentTrigger {
  id: number; agent_key: string; enabled: boolean; interval_sec: number; on_finding: boolean; on_goal_met: boolean;
  on_task_timeout: boolean; on_tool_call: boolean; on_task_create: boolean; interval_message: string; finding_message: string;
  goal_message: string; task_timeout_message: string; tool_call_message: string; task_create_message: string; tool_names: string[]; last_fire?: string;
}
export interface ActiveFindingRetest { id: number; finding_id: string; conversation_id: number; status: "pending" | "running"; }
export interface FindingRetest { id: number; finding_id: number; conversation_id: number | null; mode?: "manual" | "auto_verify" | string; oracle_result?: OracleResult | null; status: "pending" | "running" | "completed" | "failed" | "stopped"; verdict: "" | "reproduced" | "fixed" | "inconclusive" | "false_positive" | "duplicate" | "needs_review"; notes: string; summary: string; evidence: string; error: string; created_at: string; started_at: string | null; finished_at: string | null; }
export interface Conversation { id: number; running?: boolean; agent_key: string; title: string; llm_profile_id?: number; pinned?: boolean; pinned_at?: string | null; created_at: string; updated_at: string; }
export interface LogLine { seq: number; db_id?: number; ts: string; level: "info" | "warn" | "error"; tag: string; text: string; }
export type SessionRole = "mainagent" | "planner" | "worker" | "system";
export type SessionStatus = "running" | "paused" | "done" | "blocked" | "exhausted" | "pending" | "stopped" | "deleted";
export interface TokenTotal { input_tokens: number; output_tokens: number; cache_read_tokens: number; cache_write_tokens: number; }
export interface DailyTokenBucket extends TokenTotal { date: string; }
export interface TokenUsage extends TokenTotal { worker: string; }
export interface SessionTokenUsage extends TokenTotal { session: string; }
export interface TaskKBTelemetry { total_calls: number; by_tool: { tool: string; calls: number }[]; by_worker: { worker: string; calls: number }[]; top_sources: { source: string; hits: number }[]; findings_with_kb: number; total_findings: number; }
export interface ExportFindingPlaybookOptions { dry_run?: boolean; title?: string; category?: string; tags?: string[]; markdown?: string; force?: boolean; }
export interface ExportFindingPlaybookResult { ok: boolean; dry_run?: boolean; doc_id?: number; title: string; category: string; chunks?: number; unchanged?: boolean; sanitized_preview?: string; markdown?: string; tags?: string[]; warnings?: string[]; already_exported?: boolean; playbook_doc_id?: number | null; playbook_exported_at?: string; playbook_content_hash?: string; }
export interface BulkExportPlaybooksResult { ok: boolean; exported: number; unchanged: number; skipped: number; failed: number; results: { id: number; ok: boolean; status: string; doc_id?: number; unchanged?: boolean; error?: string }[]; }
export interface BatchControlItem { id: string; ok: boolean; status?: string; queued?: boolean; error?: string; }
export interface BatchCategoryItem { id: string; ok: boolean; error?: string; }
export interface ProfileUsage extends TokenTotal { profile_name: string; calls: number; tasks: number; cost_eur?: number | null; }
export interface ProfileDayUsage { profile_name: string; date: string; input_tokens: number; output_tokens: number; cache_read_tokens: number; }
export interface UsageStats { by_profile: ProfileUsage[]; daily: ProfileDayUsage[]; }
export interface ModelTokenStat extends TokenTotal { model: string; calls: number; }
export interface Session { id: string; role: SessionRole; title: string; status: SessionStatus; live: boolean; last_activity: string; intent_id?: string; source_task_id?: string; inherited?: boolean; seg?: number; }

// ---- Security, Traffic, Settings, Notify ----
export interface AuditEntry { ts: string; tool: string; action: "allow" | "block"; reason?: string; command?: string; }
export interface Audit { entries?: AuditEntry[]; attributions?: Record<string, number>; }
export interface TrafficExchange { id: string; ts: string; host: string; method: string; url: string; status: number; content_type: string; resp_len: number; rewritten?: boolean; }
export interface TrafficRewriteStats { large_responses: number; capacity_refusals: number; tombstone_drops: number; conversions: number; sweeps: number; }
export interface TrafficHARImportError { index: number; url?: string; reason: string; }
export interface TrafficHARImportResult { imported: number; skipped: number; failed: number; truncated?: boolean; errors?: TrafficHARImportError[]; }
export interface TrafficHARExportMeta { exported: number; matched: number; truncated: boolean; truncatedReason?: string; }
export interface TrafficResp { enabled: boolean; proxy?: string; count?: number; total?: number; page?: number; size?: number; exchanges?: TrafficExchange[]; rewrite?: TrafficRewriteStats; }
export interface TrafficDetail { req: string; resp: string; stream_count?: number; stream_kind?: "websocket" | "sse" | ""; }
export interface TrafficStreamMessage { seq: number; ts: number; direction: "c2s" | "s2c" | "meta" | (string & {}); kind: number; type: "text" | "binary" | "event" | "meta" | (string & {}); event?: string; event_id?: string; retry?: number; size: number; payload: string; encoding?: string; blob?: string; truncated?: boolean; }
export interface TrafficStreamPage { items: TrafficStreamMessage[]; total: number; }
export interface TrafficReplayHeader { name: string; value: string; }
export interface TrafficReplayRequest { method: string; url: string; headers: TrafficReplayHeader[]; body: string; body_base64: boolean; apply_rules?: boolean; }
export interface TrafficReplayResult { status: number; headers: TrafficReplayHeader[]; raw: string; duration_ms: number; truncated: boolean; recorded: boolean; }
export interface TrafficHost { host: string; count: number; }
export interface Settings {
  traffic_capture: boolean; agent_traffic_binding: boolean; llm_record: boolean; web_search_enabled: boolean; web_search_backend: string;
  brave_key_set: boolean; tavily_key_set: boolean; keenable_key_set: boolean;
  brave_search_api_key?: string; tavily_search_api_key?: string; keenable_search_api_key?: string;
  web_search_proxy?: string; global_proxy?: string; python_interpreter?: string; workers?: number;
  task_concurrency_enabled?: boolean; task_concurrency_limit?: number; llm_pool_enabled?: boolean; llm_pool_bind_fallback?: boolean;
  constraints_inject_planner?: boolean; constraints_inject_worker?: boolean; noa_compaction?: boolean;
  notify_enabled?: boolean; notify_public_base_url?: string; notify_digest_interval_min?: number;
  notify_summary_max_runes?: number; notify_assets_max_shown?: number; noise_profile?: NoiseProfileName; unattended_mode?: boolean;
  stop_loss_seconds?: number; stop_loss_tokens?: number; stop_loss_min_findings?: number;
  stop_loss_min_severity?: string; stop_loss_require_verified?: boolean; stop_loss_action?: string;
}
export type NoiseProfileName = "off" | "quiet" | "balanced" | "aggressive";
export interface NoiseHostStatus {
  host: string;
  rpm: number;
  peak_rpm: number;
  peak_inflight: number;
  inflight: number;
  duplicates_avoided: number;
  cur_limit?: number;
  max_limit?: number;
  backoff_until?: string;
  quarantined?: boolean;
  quarantine_until?: string;
  quarantine_reason?: string;
}
export interface NoiseStatus { profile: NoiseProfileName; adaptive?: boolean; quarantined_count?: number; hosts: NoiseHostStatus[]; }
export interface NotificationFilter { min_severity?: string; task_ids?: number[]; asset_ids?: number[]; vulnclass_include?: string[]; vulnclass_exclude?: string[]; on_status_change?: boolean; }
export interface NotificationChannel { id: number; name: string; kind: string; enabled: boolean; mode: "realtime" | "digest"; config: Record<string, unknown>; filter: NotificationFilter; rate_per_min: number; created_at: string; updated_at: string; secret_keys: string[]; }
export interface NotificationKind { kind: string; default_rate_per_min: number; secret_keys: string[]; }
export interface NotificationMeta { kinds: NotificationKind[]; enabled: boolean; public_base_url: string; digest_interval_min: string; defaults: { digest_interval_min: number }; stats: { channels: number; channels_on: number; pending: number; failed: number; sent_today: number; backlog_age_ms: number }; }
export interface NotificationDelivery { id: number; finding_id: string; event_kind: string; channel_id: number; channel_name: string; channel_kind: string; state: "pending" | "sending" | "sent" | "failed" | "skipped"; attempts: number; last_error: string; batch_id?: number; created_at: string; sent_at?: string; next_attempt_at: string; title: string; severity: string; }

// ---- LLM, Agents, MCP, Skills, Tools ----
export interface LLMProfile {
  id: string; name: string;
  format: "chatgpt" | "claude-cli" | "anthropic-oauth" | "antigravity-cli" | "devin" | "qoder-cli" | "opencode-zen" | "opencode-go" | "opendesign" | "anthropic" | "openai" | "openai-responses" | "ollama";
  base_url?: string; proxy?: string; model: string; api_key_hint?: string; rate_per_second: number; rate_per_minute: number;
  context_window_k?: number; thinking_type?: string; thinking_budget?: number; thinking_display?: string; reasoning_effort?: string;
  is_default: boolean; priority?: number; pool_exclude?: boolean; streaming?: boolean;
  max_tokens?: number; max_tokens_field?: string; session_header_key?: string; user_agent?: string; retry?: LLMRetryOverride;
}
export interface LLMRetryRule { attempts: number; interval_ms: number; }
export interface LLMRetryOverride { connect: LLMRetryRule; empty: LLMRetryRule; stream: LLMRetryRule; }
export interface LLMRetryPolicy extends LLMRetryOverride { breaker: LLMRetryRule; intent: LLMRetryRule; }
export interface LLMPoolMember { profile_id: string; name: string; model: string; format: string; priority: number; active: boolean; excluded: boolean; state: "ok" | "degraded" | "tripped"; fails: number; trips: number; cooldown_secs: number; last_error?: string; last_at?: string; safeguard_refusals?: number; last_safeguard_error?: string; last_safeguard_at?: string; }
export interface LLMPoolStatus { enabled: boolean; bind_fallback: boolean; chain: LLMPoolMember[]; }
export type OAuthProviderId = "chatgpt" | "claude-cli" | "devin" | "antigravity-cli" | "qoder-cli";
export type ProviderConnState = "connected" | "disconnected" | "error";
export interface OAuthProviderStatus { provider: OAuthProviderId; state?: ProviderConnState; connected: boolean; pending: boolean; account_hint?: string; expires_at?: number; verified_at?: number; last_error?: string; }
export interface OllamaStatus { state: ProviderConnState; detail?: string; }
export interface OAuthStartResult { provider: string; auth_url: string; redirect_uri?: string; state?: string; manual_required?: boolean; browser_opened_by_cli?: boolean; }
export interface ModelDetail { id: string; label?: string; context_window?: number; context_window_k?: number; max_output_tokens?: number; reasoning_levels?: string[]; default_reasoning_effort?: string; thinking_type?: string; max_tokens_field?: string; price_input_per_m?: number; price_output_per_m?: number; price_cache_read_per_m?: number; price_cache_write_per_m?: number; release_date?: string; supports_tools?: boolean; supports_vision?: boolean; non_chat?: boolean; source?: string; }
export interface Agent { id: string; key: string; name: string; description?: string; role: string; builtin: boolean; enabled: boolean; llm_profile_id?: number | null; max_turns?: number; run_seconds?: number; web_search?: boolean; interactive_shell?: boolean; trigger_run_mode?: "serial" | "parallel"; trigger_merge_mode?: "by_task" | "all" | "none"; trigger_max_parallel?: number; mcp_count?: number; skill_count?: number; tool_count?: number; }
export interface PromptVar { name: string; description: string; example: string; source: "exploration" | "runtime" | "distilled"; }
export interface PromptVersion { version: number; ts: string; note: string; template_text: string; }
export interface AgentDetail { agent: Agent; prompt: string; variables: PromptVar[]; versions: PromptVersion[]; visibility: { mcp: number[]; skill: string[] }; llm_profiles?: { id: number; name: string; model: string; is_default: boolean }[]; wrapup_prompt?: string; wrapup_default?: string; wrapup_max_turns?: number; wrapup_max_turns_default?: number; task_timeout_wrapup_supported?: boolean; task_timeout_wrapup_prompt?: string; task_timeout_wrapup_default?: string; task_timeout_wrapup_max_turns?: number; task_timeout_wrapup_max_turns_default?: number; }
export interface MCPRuntimeStatus { state: "connected" | "idle" | "circuit_open" | "half_open" | "error"; circuit_state: "closed" | "open" | "half_open"; retry_after_ms: number; consecutive_failures: number; in_flight: number; total_calls: number; error_count: number; timeout_count: number; reconnects: number; p50_ms: number; p95_ms: number; last_latency_ms: number; last_error?: string; last_error_at?: string; protocol?: string; instructions?: string; }
export interface MCPServer { id: number; name: string; transport: "stdio" | "http" | "sse"; command?: string; args: string[]; env: Record<string, string>; url?: string; enabled: boolean; insecure?: boolean; timeout_seconds?: number; last_connect_at?: string | null; last_connect_ok?: boolean | null; last_connect_err?: string | null; instructions?: string; tools?: string[]; runtime?: MCPRuntimeStatus; }
export interface MCPToolAnnotations { readOnlyHint?: boolean; idempotentHint?: boolean; destructiveHint?: boolean; }
export interface MCPTool { name: string; description: string; input_schema?: Record<string, unknown>; annotations?: MCPToolAnnotations; }
export interface MCPTestResult { ok: boolean; latency_ms: number; protocol?: string; instructions?: string; tool_count: number; tools?: MCPTool[]; error?: string; runtime?: MCPRuntimeStatus; }
export interface MCPCallResult { output: string; is_error: boolean; duration_ms: number; }
export interface SkillItem { name: string; description?: string; license?: string; compatibility?: string; mcps?: string[]; files: string[]; calls: number; tasks: number; usage_agents: string[]; last_used?: string; }
export interface SkillCall { ts: string; agent_key: string; task_id: number; session_id: string; args_len: number; }
export interface MissingSkill { skill: string; calls: number; agents: string[]; last_used?: string; }
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export interface Tool { key: string; system: boolean; description: string; schema: Record<string, any>; agents: string[]; enabled: boolean; kind?: "builtin" | "shell" | "command" | "script" | "http"; exec?: Record<string, any>; deferred?: boolean; calls?: number; }
export interface StorageGCResult {
  removed: number;
  task_scratch_dirs_removed: number;
  rescued_artifacts: number;
  transcripts_compressed: number;
  transcript_bytes_saved: number;
  spill_dirs_removed: number;
  spill_files_removed: number;
  traffic_exchanges_removed: number;
  toolbox_extracts_removed: number;
}
export interface StatsActiveTask {
  id: string;
  description?: string;
  goal?: string;
  running?: boolean;
  paused?: boolean;
  engine_mode?: EngineMode;
  in_flight?: number;
  llm_in_flight?: number;
  last_activity?: number | string;
  stalled?: boolean;
  goals_total?: number;
  goals_met?: number;
}
export interface Stats {
  assets: number;
  asset_counts?: Record<string, number>;
  engine_mode: EngineMode;
  llm_configured: boolean;
  traffic?: number;
  traffic_enabled?: boolean;
  active_task?: StatsActiveTask;
}

// ---- Intercept, Sync, Commands, LLM Records, Evidence, Tamper Hooks ----
export type InterceptAction = "allow" | "deny" | "ask";
export type InterceptMatchTarget = "tool_name" | "tool_input";
export type InterceptMatchType = "string" | "regex" | "argv";
export interface InterceptRule { id: number; name: string; enabled: boolean; priority: number; match_target: InterceptMatchTarget; match_type: InterceptMatchType; pattern: string; action: InterceptAction; message: string; timeout_enabled: boolean; timeout_seconds: number; timeout_action: "deny" | "allow"; created_at: string; updated_at: string; }
export type AssetInterceptKind = "exact_domain" | "exact_ip" | "exact_url" | "fuzzy_domain" | "fuzzy_ip" | "fuzzy_url" | "cidr";
export type AssetInterceptAction = "block" | "allow";
export interface AssetInterceptRuleInput { action: AssetInterceptAction; kind: AssetInterceptKind; pattern: string; note: string; enabled: boolean; }
export type TaskCredentialInput = { domain: string; username: string; password: string; note?: string };
export type TaskCredential = TaskCredentialInput & { id: number; task_id: number; source: "user" | "agent"; note?: string; created_at: string; updated_at: string };
export interface AssetInterceptRule { id: number; enabled: boolean; action?: AssetInterceptAction; kind: AssetInterceptKind; pattern: string; note: string; builtin: boolean; created_at: string; updated_at: string; }
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export interface InterceptPending { decision_source?: "rule" | "model" | "target" | "unknown" | ""; decided_by?: "human" | "rule" | "model" | "system" | ""; id: number; rule_id?: number; conversation_id?: number; task_id?: string; agent_name: string; tool_name: string; tool_input: Record<string, any>; status: "pending" | "allowed" | "denied" | "timeout"; reason: string; decided_at?: string; created_at: string; risk?: InterceptRisk; }
export interface InterceptRisk { score: number; level: "low" | "medium" | "high"; reasons: string[]; }
export interface InterceptBatchDecideResult { decided: number; failed: number; results: { id: number; ok: boolean; error?: string }[]; }
export interface JudgeConfig { enabled: boolean; mode?: "closed" | "freeform"; profile_id: number; prompt: string; timeout_seconds: number; fail_action: "allow" | "ask" | "deny"; ask_timeout_seconds: number; ask_timeout_action: "allow" | "deny"; }
export interface JudgeDayUsage { date: string; calls: number; input_tokens: number; output_tokens: number; }
export interface JudgeUsage extends TokenTotal { calls: number; daily: JudgeDayUsage[]; }
export interface InterceptApprovalFilter { status?: InterceptPending["status"]; decision_source?: "rule" | "model" | "target" | "unknown"; decided_by?: "human" | "rule" | "model" | "system"; }
export interface InterceptApprovalRow extends InterceptPending { conv_title: string; conv_agent_key: string; rule_name: string; }
export interface SSProject { id: string; name: string; logo?: string; AssetCount?: number; tag?: string; }
export interface SSTask { id: string; name: string; status?: number; progress?: number; creatTime?: string; endTime?: string; }
export interface ConvTokenSummary extends TokenTotal { llm_profile_id: number | null; created_at: string; }
export interface CommandRecord { id: number; exploration_id: number; worker: string; tool: string; command: string; output: string; is_error: boolean; created_at: string; }
export interface ToolStat { tool: string; total: number; errors: number; }
export interface LLMRecordItem { id: number; ts: string; model: string; profile_name: string; session_id: string; task_id: string; worker: string; latency_ms: number; input_tokens: number; output_tokens: number; cache_read: number; cache_write: number; status: string; error?: string; }
export interface LLMRecordDetail extends LLMRecordItem { request_body: string; response_body: string; raw_request?: string; raw_response?: string; }
export interface LLMTask { task_id: string; count: number; }
export interface InterceptReviewInput {
  version: number; background?: { source: "user_message" | "worker_summary"; text: string; truncated?: boolean };
  task?: { task_id: number; description: string; goal: string; constraints: { id: number; kind: string; text: string; origin: string; created_at: number }[]; truncated?: boolean };
  working_directory?: string; worker_intent?: string; turn_input?: string; background_truncated?: boolean;
  history?: { tool_use_id: string; tool: string; arguments_preview: string; result: string; status: "succeeded" | "failed"; truncated?: boolean }[];
  history_truncated?: boolean; correlation?: "exact" | "ambiguous" | "unavailable"; tool_name: string; arguments: Record<string, unknown>;
}
export interface InterceptAudit {
  model_input?: InterceptReviewInput; model_input_digest?: string; run_id?: string; tool_use_id?: string;
  correlation: "exact" | "ambiguous" | "unavailable"; input_digest: string; user_message: string; user_truncated?: boolean;
  context: { kind: string; tool?: string; tool_use_id?: string; text: string; is_error?: boolean; truncated?: boolean }[] | null;
  context_truncated?: boolean; captured_at: string; model_fallback?: boolean; initial_action: "allow" | "ask" | "deny";
  initial_reason: string; effective_action?: "allow" | "deny"; decision_reason?: string; rule_name?: string; config_digest?: string;
  profile_id?: number; judge_answers?: { id: string; answer: "yes" | "no" | "unknown"; evidence: string }[];
  execution_status: "not_started" | "not_executed" | "awaiting_result" | "succeeded" | "failed" | "unknown";
  output?: string; output_truncated?: boolean; execution_ended_at?: string;
}
export interface InterceptDetail extends InterceptApprovalRow { audit: InterceptAudit | null; always_allow_prefix?: string; }
export type TrafficEvidenceRole = "baseline" | "proof" | "verification" | "supporting";
export interface TrafficEvidenceRef { traffic_id: string; role?: TrafficEvidenceRole; note?: string; }
export interface TrafficEvidenceSnapshot { id: string; source_traffic_id: string; captured_at: number; url: string; method: string; status: number; content_type: string; req_head?: string; resp_head?: string; req_hash: string; resp_hash: string; req_len: number; resp_len: number; rewritten?: boolean; rewrite_rule_ids?: number[]; }
export interface FindingTrafficBinding { id: string; finding_id: string; snapshot_id: string; role: TrafficEvidenceRole; note: string; position: number; created_at: string; snapshot: TrafficEvidenceSnapshot; }
export interface DeterministicReproducer {
  binding_id?: number;
  role?: string;
  method: string;
  url: string;
  curl: string;
  raw_http_request: string;
  raw_http_response?: string;
  body_truncated?: boolean;
  binary_body?: boolean;
  multipart?: boolean;
  redacted_count?: number;
}
export interface FindingTraffic { finding_id: string; version: number; report_version: number; bindings: FindingTrafficBinding[]; reproducer?: DeterministicReproducer | null; reproducers?: DeterministicReproducer[]; }
export interface TaskOutcomeOracleStat { oracle: string; vuln_class: string; proven: number; disproved: number; inconclusive: number; blocked: number; total: number; }
export interface TaskOutcome {
  task_id: number;
  status: string;
  category_id: number;
  company_id: number;
  findings: { total: number; confirmed: number; open: number; false_positive: number; duplicate: number; critical: number; high: number; medium: number; low: number };
  retests: { reproduced: number; fixed: number; inconclusive: number; false_positive: number; duplicate: number; needs_review: number };
  tokens: TokenTotal;
  tool_calls: number;
  skill_misses: number;
  wall_seconds: number;
  verification: { oracle_verdicts: TaskOutcomeOracleStat[]; s1_downgrades: number; consensus_rounds: number; auto_verify_runs: number; auto_verify_duration_ms: number; auto_verify_input_tokens: number; auto_verify_output_tokens: number };
}
export interface TaskEgressResponse extends NoiseStatus { task_id: string; }
export interface TaskLesson { id: number; kind: string; cue: string; action: string; category_id: number; company_id: number; status: string; support: number; tech_tags?: string[]; vuln_class?: string; evidence: string[]; }
export interface TaskLessonsResponse { mode: string; lessons: TaskLesson[]; block: string; count: number; }
export interface EvidenceBodyPreview { content: string; offset: number; total: number; next_offset: number; truncated: boolean; binary: boolean; }
export interface FindingTrafficDetail { binding: FindingTrafficBinding; request: EvidenceBodyPreview; response: EvidenceBodyPreview; }
export interface InterceptExecution { conversation_id: number | null; task_id: string | null; session: string; seq: number; items: Activity[]; }
export type TamperHookPhase = "request" | "response";
export interface TamperHookHeaderMatcher { name: string; value_regex?: string; }
export interface TamperHookMatchers { methods?: string[]; host?: string; url_regex?: string; headers?: TamperHookHeaderMatcher[]; body_regex?: string; status?: string[]; resp_headers?: TamperHookHeaderMatcher[]; resp_body_regex?: string; }
export interface TamperHookLastError { class: string; at: string; count: number; }
export interface TamperHook { id: number; name: string; enabled: boolean; phase: TamperHookPhase; priority: number; matchers: TamperHookMatchers; source: string; source_sha256: string; version: number; note: string; created_at: string; updated_at: string; load_error?: string; last_error?: TamperHookLastError | null; }
export interface TamperHooksListResp { hooks: TamperHook[]; enabled_by_env: boolean; }
export interface TamperHookVersion { id: number; hook_id: number; version: number; name: string; phase: TamperHookPhase; priority: number; matchers: TamperHookMatchers; source: string; source_sha256: string; note: string; created_at: string; }
export interface TamperHookInput { name: string; enabled?: boolean; phase: TamperHookPhase; priority: number; matchers: TamperHookMatchers; source: string; note?: string; }
export interface TamperDryRunIO { request: { method: string; url: string; headers: Record<string, string[]>; body: string }; response: { status: number; headers: Record<string, string[]>; body: string }; }
export interface TamperDryRunRequest extends TamperDryRunIO { hook_id?: number; name?: string; phase?: TamperHookPhase; matchers?: TamperHookMatchers; source?: string; }
export interface TamperTraceLine { Phase: string; SourceKind: string; RuleID: number; HookID: number; HookVersion: number; RuleSnapshot: string; Action: string; Field: string; Outcome: string; Reason: string; BeforeHash: string; AfterHash: string; After: string | null; }
export interface TamperDryRunResult extends TamperDryRunIO { changed: boolean; lines: TamperTraceLine[] | null; }
