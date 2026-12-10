// Real backend client. /api/* is proxied to the Go backend (next.config rewrites).
import { t } from "@/i18n";
import type { ChatMention } from "@/lib/chat-mentions";
import { MOCK } from "@/lib/mock/enabled";
import type * as T from "@/lib/types";

const MAX_CHAT_UPLOAD_BYTES = 512 * 1024 * 1024;
const getToken = (): string | null => (typeof window === "undefined" ? null : localStorage.getItem("artex_token"));
const authHeaders = (): Record<string, string> => { const tok = getToken(); return tok ? { Authorization: `Bearer ${tok}` } : {}; };
const clearAuthAndRedirect = () => {
  if (typeof window === "undefined") return;
  localStorage.removeItem("artex_token");
  document.cookie = "artex_token=; path=/; max-age=0";
  window.location.href = "/welcome";
};

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) { super(message); this.name = "ApiError"; this.status = status; }
}

const inflightGets = new Map<string, Promise<unknown>>();
const ETAG_CACHE_MAX = 64;
const etagCache = new Map<string, { etag: string; data: unknown }>();
let mutationEpoch = 0;

function setEtagEntry(path: string, etag: string, data: unknown) {
  if (etagCache.has(path)) etagCache.delete(path);
  etagCache.set(path, { etag, data });
  if (etagCache.size > ETAG_CACHE_MAX) {
    const oldest = etagCache.keys().next().value;
    if (oldest !== undefined) etagCache.delete(oldest);
  }
}

export async function http<R>(path: string, init?: RequestInit): Promise<R> {
  if (MOCK) {
    const { mockHandle } = await import("@/lib/mock/handler");
    return mockHandle<R>(init?.method ?? "GET", path, init?.body ?? null);
  }
  const method = (init?.method ?? "GET").toUpperCase();
  const isMutation = method !== "GET" && method !== "HEAD";
  if (isMutation) { mutationEpoch++; etagCache.clear(); inflightGets.clear(); }
  const canDedupe = method === "GET" && !init?.signal && !init?.body && !init?.headers;
  if (canDedupe) { const ex = inflightGets.get(path); if (ex) return ex as Promise<R>; }
  const reqEpoch = mutationEpoch;
  const reqPromise = (async () => {
    try {
      const cached = canDedupe ? etagCache.get(path) : undefined;
      const r = await fetch(`/api${path}`, {
        ...init,
        headers: {
          ...(init?.body ? { "Content-Type": "application/json" } : {}),
          ...authHeaders(),
          ...(cached ? { "If-None-Match": cached.etag } : {}),
          ...(init?.headers as Record<string, string> | undefined),
        },
      });
      if (r.status === 304 && cached) return cached.data as R;
      if (r.status === 401 && !path.startsWith("/auth/")) { clearAuthAndRedirect(); throw new Error(t("Unauthorized")); }
      if (!r.ok) {
        let message = `${init?.method ?? "GET"} ${path}: ${r.status}`;
        try {
          const payload = (await r.json()) as { error?: unknown };
          if (typeof payload.error === "string" && payload.error.trim()) message = payload.error.trim();
        } catch {}
        throw new ApiError(message, r.status);
      }
      if (r.status === 204) return undefined as R;
      const data = (await r.json()) as R;
      if (canDedupe && reqEpoch === mutationEpoch) { const etag = r.headers.get("ETag"); if (etag) setEtagEntry(path, etag, data); }
      return data;
    } finally {
      if (isMutation) { mutationEpoch++; etagCache.clear(); inflightGets.clear(); }
    }
  })();
  if (!canDedupe) return reqPromise;
  inflightGets.set(path, reqPromise);
  try { return await reqPromise; } finally { if (inflightGets.get(path) === reqPromise) inflightGets.delete(path); }
}

async function rawFetch(url: string, init?: RequestInit): Promise<Response> {
  const method = (init?.method ?? "GET").toUpperCase();
  const isMutation = method !== "GET" && method !== "HEAD";
  if (isMutation) { mutationEpoch++; etagCache.clear(); inflightGets.clear(); }
  try {
    const r = await fetch(url, {
      ...init,
      headers: {
        ...authHeaders(),
        ...(init?.headers as Record<string, string> | undefined),
      },
    });
    if (r.status === 401) { clearAuthAndRedirect(); throw new Error(t("Unauthorized")); }
    return r;
  } finally {
    if (isMutation) { mutationEpoch++; etagCache.clear(); inflightGets.clear(); }
  }
}

export const encodePathSegments = (path: string): string => path.split("/").map(encodeURIComponent).join("/");

export function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const mockReport = (_task?: string): string =>
  "# ARTEX Penetration Test Report — Acme Corp\n\n## Overview\n- Scope: acme.com (incl. www / admin / api / shop / vpn subdomains)\n- Confirmed findings: 6 (High 3 · Medium 3 · Low 2)\n- Engine mode: exploring\n\n## Key findings\n1. **[High] Default admin credentials** admin.acme.com admin/admin123 → full backend takeover.\n2. **[High] SQL injection** www.acme.com/search?q= → can read the acme_prod database.\n3. **[High] IDOR** api.acme.com/v1/orders?id= → can read other users' orders without authorization (incl. phone numbers/addresses).\n4. **[Medium] Reflected XSS**, **exposed .git source**, **login without rate limiting**.\n\n## Recommendations\n- Enforce admin password changes + enable MFA and ban default credentials.\n- Parameterize search endpoint queries and encode output.\n- Add object-level authorization checks to the API (IDOR) and rotate to a strong JWT secret.\n\n> (demo) This report is generated from mock data for UI demonstration only.";

export function sseUrl(path: string): string {
  const base = process.env.NEXT_PUBLIC_SSE_BASE ?? (process.env.NODE_ENV !== "production" && typeof window !== "undefined" ? `${window.location.protocol}//${window.location.hostname}:8787` : "");
  if (!base) return path;
  const tok = getToken();
  return tok ? `${base}${path}${path.includes("?") ? "&" : "?"}token=${encodeURIComponent(tok)}` : `${base}${path}`;
}

const get = <R>(p: string) => http<R>(p);
const send = <R>(method: string, p: string, body?: unknown) => http<R>(p, { method, body: body !== undefined ? JSON.stringify(body) : undefined });
const post = <R>(p: string, body?: unknown) => send<R>("POST", p, body);
const put = <R>(p: string, body?: unknown) => send<R>("PUT", p, body);
const patch = <R>(p: string, body?: unknown) => send<R>("PATCH", p, body);
const del = <R>(p: string, body?: unknown) => send<R>("DELETE", p, body);

const arr = <X>(x: X[] | null | undefined): X[] => x ?? [];
const enc = encodeURIComponent;
const tq = (task?: string, sep: "?" | "&" = "?") => (task ? `${sep}task=${enc(task)}` : "");
const ctxQ = (contextTask?: string, sep: "?" | "&" = "?") => (contextTask ? `${sep}context_task=${enc(contextTask)}` : "");
const qs = (params: Record<string, string | number | boolean | undefined | null>) => {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") p.set(k, String(v));
  const s = p.toString();
  return s ? `?${s}` : "";
};
const nonAll = (v?: string) => (v && v !== "all" ? v : undefined);

function findingFilterParams(q: Omit<T.FindingQuery, "page" | "pageSize">): URLSearchParams {
  const p = new URLSearchParams();
  const entries: [string, string | undefined][] = [
    ["severity", nonAll(q.severity)], ["status", nonAll(q.status)], ["report_state", nonAll(q.reportState)],
    ["verification_status", nonAll(q.verificationStatus)], ["exclude_quarantined", q.excludeQuarantined ? "true" : undefined],
    ["vulnclass", nonAll(q.vulnclass)], ["task_id", nonAll(q.task)], ["q", q.query?.trim() || undefined],
    ["sort", q.sort], ["asset_scope", q.assetScope],
  ];
  for (const [k, v] of entries) if (v) p.set(k, v);
  return p;
}

const interceptPageQuery = (page: number, size: number, f: T.InterceptApprovalFilter) =>
  qs({ page, size, status: f.status, decision_source: f.decision_source, decided_by: f.decided_by }).slice(1);

const assetPage = (url: string) =>
  get<{ count: number; total: number; assets: T.Asset[] }>(url).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 }));

const trafficFilterParams = (opts: { host?: string; method?: string; q?: string; body?: string; path?: string; status?: string; rewritten?: string; respMin?: string; respMax?: string; sort?: string; order?: string }) => ({
  host: opts.host, method: nonAll(opts.method), q: opts.q, body: opts.body, path: opts.path,
  status: nonAll(opts.status), rewritten: nonAll(opts.rewritten), resp_min: opts.respMin, resp_max: opts.respMax, sort: opts.sort, order: opts.order,
});

export const api = {
  health: () => get<{ ok: boolean; service: string; version: string; latest_version?: string }>("/health"),

  // ---- auth & logs ----
  authStatus: () => get<{ initialized: boolean; local_bypass?: boolean }>("/auth/status"),
  login: (username: string, password: string) => post<{ token: string }>("/auth/login", { username, password }),
  authInit: (password: string, setupToken: string) => post<{ token: string }>("/auth/init", { password, setup_token: setupToken }),
  localLogin: () => post<{ token: string }>("/auth/local", {}),
  logsHistory: (before?: number, limit = 200) =>
    get<{ items: { seq?: number; db_id?: number; ts: string; level: "info" | "warn" | "error"; tag: string; text: string }[]; has_more: boolean }>(`/logs/history${qs({ before: before && before > 0 ? before : undefined, limit })}`),

  // ---- tasks ----
  tasks: () => get<{ tasks: T.Task[]; active: string }>("/tasks").then((r) => ({ tasks: arr(r.tasks), active: r.active ?? "" })),
  task: (id: string) => get<T.Task>(`/tasks/${enc(id)}`),
  createTask: (input: {
    name?: string; categoryId?: number; brief?: string; description?: string; goal?: string; referenceDirs?: string[];
    llmProfileIds?: number[]; llmRotate?: boolean;
    roleLlmProfiles?: Record<string, number>; maxWorkers?: number; sourceTaskIds?: string[]; companyIds?: number[];
    timeoutSeconds?: number; seedFirstIntent?: boolean; planHeartbeatSeconds?: number; coverageEnabled?: boolean;
    stopLossSeconds?: number; stopLossTokens?: number; stopLossMinFindings?: number; stopLossMinSeverity?: string;
    stopLossRequireVerified?: boolean; stopLossAction?: string; interceptRules?: T.AssetInterceptRuleInput[]; credentials?: T.TaskCredentialInput[];
  }) =>
    post<T.Task>("/tasks", {
      name: input.name ?? "", category_id: input.categoryId ?? null,
      ...(input.brief !== undefined ? { brief: input.brief } : {}),
      description: input.description ?? input.brief ?? "",
      goal: input.goal ?? "",
      ...(input.referenceDirs && input.referenceDirs.length > 0 ? { reference_dirs: input.referenceDirs } : {}),
      llm_profile_ids: input.llmProfileIds ?? [], llm_rotate: input.llmRotate ?? false, role_llm_profiles: input.roleLlmProfiles ?? {},
      max_workers: input.maxWorkers ?? 0, source_task_ids: input.sourceTaskIds ?? [], company_ids: input.companyIds ?? [],
      timeout_seconds: input.timeoutSeconds ?? 0, seed_first_intent: input.seedFirstIntent ?? false,
      plan_heartbeat_seconds: input.planHeartbeatSeconds ?? 0, coverage_enabled: input.coverageEnabled ?? true,
      ...(input.stopLossSeconds !== undefined ? { stop_loss_seconds: input.stopLossSeconds } : {}),
      ...(input.stopLossTokens !== undefined ? { stop_loss_tokens: input.stopLossTokens } : {}),
      ...(input.stopLossMinFindings !== undefined ? { stop_loss_min_findings: input.stopLossMinFindings } : {}),
      ...(input.stopLossMinSeverity !== undefined ? { stop_loss_min_severity: input.stopLossMinSeverity } : {}),
      ...(input.stopLossRequireVerified !== undefined ? { stop_loss_require_verified: input.stopLossRequireVerified } : {}),
      ...(input.stopLossAction !== undefined ? { stop_loss_action: input.stopLossAction } : {}),
      intercept_rules: input.interceptRules ?? [], credentials: input.credentials ?? [],
    }),
  taskCategories: () => get<{ categories: T.TaskCategory[] }>("/task-categories").then((r) => arr(r.categories)),
  renameTask: (id: string, name: string) => patch<T.Task>(`/tasks/${id}`, { name }),
  pinTask: (id: string, pinned: boolean) => patch<T.Task>(`/tasks/${id}`, { pinned }),
  createTaskCategory: (name: string) => post<T.TaskCategory>("/task-categories", { name }),
  taskCredentials: (id: string) => get<T.TaskCredential[]>(`/tasks/${id}/credentials`).then(arr),
  addTaskCredential: (id: string, input: T.TaskCredentialInput) => post<T.TaskCredential>(`/tasks/${id}/credentials`, input),
  deleteTaskCredential: (id: string, cid: number) => del(`/tasks/${id}/credentials/${cid}`),
  renameTaskCategory: (id: number, name: string) => patch<T.TaskCategory>(`/task-categories/${id}`, { name }),
  deleteTaskCategory: (id: number) => del<{ deleted: number }>(`/task-categories/${id}`),
  updateTaskCategory: (taskId: string, categoryId?: number) => patch<T.Task>(`/tasks/${taskId}/category`, { category_id: categoryId ?? null }),
  updateTasksCategory: (taskIds: string[], categoryId?: number) => post<{ items: T.BatchCategoryItem[]; category: T.TaskCategory | null }>("/tasks/category/batch", { task_ids: taskIds, category_id: categoryId ?? null }),
  taskTemplates: () => get<{ templates: T.TaskTemplate[] }>("/task-templates").then((r) => arr(r.templates)),
  createTaskTemplate: (input: Pick<T.TaskTemplate, "name" | "description" | "goal" | "category_id" | "intercept_rules">) => post<T.TaskTemplate>("/task-templates", input),
  updateTaskTemplate: (id: number, input: Partial<Pick<T.TaskTemplate, "name" | "description" | "goal" | "category_id" | "intercept_rules">>) => patch<T.TaskTemplate>(`/task-templates/${id}`, input),
  deleteTaskTemplate: (id: number) => del<{ deleted: number }>(`/task-templates/${id}`),
  updateTaskLLMProfiles: (id: string, llmProfileIds: number[], activeLLMProfileId?: number, llmRotate?: boolean, roleLlmProfiles?: Record<string, number>) =>
    put<{ id: string; llm_profile_ids: number[]; llm_rotate: boolean; active_llm_profile_id?: number; llm_failover_state: string; role_llm_profiles?: Record<string, number>; reopened_intents: number; switch_event?: T.Activity }>(`/tasks/${id}/llm`, {
      llm_profile_ids: llmProfileIds, active_llm_profile_id: activeLLMProfileId ?? null, llm_rotate: llmRotate,
      ...(roleLlmProfiles !== undefined ? { role_llm_profiles: roleLlmProfiles } : {}),
    }),
  updateTaskWorkers: (id: string, maxWorkers: number) => put<{ id: string; max_workers: number; effective_workers: number }>(`/tasks/${id}/workers`, { max_workers: maxWorkers }),
  updateTaskStopLoss: (id: string, input: { seconds?: number; tokens?: number; min_findings?: number; min_severity?: string; require_verified?: boolean; action?: "stop" | "pause"; reset_window?: boolean }) => put<T.Task>(`/tasks/${id}/stop-loss`, input),
  resumeStopLossTask: (id: string, disable = false) => post<{ id: string; status: string; queued: boolean; task: T.Task }>(`/tasks/${id}/stop-loss/resume`, { disable }),
  deleteTask: (id: string, options: T.DeleteTaskOptions) => del<T.DeleteTaskResult>(`/tasks/${id}`, options),
  controlTask: (id: string, action: "pause" | "resume") => post<{ id: string; paused: boolean; queued: boolean; status: string }>(`/tasks/${id}/control`, { action }),
  controlTasksBatch: (taskIds: string[], action: "pause" | "resume") => post<{ items: T.BatchControlItem[] }>("/tasks/control/batch", { task_ids: taskIds, action }),
  taskArchives: (input?: { page?: number; size?: number; q?: string; state?: string }) =>
    get<T.TaskArchivePage>(`/task-archives${qs({ page: input?.page ?? 1, size: input?.size ?? 20, q: input?.q, state: input?.state })}`).then((r) => ({ ...r, items: arr(r.items) })),
  taskArchive: (id: number) => get<T.TaskArchive>(`/task-archives/${id}`),
  archiveTask: (id: string) => post<T.TaskArchive>(`/tasks/${id}/archive`),
  archiveTasks: (taskIds: string[]) => post<{ items: T.ArchiveBatchItem[] }>("/tasks/archive/batch", { task_ids: taskIds }),
  restoreTaskArchive: (id: number) => post<T.TaskArchive>(`/task-archives/${id}/restore`),
  restoreTaskArchives: (archiveIds: number[]) => post<{ items: T.ArchiveBatchItem[] }>("/task-archives/restore/batch", { archive_ids: archiveIds }),
  deleteTaskArchive: (id: number) => del<T.TaskArchive>(`/task-archives/${id}`),
  deleteTaskArchives: (archiveIds: number[]) => post<{ items: T.ArchiveBatchItem[] }>("/task-archives/delete/batch", { archive_ids: archiveIds }),
  controlIntent: (taskId: string, intentId: string, action: "pause" | "resume" | "cancel", reason?: string, mode?: "soft" | "hard") =>
    post<{ id: number; state: "paused" | "open" | "deleted" | ""; deleted?: { intents: number; facts: number; findings: number; activities: number } }>(`/tasks/${taskId}/intents/${intentId}/control`, { action, reason: reason ?? "", mode: mode ?? "soft" }),
  sendWorkerMessage: (taskId: string, intentId: string, message: string, requestId: string) =>
    post<{ id: number; state: "running"; accepted: true; request_id: string }>(`/tasks/${taskId}/intents/${intentId}/messages`, { message, request_id: requestId }),
  taskLLMResolution: (id: string) => get<T.TaskLLMResolutions>(`/tasks/${id}/llm/resolution`),
  rerunIntent: (taskId: string, intentId: string) => post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/${intentId}/rerun`),
  rerunBlocked: (taskId: string) => post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/rerun-blocked`),

  // ---- stats, coverage, goals, constraints, task rules, scope ----
  stats: (task?: string) => get<T.Stats>(`/stats${tq(task)}`),
  taskCoverage: (id: string) => get<{ enabled: boolean; scope_rows: number; denominator: number; tested: number; pct: number | null; by_type: { type: string; total: number; tested: number }[]; gaps?: { kind: string; surface?: string; risk_area: string }[]; completeness?: { complete: boolean; state: string; caveat: string } }>(`/tasks/${id}/coverage`),
  taskCoverageGraph: (id: string) => get<T.CoverageGraphData>(`/tasks/${id}/coverage-graph`),
  taskKBTelemetry: (id: string) => get<T.TaskKBTelemetry>(`/tasks/${id}/kb-telemetry`),
  taskOutcome: (id: string) => get<T.TaskOutcome>(`/tasks/${enc(id)}/outcome`),
  taskEgress: (id: string) => get<T.TaskEgressResponse>(`/tasks/${enc(id)}/egress`),
  taskLessons: (id: string) => get<T.TaskLessonsResponse>(`/tasks/${enc(id)}/lessons`),
  extractTaskLessons: (id: string) => post<{ extracted: number }>(`/tasks/${enc(id)}/lessons/extract`),
  usageStats: (days = 365) => get<T.UsageStats>(`/tokens/usage?days=${days}`),
  taskGoals: (id: string) => get<{ goals: T.TaskGoal[] | null }>(`/tasks/${id}/goals`).then((r) => ({ goals: arr(r.goals) })),
  addGoal: (id: string, text: string, vulnclass?: string) => post<T.TaskGoal>(`/tasks/${id}/goals`, { text, vulnclass: vulnclass ?? "" }),
  updateGoal: (id: string, goalId: string, text: string, vulnclass?: string) => patch<T.TaskGoal>(`/tasks/${id}/goals/${goalId}`, { text, vulnclass: vulnclass ?? "" }),
  deleteGoal: (id: string, goalId: string) => del<{ ok: boolean }>(`/tasks/${id}/goals/${goalId}`),
  taskConstraints: (id: string) => get<{ constraints: T.TaskConstraint[] | null }>(`/tasks/${id}/constraints`).then((r) => ({ constraints: arr(r.constraints) })),
  addConstraint: (id: string, text: string, kind: T.TaskConstraint["kind"]) => post<T.TaskConstraint>(`/tasks/${id}/constraints`, { text, kind }),
  updateConstraint: (id: string, constraintId: string, text: string, kind: T.TaskConstraint["kind"]) => patch<T.TaskConstraint>(`/tasks/${id}/constraints/${constraintId}`, { text, kind }),
  deleteConstraint: (id: string, constraintId: string) => del<{ ok: boolean }>(`/tasks/${id}/constraints/${constraintId}`),
  taskInterceptRules: (id: string) => get<{ rules: T.AssetInterceptRule[] | null }>(`/tasks/${id}/intercept-rules`).then((r) => arr(r.rules)),
  createTaskInterceptRule: (id: string, rule: T.AssetInterceptRuleInput) => post<T.AssetInterceptRule>(`/tasks/${id}/intercept-rules`, rule),
  updateTaskInterceptRule: (id: string, ruleId: number, rule: T.AssetInterceptRuleInput) => put<T.AssetInterceptRule>(`/tasks/${id}/intercept-rules/${ruleId}`, rule),
  deleteTaskInterceptRule: (id: string, ruleId: number) => del<{ deleted: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}`),
  toggleTaskInterceptRule: (id: string, ruleId: number, enabled: boolean) => post<{ ok: boolean; enabled: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}/toggle`, { enabled }),
  taskScope: (id: string) => get<{ scope: T.TaskScopeRow[] }>(`/tasks/${id}/scope`),
  addTaskScope: (id: string, kind: string, value: string, reason?: string) => post<T.TaskScopeRow>(`/tasks/${id}/scope`, { kind, value, reason }),
  deleteTaskScope: (id: string, scopeId: number) => del<{ ok: boolean }>(`/tasks/${id}/scope/${scopeId}`),
  taskAssetRefs: (id: string, assetId: number) => get<T.CoverageAssetRefs>(`/tasks/${id}/asset-refs?asset_id=${assetId}`),

  // ---- workspace ----
  workspaceList: (path = "") => get<T.WorkspaceListing>(`/workspace/list?path=${enc(path)}`),
  workspaceRead: (path: string) => get<T.WorkspaceFile>(`/workspace/read?path=${enc(path)}`),
  workspaceWrite: (path: string, content: string) => post<{ ok: boolean; path: string }>("/workspace/write", { path, content }),
  workspaceMkdir: (path: string) => post<{ ok: boolean; path: string }>("/workspace/mkdir", { path }),
  workspaceDelete: (path: string) => del<{ ok: boolean }>(`/workspace/delete?path=${enc(path)}`),
  workspaceUpload: async (dir: string, files: File[]) => {
    if (MOCK) return { uploaded: files.length };
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const r = await rawFetch(`/api/workspace/upload?path=${enc(dir)}`, { method: "POST", body: fd });
    if (!r.ok) throw new Error(t("Upload failed: {error}", { error: r.status }));
    return r.json() as Promise<{ uploaded: number }>;
  },
  workspaceDownload: async (path: string) => {
    let blob: Blob;
    if (MOCK) blob = new Blob([`(demo) Sample download content of ${path}.`], { type: "text/plain" });
    else {
      const r = await rawFetch(`/api/workspace/download?path=${enc(path)}`);
      if (!r.ok) throw new Error(t("Download failed: {error}", { error: r.status }));
      blob = await r.blob();
    }
    downloadBlob(blob, path.split("/").pop() || "download");
  },

  // ---- assets & companies ----
  assets: (type = "", limit = 50, offset = 0) => assetPage(`/assets?type=${type}&limit=${limit}&offset=${offset}`),
  searchAssets: (dsl: string, type = "", limit = 50, offset = 0) => assetPage(`/assets${qs({ dsl, type, limit, offset })}`),
  assetCounts: (taskId = "") => get<Record<string, number>>(`/assets/counts${qs({ task_id: taskId })}`),
  deleteAssets: (ids: number[]) => del<{ deleted: number }>("/assets", { ids }),
  taskAssets: (taskId: string, type = "", limit = 50, offset = 0) => assetPage(`/assets?task_id=${enc(taskId)}&type=${enc(type)}&limit=${limit}&offset=${offset}`),
  searchTaskAssets: (taskId: string, dsl: string, type = "", limit = 50, offset = 0) => assetPage(`/assets?task_id=${enc(taskId)}&dsl=${enc(dsl)}&type=${enc(type)}&limit=${limit}&offset=${offset}`),
  registerTaskAssetScopes: (taskId: string, scope: T.CompanyScopeRule[]) => post<T.TaskAssetScopeMutation>(`/tasks/${taskId}/assets`, { scope }),
  detachTaskAsset: (taskId: string, assetId: number) => del<{ detached: number }>(`/tasks/${taskId}/assets/${assetId}`),
  taskIntentAssets: (taskId: string) => get<{ assets: T.IntentAsset[] }>(`/tasks/${taskId}/intent-assets`).then((r) => arr(r.assets)),
  companies: () => get<T.Company[]>("/companies").then(arr),
  createCompany: (name: string, scope: T.CompanyScopeRule[]) => post<{ id: number; created: boolean; scope_added?: number; scope_invalid?: number; scope_errors?: string[] }>("/companies", { name, scope }),
  addCompanyScope: (id: number, scope: T.CompanyScopeRule[], reason = "") => post<T.CompanyScopeMutation>(`/companies/${id}/scope`, { scope, reason }),
  updateCompanyScope: (id: number, scope: T.CompanyScopeRule[], reason = "") => post<T.CompanyScopeMutation>(`/companies/${id}/scope`, { scope, reason, reset: true }),
  deleteCompany: (id: number, deleteAssets = false) => del<{ deleted: number; assets_deleted: number }>(`/companies/${id}`, { delete_assets: deleteAssets }),

  // ---- exploration & findings ----
  findings: (task?: string) => get<T.Finding[]>(`/exploration/findings${tq(task)}`).then(arr),
  findingsPage: (q: T.FindingQuery) => { const p = findingFilterParams(q); p.set("page", String(q.page)); p.set("limit", String(q.pageSize)); return get<T.FindingsPage>(`/exploration/findings?${p}`); },
  findingGroups: (q: T.FindingQuery) => { const p = findingFilterParams(q); p.set("page", String(q.page)); p.set("limit", String(q.pageSize)); return get<T.FindingGroupsPage>(`/exploration/findings/groups?${p}`); },
  findingAssetTree: (q: Omit<T.FindingQuery, "page" | "pageSize">) => get<T.FindingAssetTree>(`/exploration/findings/asset-tree?${findingFilterParams(q)}`),
  findingStats: () => get<T.FindingStats>("/exploration/findings/stats"),
  exportFindings: async (opts: { format: "md-single" | "md-zip" | "csv" | "json"; scope: "filtered" | "all" | "selected"; filters?: Omit<T.FindingQuery, "page" | "pageSize">; ids?: string[] }) => {
    if (MOCK) {
      const ext = opts.format === "json" ? "json" : opts.format === "csv" ? "csv" : opts.format === "md-zip" ? "zip" : "md";
      const mime = opts.format === "json" ? "application/json" : opts.format === "csv" ? "text/csv" : "text/plain";
      downloadBlob(new Blob([`(demo) Mock findings export (${opts.format}, ${opts.scope}).`], { type: mime }), `findings-export.${ext}`);
      return;
    }
    const p = new URLSearchParams({ format: opts.format, scope: opts.scope });
    if (opts.scope === "selected") p.set("ids", (opts.ids ?? []).join(","));
    else if (opts.scope === "filtered" && opts.filters) for (const [k, v] of findingFilterParams(opts.filters)) p.set(k, v);
    const r = await rawFetch(`/api/exploration/findings/export?${p}`);
    if (!r.ok) throw new Error(t("Export failed: {error}", { error: r.status }));
    const m = (r.headers.get("Content-Disposition") ?? "").match(/filename="?([^"]+)"?/);
    downloadBlob(await r.blob(), m?.[1] ?? "findings-export");
  },
  getFinding: (id: string, contextTaskId?: string) => get<T.Finding>(`/exploration/findings/${id}${ctxQ(contextTaskId)}`),
  findingTraffic: (id: string, contextTask?: string) => get<T.FindingTraffic>(`/exploration/findings/${id}/traffic${ctxQ(contextTask)}`),
  bindFindingTraffic: (id: string, traffic_refs: T.TrafficEvidenceRef[], contextTask?: string) => post<T.FindingTraffic>(`/exploration/findings/${id}/traffic${ctxQ(contextTask)}`, { traffic_refs }),
  editFindingTraffic: (id: string, bindingId: string, version: number, fields: { role: T.TrafficEvidenceRole; note: string }, contextTask?: string) => patch<T.FindingTraffic>(`/exploration/findings/${id}/traffic/${bindingId}${ctxQ(contextTask)}`, { version, ...fields }),
  removeFindingTraffic: (id: string, bindingId: string, version: number, contextTask?: string) => del<T.FindingTraffic>(`/exploration/findings/${id}/traffic/${bindingId}${ctxQ(contextTask)}`, { version }),
  orderFindingTraffic: (id: string, binding_ids: string[], version: number, contextTask?: string) => put<T.FindingTraffic>(`/exploration/findings/${id}/traffic/order${ctxQ(contextTask)}`, { binding_ids, version }),
  findingTrafficDetail: (id: string, bindingId: string, contextTask?: string) => get<T.FindingTrafficDetail>(`/exploration/findings/${id}/traffic/${bindingId}${ctxQ(contextTask)}`),
  findingTrafficBody: (id: string, bindingId: string, side: "request" | "response", offset: number, contextTask?: string) => get<T.EvidenceBodyPreview>(`/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&offset=${offset}${ctxQ(contextTask, "&")}`),
  downloadFindingTrafficBody: async (id: string, bindingId: string, side: "request" | "response", contextTask?: string) => {
    if (MOCK) {
      downloadBlob(new Blob([`(demo) Sample ${side} body for ${bindingId}.`], { type: "application/octet-stream" }), `evidence-${bindingId}-${side}.bin`);
      return;
    }
    const r = await rawFetch(`/api/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&download=1${ctxQ(contextTask, "&")}`);
    if (!r.ok) { const e = await r.json().catch(() => ({ error: t("Download failed") })); throw new Error(e.error ?? t("Download failed")); }
    downloadBlob(await r.blob(), `evidence-${bindingId}-${side}.bin`);
  },
  findingLineage: (id: string) => get<{ nodes: T.TaskNode[]; edges: T.Edge[] }>(`/exploration/findings/${id}/lineage`),
  setFindingStatus: (id: string, status: T.FindingStatus) => patch<T.Finding>(`/exploration/findings/${id}`, { status }),
  exportFindingPlaybook: (id: string, body: T.ExportFindingPlaybookOptions = {}) => post<T.ExportFindingPlaybookResult>(`/exploration/findings/${id}/export-playbook`, body),
  deleteFindingPlaybook: (id: string) => del<{ ok: boolean; deleted: boolean; doc_id?: number }>(`/exploration/findings/${id}/export-playbook`),
  bulkExportFindingPlaybooks: (ids: string[], force = false) => post<T.BulkExportPlaybooksResult>("/exploration/findings/bulk-export-playbooks", { ids: ids.map(Number), force }),
  setFindingReportState: (id: string, report_state: T.FindingReportState) => patch<T.Finding>(`/exploration/findings/${id}`, { report_state }),
  bulkSetFindingStatus: (ids: string[], status: T.FindingStatus) => post<{ updated: number; missing: number; results: { id: number; found: boolean; changed: boolean }[] }>("/exploration/findings/bulk-status", { ids: ids.map(Number), status }),
  bulkSetFindingReportState: (ids: string[], report_state: T.FindingReportState) => post<{ updated: number; missing: number; results: { id: number; found: boolean; changed: boolean }[] }>("/exploration/findings/bulk-report-state", { ids: ids.map(Number), report_state }),
  setFindingSeverity: (id: string, severity: T.Severity) => patch<T.Finding>(`/exploration/findings/${id}`, { severity }),
  updateFinding: (id: string, fields: { name?: string; vulnclass?: string; severity?: T.Severity; status?: T.FindingStatus; report_state?: T.FindingReportState; verification_status?: T.VerificationStatus; poe_level?: number; verification_note?: string }) => patch<T.Finding>(`/exploration/findings/${id}`, fields),
  verifyFinding: (id: string, mode: "oracle" | "full" = "oracle") => post<T.FindingVerifyResult>(`/exploration/findings/${enc(id)}/verify`, { mode }),
  bulkVerifyFindings: (ids: string[], mode: "oracle" | "full" = "oracle") => post<T.BulkVerifyResult>("/exploration/findings/bulk-verify", { ids: ids.map(Number), mode }),
  deleteFinding: (id: string) => del<{ deleted: boolean; id: number }>(`/exploration/findings/${id}`),
  findingRetests: (id: string) => get<{ retests: T.FindingRetest[] }>(`/exploration/findings/${enc(id)}/retests`).then((r) => arr(r.retests)),
  activeFindingRetests: () => get<{ retests: T.ActiveFindingRetest[] }>("/exploration/findings/retests/active").then((r) => arr(r.retests)),
  startFindingRetest: (id: string, notes: string) => post<{ retest: T.FindingRetest; created: boolean }>(`/exploration/findings/${enc(id)}/retests`, { notes }),
  deepenFinding: (id: string, description: string) => post<T.FindingDeepenResponse>(`/exploration/findings/${id}/deepen`, { description }),
  intents: (task?: string) => get<T.TaskNode[]>(`/exploration/intents${tq(task)}`).then(arr),
  tokenStats: (task?: string) => get<{ workers: T.TokenUsage[]; sessions: T.SessionTokenUsage[]; total: T.TokenTotal }>(`/exploration/tokens${tq(task)}`).then((r) => ({ workers: arr(r.workers), sessions: arr(r.sessions), total: r.total })),
  explorationGraph: (task?: string) => get<{ nodes: T.TaskNode[]; edges: T.Edge[] }>(`/exploration/graph${tq(task)}`),
  explorationNodes: (task: string, q: T.ExplorationNodeQuery = {}) =>
    get<T.ExplorationNodePage>(`/exploration/nodes${qs({ task, page: q.page ?? 1, size: q.size ?? 20, kind: q.kinds?.join(","), state: q.states?.join(","), q: q.q?.trim(), order: q.order === "asc" ? "asc" : undefined })}`).then((r) => ({
      items: arr(r.items), total: r.total ?? 0, page: r.page ?? 1, size: r.size ?? q.size ?? 20, edges: arr(r.edges), refs: r.refs ?? {}, assets: r.assets ?? {},
    })),
  activity: (task?: string, opts?: { intent?: string; since?: number; limit?: number }) =>
    get<{ items: T.Activity[]; cursor: number }>(`/exploration/activity${qs({ task, intent: opts?.intent, since: opts?.since || undefined, limit: opts?.limit || undefined })}`).then((r) => ({ items: arr(r.items), cursor: r.cursor ?? 0 })),
  activityDetail: (id: number, task?: string) => get<{ detail: string }>(`/exploration/activity/${id}${tq(task)}`),
  activityHistory: (task: string, session: string, before = 0, limit = 200, signal?: AbortSignal) =>
    http<{ items: T.Activity[]; snapshot_cursor: number; earliest_cursor: number; has_more: boolean }>(`/exploration/activity/history${qs({ session, limit, task, before: before > 0 ? before : undefined })}`, signal ? { signal } : undefined).then((r) => ({
      items: arr(r.items), snapshotCursor: r.snapshot_cursor ?? 0, earliestCursor: r.earliest_cursor ?? 0, hasMore: !!r.has_more,
    })),
  intentsPage: (task: string, before = 0, limit = 300) =>
    get<{ items: T.TaskNode[]; has_more: boolean }>(`/exploration/intents${qs({ limit, task, before: before > 0 ? before : 0, page: 1 })}`).then((r) => ({ items: arr(r.items), hasMore: !!r.has_more })),
  mainSessions: (task: string) => get<{ sessions: { seq: number; created_at: string }[]; current: number }>(`/exploration/main-sessions${tq(task)}`).then((r) => ({ sessions: arr(r.sessions), current: r.current ?? 0 })),
  newMainSession: (task: string) => post<{ seq: number; created_at: string; current: number }>(`/exploration/main-session/new${tq(task)}`),

  // ---- traffic, audit, hooks ----
  audit: (task?: string) => get<T.Audit | T.AuditEntry[]>(`/audit${tq(task)}`).then((r) => (Array.isArray(r) ? { entries: r } : r)),
  traffic: (page = 0, size = 100, host = "", method = "", q = "", opts: { body?: string; path?: string; status?: string; rewritten?: string; respMin?: string; respMax?: string; sort?: string; order?: string } = {}) =>
    get<T.TrafficResp>(`/traffic${qs({ page, size, ...trafficFilterParams({ host, method, q, ...opts }) })}`),
  trafficExchange: (id: string) => get<T.TrafficDetail>(`/traffic/exchange?id=${enc(id)}`),
  trafficStream: (id: string, offset = 0, limit = 50) => get<T.TrafficStreamPage>(`/traffic/stream?exchange=${enc(id)}&offset=${offset}&limit=${limit}`),
  trafficBlob: async (hash: string) => {
    if (MOCK) throw new Error(t("Blob download is not available in mock mode"));
    const r = await rawFetch(`/api/traffic/blob?hash=${enc(hash)}`);
    if (!r.ok) throw new Error(t("Blob download failed: {error}", { error: r.status }));
    return new Uint8Array(await r.arrayBuffer());
  },
  trafficReplay: async (req: T.TrafficReplayRequest) => {
    if (MOCK) throw new Error(t("Replay is not available in mock mode"));
    return post<T.TrafficReplayResult>("/traffic/replay", { ...req, apply_rules: Boolean(req.apply_rules) });
  },
  trafficImportHAR: async (rawJSON: string): Promise<T.TrafficHARImportResult> => {
    if (MOCK) throw new Error(t("HAR import is not available in mock mode"));
    return http<T.TrafficHARImportResult>("/traffic/import/har", { method: "POST", body: rawJSON });
  },
  trafficExportHAR: async (opts: { host?: string; method?: string; q?: string; body?: string; path?: string; status?: string; rewritten?: string; respMin?: string; respMax?: string } = {}): Promise<T.TrafficHARExportMeta> => {
    if (MOCK) throw new Error(t("HAR export is not available in mock mode"));
    const r = await rawFetch(`/api/traffic/export/har${qs(trafficFilterParams(opts))}`);
    if (!r.ok) {
      let msg = String(r.status);
      try { const p = (await r.json()) as { error?: unknown }; if (typeof p.error === "string" && p.error.trim()) msg = p.error.trim(); } catch {}
      throw new ApiError(t("HAR export failed: {error}", { error: msg }), r.status);
    }
    downloadBlob(await r.blob(), "artex-traffic.har");
    return {
      exported: Number(r.headers.get("X-ARTEX-HAR-Exported") ?? "0") || 0,
      matched: Number(r.headers.get("X-ARTEX-HAR-Matched") ?? "0") || 0,
      truncated: r.headers.get("X-ARTEX-HAR-Truncated") === "true",
      truncatedReason: r.headers.get("X-ARTEX-HAR-Truncated-Reason") ?? undefined,
    };
  },
  trafficHosts: () => get<{ hosts: T.TrafficHost[] }>("/traffic/hosts"),
  trafficDeleteHost: (host: string) => del<{ deleted: number }>(`/traffic?host=${enc(host)}`),
  trafficDeleteHosts: (hosts: string[]) => del<{ deleted: number }>("/traffic/hosts", { hosts }),
  trafficDeleteAll: () => del<{ deleted: number; reclaimed: number }>("/traffic/all"),
  trafficHooks: () => get<T.TamperHooksListResp>("/traffic/hooks"),
  createTrafficHook: (body: T.TamperHookInput) => post<T.TamperHook>("/traffic/hooks", { ...body, enabled: false }),
  updateTrafficHook: (id: number, body: T.TamperHookInput) => put<T.TamperHook>(`/traffic/hooks/${id}`, body),
  deleteTrafficHook: (id: number) => del<{ deleted: boolean }>(`/traffic/hooks/${id}`),
  toggleTrafficHook: (id: number, enabled: boolean) => post<T.TamperHook>(`/traffic/hooks/${id}/toggle`, { enabled }),
  trafficHookVersions: (id: number) => get<{ versions: T.TamperHookVersion[] }>(`/traffic/hooks/${id}/versions`),
  rollbackTrafficHook: (id: number, version: number) => post<T.TamperHook>(`/traffic/hooks/${id}/rollback`, { version }),
  dryRunTrafficHook: (body: T.TamperDryRunRequest) => post<T.TamperDryRunResult>("/traffic/hooks/dry-run", body),

  // ---- settings, notify, report, chat ----
  settings: () => get<T.Settings>("/settings"),
  setSettings: (body: Partial<T.Settings>) => put<T.Settings>("/settings", body),
  noiseStatus: () => get<T.NoiseStatus>("/settings/noise"),
  testWebSearch: (body: { web_search_backend?: string; web_search_proxy?: string; brave_search_api_key?: string; tavily_search_api_key?: string; keenable_search_api_key?: string }) =>
    post<{ ok: boolean; error?: string; count?: number; backend?: string }>("/settings/web-search/test", body),
  notifyMeta: () => get<T.NotificationMeta>("/notify/meta"),
  notifyChannels: () => get<{ channels: T.NotificationChannel[] }>("/notify/channels").then((r) => arr(r.channels)),
  notifyCreateChannel: (payload: { name: string; kind: string; enabled?: boolean; mode?: string; config: Record<string, unknown>; filter?: T.NotificationFilter; rate_per_min?: number }) => post<{ id: number }>("/notify/channels", payload),
  notifyUpdateChannel: (id: number, payload: { name?: string; kind?: string; enabled?: boolean; mode?: string; config?: Record<string, unknown>; filter?: T.NotificationFilter; rate_per_min?: number }) => patch<{ id: number }>(`/notify/channels/${id}`, payload),
  notifyDeleteChannel: (id: number) => del<{ ok: boolean }>(`/notify/channels/${id}`),
  notifyTestChannel: (id: number) => post<{ ok: boolean; latency_ms: number }>(`/notify/channels/${id}/test`),
  notifyDeliveries: (q: { channelId?: number; state?: string; page?: number; pageSize?: number } = {}) =>
    get<{ deliveries: T.NotificationDelivery[]; total: number; page: number; page_size: number }>(`/notify/deliveries${qs({ channel_id: q.channelId, state: q.state, page: q.page ?? 1, page_size: q.pageSize ?? 50 })}`).then((r) => ({ ...r, deliveries: arr(r.deliveries) })),
  notifyRetryDelivery: (id: number) => post<{ ok: boolean }>(`/notify/deliveries/${id}/retry`),
  report: async (task?: string) => {
    if (MOCK) return mockReport(task);
    const r = await rawFetch(`/api/report${tq(task)}`);
    if (!r.ok) throw new Error(t("Report failed: {error}", { error: r.status }));
    return r.text();
  },
  chatMentions: (kind: string, query: string, signal?: AbortSignal, cursor = "") =>
    http<{ items: ChatMention[]; next_cursor?: string }>(`/chat/mentions?${new URLSearchParams({ kind, q: query, cursor })}`, { signal }),
  fsComplete: (query: string, limit = 30, signal?: AbortSignal) => {
    if (MOCK) return Promise.resolve({ enabled: false, items: [] } as T.FsCompleteResponse);
    return http<T.FsCompleteResponse>(`/fs/complete?${new URLSearchParams({ q: query, limit: String(limit) })}`, { signal });
  },
  chat: (message: string, task?: string, attachments?: T.ChatAttachment[], seg?: number) => post<{ reply?: string; status?: string; mode: string }>(`/chat${tq(task)}`, { message, attachments, seg }),
  chatStatus: (taskId: string) => get<{ running: boolean }>(`/tasks/${taskId}/chat/status`),
  chatUpload: async (scope: "task" | "session" | "staging", id: string, files: File[]) => {
    if (files.reduce((sum, f) => sum + f.size, 0) > MAX_CHAT_UPLOAD_BYTES) throw new Error(t("Files exceed the 512 MiB upload limit (combined size)."));
    if (MOCK) return { attachments: files.map((f) => ({ name: f.name, path: `uploads/${f.name}`, size: f.size, abs: `/mock/${f.name}` })) };
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const r = await rawFetch(`/api/chat/upload?scope=${scope}&id=${enc(id)}`, { method: "POST", body: fd });
    if (!r.ok) throw new Error(t("Upload failed: {error}", { error: `${r.status} ${await r.text()}` }));
    return r.json() as Promise<{ attachments: T.ChatAttachment[] }>;
  },
  stopChat: (taskId: string) => post<{ status: string }>(`/tasks/${taskId}/chat/stop`, {}),
  gc: (opts?: { force?: boolean; includeInactive?: boolean }) =>
    post<T.StorageGCResult>(`/gc${qs({ force: opts?.force ? 1 : undefined, include_inactive: opts?.includeInactive ? 1 : undefined })}`, {}),

  // ---- LLM ----
  testLLM: (provider: string, model: string, base_url: string, api_key: string, proxy = "", thinking_type = "", reasoning_effort = "", profile_id?: number, streaming = true, session_header_key = "", user_agent = "", max_tokens_field?: string, thinking_budget?: number, thinking_display?: string) =>
    post<{ ok: boolean; error?: string; latency_ms?: number; model?: string; reply?: string; suggested_fix?: { max_tokens_field?: string } }>("/llm/test", {
      provider, model, base_url, proxy, api_key, thinking_type, reasoning_effort, profile_id, streaming, session_header_key, user_agent,
      ...(max_tokens_field !== undefined ? { max_tokens_field } : {}),
      ...(thinking_budget !== undefined ? { thinking_budget } : {}),
      ...(thinking_display !== undefined ? { thinking_display } : {}),
    }),
  llmProfiles: () => get<{ profiles: T.LLMProfile[] }>("/llm/profiles").then((r) => arr(r.profiles)),
  saveLLMProfile: (p: {
    id?: number; source_profile_id?: number; name: string; format: string; model: string; base_url?: string; proxy?: string; api_key?: string;
    rate_per_second?: number; rate_per_minute?: number; context_window_k?: number; thinking_type?: string; thinking_budget?: number;
    thinking_display?: string; reasoning_effort?: string; priority?: number; pool_exclude?: boolean; streaming?: boolean; max_tokens?: number;
    max_tokens_field?: string; session_header_key?: string; user_agent?: string; retry?: T.LLMRetryOverride;
  }) => post<{ id: number }>("/llm/profiles", p),
  deleteLLMProfile: (id: string) => del<{ deleted: number }>(`/llm/profiles/${id}`),
  activateLLMProfile: (id: string) => post<{ ok: boolean }>("/llm/profiles/active", { id: Number(id) }),
  llmPool: () => get<T.LLMPoolStatus>("/llm/pool"),
  resetLLMPool: (id?: string) => post<T.LLMPoolStatus>("/llm/pool/reset", { id: id ? Number(id) : 0 }),
  llmRetryPolicy: () => get<T.LLMRetryPolicy>("/llm/retry-policy"),
  saveLLMRetryPolicy: (p: T.LLMRetryPolicy) => post<T.LLMRetryPolicy>("/llm/retry-policy", p),
  fetchLLMModels: (provider: string, base_url: string, api_key: string, proxy = "", profile_id?: number, opts?: { force?: boolean; include_all?: boolean }) =>
    post<{ ok: boolean; error?: string; models?: string[]; model_details?: T.ModelDetail[]; filtered_count?: number; cache_source?: string }>("/llm/models", { provider, base_url, api_key, proxy, profile_id, force: opts?.force ?? false, include_all: opts?.include_all ?? false }),
  lookupLLMModelSpec: (provider: string, model: string, opts?: { base_url?: string; proxy?: string; api_key?: string; profile_id?: number }) =>
    post<{ ok: boolean; found?: boolean; detail?: T.ModelDetail }>("/llm/model-spec", { provider, model, base_url: opts?.base_url ?? "", proxy: opts?.proxy ?? "", api_key: opts?.api_key ?? "", profile_id: opts?.profile_id }),
  llmOAuthStatus: (opts?: { verify?: boolean; force?: boolean }) =>
    get<{ providers: T.OAuthProviderStatus[]; ollama?: T.OllamaStatus }>(`/llm/oauth/status${qs({ verify: opts?.verify ? 1 : undefined, force: opts?.force ? 1 : undefined })}`).then((r) => ({ providers: arr(r.providers), ollama: r.ollama })),
  startLLMOAuth: (provider: T.OAuthProviderId) => post<T.OAuthStartResult>("/llm/oauth/start", { provider }),
  completeLLMOAuth: (provider: T.OAuthProviderId, input: string) => post<T.OAuthProviderStatus>("/llm/oauth/complete", { provider, input }),
  logoutLLMOAuth: (provider: T.OAuthProviderId) => post<{ ok: boolean }>("/llm/oauth/logout", { provider }),

  // ---- agents & conversations ----
  agents: () => get<{ agents: T.Agent[] }>("/agents").then((r) => arr(r.agents)),
  getAgent: (key: string) => get<T.AgentDetail>(`/agents/${key}`),
  createAgent: (key: string, name: string, description = "") => post<T.Agent>("/agents", { key, name, description }),
  deleteAgent: (key: string) => del<{ deleted: string }>(`/agents/${key}`),
  conversations: () => get<{ conversations: T.Conversation[] }>("/conversations").then((r) => arr(r.conversations)),
  createConversation: (agent_key: string, title = "", llm_profile_id?: number | null) => post<T.Conversation>("/conversations", { agent_key, title, llm_profile_id: llm_profile_id ?? null }),
  renameConversation: (id: number, title: string) => patch<T.Conversation>(`/conversations/${id}`, { title }),
  pinConversation: (id: number, pinned: boolean) => patch<T.Conversation>(`/conversations/${id}`, { pinned }),
  updateConversationProfile: (id: number, llm_profile_id: number | null) => patch<{ ok: boolean }>(`/conversations/${id}/profile`, { llm_profile_id }),
  deleteConversation: (id: number) => del<{ deleted: number }>(`/conversations/${id}`),
  deleteConversations: (ids: number[]) => post<{ items: { id: number; ok: boolean; error?: string }[] }>("/conversations/delete/batch", { ids }),
  conversationMessages: (id: number, since = 0) => get<{ items: T.Activity[]; cursor: number; running: boolean }>(`/conversations/${id}/messages?since=${since}`).then((r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running })),
  conversationHistory: (id: number, before = 0, limit = 200) => get<{ items: T.Activity[]; cursor: number; running: boolean; hasMore: boolean }>(`/conversations/${id}/messages${qs({ limit, before: before > 0 ? before : undefined })}`).then((r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running, hasMore: !!r.hasMore })),
  conversationMsgDetail: (id: number, seq: number) => get<{ detail: string }>(`/conversations/${id}/messages/${seq}`).then((r) => r.detail ?? ""),
  sendConversationMessage: (id: number, message: string, attachments?: T.ChatAttachment[]) => post<{ status: string }>(`/conversations/${id}/messages`, { message, attachments }),
  stopConversation: (id: number) => post<{ status: string }>(`/conversations/${id}/stop`, {}),
  saveAgentPrompt: (key: string, template: string, note = "") => put<{ version: number }>(`/agents/${key}/prompt`, { template, note }),
  resetAgentPrompt: (key: string) => post<{ version: number }>(`/agents/${key}/prompt/reset`, {}),
  saveAgentWrapup: (key: string, prompt: string, maxTurns?: number) => put<{ ok: boolean }>(`/agents/${key}/wrapup`, { prompt, max_turns: maxTurns }),
  resetAgentWrapup: (key: string) => post<{ ok: boolean; wrapup_default: string; wrapup_max_turns_default: number }>(`/agents/${key}/wrapup/reset`, {}),
  saveAgentTaskTimeoutWrapup: (key: string, prompt: string, maxTurns?: number) => put<{ ok: boolean }>(`/agents/${key}/wrapup/task-timeout`, { prompt, max_turns: maxTurns }),
  resetAgentTaskTimeoutWrapup: (key: string) => post<{ ok: boolean; task_timeout_wrapup_default: string; task_timeout_wrapup_max_turns_default: number }>(`/agents/${key}/wrapup/task-timeout/reset`, {}),
  agentTriggers: (key: string) => get<{ triggers: T.AgentTrigger[] }>(`/agents/${key}/triggers`).then((r) => arr(r.triggers)),
  createTrigger: (key: string, body: Omit<T.AgentTrigger, "id" | "agent_key" | "last_fire">) => post<T.AgentTrigger>(`/agents/${key}/triggers`, body),
  updateTrigger: (id: number, body: Omit<T.AgentTrigger, "id" | "agent_key" | "last_fire">) => patch<{ ok: boolean }>(`/triggers/${id}`, body),
  deleteTrigger: (id: number) => del<{ deleted: number }>(`/triggers/${id}`),
  saveAgentConfig: (key: string, body: { llm_profile_id?: number | null; max_turns?: number; run_seconds?: number; web_search?: boolean; interactive_shell?: boolean; trigger_run_mode?: "serial" | "parallel"; trigger_merge_mode?: "by_task" | "all" | "none"; trigger_max_parallel?: number }) => put<{ ok: boolean }>(`/agents/${key}/config`, body),
  previewAgentPrompt: (key: string, template: string, sample?: Record<string, string>) => post<{ rendered: string; error?: string }>(`/agents/${key}/prompt/preview`, { template, sample }),
  setAgentVisibility: (key: string, mcp: number[], skill: string[]) => put<{ ok: boolean }>(`/agents/${key}/visibility`, { mcp, skill }),

  // ---- tools, mcp, sync, skills, visibility ----
  tools: () => get<{ tools: T.Tool[] }>("/tools").then((r) => arr(r.tools)),
  saveTool: (key: string, body: Pick<T.Tool, "description" | "schema" | "agents" | "enabled">) => put<{ ok: boolean }>(`/tools/${key}`, body),
  resetTool: (key: string) => post<{ ok: boolean }>(`/tools/${key}/reset`, {}),
  createCustomTool: (body: Pick<T.Tool, "key" | "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">) => post<{ key: string }>("/tools/custom", body),
  updateCustomTool: (key: string, body: Pick<T.Tool, "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">) => put<{ ok: boolean }>(`/tools/custom/${key}`, body),
  deleteCustomTool: (key: string) => del<{ deleted: string }>(`/tools/custom/${key}`),
  testCustomTool: (body: { key?: string; kind: string; exec: Record<string, unknown>; params: Record<string, unknown> }) => post<{ output: string; is_error: boolean }>("/tools/custom/test", body),
  detectPython: () => post<{ python_interpreter: string }>("/settings/python/detect", {}),
  mcpServers: () => get<{ servers: T.MCPServer[] }>("/mcp").then((r) => arr(r.servers)),
  saveMcpServer: (m: Partial<T.MCPServer>) => post<{ id: number }>("/mcp", m),
  deleteMcpServer: (id: number) => del<{ deleted: number }>(`/mcp/${id}`),
  mcpTools: (id: number) => get<{ tools: T.MCPTool[] }>(`/mcp/${id}/tools`).then((r) => arr(r.tools)),
  refreshMcpServer: (id: number) => post<{ tools: T.MCPTool[]; runtime?: T.MCPRuntimeStatus }>(`/mcp/${id}/refresh`, {}).then((r) => arr(r.tools)),
  testMcpServer: (id: number) => post<T.MCPTestResult>(`/mcp/${id}/test`, {}),
  resetMcpCircuit: (id: number) => post<{ ok: boolean; runtime?: T.MCPRuntimeStatus }>(`/mcp/${id}/reset-circuit`, {}),
  callMcpTool: (id: number, tool_name: string, args: unknown) => post<T.MCPCallResult>(`/mcp/${id}/call`, { tool_name, arguments: args }),
  ssStatus: () => get<{ exists: boolean; configured: boolean; enabled: boolean; reachable: boolean; url?: string; tools: string[] }>("/sync/scopesentry/status"),
  ssDatasource: (body: { url?: string; api_key?: string }) => post<{ id: number; enabled: boolean }>("/sync/scopesentry/datasource", body),
  ssProjects: (page = 1, size = 50, search = "") => get<{ projects: T.SSProject[]; tag: Record<string, number> }>(`/sync/scopesentry/projects${qs({ page, size, search })}`).then((r) => ({ projects: arr(r.projects), tag: r.tag ?? {} })),
  ssTasks: (page = 1, size = 50, search = "") => get<{ tasks: T.SSTask[] }>(`/sync/scopesentry/tasks${qs({ page, size, search })}`).then((r) => arr(r.tasks)),
  ssSync: (body: { dimension: "project" | "task"; targets: string[]; asset_types: string[]; create_company?: boolean; page_size?: number }) => post<{ synced: Record<string, number>; companies: string[] | null; warnings: string[] | null; errors: string[] | null }>("/sync/scopesentry/sync", body),
  skills: () => get<{ skills: T.SkillItem[] }>("/skills").then((r) => arr(r.skills)),
  createSkill: (s: { name: string; description: string; license?: string; compatibility?: string; mcps?: string[]; instructions?: string }) => post<{ name: string }>("/skills", s),
  uploadSkill: async (file: File, overwrite = false): Promise<{ name: string; files: number }> => {
    if (MOCK) return { name: file.name.replace(/\.zip$/i, ""), files: 1 };
    const fd = new FormData(); fd.append("file", file);
    const r = await rawFetch(`/api/skills/upload${overwrite ? "?overwrite=true" : ""}`, { method: "POST", body: fd });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body?.error || t("Upload failed ({status})", { status: r.status }));
    return body;
  },
  deleteSkill: (name: string) => del<{ deleted: string }>(`/skills/${name}`),
  updateSkillMeta: (name: string, meta: { mcps?: string[]; description?: string; license?: string; compatibility?: string }) => put<{ ok: boolean }>(`/skills/${name}/meta`, meta),
  createSkillDir: (skill: string, path: string) => post<{ dir: string }>(`/skills/${skill}/dirs`, { path }),
  readSkillFile: (name: string, file: string) => get<{ content: string; file: string }>(`/skills/${enc(name)}/files/${encodePathSegments(file)}`).then((r) => r.content),
  writeSkillFile: (name: string, file: string, content: string) => put<{ ok: boolean }>(`/skills/${enc(name)}/files/${encodePathSegments(file)}`, { content }),
  deleteSkillPath: (skill: string, path: string) => del<{ deleted: string }>(`/skills/${enc(skill)}/files/${encodePathSegments(path)}`),
  skillUsage: (name: string, limit = 50) => get<{ calls: T.SkillCall[] }>(`/skills/${name}/usage?limit=${limit}`).then((r) => arr(r.calls)),
  missingSkills: (limit = 20) => get<{ missing: T.MissingSkill[] }>(`/skills/missing?limit=${limit}`).then((r) => arr(r.missing)),
  resourceVisibility: (kind: string, id: number) => get<{ agents: string[] }>(`/visibility/${kind}/${id}`).then((r) => arr(r.agents)),
  toggleVisibility: (agentId: string, kind: string, resourceId: number, visible: boolean) => post<{ ok: boolean }>("/visibility/toggle", { agent_id: agentId, kind, resource_id: resourceId, visible }),
  skillVisibility: (name: string) => get<{ agents: string[] }>(`/visibility/skill/${name}`).then((r) => arr(r.agents)),
  toggleSkillVisibility: (agentId: string, skillName: string, visible: boolean) => post<{ ok: boolean }>("/visibility/skill/toggle", { agent_id: agentId, skill_name: skillName, visible }),

  // ---- intercept ----
  interceptRules: () => get<{ rules: T.InterceptRule[] }>("/intercept/rules").then((r) => arr(r.rules)),
  createInterceptRule: (rule: Omit<T.InterceptRule, "id" | "created_at" | "updated_at">) => post<T.InterceptRule>("/intercept/rules", rule),
  updateInterceptRule: (id: number, rule: Omit<T.InterceptRule, "id" | "created_at" | "updated_at">) => put<T.InterceptRule>(`/intercept/rules/${id}`, rule),
  deleteInterceptRule: (id: number) => del<{ deleted: number }>(`/intercept/rules/${id}`),
  toggleInterceptRule: (id: number, enabled: boolean) => post<{ ok: boolean; enabled: boolean }>(`/intercept/rules/${id}/toggle`, { enabled }),
  assetInterceptRules: () => get<{ rules: T.AssetInterceptRule[] }>("/asset-intercept/rules").then((r) => arr(r.rules)),
  createAssetInterceptRule: (rule: Pick<T.AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) => post<T.AssetInterceptRule>("/asset-intercept/rules", rule),
  updateAssetInterceptRule: (id: number, rule: Pick<T.AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) => put<T.AssetInterceptRule>(`/asset-intercept/rules/${id}`, rule),
  deleteAssetInterceptRule: (id: number) => del<{ deleted: number }>(`/asset-intercept/rules/${id}`),
  toggleAssetInterceptRule: (id: number, enabled: boolean) => post<{ ok: boolean; enabled: boolean }>(`/asset-intercept/rules/${id}/toggle`, { enabled }),
  interceptPending: () => get<{ pending: T.InterceptPending[] }>("/intercept/pending").then((r) => arr(r.pending)),
  interceptGetOne: (id: number) => get<T.InterceptPending>(`/intercept/pending/${id}`),
  interceptDecide: (id: number, decision: "allowed" | "denied") => post<{ ok: boolean }>(`/intercept/pending/${id}/decide`, { decision }),
  interceptBatchDecide: (ids: number[], decision: "allowed" | "denied") => post<T.InterceptBatchDecideResult>("/intercept/pending/batch-decide", { ids, decision }),
  interceptAlwaysAllow: (id: number) => post<{ rule: T.InterceptRule; created: boolean }>(`/intercept/pending/${id}/always-allow`),
  interceptExecution: (id: number, conversationId?: number) => get<T.InterceptExecution>(`/intercept/history/${id}/execution${qs({ conversation: conversationId })}`),
  interceptDetail: (id: number) => get<T.InterceptDetail>(`/intercept/history/${id}`),
  interceptHistoryPage: (page = 1, size = 20, filter: T.InterceptApprovalFilter = {}) => get<{ items: T.InterceptApprovalRow[]; total?: number }>(`/intercept/history?${interceptPageQuery(page, size, filter)}`).then((r) => ({ items: arr(r.items), total: r.total ?? r.items?.length ?? 0 })),
  interceptTask: (taskId: string) => get<{ items: T.InterceptApprovalRow[] }>(`/intercept/task/${taskId}`).then((r) => arr(r.items)),
  interceptTaskPage: (taskId: string, page = 1, size = 20, filter: T.InterceptApprovalFilter = {}) => get<{ items: T.InterceptApprovalRow[]; total?: number }>(`/intercept/task/${enc(taskId)}?${interceptPageQuery(page, size, filter)}`).then((r) => ({ items: arr(r.items), total: r.total ?? r.items?.length ?? 0 })),
  interceptGetToolConfig: () => get<{ enabled_tools: string[] }>("/intercept/tool-config"),
  interceptSetToolConfig: (enabledTools: string[]) => put<{ ok: boolean }>("/intercept/tool-config", { enabled_tools: enabledTools }).then(() => undefined),
  interceptGetJudgeConfig: () => get<T.JudgeConfig>("/intercept/judge"),
  interceptSetJudgeConfig: (cfg: T.JudgeConfig) => put<{ ok: boolean }>("/intercept/judge", cfg),
  interceptJudgeUsage: (days = 30) => get<T.JudgeUsage>(`/intercept/judge/usage?days=${days}`),

  // ---- commands & LLM records ----
  commands: (params?: { task?: string; q?: string; page?: number; size?: number }) => get<{ commands: T.CommandRecord[]; total: number }>(`/commands${qs({ task: params?.task, q: params?.q, page: params?.page ?? 0, size: params?.size ?? 50 })}`),
  commandStats: (params?: { task?: string; q?: string }) => get<{ stats: T.ToolStat[] }>(`/commands/stats${qs({ task: params?.task, q: params?.q })}`),
  llmRecords: (params?: { model?: string; session?: string; task?: string; page?: number; size?: number }) => get<{ records: T.LLMRecordItem[]; total: number }>(`/llm/records${qs({ model: params?.model, session: params?.session, task: params?.task, page: params?.page, size: params?.size ?? 50 })}`),
  llmRecordDetail: (id: number) => get<T.LLMRecordDetail>(`/llm/records/${id}`),
  llmTasks: () => get<{ tasks: T.LLMTask[] }>("/llm/records/tasks"),
  llmRecordsDeleteTask: (task: string) => del<{ deleted: number }>(`/llm/records?task=${enc(task)}`),
  tokensByModel: (task: string) => get<{ models: T.ModelTokenStat[] }>(`/llm/records/by-model?task=${enc(task)}`),
};
