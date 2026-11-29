import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const webRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function readWebFile(relPath) {
  return fs.readFileSync(path.join(webRoot, relPath), "utf8");
}

test("R4-WEB-01: SessionsTab routes mainagent deltas by df.main_seg / activeMainSegRef and clears main segment deltas on result", () => {
  const src = readWebFile("src/app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx");

  assert.equal(src.includes("currentSegRef"), false, "stale currentSegRef must be replaced by activeMainSegRef");
  assert.match(src, /const activeMainSegRef = React\.useRef\(0\);/);
  assert.match(src, /const k = taskDeltaSessionKey\(df,\s*activeMainSegRef\.current\);/);

  const sendStart = src.indexOf("function send()");
  const sendEnd = src.indexOf("function sendWorkerChat()", sendStart);
  assert.ok(sendStart > 0 && sendEnd > sendStart, "expected send() body");
  const sendBody = src.slice(sendStart, sendEnd);
  assert.match(sendBody, /const targetSeg = active\.seg \?\? 0;/);
  assert.match(sendBody, /activeMainSegRef\.current = targetSeg;/);
  assert.match(sendBody, /api[\s\S]*?\.chat\(text,\s*taskId,\s*atts\.length > 0 \? atts : undefined,\s*targetSeg\)/);

  const flushStart = src.indexOf("const flushFrame = () => {");
  const flushEnd = src.indexOf("const scheduleFlush = () => {", flushStart);
  assert.ok(flushStart > 0 && flushEnd > flushStart, "expected flushFrame body");
  const flushBody = src.slice(flushStart, flushEnd);
  assert.match(flushBody, /a\.worker === "mainagent" && a\.kind === "result"/);
  assert.match(flushBody, /mainSessionKey\(activeMainSegRef\.current\)/);
});

test("R4-WEB-02: TaskArchivesPanel debounces query, uses createLatestRequestGate, returns Promise to setVisibleInterval, and suppresses background error toasts", () => {
  const src = readWebFile("src/app/(main)/function/tasks/page.tsx");
  const start = src.indexOf("function TaskArchivesPanel(");
  const end = src.indexOf("const selectable = React.useMemo(", start);
  assert.ok(start > 0 && end > start, "expected TaskArchivesPanel setup");
  const body = src.slice(start, end);

  assert.match(body, /const \[debouncedQuery,\s*setDebouncedQuery\] = React\.useState\(""\);/);
  assert.match(body, /const \[loadGate\] = React\.useState\(createLatestRequestGate\);/);
  assert.match(body, /const seq = loadGate\.begin\(opts\);/);
  assert.match(body, /if \(!loadGate\.isCurrent\(seq\)\) return;/);
  assert.match(body, /if \(!opts\?\.background\)\s*\{\s*toast\.error\(/);
  assert.match(body, /if \(loadGate\.finish\(seq\)\)/);
  assert.match(body, /setVisibleInterval\(\(\) => load\(\{ background: true \}\),\s*2_000\)/);
  assert.equal(body.includes("setVisibleInterval(() => void load()"), false);
  assert.match(body, /loadGate\.reset\(\);/);
  assert.match(body, /q:\s*debouncedQuery,/);
});

test("R4-WEB-03: SyncWorkbench debounces search, avoids duplicate load on Enter, and guards async state with reqSeqRef", () => {
  const src = readWebFile("src/app/(main)/function/sync/page.tsx");
  const start = src.indexOf("function SyncWorkbench()");
  const end = src.indexOf("const rows = dimension === \"project\" ? projects : tasks;", start);
  assert.ok(start > 0 && end > start, "expected SyncWorkbench setup");
  const body = src.slice(start, end);

  assert.match(body, /const \[debouncedSearch,\s*setDebouncedSearch\] = React\.useState\(""\);/);
  assert.match(body, /const reqSeqRef = React\.useRef\(0\);/);
  assert.match(body, /const seq = \+\+reqSeqRef\.current;/);
  assert.match(body, /api\.ssProjects\(page,\s*50,\s*debouncedSearch\)/);
  assert.match(body, /api\.ssTasks\(page,\s*50,\s*debouncedSearch\)/);
  const seqChecks = body.match(/if \(seq !== reqSeqRef\.current\) return;/g) ?? [];
  assert.equal(seqChecks.length, 3, "projects, tasks, and catch handlers must all check reqSeqRef");
  assert.match(body, /if \(seq === reqSeqRef\.current\) setLoading\(false\);/);
  assert.match(body, /reqSeqRef\.current \+= 1;/);

  const keyDownIdx = src.indexOf('if (e.key === "Enter")', end);
  assert.ok(keyDownIdx > end, "expected Enter handler");
  const keyDownSnippet = src.slice(keyDownIdx, keyDownIdx + 120);
  assert.match(keyDownSnippet, /submitSearch\(\)/);
  assert.equal(keyDownSnippet.includes("setPage(1);\n"), false);
});

test("R4-WEB-04: SystemSettingsPage reserves full-form apply() strictly for initial mount load", () => {
  const src = readWebFile("src/app/(main)/system/settings/page.tsx");
  const afterApplyDef = src.indexOf("const saveWorkers = () => {");
  const renderStart = src.indexOf("return (", afterApplyDef);
  assert.ok(afterApplyDef > 0 && renderStart > afterApplyDef, "expected handler block");
  const handlers = src.slice(afterApplyDef, renderStart);

  // Only the mount useEffect (with api.settings()) may call apply(s).
  const applyCalls = handlers.match(/\bapply\(/g) ?? [];
  assert.equal(applyCalls.length, 1, "only initial mount load should invoke apply(s)");
  assert.equal(/\.then\(apply\)/.test(handlers), false, "no toggle/save handler may pass apply directly to .then");
  assert.match(handlers, /if \(alive\) apply\(s\);/);
});

test("R4-WEB-05: MCPPage derives editing from editingId + servers, clears tools on openEdit, and guards tool requests", () => {
  const src = readWebFile("src/app/(main)/system/mcp/page.tsx");

  assert.match(src, /const \[editingId,\s*setEditingId\] = React\.useState<number \| null>\(null\);/);
  assert.match(src, /servers\.find\(\(s\) => s\.id === editingId\) \?\? null/);
  assert.match(src, /const toolsReqSeqRef = React\.useRef\(0\);/);

  const openEditStart = src.indexOf("function openEdit(s: MCPServer)");
  const loadToolsStart = src.indexOf("async function loadTools(id: number)", openEditStart);
  const saveFormStart = src.indexOf("async function saveForm()", loadToolsStart);
  const refreshToolsStart = src.indexOf("async function refreshTools()", saveFormStart);
  const removeServerStart = src.indexOf("async function removeServer(s: MCPServer)", refreshToolsStart);
  assert.ok(
    openEditStart > 0 &&
      loadToolsStart > openEditStart &&
      saveFormStart > loadToolsStart &&
      refreshToolsStart > saveFormStart &&
      removeServerStart > refreshToolsStart,
  );

  const openEditBody = src.slice(openEditStart, loadToolsStart);
  assert.match(openEditBody, /setTools\(\[\]\);/);
  assert.match(openEditBody, /editingIdRef\.current = s\.id;/);

  const loadToolsBody = src.slice(loadToolsStart, saveFormStart);
  assert.match(loadToolsBody, /const seq = \+\+toolsReqSeqRef\.current;/);
  assert.match(loadToolsBody, /seq !== toolsReqSeqRef\.current \|\| editingIdRef\.current !== id/);

  const refreshToolsBody = src.slice(refreshToolsStart, removeServerStart);
  assert.match(refreshToolsBody, /const serverId = editing\.id;/);
  assert.match(refreshToolsBody, /const seq = \+\+toolsReqSeqRef\.current;/);
  assert.match(refreshToolsBody, /seq !== toolsReqSeqRef\.current \|\| editingIdRef\.current !== serverId/);
});

test("R4-WEB-06: TaskDetailPage keys tabs by taskId and overview/scope/credentials loaders guard async writes and return Promises to setVisibleInterval", () => {
  const detailSrc = readWebFile("src/app/(main)/function/tasks/detail/page.tsx");
  assert.match(detailSrc, /<OverviewTab key=\{id\} taskId=\{id\} \/>/);
  assert.match(detailSrc, /<CredentialsTab key=\{id\} taskId=\{id\} \/>/);
  assert.match(detailSrc, /<TaskScopeRulesSection key=\{id\} taskId=\{id\} \/>/);

  const overviewSrc = readWebFile("src/app/(main)/function/tasks/detail/_tabs/overview-tab.tsx");
  assert.match(overviewSrc, /const scopeReqSeqRef = React\.useRef\(0\);/);
  assert.match(overviewSrc, /const constraintsReqSeqRef = React\.useRef\(0\);/);
  assert.match(overviewSrc, /setVisibleInterval\(\(\) => loadConstraints\(\),\s*5000\)/);
  assert.match(overviewSrc, /const tokensReqSeqRef = React\.useRef\(0\);/);
  assert.match(overviewSrc, /const goalsReqSeqRef = React\.useRef\(0\);/);
  assert.match(
    overviewSrc,
    /setVisibleInterval\(\(\) => Promise\.allSettled\(\[load\(\),\s*loadTokens\(\),\s*loadGoals\(\)\]\),\s*3000\)/,
  );
  assert.match(overviewSrc, /const rulesReqSeqRef = React\.useRef\(0\);/);

  const credsSrc = readWebFile("src/app/(main)/function/tasks/detail/_tabs/credentials-tab.tsx");
  assert.match(credsSrc, /const reqSeqRef = React\.useRef\(0\);/);
  assert.match(credsSrc, /const seq = \+\+reqSeqRef\.current;/);
  assert.match(credsSrc, /return api[\s\S]*?\.taskCredentials\(taskId\)/);
  assert.match(credsSrc, /setVisibleInterval\(\(\) => load\(\),\s*15000\)/);
  assert.match(credsSrc, /reqSeqRef\.current \+= 1;/);
});

test("R4-WEB-07: DeliveryList guards async responses, error toasts, and loading flag with monotonic reqSeqRef", () => {
  const src = readWebFile("src/app/(main)/system/notify/_components/delivery-list.tsx");
  const start = src.indexOf("const load = React.useCallback(");
  const end = src.indexOf("async function retry(", start);
  assert.ok(start > 0 && end > start, "expected DeliveryList load block");
  const body = src.slice(start, end);

  assert.match(src, /const reqSeqRef = React\.useRef\(0\);/);
  assert.match(body, /const seq = \+\+reqSeqRef\.current;/);
  const guardMatches = body.match(/if \(seq !== reqSeqRef\.current\) return;/g) ?? [];
  assert.equal(guardMatches.length, 2, "both .then and .catch in DeliveryList.load must check reqSeqRef");
  assert.match(body, /if \(seq === reqSeqRef\.current\) setLoading\(false\);/);
  assert.match(body, /reqSeqRef\.current \+= 1;/);
});
