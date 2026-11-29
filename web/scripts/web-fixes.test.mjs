import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import ts from "typescript";

const webRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function readWebFile(relPath) {
  return fs.readFileSync(path.join(webRoot, relPath), "utf8");
}

function loadTsModule(relPath, { mocks = {}, globals = {} } = {}) {
  const source = readWebFile(relPath);
  const output = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const exports = {};
  const require = (id) => {
    if (id in mocks) return mocks[id];
    throw new Error(`Unexpected require: ${id}`);
  };
  vm.runInNewContext(output, { exports, require, ...globals });
  return exports;
}

// --- merged from r2-web-fixes.test.mjs ---
test("R2-WEB-01: loadSession does not advance task-wide snapshotRef from per-session history", () => {
  const src = readWebFile("src/app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx");
  const loadSessionStart = src.indexOf("const loadSession = React.useCallback(");
  const loadEarlierStart = src.indexOf("const loadEarlier = React.useCallback(");
  assert.ok(loadSessionStart > 0 && loadEarlierStart > loadSessionStart, "expected loadSession before loadEarlier");
  const loadSessionBody = src.slice(loadSessionStart, loadEarlierStart);
  assert.equal(
    loadSessionBody.includes("snapshotRef.current"),
    false,
    "loadSession must not mutate task-wide snapshotRef.current",
  );
});

test("R2-WEB-03: loadEarlier reads storeRef, guards synchronously with loadingMoreKeysRef, and checks activeKeyRef in rAF", () => {
  const src = readWebFile("src/app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx");
  const loadEarlierStart = src.indexOf("const loadEarlier = React.useCallback(");
  const loadEarlierEnd = src.indexOf("// ── task token total", loadEarlierStart);
  assert.ok(loadEarlierStart > 0 && loadEarlierEnd > loadEarlierStart, "expected loadEarlier body");
  const body = src.slice(loadEarlierStart, loadEarlierEnd);

  assert.match(body, /loadingMoreKeysRef\.current/);
  assert.match(body, /storeRef\.current\[key\]/);
  assert.match(body, /activeKeyRef\.current !== key/);
  assert.match(body, /\[taskId,\s*patchStore\]/);
  assert.equal(
    /\[taskId,\s*store,\s*patchStore\]/.test(body),
    false,
    "loadEarlier must not depend on store in useCallback deps",
  );
});

test("R2-WEB-04: profile-editor save isolates activateLLMProfile errors so onSaved and onOpenChange still run", () => {
  const src = readWebFile("src/app/(main)/models/_components/profile-editor.tsx");
  const shouldActivateIdx = src.indexOf("const shouldActivate = isNew");
  const saveCatchIdx = src.indexOf('toast.error(t("Save failed: {error}"', shouldActivateIdx);
  assert.ok(shouldActivateIdx > 0 && saveCatchIdx > shouldActivateIdx, "expected shouldActivate block");
  const block = src.slice(shouldActivateIdx, saveCatchIdx);

  assert.match(block, /try\s*\{\s*await api\.activateLLMProfile\(String\(id\)\);[\s\S]*?\}\s*catch/);
  assert.match(block, /toast\.error\(t\("Activation failed: \{error\}"/);
  assert.match(block, /onSaved\(String\(id\)\);/);
  assert.match(block, /onOpenChange\(false\);/);
});

test("R2-WEB-05: profile-editor testConnection guards async completions with monotonic testSeqRef", () => {
  const src = readWebFile("src/app/(main)/models/_components/profile-editor.tsx");
  const testConnStart = src.indexOf("async function testConnection()");
  const testConnEnd = src.indexOf("const isBatchCreate =", testConnStart);
  assert.ok(testConnStart > 0 && testConnEnd > testConnStart, "expected testConnection body");
  const body = src.slice(testConnStart, testConnEnd);

  assert.match(body, /const seq = \+\+testSeqRef\.current;/);
  const guardMatches = body.match(/if \(seq !== testSeqRef\.current\) return;/g) ?? [];
  assert.equal(guardMatches.length, 2, "both success and error paths in testConnection must check testSeqRef");
});

test("R2-WEB-07: DashboardPage drops unused fetches and isolates independent fetch batches with Promise.allSettled", () => {
  const src = readWebFile("src/app/(main)/dashboard/page.tsx");
  for (const forbidden of [
    "api.tokenStats(",
    "api.agents(",
    "api.mcpServers(",
    "api.skills(",
    "api.tools(",
    "enabledTools",
  ]) {
    assert.equal(src.includes(forbidden), false, `DashboardPage must not contain unused ${forbidden}`);
  }
  assert.equal(
    src.includes("Promise.all("),
    false,
    "DashboardPage should isolate independent fetches with Promise.allSettled",
  );
  const allSettledMatches = src.match(/Promise\.allSettled\(/g) ?? [];
  assert.equal(allSettledMatches.length, 3, "expected 3 Promise.allSettled fetch batches in DashboardPage");
});

// --- merged from r4-web-fixes.test.mjs ---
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

// --- merged from r5-web-fixes.test.mjs ---
test("R5-WEB-01: Markdown hoists remarkPlugins and Transcript + ExecView + row blocks are memoized", () => {
  const mdSrc = readWebFile("src/components/markdown.tsx");
  assert.match(mdSrc, /const REMARK_PLUGINS = \[remarkGfm\];/);
  assert.match(mdSrc, /export const Markdown = React\.memo\(function Markdown\(/);
  assert.match(mdSrc, /remarkPlugins=\{REMARK_PLUGINS\}/);
  assert.equal(mdSrc.includes("remarkPlugins={[remarkGfm]}"), false);

  const trSrc = readWebFile("src/components/transcript.tsx");
  assert.match(trSrc, /const InterceptCard = React\.memo\(function InterceptCard\(/);
  assert.match(trSrc, /const ToolBlock = React\.memo\(\s*function ToolBlock\(/);
  assert.match(trSrc, /const MessageBlock = React\.memo\(\s*function MessageBlock\(/);
  assert.match(trSrc, /const UserRow = React\.memo\(function UserRow\(/);
  assert.match(trSrc, /const AnswerBlock = React\.memo\(function AnswerBlock\(/);
  assert.match(trSrc, /const ExecView = React\.memo\(function ExecView\(/);
  assert.match(trSrc, /export const Transcript = React\.memo\(function Transcript\(/);
});

test("R5-WEB-02: SessionsTab memoizes TodoPopover fetchDetail and TodoPopover guards responses with monotonic reqSeqRef", () => {
  const sessionsSrc = readWebFile("src/app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx");
  assert.match(
    sessionsSrc,
    /const fetchTodoDetail = React\.useCallback\(\s*\(seq: number\) => api\.activityDetail\(seq, taskId\)\.then\(\(r\) => r\.detail \?\? ""\),\s*\[taskId\],\s*\);/,
  );
  assert.match(sessionsSrc, /<TodoPopover seq=\{latestTodoSeq\} fetchDetail=\{fetchTodoDetail\} \/>/);
  assert.equal(
    sessionsSrc.includes('fetchDetail={(seq) => api.activityDetail(seq, taskId).then((r) => r.detail ?? "")}'),
    false,
  );

  const popoverSrc = readWebFile("src/components/todo-popover.tsx");
  assert.match(popoverSrc, /const reqSeqRef = React\.useRef\(0\);/);
  assert.match(popoverSrc, /const reqSeq = \+\+reqSeqRef\.current;/);
  const seqGuards = popoverSrc.match(/if \(reqSeq !== reqSeqRef\.current\) return;/g) ?? [];
  assert.equal(seqGuards.length, 2, "both try and catch paths in TodoPopover.load must guard reqSeqRef");
  assert.match(popoverSrc, /if \(reqSeq === reqSeqRef\.current\) setLoading\(false\);/);
  assert.match(popoverSrc, /if \(!open\)\s*\{\s*reqSeqRef\.current \+= 1;/);
  assert.match(popoverSrc, /return \(\) => \{\s*reqSeqRef\.current \+= 1;\s*\};/);
});

test("R5-WEB-03: AssetsTab uses createLatestRequestGate, returns Promise to setVisibleInterval, and quiets background polls", () => {
  const src = readWebFile("src/app/(main)/function/tasks/detail/_tabs/assets-tab.tsx");
  assert.match(src, /import \{ createLatestRequestGate, setVisibleInterval \} from "@\/lib\/polling";/);
  assert.match(src, /const \[loadGate\] = React\.useState\(createLatestRequestGate\);/);
  assert.equal(src.includes("assetsRequestRef"), false);
  assert.match(src, /const load = async \(opts\?: \{ background\?: boolean \}\) => \{/);
  assert.match(src, /const seq = loadGate\.begin\(opts\);/);
  assert.match(src, /if \(!opts\?\.background\) setLoading\(true\);/);
  assert.match(src, /if \(!loadGate\.isCurrent\(seq\)\) return;/);
  assert.match(src, /if \(!opts\?\.background\)\s*\{\s*const message =/);
  assert.match(src, /if \(loadGate\.finish\(seq\)\)/);
  assert.match(src, /setVisibleInterval\(\(\) => load\(\{ background: true \}\),\s*10_000\)/);
  assert.equal(src.includes("setVisibleInterval(() => void load(), 10_000)"), false);
  assert.match(src, /loadGate\.reset\(\);/);
});

test("R5-WEB-04: TasksPage guards load with createLatestRequestGate and setVisibleInterval callbacks return Promises", () => {
  const tasksSrc = readWebFile("src/app/(main)/function/tasks/page.tsx");
  const tasksStart = tasksSrc.indexOf("const lastRef = React.useRef<string>(\"\");");
  const tasksEnd = tasksSrc.indexOf("const refreshCategoriesAndTasks =", tasksStart);
  assert.ok(tasksStart > 0 && tasksEnd > tasksStart, "expected TasksPage load block");
  const tasksBody = tasksSrc.slice(tasksStart, tasksEnd);

  assert.match(tasksBody, /const \[loadGate\] = React\.useState\(createLatestRequestGate\);/);
  assert.match(tasksBody, /async \(opts\?: \{ background\?: boolean \}\) => \{/);
  assert.match(tasksBody, /const seq = loadGate\.begin\(opts\);/);
  assert.match(tasksBody, /if \(!loadGate\.isCurrent\(seq\)\) return;/);
  assert.match(tasksBody, /loadGate\.finish\(seq\);/);
  assert.match(tasksBody, /setVisibleInterval\(\(\) => load\(\{ background: true \}\),\s*POLL_MS\)/);
  assert.match(tasksBody, /loadGate\.reset\(\);/);

  const findingsSrc = readWebFile("src/app/(main)/function/findings/page.tsx");
  const refreshStart = findingsSrc.indexOf("const refresh = (opts?: { background?: boolean }) => {");
  const refreshEnd = findingsSrc.indexOf(
    "const stopPolling = setVisibleInterval(() => refresh({ background: true }), 5000);",
    refreshStart,
  );
  assert.ok(refreshStart > 0 && refreshEnd > refreshStart, "expected findings refresh block");
  const refreshBody = findingsSrc.slice(refreshStart, refreshEnd);
  assert.match(refreshBody, /return loadFlat\(opts\);/);
  assert.match(refreshBody, /return Promise\.allSettled\(pending\);/);

  assert.match(findingsSrc, /const load = \(\) =>\s*api\s*\.findingStats\(\)/);

  const findingsTabSrc = readWebFile("src/app/(main)/function/tasks/detail/_tabs/findings-tab.tsx");
  assert.match(findingsTabSrc, /const load = \(\) =>\s*api\s*\.findings\(taskId\)/);

  const graphTabSrc = readWebFile("src/app/(main)/function/tasks/detail/_tabs/graph-tab.tsx");
  assert.match(graphTabSrc, /const load = \(\) =>\s*api\s*\.explorationGraph\(taskId\)/);

  const approvalSrc = readWebFile("src/components/approval-records.tsx");
  assert.match(approvalSrc, /setVisibleInterval\(\(\) => load\(\),\s*5000\)/);
  assert.equal(approvalSrc.includes("setVisibleInterval(() => void load(), 5000)"), false);

  const fallbackSrc = readWebFile("src/app/(main)/models/_components/fallback-studio.tsx");
  assert.match(fallbackSrc, /return setVisibleInterval\(\(\) => onReload\(\),\s*10_000\)/);
  assert.equal(fallbackSrc.includes("setVisibleInterval(() => void onReload(), 10_000)"), false);
});

test("R5-WEB-05: LLMRecordsPage memoizes formatted JSON, debounces model filter, and separates api.llmTasks effect", () => {
  const src = readWebFile("src/app/(main)/function/llm-records/page.tsx");
  assert.match(src, /const \[modelQ,\s*setModelQ\] = React\.useState\(""\);/);
  assert.match(src, /const reqText = React\.useMemo\([\s\S]*?\[showRaw,\s*detail\],\s*\);/);
  assert.match(src, /const respText = React\.useMemo\([\s\S]*?\[showRaw,\s*detail\],\s*\);/);
  assert.match(src, /setTimeout\(\(\) => setModelQ\(model\.trim\(\)\),\s*300\)/);
  assert.match(src, /api\s*\.llmRecords\(\{\s*model:\s*modelQ \|\| undefined,/);

  const listStart = src.indexOf("// Load list.");
  const tasksStart = src.indexOf("// Load task options", listStart);
  const deleteStart = src.indexOf("// Delete every LLM record", tasksStart);
  assert.ok(listStart > 0 && tasksStart > listStart && deleteStart > tasksStart);

  const listEffect = src.slice(listStart, tasksStart);
  assert.equal(listEffect.includes("llmTasks"), false, "list effect must not refetch llmTasks on filter/page changes");
  assert.match(listEffect, /\[page,\s*size,\s*sessionQ,\s*modelQ,\s*pickedTask,\s*reloadTick\]/);

  const tasksEffect = src.slice(tasksStart, deleteStart);
  assert.match(tasksEffect, /api\s*\.llmTasks\(\)/);
  assert.match(tasksEffect, /\}, \[reloadTick\]\);/);
});

test("R5-WEB-06: HttpCodeBlock is memoized, caches parsed/highlighted lines on [value], uses index keys, and caps highlighting size", () => {
  const src = readWebFile("src/components/http-code-block.tsx");
  assert.match(src, /const MAX_HIGHLIGHT_CHARS = 64 \* 1024;/);
  assert.match(src, /if \(body\.length > MAX_HIGHLIGHT_CHARS\) return "plain";/);
  assert.match(src, /if \(format === "plain" \|\| body\.length > MAX_HIGHLIGHT_CHARS\) return body;/);
  assert.match(src, /export const HttpCodeBlock = React\.memo\(function HttpCodeBlock\(/);
  assert.match(src, /const renderedLines = React\.useMemo\(\(\) => \{[\s\S]*?\}, \[value\]\);/);
  assert.match(src, /key=\{index\}/);
  assert.equal(src.includes("key={`${index}-${line}`}"), false);
});

// --- merged from r6-web-fixes.test.mjs ---
function createWSFixture({ throwOnConstruct = false, withWindow = true } = {}) {
  let timerSeq = 0;
  const timers = new Map();
  const sockets = [];
  let shouldThrow = throwOnConstruct;

  class MockWebSocket {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;

    constructor(url) {
      if (shouldThrow) {
        throw new Error("ws blocked");
      }
      this.url = url;
      this.readyState = MockWebSocket.CONNECTING;
      this.sent = [];
      this.onopen = null;
      this.onmessage = null;
      this.onclose = null;
      this.onerror = null;
      sockets.push(this);
    }

    send(data) {
      this.sent.push(JSON.parse(data));
    }

    close() {
      if (this.readyState === MockWebSocket.CLOSED) return;
      this.readyState = MockWebSocket.CLOSED;
      this.onclose?.();
    }

    open() {
      this.readyState = MockWebSocket.OPEN;
      this.onopen?.();
    }

    failError() {
      this.onerror?.();
    }

    closeClean() {
      this.readyState = MockWebSocket.CLOSED;
      this.onclose?.();
    }
  }

  const globals = {
    WebSocket: MockWebSocket,
    setTimeout: (fn) => {
      const id = ++timerSeq;
      timers.set(id, fn);
      return id;
    },
    clearTimeout: (id) => {
      timers.delete(id);
    },
  };
  if (withWindow) {
    globals.window = {
      location: { protocol: "http:", host: "127.0.0.1:8797" },
    };
  }

  const mod = loadTsModule("src/lib/ws.ts", {
    mocks: {
      "@/lib/api": { sseUrl: (p) => p },
    },
    globals,
  });

  return {
    mod,
    sockets,
    timers,
    setThrow(v) {
      shouldThrow = v;
    },
    runTimers() {
      const entries = [...timers];
      timers.clear();
      for (const [, fn] of entries) fn();
    },
  };
}

test("R6-WEB-01: subscribeWS notifies onState(false) on clean close without onerror, constructor throw, and new subscribers while disconnected", () => {
  // 1. Clean onclose without onerror notifies waiting subscriber with false.
  {
    const fx = createWSFixture();
    const statesA = [];
    const unsubA = fx.mod.subscribeWS("conv:1", {
      onEvent: () => undefined,
      onState: (s) => statesA.push(s),
    });
    assert.equal(fx.sockets.length, 1);
    assert.deepEqual(statesA, [], "CONNECTING socket waits for open/close before emitting");

    fx.sockets[0].closeClean();
    assert.deepEqual(statesA, [false], "clean close without onerror must still notify onState(false)");

    // Second subscriber joins while disconnected; next attempt also closes cleanly.
    const statesB = [];
    const unsubB = fx.mod.subscribeWS("conv:2", {
      onEvent: () => undefined,
      onState: (s) => statesB.push(s),
    });
    assert.equal(fx.sockets.length, 2);
    fx.sockets[1].closeClean();
    assert.deepEqual(statesA, [false], "already-notified subscriber must not receive duplicate false");
    assert.deepEqual(statesB, [false], "new subscriber must receive onState(false)");

    // Reconnect succeeds: both subscribers receive true; subscriber C joining while open gets true immediately.
    fx.runTimers();
    assert.equal(fx.sockets.length, 3);
    fx.sockets[2].open();
    assert.deepEqual(statesA, [false, true]);
    assert.deepEqual(statesB, [false, true]);

    const statesC = [];
    const unsubC = fx.mod.subscribeWS("conv:3", {
      onEvent: () => undefined,
      onState: (s) => statesC.push(s),
    });
    assert.deepEqual(statesC, [true]);

    // onerror followed by onclose must notify false only once per subscriber.
    fx.sockets[2].failError();
    assert.deepEqual(statesA, [false, true, false]);
    assert.deepEqual(statesB, [false, true, false]);
    assert.deepEqual(statesC, [true, false]);

    unsubA();
    unsubB();
    unsubC();
  }

  // 2. Synchronous WebSocket constructor failure immediately notifies onState(false).
  {
    const fx = createWSFixture({ throwOnConstruct: true });
    const states = [];
    const unsub = fx.mod.subscribeWS("conv:blocked", {
      onEvent: () => undefined,
      onState: (s) => states.push(s),
    });
    assert.deepEqual(states, [false], "constructor throw must immediately trigger onState(false)");
    assert.equal(fx.timers.size, 1, "reconnect timer should still be scheduled");

    // When constructor succeeds on reconnect and opens, subscriber receives true.
    fx.setThrow(false);
    fx.runTimers();
    assert.equal(fx.sockets.length, 1);
    fx.sockets[0].open();
    assert.deepEqual(states, [false, true]);
    unsub();
  }

  // 3. Non-window environment immediately notifies onState(false).
  {
    const fx = createWSFixture({ withWindow: false });
    const states = [];
    const unsub = fx.mod.subscribeWS("conv:ssr", {
      onEvent: () => undefined,
      onState: (s) => states.push(s),
    });
    assert.deepEqual(states, [false]);
    unsub();
  }
});

test("R6-WEB-02: SessionsTab Retry triggers full boot retry (mainSessions + activityHistory + subscribeWS) when WS is not subscribed", () => {
  const src = readWebFile("src/app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx");
  assert.match(src, /const bootedTaskIdRef = React\.useRef<string \| null>\(null\);/);
  assert.match(src, /const \[bootRetryNonce,\s*setBootRetryNonce\] = React\.useState\(0\);/);
  assert.match(src, /void bootRetryNonce;/);
  assert.match(src, /\}, \[taskId,\s*patchStore,\s*bootRetryNonce\]\);/);

  const retryIdx = src.indexOf("{t(\"Retry\")}");
  assert.ok(retryIdx > 0, "expected Retry button in SessionsTab");
  const retrySnippet = src.slice(Math.max(0, retryIdx - 320), retryIdx + 40);
  assert.match(retrySnippet, /if \(!MOCK && !wsUnsubRef\.current\)/);
  assert.match(retrySnippet, /setBootRetryNonce\(\(n\) => n \+ 1\);/);
  assert.match(retrySnippet, /loadSession\(activeKey\);/);
});

test("R6-WEB-03: TaskDetailInner keys all task-scoped tabs by id and AssetsTab resets task-local state on taskId change", () => {
  const detailSrc = readWebFile("src/app/(main)/function/tasks/detail/page.tsx");
  assert.match(detailSrc, /<BroadcastTab key=\{id\} taskId=\{id\} \/>/);
  assert.match(detailSrc, /<OverviewTab key=\{id\} taskId=\{id\} \/>/);
  assert.match(detailSrc, /<RetestsTab key=\{id\} taskId=\{id\} \/>/);
  assert.match(detailSrc, /<ReportTab key=\{id\} taskId=\{id\} \/>/);
  assert.match(detailSrc, /<FindingsTab key=\{id\} taskId=\{id\} \/>/);
  assert.match(detailSrc, /<CoverageGraphTab key=\{id\} taskId=\{id\} coverageEnabled=/);
  assert.match(detailSrc, /<GraphTab key=\{id\} taskId=\{id\} \/>/);
  assert.match(detailSrc, /<CredentialsTab key=\{id\} taskId=\{id\} \/>/);
  assert.match(detailSrc, /<TaskScopeRulesSection key=\{id\} taskId=\{id\} \/>/);
  assert.match(detailSrc, /<AssetsTab key=\{id\} taskId=\{id\} \/>/);
  assert.match(detailSrc, /<InterceptTab key=\{id\} taskId=\{id\} \/>/);

  const assetsSrc = readWebFile("src/app/(main)/function/tasks/detail/_tabs/assets-tab.tsx");
  const resetMatch = assetsSrc.match(/React\.useEffect\(\(\) => \{\s*void taskId;([\s\S]*?)\}, \[taskId\]\);/);
  assert.ok(resetMatch, "AssetsTab must reset task-local state in useEffect([taskId])");
  const resetBody = resetMatch[1];
  for (const call of [
    "setPage(0)",
    "setRows([])",
    "setTotal(0)",
    "setCounts({})",
    'setQuery("")',
    'setDslError("")',
    "setRemoveTarget(null)",
    "setLoaded(false)",
  ]) {
    assert.ok(resetBody.includes(call), `AssetsTab reset effect must call ${call}`);
  }
});

test("R6-WEB-04: log-stream detects server restarts/seq regressions, deduplicates replays, and produces collision-free renderKeys", () => {
  const { createLogStreamTracker, ingestLogBatch, clearLogStream, recordHistoryLogs } = loadTsModule(
    "src/lib/log-stream.ts",
  );

  // 1. Initial live logs + transient WS reconnect replay (including async db_id backfill)
  const tracker = createLogStreamTracker();
  const initial = ingestLogBatch(tracker, [
    { seq: 1, db_id: 101, ts: "2026-11-29T00:00:01Z", level: "info", tag: "engine", text: "boot" },
    { seq: 2, db_id: 0, ts: "2026-11-29T00:00:02Z", level: "info", tag: "engine", text: "listening" },
  ]);
  assert.deepEqual(
    Array.from(initial, (l) => l.renderKey),
    ["1:1", "1:2"],
  );
  assert.equal(tracker.epoch, 1);

  // Reconnect replays seq 1..2 (now seq 2 has db_id=102 stamped) plus new seq 3.
  const afterTransientReconnect = ingestLogBatch(tracker, [
    { seq: 1, db_id: 101, ts: "2026-11-29T00:00:01Z", level: "info", tag: "engine", text: "boot" },
    { seq: 2, db_id: 102, ts: "2026-11-29T00:00:02Z", level: "info", tag: "engine", text: "listening" },
    { seq: 3, db_id: 103, ts: "2026-11-29T00:00:03Z", level: "warn", tag: "guard", text: "blocked" },
  ]);
  assert.equal(tracker.epoch, 1, "transient reconnect replay must not bump epoch");
  assert.deepEqual(
    Array.from(afterTransientReconnect, (l) => l.renderKey),
    ["1:3"],
  );

  // 2. Server restart with DB-restored rows (db_id 102, 103 shifted to seq 1, 2) + new startup log at seq 3.
  const afterDbRestart = ingestLogBatch(tracker, [
    { seq: 1, db_id: 102, ts: "2026-11-29T00:00:02Z", level: "info", tag: "engine", text: "listening" },
    { seq: 2, db_id: 103, ts: "2026-11-29T00:00:03Z", level: "warn", tag: "guard", text: "blocked" },
    { seq: 3, db_id: 104, ts: "2026-11-29T00:05:00Z", level: "info", tag: "engine", text: "restarted" },
  ]);
  assert.equal(tracker.epoch, 2, "diverged seq/db_id after restart must advance epoch");
  assert.deepEqual(
    Array.from(afterDbRestart, (l) => ({ renderKey: l.renderKey, text: l.text })),
    [{ renderKey: "2:3", text: "restarted" }],
    "DB-restored rows already shown are deduped; new post-restart log gets epoch-2 renderKey",
  );

  // 3. Server restart without DB (seq regresses below pruned high-water mark).
  const t2 = createLogStreamTracker();
  ingestLogBatch(
    t2,
    [
      { seq: 500, ts: "2026-11-29T00:01:00Z", level: "info", tag: "engine", text: "old-500" },
      { seq: 501, ts: "2026-11-29T00:01:01Z", level: "info", tag: "engine", text: "old-501" },
    ],
  );
  const regressed = ingestLogBatch(t2, [
    { seq: 1, ts: "2026-11-29T00:02:00Z", level: "info", tag: "engine", text: "fresh-1" },
    { seq: 2, ts: "2026-11-29T00:02:01Z", level: "info", tag: "engine", text: "fresh-2" },
  ]);
  assert.equal(t2.epoch, 2);
  assert.deepEqual(
    Array.from(regressed, (l) => l.renderKey),
    ["2:1", "2:2"],
  );

  // 4. History prepend + clear produce collision-free keys.
  const combined = recordHistoryLogs(
    tracker,
    [...initial, ...afterTransientReconnect, ...afterDbRestart],
    [{ seq: 0, db_id: 99, ts: "2026-11-29T00:00:00Z", level: "info", tag: "db", text: "older" }],
  );
  const keys = combined.map((l) => l.renderKey);
  assert.equal(new Set(keys).size, keys.length, "all rendered keys must be unique");
  clearLogStream(tracker);
  assert.equal(tracker.seenDbIds.size, 0);

  // 5. LogsPage renders rows with l.renderKey instead of raw l.seq.
  const logsSrc = readWebFile("src/app/(main)/system/logs/page.tsx");
  assert.match(logsSrc, /key=\{l\.renderKey\}/);
  assert.equal(logsSrc.includes("key={l.seq}"), false);
});

test("R6-WEB-05: RetestsTab and FindingRetestPanel use setVisibleInterval returning a Promise instead of raw setTimeout loops", () => {
  const retestsSrc = readWebFile("src/app/(main)/function/tasks/detail/_tabs/retests-tab.tsx");
  assert.match(retestsSrc, /import \{ createLatestRequestGate, setVisibleInterval \} from "@\/lib\/polling";/);
  assert.match(retestsSrc, /const stopPolling = setVisibleInterval\(\(\) => load\(\{ background: true \}\),\s*3000\);/);
  assert.equal(retestsSrc.includes("setTimeout"), false, "RetestsTab must not use raw setTimeout polling");

  const panelSrc = readWebFile("src/components/finding-retest-panel.tsx");
  assert.match(panelSrc, /import \{ setVisibleInterval \} from "@\/lib\/polling";/);
  assert.match(panelSrc, /const hasActive = Boolean\(items\?\.some\(active\)\);/);
  assert.match(panelSrc, /return setVisibleInterval\(\(\) => load\(\),\s*3000\);/);
  assert.equal(panelSrc.includes("setTimeout"), false, "FindingRetestPanel must not use raw setTimeout polling");
});

test("R6-WEB-06: SkillsPage and MCPPage batch visibility fetches with Promise.allSettled and guard load() with loadSeqRef", () => {
  const skillsSrc = readWebFile("src/app/(main)/system/skills/page.tsx");
  assert.match(skillsSrc, /const loadSeqRef = React\.useRef\(0\);/);
  assert.match(skillsSrc, /const seq = \+\+loadSeqRef\.current;/);
  assert.match(skillsSrc, /const results = await Promise\.allSettled\(/);
  assert.match(skillsSrc, /if \(seq !== loadSeqRef\.current\) return;/);
  assert.equal(
    skillsSrc.includes("ss.forEach((s) =>"),
    false,
    "SkillsPage must not fan out individual setVisibility commits per skill",
  );
  const skillsToggleStart = skillsSrc.indexOf("async function toggleVisibility(");
  const skillsToggleEnd = skillsSrc.indexOf("async function createNewSkill(", skillsToggleStart);
  assert.ok(skillsToggleStart > 0 && skillsToggleEnd > skillsToggleStart);
  const skillsToggleBody = skillsSrc.slice(skillsToggleStart, skillsToggleEnd);
  assert.match(skillsToggleBody, /loadSeqRef\.current \+= 1;/);

  const mcpSrc = readWebFile("src/app/(main)/system/mcp/page.tsx");
  assert.match(mcpSrc, /const loadSeqRef = React\.useRef\(0\);/);
  assert.match(mcpSrc, /const seq = \+\+loadSeqRef\.current;/);
  assert.match(mcpSrc, /const results = await Promise\.allSettled\(/);
  assert.match(mcpSrc, /if \(seq !== loadSeqRef\.current\) return;/);
  assert.equal(
    mcpSrc.includes("ss.forEach((s) =>"),
    false,
    "MCPPage must not fan out individual setVisibility commits per server",
  );
  const mcpToggleStart = mcpSrc.indexOf("async function toggleVisibility(");
  const mcpToggleEnd = mcpSrc.indexOf("function renderForm(", mcpToggleStart);
  assert.ok(mcpToggleStart > 0 && mcpToggleEnd > mcpToggleStart);
  const mcpToggleBody = mcpSrc.slice(mcpToggleStart, mcpToggleEnd);
  assert.match(mcpToggleBody, /loadSeqRef\.current \+= 1;/);
});

// --- merged from r7-web-fixes.test.mjs ---

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

test("WEB-01: FindingsPage uses createLatestRequestGate so foreground reloads supersede in-flight loads, background polls skip, and cleanup invalidates stale responses", async () => {
  // 1. Behavioral test of the flatLoadGate coordination pattern used by FindingsPage.
  const { createLatestRequestGate } = loadTsModule("src/lib/polling.ts", {
    mocks: {
      "@/lib/ws": {
        isWSConnected: () => false,
        onWSConnectionChange: () => () => undefined,
        onWSDirty: () => () => undefined,
      },
    },
  });

  const gate = createLatestRequestGate();
  let activeFilter = "all|all";
  let state = { items: [], total: 0, loaded: false, loading: false };
  const calls = [];

  async function loadFlat(params, opts) {
    const requestFilter = params.filter;
    if (activeFilter !== requestFilter) return;
    const seq = gate.begin(opts);
    if (seq === null) return;
    state = { ...state, loading: true };
    const req = deferred();
    calls.push({ ...params, seq, req });
    try {
      const result = await req.promise;
      if (!gate.isCurrent(seq) || activeFilter !== requestFilter) return;
      state = { items: result.items, total: result.total, loaded: true, loading: false };
    } catch {
      if (!gate.isCurrent(seq) || activeFilter !== requestFilter) return;
      state = { ...state, loading: false };
    } finally {
      gate.finish(seq);
    }
  }

  // (a) Initial foreground load for asset A starts; background poll while in flight is skipped.
  const pA = loadFlat({ filter: "all|all", assetScope: "asset-A", page: 1 });
  assert.equal(calls.length, 1);
  assert.equal(state.loading, true);

  await loadFlat({ filter: "all|all", assetScope: "asset-A", page: 1 }, { background: true });
  assert.equal(calls.length, 1, "background poll must skip while a load is in flight");

  // (b) Switching assetScope while asset-A is still in flight triggers cleanup reset + new foreground load.
  gate.reset();
  const pB = loadFlat({ filter: "all|all", assetScope: "asset-B", page: 1 });
  assert.equal(calls.length, 2, "foreground scope change must not be skipped while previous load is in flight");

  // Stale asset-A response arrives AFTER asset-B started: must be discarded.
  calls[0].req.resolve({ items: ["finding-A"], total: 1 });
  await pA;
  assert.deepEqual(state.items, [], "superseded asset-A response must not overwrite state");
  assert.equal(state.loading, true);

  // Asset-B response arrives and commits.
  calls[1].req.resolve({ items: ["finding-B"], total: 1 });
  await pB;
  assert.deepEqual(state, { items: ["finding-B"], total: 1, loaded: true, loading: false });

  // (c) Filter change while a load is in flight (simulating EMPTY_FLAT_STATE + effect re-run):
  const pOldFilter = loadFlat({ filter: "all|all", assetScope: null, page: 1 });
  assert.equal(calls.length, 3);
  activeFilter = "high|open";
  state = { items: [], total: 0, loaded: false, loading: false }; // EMPTY_FLAT_STATE
  gate.reset();
  const pNewFilter = loadFlat({ filter: "high|open", assetScope: null, page: 1 });
  assert.equal(calls.length, 4, "filter change must immediately start a new foreground fetch");

  calls[2].req.resolve({ items: ["stale-all"], total: 1 });
  await pOldFilter;
  assert.deepEqual(state.items, [], "old filter response must be discarded");

  calls[3].req.resolve({ items: ["high-open-1"], total: 1 });
  await pNewFilter;
  assert.deepEqual(state, { items: ["high-open-1"], total: 1, loaded: true, loading: false });

  // (d) Switching away to grouped view runs cleanup reset(); in-flight flat response must not commit.
  const pBeforeSwitch = loadFlat({ filter: "high|open", assetScope: null, page: 2 });
  assert.equal(calls.length, 5);
  gate.reset();
  calls[4].req.resolve({ items: ["page-2-stale"], total: 10 });
  await pBeforeSwitch;
  assert.deepEqual(state.items, ["high-open-1"], "in-flight response invalidated by effect cleanup must not commit");

  // 2. Source verification on FindingsPage.
  const src = readWebFile("src/app/(main)/function/findings/page.tsx");
  assert.match(src, /import \{ createLatestRequestGate, setVisibleInterval \} from "@\/lib\/polling";/);
  assert.match(src, /const \[flatLoadGate\] = React\.useState\(createLatestRequestGate\);/);
  assert.equal(
    src.includes("flatStateRef"),
    false,
    "FindingsPage must not gate foreground reloads on flatStateRef.current.loading",
  );
  assert.match(src, /const loadFlat = React\.useCallback\(async \(opts\?: \{ background\?: boolean \}\) => \{/);
  assert.match(src, /const seq = flatLoadGate\.begin\(opts\);/);
  assert.match(
    src,
    /if \(!flatLoadGate\.isCurrent\(seq\) \|\| activeFilterFingerprint\.current !== requestFilter\) return;/,
  );
  assert.match(src, /flatLoadGate\.finish\(seq\);/);
  assert.match(src, /const stopPolling = setVisibleInterval\(\(\) => refresh\(\{ background: true \}\),\s*5000\);/);
  assert.match(src, /if \(view === "asset"\) \{\s*return \(\) => \{\s*flatLoadGate\.reset\(\);\s*\};\s*\}/);
  assert.match(src, /return \(\) => \{\s*stopPolling\(\);\s*flatLoadGate\.reset\(\);\s*\};/);
});
