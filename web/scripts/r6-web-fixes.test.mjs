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
