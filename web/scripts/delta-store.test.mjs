import assert from "node:assert/strict";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const ts = require("typescript");
const deltaStorePath = path.resolve(here, "../src/lib/delta-store.ts");

function loadDeltaStoreModule() {
  const src = fs.readFileSync(deltaStorePath, "utf8");
  const withoutReact = src
    .replace(/^import\s+\{[^}]*\}\s+from\s+"react";\s*/m, "")
    .replace(/export function useStreamDelta[\s\S]*$/m, "");
  const instrumented = `${withoutReact}
export function __peek(k: string) { return deltas.get(k) ?? null; }
export function __sub(k: string, cb: () => void) {
  let s = listeners.get(k);
  if (!s) { s = new Set(); listeners.set(k, s); }
  s.add(cb);
  return () => { s?.delete(cb); };
}
`;
  const { outputText } = ts.transpileModule(instrumented, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  });
  const mod = { exports: {} };
  const fn = new Function("exports", "module", outputText);
  fn(mod.exports, mod);
  return mod.exports;
}

test("activityClearsDeltaKind isolates thinking commit from live text deltas (F2)", () => {
  const ds = loadDeltaStoreModule();
  assert.equal(ds.activityClearsDeltaKind("thinking", "thinking"), true);
  assert.equal(ds.activityClearsDeltaKind("thinking", "text"), false);
  assert.equal(ds.activityClearsDeltaKind("text", "text"), true);
  assert.equal(ds.activityClearsDeltaKind("text", "thinking"), false);
  assert.equal(ds.activityClearsDeltaKind("result", "text"), true);
  assert.equal(ds.activityClearsDeltaKind("result", "thinking"), true);
  assert.equal(ds.clearKindForActivity("result"), "all");
  assert.equal(ds.activityClearsDeltaKind("tool_use", "text"), true);
  assert.equal(ds.activityClearsDeltaKind("tool_use", "thinking"), true);
  assert.equal(ds.activityClearsDeltaKind("usage", "text"), false);
});

test("terminal result activity clears live thinking delta (F2 + F7e)", () => {
  const ds = loadDeltaStoreModule();
  ds.clearAllStreamDeltas();

  ds.appendStreamDeltas([], [{ key: "planner:1", kind: "thinking", text: "   " }]);
  assert.deepEqual(ds.__peek("planner:1"), { kind: "thinking", text: "   " });

  ds.appendStreamDeltas([{ key: "planner:1", kind: ds.clearKindForActivity("result") }], []);
  assert.equal(ds.__peek("planner:1"), null);
});

test("appendStreamDeltas preserves live text on late thinking commit and notifies synchronously (F2 + F7d)", () => {
  const ds = loadDeltaStoreModule();
  ds.clearAllStreamDeltas();

  let notifications = 0;
  const unsub = ds.__sub("conv:1", () => {
    notifications++;
  });

  // 1. Model finishes thinking and emits first text delta before thinking activity commits.
  ds.appendStreamDeltas([], [{ key: "conv:1", kind: "text", text: "Hello " }]);
  assert.equal(notifications, 1, "should notify synchronously without extra rAF");
  assert.deepEqual(ds.__peek("conv:1"), { kind: "text", text: "Hello " });

  // 2. Late thinking activity arrives: must NOT wipe the live text delta.
  const clearKind = ds.clearKindForActivity("thinking");
  assert.equal(clearKind, "thinking");
  ds.appendStreamDeltas([{ key: "conv:1", kind: clearKind }], []);
  assert.deepEqual(ds.__peek("conv:1"), { kind: "text", text: "Hello " });
  assert.equal(notifications, 1, "no spurious notification when nothing changed");

  // 3. More text streams in, then text activity commits and clears text delta.
  ds.appendStreamDeltas([], [{ key: "conv:1", kind: "text", text: "world" }]);
  assert.deepEqual(ds.__peek("conv:1"), { kind: "text", text: "Hello world" });
  assert.equal(notifications, 2);

  ds.appendStreamDeltas([{ key: "conv:1", kind: ds.clearKindForActivity("text") }], []);
  assert.equal(ds.__peek("conv:1"), null);
  assert.equal(notifications, 3);

  unsub();
});

test("clearsForFreshActivities skips already-seen activities so stale catch-up/poll cannot wipe live deltas", () => {
  const ds = loadDeltaStoreModule();
  ds.clearAllStreamDeltas();

  // Turn 2 live streaming delta is active after WS already processed seq 11 (tool_use) and 12 (tool_result).
  ds.appendStreamDeltas([], [{ key: "conv:42", kind: "text", text: "Turn 2 streaming..." }]);

  // Late in-flight catch-up response returns already-seen seq 11 (tool_use) while cursor is 12.
  const staleClears = ds.clearsForFreshActivities(
    "conv:42",
    [
      { seq: 11, kind: "tool_use" },
      { seq: 12, kind: "text" },
    ],
    12,
  );
  assert.deepEqual(staleClears, []);
  if (staleClears.length > 0) ds.appendStreamDeltas(staleClears, []);
  assert.deepEqual(ds.__peek("conv:42"), { kind: "text", text: "Turn 2 streaming..." });

  // A genuinely new activity (seq 13 > cursor 12) clears only its matching delta kind.
  const freshClears = ds.clearsForFreshActivities(
    "conv:42",
    [
      { seq: 12, kind: "tool_use" },
      { seq: 13, kind: "thinking" },
    ],
    12,
  );
  assert.deepEqual(freshClears, [{ key: "conv:42", kind: "thinking" }]);
  ds.appendStreamDeltas(freshClears, []);
  assert.deepEqual(ds.__peek("conv:42"), { kind: "text", text: "Turn 2 streaming..." });

  // A genuinely new text activity (seq 14 > cursor 13) clears the text delta.
  const commitClears = ds.clearsForFreshActivities("conv:42", [{ seq: 14, kind: "text" }], 13);
  assert.deepEqual(commitClears, [{ key: "conv:42", kind: "text" }]);
  ds.appendStreamDeltas(commitClears, []);
  assert.equal(ds.__peek("conv:42"), null);
});

test("planZeroCatchUp marks already-seen seqs non-fresh so live deltas survive while missed seqs still merge (R2-WEB-02)", () => {
  const ds = loadDeltaStoreModule();
  ds.clearAllStreamDeltas();

  // Live WS already delivered seq 2 and is streaming text deltas for seq 3 while
  // catchUpFromZero (since=0) was in flight and returned seq 1 (pre-subscribe gap) and seq 2.
  ds.appendStreamDeltas([], [{ key: "main:0", kind: "text", text: "Live turn streaming..." }]);

  const plan = ds.planZeroCatchUp(2, 2, [
    { seq: 1, kind: "text" },
    { seq: 2, kind: "tool_use" },
  ]);
  assert.equal(plan.nextCursor, 2);
  assert.deepEqual(plan.entries, [
    { act: { seq: 1, kind: "text" }, fresh: false },
    { act: { seq: 2, kind: "tool_use" }, fresh: false },
  ]);

  // Applying only fresh entries' delta clears leaves live streaming deltas intact.
  const clears = [];
  for (const entry of plan.entries) {
    if (!entry.fresh) continue;
    const clearKind = ds.clearKindForActivity(entry.act.kind);
    if (clearKind) clears.push({ key: "main:0", kind: clearKind });
  }
  assert.deepEqual(clears, []);
  ds.appendStreamDeltas(clears, []);
  assert.deepEqual(ds.__peek("main:0"), { kind: "text", text: "Live turn streaming..." });

  // A genuinely fresh item (seq 3 > seenCursor 2) advances cursor and clears its matching delta.
  const freshPlan = ds.planZeroCatchUp(2, 1, [
    { seq: 2, kind: "tool_use" },
    { seq: 3, kind: "text" },
  ]);
  assert.equal(freshPlan.nextCursor, 3);
  assert.deepEqual(
    freshPlan.entries.map((e) => [e.act.seq, e.fresh]),
    [
      [2, false],
      [3, true],
    ],
  );
});

test("taskDeltaSessionKey routes mainagent deltas to frame main_seg (including 0) or fallback activeMainSeg (R4-WEB-01)", () => {
  const ds = loadDeltaStoreModule();
  ds.clearAllStreamDeltas();

  assert.equal(ds.taskDeltaSessionKey({ intent_id: 42, worker: "work#1", kind: "text", text: "a" }, 3), "intent:42");
  assert.equal(ds.taskDeltaSessionKey({ worker: "planner", kind: "thinking", text: "b" }, 3), "plan");
  // Explicit main_seg=0 must win over non-zero fallbackMainSeg (e.g. currentSeg=2).
  assert.equal(ds.taskDeltaSessionKey({ worker: "mainagent", main_seg: 0, kind: "text", text: "c" }, 2), "main:0");
  assert.equal(ds.taskDeltaSessionKey({ worker: "mainagent", main_seg: 1, kind: "text", text: "d" }, 2), "main:1");
  // Omitted main_seg falls back to activeMainSegRef.current.
  assert.equal(ds.taskDeltaSessionKey({ worker: "mainagent", kind: "text", text: "e" }, 0), "main:0");
  assert.equal(ds.taskDeltaSessionKey({ worker: "mainagent", kind: "text", text: "f" }, 2), "main:2");

  // Streaming into segment 0 and clearing segment 0 on commit/result does not touch segment 2.
  const seg0Key = ds.taskDeltaSessionKey({ worker: "mainagent", main_seg: 0, kind: "text", text: "hello" }, 2);
  ds.appendStreamDeltas([], [
    { key: seg0Key, kind: "text", text: "hello" },
    { key: "main:2", kind: "text", text: "other" },
  ]);
  assert.deepEqual(ds.__peek("main:0"), { kind: "text", text: "hello" });
  ds.appendStreamDeltas([{ key: "main:0", kind: ds.clearKindForActivity("result") }], []);
  assert.equal(ds.__peek("main:0"), null);
  assert.deepEqual(ds.__peek("main:2"), { kind: "text", text: "other" });
});
