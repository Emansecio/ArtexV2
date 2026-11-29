import ts from "typescript";

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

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
