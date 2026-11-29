import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const web = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
function moduleFor(name, globals = {}) {
  const output = ts.transpileModule(fs.readFileSync(path.join(web, "src/lib", name + ".ts"), "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const exports = {};
  const require = (id) => {
    if (id === "@/lib/ws") {
      return {
        isWSConnected: () => false,
        onWSConnectionChange: () => () => {},
        onWSDirty: () => () => {},
      };
    }
    throw new Error(`Unexpected require: ${id}`);
  };
  vm.runInNewContext(output, { exports, require, ...globals });
  return exports;
}
function setup(hidden = false) {
  let sequence = 0;
  const timers = new Map();
  const listeners = new Set();
  const document = {
    visibilityState: hidden ? "hidden" : "visible",
    addEventListener: (_, callback) => listeners.add(callback),
    removeEventListener: (_, callback) => listeners.delete(callback),
  };
  const { setVisibleInterval } = moduleFor("polling", {
    document,
    setTimeout: (callback) => {
      const id = ++sequence;
      timers.set(id, callback);
      return id;
    },
    clearTimeout: (id) => timers.delete(id),
  });
  return {
    setVisibleInterval,
    timers,
    listeners,
    visibility(hidden) {
      document.visibilityState = hidden ? "hidden" : "visible";
      for (const callback of listeners) callback();
    },
    tick() {
      const entries = [...timers];
      timers.clear();
      for (const [, callback] of entries) callback();
    },
  };
}
async function settle() {
  for (let i = 0; i < 8; i++) await Promise.resolve();
}
test("hidden tabs make no scheduled requests; returning refreshes immediately and cleanup stops work", async () => {
  const s = setup(true);
  let calls = 0;
  const stop = s.setVisibleInterval(() => {
    calls++;
  }, 5000);
  s.tick();
  await settle();
  assert.equal(calls, 0);
  assert.equal(s.timers.size, 0);
  s.visibility(false);
  await settle();
  assert.equal(calls, 1);
  assert.equal(s.timers.size, 1);
  s.visibility(true);
  assert.equal(s.timers.size, 0);
  s.visibility(false);
  await settle();
  assert.equal(calls, 2);
  stop();
  s.tick();
  s.visibility(false);
  await settle();
  assert.equal(calls, 2);
  assert.equal(s.listeners.size, 0);
  assert.equal(s.timers.size, 0);
});
test("a slow poll cannot overlap on timer or visibility changes; dispose while running cannot revive it", async () => {
  const s = setup();
  let calls = 0;
  let release;
  const stop = s.setVisibleInterval(() => {
    calls++;
    return new Promise((resolve) => {
      release = resolve;
    });
  }, 2000);
  s.tick();
  assert.equal(calls, 1);
  s.visibility(true);
  s.visibility(false);
  s.tick();
  assert.equal(calls, 1);
  release();
  await settle();
  assert.equal(s.timers.size, 1);
  s.tick();
  assert.equal(calls, 2);
  stop();
  release();
  await settle();
  assert.equal(s.timers.size, 0);
});
test("a failed background refresh retries on the next interval", async () => {
  const s = setup();
  let calls = 0;
  const stop = s.setVisibleInterval(async () => {
    if (++calls === 1) throw Error("temporary");
  }, 1000);
  s.tick();
  await settle();
  assert.equal(s.timers.size, 1);
  s.tick();
  await settle();
  assert.equal(calls, 2);
  stop();
});

test("createLatestRequestGate skips overlapping background polls while allowing explicit refreshes and resets to supersede (R2-WEB-06)", () => {
  const { createLatestRequestGate } = moduleFor("polling");
  const gate = createLatestRequestGate();

  // Initial load starts seq 1; overlapping background poll is skipped.
  const initialSeq = gate.begin();
  assert.equal(initialSeq, 1);
  assert.equal(gate.begin({ background: true }), null);

  // Explicit post-mutation refresh (onUpdated) starts seq 2 and supersedes seq 1.
  const refreshSeq = gate.begin();
  assert.equal(refreshSeq, 2);
  assert.equal(gate.isCurrent(initialSeq), false);
  assert.equal(gate.isCurrent(refreshSeq), true);

  // Stale seq 1 finishing must NOT clear active tracking for seq 2 or mark current finished.
  assert.equal(gate.finish(initialSeq), false);
  assert.equal(gate.begin({ background: true }), null);

  // Current seq 2 finishing clears active tracking so future background polls run.
  assert.equal(gate.finish(refreshSeq), true);
  const bgSeq = gate.begin({ background: true });
  assert.equal(bgSeq, 3);

  // Task switch A -> B -> A: reset invalidates in-flight seq 3 and allows new background polls after next load finishes.
  gate.reset();
  assert.equal(gate.isCurrent(bgSeq), false);
  const taskBSeq = gate.begin();
  assert.equal(taskBSeq, 5);
  gate.reset();
  const taskAReloadSeq = gate.begin();
  assert.equal(taskAReloadSeq, 7);
  assert.equal(gate.isCurrent(taskBSeq), false);
  assert.equal(gate.finish(taskAReloadSeq), true);
  // Hung taskBSeq never settled, yet task A background polling is unblocked.
  assert.equal(gate.begin({ background: true }), 8);
});
