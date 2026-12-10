import ts from "typescript";

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const sourceURL = new URL("./ux-helpers.ts", import.meta.url);
const code = ts.transpileModule(readFileSync(sourceURL, "utf8"), {
  compilerOptions: { module: ts.ModuleKind.CommonJS, esModuleInterop: true },
}).outputText;

const mod = { exports: {} };
new Function("exports", "module", code)(mod.exports, mod);
const { hasConfiguredLLM, evaluateReadiness, computeTaskGoalProgress, applyTaskPreset } = mod.exports;

test("evaluateReadiness tracks onboarding completion accurately", () => {
  const empty = evaluateReadiness({ profiles: [], tasksCount: 0, unattendedMode: false, mcpServers: [] });
  assert.equal(empty.hasLLM, false);
  assert.equal(empty.defaultProfileName, null);
  assert.equal(empty.completedSteps, 0);
  assert.equal(empty.totalSteps, 3);
  assert.equal(empty.needsOnboarding, true);

  const partial = evaluateReadiness({
    profiles: [
      { id: "1", name: "Backup", is_default: false },
      { id: "2", name: "Primary Claude", is_default: true },
    ],
    tasksCount: 0,
    unattendedMode: true,
    mcpServers: [],
  });
  assert.equal(partial.hasLLM, true);
  assert.equal(partial.defaultProfileName, "Primary Claude");
  assert.equal(partial.completedSteps, 2);
  assert.equal(partial.needsOnboarding, true);

  const ready = evaluateReadiness({
    profiles: [{ id: "3", name: "Fallback Only", is_default: false }],
    tasksCount: 2,
    unattendedMode: false,
    mcpServers: [{ name: "secrag", enabled: true }],
  });
  assert.equal(ready.hasLLM, true);
  assert.equal(ready.defaultProfileName, "Fallback Only");
  assert.equal(ready.secragEnabled, true);
  assert.equal(ready.completedSteps, 3);
  assert.equal(ready.needsOnboarding, false);

  assert.equal(hasConfiguredLLM([]), false);
  assert.equal(hasConfiguredLLM([{ id: "1" }]), true);
});

test("computeTaskGoalProgress handles empty, normal, and out-of-bounds values", () => {
  assert.equal(computeTaskGoalProgress(null), null);
  assert.equal(computeTaskGoalProgress(undefined), null);
  assert.equal(computeTaskGoalProgress({ goals_met: 0, goals_total: 0 }), null);
  assert.deepEqual(computeTaskGoalProgress({ goals_met: 2, goals_total: 4 }), { met: 2, total: 4, percent: 50 });
  assert.deepEqual(computeTaskGoalProgress({ goals_met: 9, goals_total: 4 }), { met: 4, total: 4, percent: 100 });
  assert.deepEqual(computeTaskGoalProgress({ goals_met: -2, goals_total: 5 }), { met: 0, total: 5, percent: 0 });
});

test("applyTaskPreset distinguishes untouched/preset briefs from manual edits for undo", () => {
  const fromEmpty = applyTaskPreset("", null, "Preset A");
  assert.deepEqual(fromEmpty, { nextBrief: "Preset A", replacedManual: false, previousBrief: "" });

  const fromPreviousPreset = applyTaskPreset("Preset A", "Preset A", "Preset B");
  assert.deepEqual(fromPreviousPreset, { nextBrief: "Preset B", replacedManual: false, previousBrief: "Preset A" });

  const fromManual = applyTaskPreset("My custom target notes", "Preset A", "Preset B");
  assert.deepEqual(fromManual, {
    nextBrief: "Preset B",
    replacedManual: true,
    previousBrief: "My custom target notes",
  });
});
