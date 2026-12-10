import { buildRoleOverrideMap, modelDisplayName, providerShortLabel, taskChainProfileIDs } from "./model-display.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("modelDisplayName returns only the model name without provider prefix", () => {
  assert.equal(modelDisplayName({ name: "OpenCode Go · HungerG Free", model: "hungerg-free" }), "hungerg-free");
  assert.equal(
    modelDisplayName({ name: "Antigravity CLI · Gemini 4 Hydrogen", model: "gemini-4-hydrogen" }),
    "gemini-4-hydrogen",
  );
  assert.equal(modelDisplayName({ name: "OpenCode Go · Hy4 flash Free", model: "" }), "Hy4 flash Free");
  assert.equal(modelDisplayName({ name: "opencode-go · deepseek-v3.2", model: "" }), "deepseek-v3.2");
  assert.equal(modelDisplayName({ name: "claude-sonnet-4-6", model: "" }), "claude-sonnet-4-6");
  assert.equal(modelDisplayName({ name: "CustomModel", model: "" }), "CustomModel");
  assert.equal(modelDisplayName({ name: "", model: "" }), "");
});

test("providerShortLabel maps known provider formats cleanly", () => {
  assert.equal(providerShortLabel("opencode-go"), "OpenCode Go");
  assert.equal(providerShortLabel("opencode-zen"), "OpenCode Zen");
  assert.equal(providerShortLabel("opendesign"), "OpenDesign");
  assert.equal(providerShortLabel("antigravity-cli"), "Antigravity CLI");
  assert.equal(providerShortLabel("claude-cli"), "Claude Code");
  assert.equal(providerShortLabel("qoder-cli"), "Qoder CLI");
  assert.equal(providerShortLabel("openai"), "OpenAI");
  assert.equal(providerShortLabel("ollama"), "Ollama");
});

test("buildRoleOverrideMap updates one role immutably while preserving other roles", () => {
  const original = { planner: 9, mainagent: 15 };
  const added = buildRoleOverrideMap(original, "worker", 14);
  assert.deepEqual(added, { planner: 9, mainagent: 15, worker: 14 });
  assert.deepEqual(original, { planner: 9, mainagent: 15 });

  const cleared = buildRoleOverrideMap(added, "worker", null);
  assert.deepEqual(cleared, { planner: 9, mainagent: 15 });
});

test("taskChainProfileIDs preserves existing chain or single legacy profile id", () => {
  assert.deepEqual(taskChainProfileIDs({ llm_profile_ids: [12, 13], llm_profile_id: "12" }), [12, 13]);
  assert.deepEqual(taskChainProfileIDs({ llm_profile_ids: [], llm_profile_id: "9" }), [9]);
  assert.deepEqual(taskChainProfileIDs({ llm_profile_ids: [], llm_profile_id: undefined }), []);
  assert.deepEqual(taskChainProfileIDs(null), []);
});
