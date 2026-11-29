import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const webRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function readWebFile(relPath) {
  return fs.readFileSync(path.join(webRoot, relPath), "utf8");
}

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
