import ts from "typescript";

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const sourceURL = new URL("./unattended-mode.ts", import.meta.url);
const code = ts.transpileModule(readFileSync(sourceURL, "utf8"), {
  compilerOptions: { module: ts.ModuleKind.CommonJS, esModuleInterop: true },
}).outputText;

function loadStore(settingsImpl) {
  const mod = { exports: {} };
  let subscribed = null;
  let getSnap = null;
  const fakeRequire = (spec) => {
    if (spec === "react") {
      return {
        useSyncExternalStore(subscribe, getSnapshot) {
          subscribed = subscribe;
          getSnap = getSnapshot;
          return getSnapshot();
        },
      };
    }
    if (spec === "@/lib/api") {
      return { api: { settings: settingsImpl } };
    }
    throw new Error(`Unexpected require: ${spec}`);
  };
  new Function("exports", "module", "require", code)(mod.exports, mod, fakeRequire);
  return {
    ...mod.exports,
    readSnapshot() {
      const invokeStore = mod.exports.useUnattendedMode;
      invokeStore();
      return { subscribe: subscribed, snapshot: getSnap };
    },
  };
}

test("stale refreshUnattendedMode response cannot overwrite newer setCachedUnattendedMode toggle", async () => {
  let resolveGet;
  let calls = 0;
  const store = loadStore(
    () =>
      new Promise((resolve) => {
        calls += 1;
        resolveGet = resolve;
      }),
  );

  const p1 = store.refreshUnattendedMode();
  const p2 = store.refreshUnattendedMode();
  assert.equal(calls, 1, "concurrent refreshes must coalesce");
  assert.equal(p1, p2);

  // User toggles unattended mode on before initial GET resolves with stale false.
  store.setCachedUnattendedMode(true);
  resolveGet({ unattended_mode: false });
  await p1;

  const { snapshot } = store.readSnapshot();
  assert.equal(snapshot(), true, "stale GET must not overwrite newer explicit toggle");
});
