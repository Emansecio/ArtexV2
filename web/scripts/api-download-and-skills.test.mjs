import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import ts from "typescript";

const web = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const output = ts.transpileModule(fs.readFileSync(path.join(web, "src/lib/api.ts"), "utf8"), {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText;

function setup() {
  const requests = [];
  const revoked = [];
  const timers = [];
  const clicks = [];
  const exports = {};
  let nextBlobId = 1;

  vm.runInNewContext(output, {
    exports,
    require(name) {
      if (name === "@/lib/mock/enabled") return { MOCK: false };
      if (name === "@/lib/mock/handler") return { mockHandle: () => assert.fail("unexpected mock request") };
      if (name === "@/i18n")
        return { t: (key, vars) => key.replace(/\{(\w+)\}/g, (m, k) => (vars && k in vars ? String(vars[k]) : m)) };
      throw new Error(`Unexpected import: ${name}`);
    },
    URL: {
      createObjectURL: () => `blob:test-${nextBlobId++}`,
      revokeObjectURL: (u) => revoked.push(u),
    },
    URLSearchParams,
    Blob,
    document: {
      createElement: () => ({
        href: "",
        download: "",
        click() {
          clicks.push({ href: this.href, download: this.download });
        },
        remove() {
          // No-op DOM stub.
        },
      }),
      body: {
        appendChild() {
          // No-op DOM stub.
        },
      },
    },
    setTimeout: (fn, ms) => {
      timers.push({ fn, ms });
      return timers.length;
    },
    fetch: async (url, init) => {
      requests.push({ url, init });
      return {
        ok: true,
        status: 200,
        headers: new Map([
          ["Content-Disposition", 'attachment; filename="findings.json"'],
          ["X-ARTEX-HAR-Exported", "2"],
          ["X-ARTEX-HAR-Matched", "2"],
          ["X-ARTEX-HAR-Truncated", "false"],
        ]),
        json: async () => ({ content: "ok", ok: true, deleted: "ok" }),
        blob: async () => new Blob(["payload"]),
      };
    },
  });

  return { api: exports.api, requests, revoked, timers, clicks };
}

test("skill file APIs percent-encode skill name and relative path segments", async () => {
  const s = setup();
  const rel = "sub dir/note#1?v=2%20test.md";
  const expectedPath = "/api/skills/my%20skill%231/files/sub%20dir/note%231%3Fv%3D2%2520test.md";

  await s.api.readSkillFile("my skill#1", rel);
  await s.api.writeSkillFile("my skill#1", rel, "body");
  await s.api.deleteSkillPath("my skill#1", rel);

  assert.equal(s.requests.length, 3);
  assert.equal(s.requests[0].url, expectedPath);
  assert.equal(s.requests[1].url, expectedPath);
  assert.equal(s.requests[1].init.method, "PUT");
  assert.equal(s.requests[2].url, expectedPath);
  assert.equal(s.requests[2].init.method, "DELETE");
});

test("workspaceDownload, exportFindings, and trafficExportHAR defer URL.revokeObjectURL", async () => {
  const s = setup();

  await s.api.workspaceDownload("reports/out.txt");
  await s.api.exportFindings({ format: "json", scope: "all" });
  await s.api.trafficExportHAR({});

  assert.equal(s.clicks.length, 3);
  assert.equal(s.revoked.length, 0, "object URLs must not be revoked synchronously on click");
  assert.equal(s.timers.length, 3);
  for (const timer of s.timers) {
    assert.equal(timer.ms, 1000);
    timer.fn();
  }
  assert.deepEqual(s.revoked, ["blob:test-1", "blob:test-2", "blob:test-3"]);
});
