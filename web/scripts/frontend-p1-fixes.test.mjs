import ts from "typescript";

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const web = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function transpile(relPath) {
  return ts.transpileModule(fs.readFileSync(path.join(web, relPath), "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
}

const apiCode = transpile("src/lib/api.ts");
const trafficToolsCode = transpile("src/lib/traffic-tools.ts");

function loadTrafficTools() {
  const exports = {};
  vm.runInNewContext(trafficToolsCode, { exports });
  return exports.TRAFFIC_TOOL_KEYS;
}

function setupApi({ mock = false, fetchImpl, mockHandleImpl } = {}) {
  const requests = [];
  const downloads = [];
  const removedKeys = [];
  const cookies = [];
  const windowObj = {
    location: { href: "/dashboard" },
  };
  const exports = {};

  vm.runInNewContext(apiCode, {
    exports,
    require(name) {
      if (name === "@/lib/mock/enabled") return { MOCK: mock };
      if (name === "@/lib/mock/handler") {
        return {
          mockHandle: mockHandleImpl ?? (async () => assert.fail("unexpected mockHandle call")),
        };
      }
      if (name === "@/i18n") {
        return {
          t: (key, vars) => key.replace(/\{(\w+)\}/g, (m, k) => (vars && k in vars ? String(vars[k]) : m)),
        };
      }
      throw new Error(`Unexpected import: ${name}`);
    },
    window: windowObj,
    localStorage: {
      getItem: (k) => (k === "artex_token" ? "tok-123" : null),
      removeItem: (k) => removedKeys.push(k),
    },
    document: {
      set cookie(v) {
        cookies.push(v);
      },
      createElement: () => ({
        href: "",
        download: "",
        click() {
          downloads.push({ href: this.href, download: this.download });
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
    URL: {
      createObjectURL: () => "blob:mock-url",
      revokeObjectURL: () => {
        // No-op URL stub.
      },
    },
    URLSearchParams,
    Blob,
    FormData: class {
      fields = [];
      append(name, value) {
        this.fields.push([name, value]);
      }
    },
    setTimeout: () => 1,
    fetch: async (url, init) => {
      requests.push({ url, init });
      if (fetchImpl) return fetchImpl(url, init);
      return {
        ok: true,
        status: 200,
        headers: new Map(),
        json: async () => ({ ok: true }),
        text: async () => "ok",
        blob: async () => new Blob(["ok"]),
        arrayBuffer: async () => new Uint8Array([1, 2, 3]).buffer,
      };
    },
  });

  return {
    api: exports.api,
    ApiError: exports.ApiError,
    requests,
    downloads,
    removedKeys,
    cookies,
    windowObj,
  };
}

test("P1-1: decision_source 'target' is supported in types, approval-records UI, and mock handler", () => {
  const typesSrc = fs.readFileSync(path.join(web, "src/lib/types.ts"), "utf8");
  assert.match(
    typesSrc,
    /InterceptPending[\s\S]*decision_source\?:\s*"rule"\s*\|\s*"model"\s*\|\s*"target"\s*\|\s*"unknown"/,
  );
  assert.match(
    typesSrc,
    /InterceptApprovalFilter[\s\S]*decision_source\?:\s*"rule"\s*\|\s*"model"\s*\|\s*"target"\s*\|\s*"unknown"/,
  );

  const approvalSrc = fs.readFileSync(path.join(web, "src/components/approval-records.tsx"), "utf8");
  assert.match(approvalSrc, /src === "target"/);
  assert.match(approvalSrc, /\["target",\s*t\("Target gate"\)\]/);

  const mockHandlerSrc = fs.readFileSync(path.join(web, "src/lib/mock/handler.ts"), "utf8");
  assert.match(mockHandlerSrc, /\["model",\s*"rule",\s*"target",\s*"unknown"\]\.includes\(ds\)/);
});

test("P1-2: Interception scope dialog exposes ExecuteExtraTool and Monitor", () => {
  const interceptSrc = fs.readFileSync(path.join(web, "src/app/(main)/system/intercept/page.tsx"), "utf8");
  assert.match(interceptSrc, /\["ExecuteExtraTool",\s*t\(/);
  assert.match(interceptSrc, /\["Monitor",\s*t\(/);
});

test("P1-3: TRAFFIC_TOOL_KEYS contains all 14 backend-gated traffic tools and gates tools/page.tsx Switch", () => {
  const keys = loadTrafficTools();
  const expected = [
    "traffic_search",
    "traffic_get",
    "traffic_sitemap",
    "traffic_replay",
    "traffic_blob",
    "traffic_messages",
    "traffic_race",
    "traffic_ws_send",
    "traffic_token_entropy",
    "traffic_fuzz",
    "traffic_session",
    "traffic_auth_matrix",
    "traffic_oob",
    "traffic_rewrite_rule",
  ];
  assert.equal(keys.size, 14);
  for (const name of expected) {
    assert.ok(keys.has(name), `TRAFFIC_TOOL_KEYS missing ${name}`);
  }

  const toolsPageSrc = fs.readFileSync(path.join(web, "src/app/(main)/system/tools/page.tsx"), "utf8");
  assert.match(toolsPageSrc, /import \{ TRAFFIC_TOOL_KEYS \} from "@\/lib\/traffic-tools"/);
  assert.match(toolsPageSrc, /<Switch checked=\{enabled\} disabled=\{trafficGated\} onCheckedChange=\{setEnabled\}/);

  const agentEditorSrc = fs.readFileSync(path.join(web, "src/components/agent-editor.tsx"), "utf8");
  assert.match(agentEditorSrc, /import \{ TRAFFIC_TOOL_KEYS \} from "@\/lib\/traffic-tools"/);
});

test("P1-4: /welcome switches immediately to setup when !initialized && !local_bypass", () => {
  const welcomeSrc = fs.readFileSync(path.join(web, "src/app/(auth)/welcome/page.tsx"), "utf8");
  assert.match(
    welcomeSrc,
    /if \(!statusRes\.value\.local_bypass\)\s*\{\s*setAuthMode\(initialized \? "login" : "setup"\);\s*return;\s*\}/,
  );
  const mockHandlerSrc = fs.readFileSync(path.join(web, "src/lib/mock/handler.ts"), "utf8");
  assert.match(
    mockHandlerSrc,
    /"\/auth\/status":\s*\(\)\s*=>\s*\(\{\s*initialized:\s*false,\s*local_bypass:\s*true\s*\}\)/,
  );
});

test("P1-5: interceptGetToolConfig and interceptSetToolConfig use http() (ETag invalidation, JSON error parsing, 401 redirect)", async () => {
  let getCount = 0;
  const s = setupApi({
    fetchImpl: async (url, init) => {
      if (url === "/api/intercept/tool-config" && (!init?.method || init.method === "GET")) {
        getCount++;
        if (getCount === 1) {
          return {
            ok: true,
            status: 200,
            headers: new Map([["ETag", '"v1"']]),
            json: async () => ({ enabled_tools: ["Bash"] }),
          };
        }
        return {
          ok: true,
          status: 200,
          headers: new Map([["ETag", '"v2"']]),
          json: async () => ({ enabled_tools: ["Bash", "Monitor"] }),
        };
      }
      if (url === "/api/intercept/tool-config" && init?.method === "PUT") {
        return {
          ok: true,
          status: 200,
          headers: new Map(),
          json: async () => ({ ok: true }),
        };
      }
      assert.fail(`unexpected request ${url}`);
    },
  });

  const first = await s.api.interceptGetToolConfig();
  assert.deepEqual(first, { enabled_tools: ["Bash"] });
  await s.api.interceptSetToolConfig(["Bash", "Monitor"]);
  const second = await s.api.interceptGetToolConfig();
  assert.deepEqual(second, { enabled_tools: ["Bash", "Monitor"] });
  // After PUT mutation, ETag cache must have been invalidated (no stale If-None-Match header).
  assert.equal(s.requests[2].init.headers["If-None-Match"], undefined);

  // JSON error message parsing via ApiError (not raw JSON string).
  const errEnv = setupApi({
    fetchImpl: async () => ({
      ok: false,
      status: 400,
      headers: new Map(),
      json: async () => ({ error: "bad tool list" }),
    }),
  });
  await assert.rejects(
    errEnv.api.interceptSetToolConfig(["Bad"]),
    (err) => err instanceof errEnv.ApiError && err.status === 400 && err.message === "bad tool list",
  );

  // Mock handler uses capitalized "Bash".
  const mockHandlerSrc = fs.readFileSync(path.join(web, "src/lib/mock/handler.ts"), "utf8");
  assert.match(mockHandlerSrc, /"\/intercept\/tool-config":\s*\(\)\s*=>\s*\(\{\s*enabled_tools:\s*\["Bash"\]\s*\}\)/);
});

test("P1-5: all raw fetch helpers redirect and clear auth on 401", async () => {
  const calls = [
    ["workspaceUpload", (api) => api.workspaceUpload("", [{ name: "a.txt", size: 1 }])],
    ["workspaceDownload", (api) => api.workspaceDownload("a.txt")],
    ["exportFindings", (api) => api.exportFindings({ format: "json", scope: "all" })],
    ["downloadFindingTrafficBody", (api) => api.downloadFindingTrafficBody("1", "b1", "response")],
    ["trafficBlob", (api) => api.trafficBlob("abc")],
    ["report", (api) => api.report("1")],
    ["chatUpload", (api) => api.chatUpload("task", "1", [{ name: "a.txt", size: 1 }])],
    ["uploadSkill", (api) => api.uploadSkill({ name: "s.zip", size: 1 })],
    ["interceptGetToolConfig", (api) => api.interceptGetToolConfig()],
    ["interceptSetToolConfig", (api) => api.interceptSetToolConfig(["Bash"])],
  ];

  for (const [name, invoke] of calls) {
    const s = setupApi({
      fetchImpl: async () => ({
        ok: false,
        status: 401,
        headers: new Map(),
        json: async () => ({ error: "unauthorized" }),
        text: async () => "unauthorized",
      }),
    });
    await assert.rejects(invoke(s.api), /Unauthorized/, `${name} must reject with Unauthorized on 401`);
    assert.deepEqual(s.removedKeys, ["artex_token"], `${name} must clear artex_token on 401`);
    assert.equal(s.windowObj.location.href, "/welcome", `${name} must redirect to /welcome on 401`);
  }
});

test("P1-5: exportFindings and downloadFindingTrafficBody honor MOCK mode without fetch", async () => {
  const s = setupApi({ mock: true });
  await s.api.exportFindings({ format: "json", scope: "all" });
  await s.api.downloadFindingTrafficBody("1", "b1", "request");
  assert.equal(s.requests.length, 0);
  assert.equal(s.downloads.length, 2);
  assert.equal(s.downloads[0].download, "findings-export.json");
  assert.equal(s.downloads[1].download, "evidence-b1-request.bin");
});

test("P1-6: api.gc sends force/include_inactive params and api.audit normalizes array responses", async () => {
  const gcResp = {
    removed: 3,
    task_scratch_dirs_removed: 1,
    rescued_artifacts: 0,
    transcripts_compressed: 2,
    transcript_bytes_saved: 4096,
    spill_dirs_removed: 0,
    spill_files_removed: 0,
    traffic_exchanges_removed: 0,
    toolbox_extracts_removed: 0,
  };
  const s = setupApi({
    fetchImpl: async (url) => ({
      ok: true,
      status: 200,
      headers: new Map(),
      json: async () => (url.startsWith("/api/gc") ? gcResp : []),
    }),
  });

  const r1 = await s.api.gc();
  assert.equal(s.requests[0].url, "/api/gc");
  assert.equal(s.requests[0].init.method, "POST");
  assert.deepEqual(r1, gcResp);

  await s.api.gc({ force: true, includeInactive: true });
  assert.equal(s.requests[1].url, "/api/gc?force=1&include_inactive=1");

  const audit = await s.api.audit();
  assert.deepEqual(JSON.parse(JSON.stringify(audit)), { entries: [] });
});
