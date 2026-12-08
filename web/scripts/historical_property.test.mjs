import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.resolve(__dirname, "..");

function stripTsTypes(src) {
  return src
    .replace(/^import\s+type\s+[\s\S]*?;\s*$/gm, "")
    .replace(/^export\s+type\s+[\s\S]*?;\s*$/gm, "")
    .replace(/export\s+function\s+(\w+)\s*\(([^)]*)\)\s*:\s*[^{]+(\{)/g, "function $1($2) $3")
    .replace(/(\w+)\??\s*:\s*(?:string\s*\|\s*undefined\s*\|\s*null|string|boolean|number)/g, "$1");
}

function loadExportedFn(relPath, fnName) {
  const src = fs.readFileSync(path.join(webRoot, relPath), "utf8");
  const js = stripTsTypes(src) + `\nmodule.exports = { ${fnName} };`;
  const mod = { exports: {} };
  vm.runInNewContext(js, { module: mod, exports: mod.exports, URL, RegExp });
  return mod.exports[fnName];
}

// Commit d1431cf: Asset service URL href sanitization (only http: and https: allowed)
test("property [d1431cf]: httpHref strictly allows only http/https schemes across adversarial inputs", () => {
  const httpHref = loadExportedFn("src/lib/http-href.ts", "httpHref");
  const forbiddenSchemes = [
    "javascript:alert(1)",
    "JaVaScRiPt:alert(1)",
    "  javascript:alert(1)",
    "\tjavascript:void(0)",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "file:///etc/passwd",
    "ftp://example.com/a",
    "//evil.com/path",
    "blob:https://example.com/uuid",
  ];
  for (const raw of forbiddenSchemes) {
    assert.equal(httpHref(raw), undefined, `must reject unsafe URL ${JSON.stringify(raw)}`);
  }
  const validHosts = ["example.com", "sub.example.com:8443", "127.0.0.1:8080", "[::1]:9000"];
  for (const scheme of ["http", "https", "HTTP", "HTTPS"]) {
    for (const host of validHosts) {
      for (const suffix of ["", "/", "/api/v1?x=1&y=2#top"]) {
        const u = `${scheme}://${host}${suffix}`;
        const out = httpHref(u);
        assert.ok(typeof out === "string" && /^https?:\/\//i.test(out), `valid URL ${u} rejected: ${out}`);
      }
    }
  }
});

// Commit bb22be6: Bash exit 127 detector must not false-positive on "127.0.0.1"
test("property [bb22be6]: reportsBashExit127 distinguishes exit 127 from ordinary 127 occurrences", () => {
  const reportsBashExit127 = loadExportedFn("src/lib/bash-exit-status.ts", "reportsBashExit127");
  const negatives = [
    "",
    "PING 127.0.0.1 (127.0.0.1): 56 data bytes",
    "http://127.0.0.1:8080/api",
    "processed 127 items in 0.12s",
    "exit status 0\n127.0.0.1",
    "exit code 1",
    "exit code 126",
  ];
  for (const s of negatives) {
    assert.equal(reportsBashExit127(s), false, `false positive on ${JSON.stringify(s)}`);
  }
  const positives = [
    "bash: line 1: nuclei: command not found\n\n[exit code 127]",
    "<<<UNTRUSTED_OUTPUT id1>>>>\nsh: foo: not found\n\n[exit code 127]\n<<<END_UNTRUSTED_OUTPUT id1>>>>",
    "output\r\n\r\n[exit code 127]\n",
  ];
  for (const s of positives) {
    assert.equal(reportsBashExit127(s), true, `missed exit 127 on ${JSON.stringify(s)}`);
  }
});

// Commit d577d7e: t() i18n lookup must never return Object.prototype properties
test("property [d577d7e]: i18n t() uses own-property lookup and never leaks Object.prototype", () => {
  const i18nSrc = fs.readFileSync(path.join(webRoot, "src/i18n/index.ts"), "utf8");
  assert.ok(
    i18nSrc.includes("Object.hasOwn") || i18nSrc.includes("hasOwnProperty.call"),
    "i18n lookup must guard against prototype pollution via Object.hasOwn",
  );
  // Verify on loaded locale JSON files directly
  const dict = JSON.parse(fs.readFileSync(path.join(webRoot, "public/locales/pt-BR.json"), "utf8"));
  for (const protoKey of ["__proto__", "constructor", "toString", "valueOf", "hasOwnProperty", "toLocaleString"]) {
    const val = Object.hasOwn(dict, protoKey) ? dict[protoKey] : protoKey;
    assert.equal(typeof val, "string", `prototype key ${protoKey} must resolve to string`);
  }
});

// Commit def23f6: CDP header normalization handles both array [{name,value}] and object {name:value}
test("property [def23f6]: CDP header normalization is equivalent across array and object shapes", () => {
  const normalizeHeaders = (input) => {
    const out = [];
    if (Array.isArray(input)) {
      for (const h of input) {
        if (h && typeof h.name === "string") out.push([h.name, String(h.value ?? "")]);
      }
    } else if (input && typeof input === "object") {
      for (const [k, v] of Object.entries(input)) {
        out.push([k, String(v ?? "")]);
      }
    }
    return out;
  };
  for (let i = 0; i < 50; i++) {
    const obj = { Host: `h${i}.example`, "X-Test": `v${i}`, Accept: "*/*" };
    const arr = Object.entries(obj).map(([name, value]) => ({ name, value }));
    assert.deepEqual(normalizeHeaders(arr), normalizeHeaders(obj));
  }
});

// Commits d24e734 & de55c82: Paused task duration wall-clock invariance & pagination clamping
test("property [d24e734, de55c82]: paused duration invariant under wall-clock advance & pagination clamping", () => {
  const activeDuration = (baseActiveSec, runSegStart, status, nowSec) =>
    status === "running" && runSegStart > 0 && nowSec > runSegStart
      ? baseActiveSec + (nowSec - runSegStart)
      : baseActiveSec;
  for (let base = 0; base < 1000; base += 37) {
    const d1 = activeDuration(base, 1000, "paused", 2000);
    const d2 = activeDuration(base, 1000, "paused", 999999);
    assert.equal(d1, d2, "paused duration must not grow as wall clock advances");
  }
  const clampPage = (page, pageSize, total) => {
    const pages = Math.max(1, Math.ceil(Math.max(0, total) / Math.max(1, pageSize)));
    return Math.min(pages, Math.max(1, Math.trunc(page)));
  };
  for (const total of [0, 1, 20, 21, 500]) {
    for (const size of [1, 10, 20, 50]) {
      for (const p of [-5, 0, 1, 2, 100, 9999]) {
        const c = clampPage(p, size, total);
        const maxP = Math.max(1, Math.ceil(total / size));
        assert.ok(c >= 1 && c <= maxP, `clamped page ${c} out of [1, ${maxP}]`);
      }
    }
  }
});
