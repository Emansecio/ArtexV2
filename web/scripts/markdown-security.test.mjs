import ts from "typescript";

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const webRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function loadMarkdownUtils() {
  const source = fs.readFileSync(path.join(webRoot, "src/lib/markdown-utils.ts"), "utf8");
  const output = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const exports = {};
  vm.runInNewContext(output, { exports, URL });
  return exports;
}

test("markdown image URL allowlist permits only single-slash relative, blob:, and raster base64 data URLs", () => {
  const { safeMarkdownImageSrc, isSafeMarkdownImageSrc } = loadMarkdownUtils();

  const allowed = [
    "/",
    "/api/attachments/1.png",
    "/uploads/screenshot.webp?v=1#top",
    "blob:http://localhost:3000/550e8400-e29b-41d4-a716-446655440000",
    "blob:https://app.example/1234",
    "data:image/png;base64,iVBORw0KGgo=",
    "data:image/jpeg;base64,/9j/4AAQ",
    "data:image/jpg;base64,AAAA",
    "data:image/gif;base64,R0lGODlh",
    "data:image/webp;base64,UklGRg==",
    "DATA:IMAGE/PNG;base64,iVBORw0KGgo=",
    "  /trimmed/ok.png  ",
  ];

  for (const url of allowed) {
    assert.equal(isSafeMarkdownImageSrc(url), true, `expected allowed URL: ${url}`);
    assert.equal(safeMarkdownImageSrc(url), url.trim());
  }

  const blocked = [
    "",
    "   ",
    null,
    undefined,
    "http://evil.com/tracker.png",
    "https://evil.com/tracker.png",
    "HTTPS://EVIL.COM/tracker.png",
    "//evil.com/tracker.png",
    "/\\evil.com/tracker.png",
    "javascript:alert(1)",
    "java\tscript:alert(1)",
    "file:///etc/passwd",
    "relative/path.png",
    "./local.png",
    "data:image/svg+xml;base64,PHN2Zz4=",
    "data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg'/>",
    "data:text/html;base64,PHNjcmlwdD4=",
    "data:image/png,raw-not-base64",
    "data:image/png;base64,",
    "/bad\npath.png",
  ];

  for (const url of blocked) {
    assert.equal(isSafeMarkdownImageSrc(url), false, `expected blocked URL: ${String(url)}`);
    assert.equal(safeMarkdownImageSrc(url), undefined, `expected undefined for blocked URL: ${String(url)}`);
  }
});

test("Markdown component wires urlTransform and safe img fallback without network fetch or new t() calls", () => {
  const src = fs.readFileSync(path.join(webRoot, "src/components/markdown.tsx"), "utf8");
  assert.match(src, /import\s*\{[^}]*safeMarkdownImageSrc[^}]*\}\s*from\s*"@\/lib\/markdown-utils"/);
  assert.match(src, /urlTransform=\{markdownUrlTransform\}/);
  assert.match(src, /defaultUrlTransform/);
  assert.match(src, /img:\s*\(/);
  assert.match(src, /safeMarkdownImageSrc\(src\)/);
  assert.match(src, /<span\b/);
  assert.equal(/\bt\(/.test(src), false, "markdown.tsx must not introduce untranslated t() calls");
});
