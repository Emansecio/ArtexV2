import assert from "node:assert/strict";
import test from "node:test";
import {
  appendUploadsToBrief,
  extractBriefTargets,
  folderAliasFromPath,
  mergeReferenceDirs,
  normalizeDirPath,
} from "./brief-extract.ts";

test("extractBriefTargets extracts and deduplicates URLs, domains, IPs, and filesystem paths", () => {
  const text = `
    Audit https://app.example.com:8443/api/v1/login and HTTPS://APP.EXAMPLE.COM:8443/api/v1/login.
    Also check api.staging.acme.co.uk, localhost:3000, 10.0.2.15:8080, 192.168.1.0/24,
    and source code at /Users/thiago/repos/acme-api/ and ~/projects/web-client.
  `;
  const targets = extractBriefTargets(text);
  assert.deepEqual(
    targets.map((t) => [t.kind, t.value]),
    [
      ["url", "https://app.example.com:8443/api/v1/login"],
      ["path", "/Users/thiago/repos/acme-api"],
      ["path", "~/projects/web-client"],
      ["ip", "10.0.2.15:8080"],
      ["ip", "192.168.1.0/24"],
      ["domain", "api.staging.acme.co.uk"],
      ["domain", "localhost:3000"],
    ],
  );
});

test("extractBriefTargets ignores filenames, emails, API routes, and mention tokens", () => {
  const text = `
    Inspect @[finding#42 SQLi on admin.evil.com] and package.json, main.go, config.yaml.
    Ignore test@ignored-email.com and API path /api/users; test target.example.org.
  `;
  const targets = extractBriefTargets(text);
  assert.deepEqual(
    targets.map((t) => [t.kind, t.value]),
    [["domain", "target.example.org"]],
  );
});

test("folder helpers normalize, derive alias, and deduplicate paths", () => {
  assert.equal(normalizeDirPath(" /Users/dev/app/// "), "/Users/dev/app");
  assert.equal(normalizeDirPath("/"), "/");
  assert.equal(folderAliasFromPath("/Users/dev/my-service/"), "my-service");
  assert.deepEqual(
    mergeReferenceDirs(["/Users/dev/a/", "/Users/dev/b"], ["/Users/dev/a", "  ", "/Users/dev/c/"]),
    ["/Users/dev/a", "/Users/dev/b", "/Users/dev/c"],
  );
});

test("appendUploadsToBrief appends staging paths cleanly", () => {
  const out = appendUploadsToBrief("Check OpenAPI spec", [
    { name: "spec.yaml", path: "uploads/spec.yaml", size: 2048, abs: "/data/staging/spec.yaml" },
  ]);
  assert.match(out, /Check OpenAPI spec/);
  assert.match(out, /\[Uploaded Files \(Absolute Paths\)\]/);
  assert.match(out, /- \/data\/staging\/spec\.yaml \(2 KB\)/);
});
