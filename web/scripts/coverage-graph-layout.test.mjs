import ts from "typescript";

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const web = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const srcPath = path.join(web, "src/lib/coverage-graph-layout.ts");
const output = ts.transpileModule(fs.readFileSync(srcPath, "utf8"), {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText;

const exports = {};
vm.runInNewContext(output, { exports, URL });

const {
  FOLD_LIMIT,
  FOLD_STEP,
  LAYOUT_COL_GAP,
  LAYOUT_NODE_HEIGHT,
  LAYOUT_NODE_WIDTH,
  LAYOUT_ROOT_GAP,
  LAYOUT_ROW_GAP,
  computeVisible,
  graphLabel,
  layoutCoverageGraph,
} = exports;

function makeNode(key, kind, overrides = {}) {
  return {
    key,
    kind,
    label: key,
    tested: false,
    in_scope: true,
    ...overrides,
  };
}

function assertNoOverlap(renderNodes, positions) {
  assert.equal(positions.size, renderNodes.length, "every visible node must receive a layout position");
  const entries = renderNodes.map((rn) => {
    const p = positions.get(rn.key);
    assert.ok(p, `missing position for ${rn.key}`);
    assert.ok(Number.isFinite(p.x) && Number.isFinite(p.y), `non-finite coords for ${rn.key}`);
    return { key: rn.key, x: p.x, y: p.y };
  });
  for (let i = 0; i < entries.length; i++) {
    for (let j = i + 1; j < entries.length; j++) {
      const a = entries[i];
      const b = entries[j];
      const xDisjoint = Math.abs(a.x - b.x) >= LAYOUT_NODE_WIDTH;
      const yDisjoint = Math.abs(a.y - b.y) >= LAYOUT_NODE_HEIGHT;
      assert.ok(xDisjoint || yDisjoint, `overlap between ${a.key} (${a.x}, ${a.y}) and ${b.key} (${b.x}, ${b.y})`);
    }
  }
}

test("folding shows FOLD_LIMIT siblings (tested first) and expands by FOLD_STEP", () => {
  const nodes = [makeNode("c1", "company")];
  const edges = [];

  for (let i = 0; i < 45; i++) {
    const key = `sub-${String(i).padStart(2, "0")}`;
    const tested = i >= 40; // last 5 are tested; should sort before untested
    nodes.push(makeNode(key, "subdomain", { tested }));
    edges.push({ src: key, dst: "c1" }); // src=child, dst=parent
  }

  // Grandchild under an untested node that gets folded away (e.g. sub-39)
  nodes.push(makeNode("ep-hidden", "endpoint"));
  edges.push({ src: "ep-hidden", dst: "sub-39" });

  // Initial folded view
  const initial = computeVisible(nodes, edges, new Map());
  const initialSubs = initial.renderNodes.filter((n) => !n.fold && n.kind === "subdomain");
  const initialFold = initial.renderNodes.find((n) => n.fold);
  assert.equal(initialSubs.length, FOLD_LIMIT);
  assert.ok(initialFold);
  assert.equal(initialFold.hidden.length, 45 - FOLD_LIMIT);
  // First 5 visible subdomains must be the 5 tested ones
  assert.equal(initialSubs.filter((s) => s.node.tested).length, 5);
  // Grandchild of folded node must also be folded away
  assert.equal(
    initial.renderNodes.some((n) => n.key === "ep-hidden"),
    false,
  );

  // Expand by 1 step (+FOLD_STEP)
  const expanded = new Map([[initialFold.groupId, FOLD_LIMIT + FOLD_STEP]]);
  const step1 = computeVisible(nodes, edges, expanded);
  const step1Subs = step1.renderNodes.filter((n) => !n.fold && n.kind === "subdomain");
  const step1Fold = step1.renderNodes.find((n) => n.fold);
  assert.equal(step1Subs.length, FOLD_LIMIT + FOLD_STEP);
  assert.ok(step1Fold);
  assert.equal(step1Fold.hidden.length, 45 - (FOLD_LIMIT + FOLD_STEP));

  // Expand by 1 more step -> all 45 visible, fold disappears, grandchild appears
  expanded.set(initialFold.groupId, FOLD_LIMIT + 2 * FOLD_STEP);
  const step2 = computeVisible(nodes, edges, expanded);
  assert.equal(step2.renderNodes.filter((n) => n.fold).length, 0);
  assert.equal(step2.renderNodes.filter((n) => !n.fold && n.kind === "subdomain").length, 45);
  assert.equal(
    step2.renderNodes.some((n) => n.key === "ep-hidden"),
    true,
  );
});

test("layout places parents left of children and separates disconnected roots vertically", () => {
  const nodes = [
    makeNode("comp-1", "company"),
    makeNode("rd-1", "root_domain"),
    makeNode("sub-1a", "subdomain"),
    makeNode("sub-1b", "subdomain"),
    makeNode("comp-2", "company"),
    makeNode("rd-2", "root_domain"),
  ];
  const edges = [
    { src: "rd-1", dst: "comp-1" },
    { src: "sub-1a", dst: "rd-1" },
    { src: "sub-1b", dst: "rd-1" },
    { src: "rd-2", dst: "comp-2" },
  ];

  const { renderNodes, renderEdges } = computeVisible(nodes, edges, new Map());
  const pos = layoutCoverageGraph(renderNodes, renderEdges);
  assertNoOverlap(renderNodes, pos);

  // Parent -> child left-to-right column progression
  assert.equal(pos.get("comp-1").x, 0);
  assert.equal(pos.get("rd-1").x, LAYOUT_COL_GAP);
  assert.equal(pos.get("sub-1a").x, 2 * LAYOUT_COL_GAP);
  assert.equal(pos.get("sub-1b").x, 2 * LAYOUT_COL_GAP);

  // Disconnected second root subtree lies strictly below first root subtree
  const maxTree1Y = Math.max(pos.get("comp-1").y, pos.get("rd-1").y, pos.get("sub-1a").y, pos.get("sub-1b").y);
  const minTree2Y = Math.min(pos.get("comp-2").y, pos.get("rd-2").y);
  assert.ok(
    minTree2Y - maxTree1Y >= LAYOUT_ROW_GAP + LAYOUT_ROOT_GAP,
    `expected root separation >= ${LAYOUT_ROW_GAP + LAYOUT_ROOT_GAP}, got ${minTree2Y - maxTree1Y}`,
  );
});

test("layout handles pure cycles, mixed cycles, and self-loops without dropping or stacking nodes", () => {
  const renderNodes = [
    { fold: false, key: "root", kind: "company", node: makeNode("root", "company") },
    { fold: false, key: "leaf", kind: "root_domain", node: makeNode("leaf", "root_domain") },
    { fold: false, key: "cyc-a", kind: "subdomain", node: makeNode("cyc-a", "subdomain") },
    { fold: false, key: "cyc-b", kind: "ip", node: makeNode("cyc-b", "ip") },
    { fold: false, key: "cyc-c", kind: "service", node: makeNode("cyc-c", "service") },
  ];
  const renderEdges = [
    { src: "leaf", dst: "root" },
    { src: "root", dst: "root" }, // self-loop
    // Pure 3-node cycle with no external root
    { src: "cyc-b", dst: "cyc-a" },
    { src: "cyc-c", dst: "cyc-b" },
    { src: "cyc-a", dst: "cyc-c" },
  ];

  const pos = layoutCoverageGraph(renderNodes, renderEdges);
  assertNoOverlap(renderNodes, pos);
});

test("computeVisible -> layoutCoverageGraph preserves pure cyclic components without unfolding hidden siblings", () => {
  const nodes = [makeNode("root", "company")];
  const edges = [];

  for (let i = 0; i < 25; i++) {
    const key = `sub-${String(i).padStart(2, "0")}`;
    nodes.push(makeNode(key, "subdomain"));
    edges.push({ src: key, dst: "root" });
  }
  // Grandchild of folded sibling sub-24 must remain folded away
  nodes.push(makeNode("ep-folded", "endpoint"));
  edges.push({ src: "ep-folded", dst: "sub-24" });

  // Pure disconnected 2-node cycle (no external root)
  nodes.push(makeNode("loop-a", "subdomain"), makeNode("loop-b", "subdomain"));
  edges.push({ src: "loop-b", dst: "loop-a" }, { src: "loop-a", dst: "loop-b" });

  const { renderNodes, renderEdges } = computeVisible(nodes, edges, new Map());
  assert.equal(
    renderNodes.some((n) => n.key === "loop-a"),
    true,
  );
  assert.equal(
    renderNodes.some((n) => n.key === "loop-b"),
    true,
  );
  assert.equal(
    renderNodes.some((n) => n.key === "ep-folded"),
    false,
  );
  assert.equal(renderNodes.filter((n) => n.fold).length, 1);

  const pos = layoutCoverageGraph(renderNodes, renderEdges);
  assertNoOverlap(renderNodes, pos);
});

test("120-node multi-level graph has deterministic coordinates and zero overlaps", () => {
  const nodes = [];
  const edges = [];
  const expanded = new Map();

  // 2 companies -> 6 root_domains -> 24 subdomains -> 48 services -> 40 endpoints = 120 nodes
  const companies = ["c0", "c1"];
  for (const c of companies) {
    nodes.push(makeNode(c, "company"));
  }
  for (let r = 0; r < 6; r++) {
    const rk = `rd-${r}`;
    nodes.push(makeNode(rk, "root_domain"));
    edges.push({ src: rk, dst: companies[r % 2] });
  }
  for (let s = 0; s < 24; s++) {
    const sk = `sub-${s}`;
    nodes.push(makeNode(sk, "subdomain", { tested: s % 3 === 0 }));
    edges.push({ src: sk, dst: `rd-${s % 6}` });
  }
  for (let sv = 0; sv < 48; sv++) {
    const svk = `svc-${sv}`;
    nodes.push(makeNode(svk, "service", { port: 443, status_code: 200 }));
    edges.push({ src: svk, dst: `sub-${sv % 24}` });
  }
  for (let ep = 0; ep < 40; ep++) {
    const epk = `ep-${ep}`;
    nodes.push(makeNode(epk, "endpoint", { url: `https://example.com/api/v1/item/${ep}` }));
    edges.push({ src: epk, dst: `svc-${ep % 48}` });
  }

  assert.equal(nodes.length, 120);

  const { renderNodes, renderEdges } = computeVisible(nodes, edges, expanded);
  assert.equal(renderNodes.length, 120);

  const pos1 = layoutCoverageGraph(renderNodes, renderEdges);
  const pos2 = layoutCoverageGraph(renderNodes, renderEdges);
  assertNoOverlap(renderNodes, pos1);

  for (const rn of renderNodes) {
    assert.deepEqual(
      JSON.parse(JSON.stringify(pos1.get(rn.key))),
      JSON.parse(JSON.stringify(pos2.get(rn.key))),
      `non-deterministic position for ${rn.key}`,
    );
  }
});

test("graphLabel formats services and endpoints cleanly", () => {
  assert.equal(
    graphLabel(makeNode("s1", "service", { port: 8443, page_title: "Admin", status_code: 200 })),
    ":8443 · Admin · 200",
  );
  assert.equal(
    graphLabel(makeNode("e1", "endpoint", { url: "https://app.example.com/v1/users?active=1" })),
    "/v1/users",
  );
});
