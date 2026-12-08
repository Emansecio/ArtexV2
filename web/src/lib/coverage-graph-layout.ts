import type { CoverageGraphEdge, CoverageGraphNode } from "./types";

// Default number of children shown per kind under each parent; the rest fold away,
// and "Show more" pulls in this many each time.
export const FOLD_LIMIT = 20;
export const FOLD_STEP = 20;

export const LAYOUT_NODE_WIDTH = 168;
export const LAYOUT_NODE_HEIGHT = 72;
export const LAYOUT_COL_GAP = 250;
export const LAYOUT_ROW_GAP = 92;
export const LAYOUT_ROOT_GAP = 56;

export type CoverageKind = CoverageGraphNode["kind"];

export type FoldNode = {
  fold: true;
  key: string;
  groupId: string;
  parentKey: string;
  kind: CoverageKind;
  hidden: CoverageGraphNode[];
};

export type AssetRenderNode = {
  fold: false;
  key: string;
  kind: CoverageKind;
  node: CoverageGraphNode;
};

export type RenderNode = AssetRenderNode | FoldNode;

export function sortChildren(a: CoverageGraphNode, b: CoverageGraphNode): number {
  if (a.tested !== b.tested) return a.tested ? -1 : 1;
  return (a.label || "").localeCompare(b.label || "");
}

export function trunc(s: string, n = 26): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

// Node text in the graph: services omit the full URL and show only port·title·status code;
// endpoints show only the path. Other kinds reuse the backend-provided label.
export function graphLabel(n: CoverageGraphNode): string {
  if (n.kind === "service") {
    const parts: string[] = [];
    if (n.port) parts.push(`:${n.port}`);
    if (n.page_title) parts.push(n.page_title);
    if (n.status_code) parts.push(String(n.status_code));
    return parts.length ? parts.join(" · ") : ([n.domain, n.ip, n.label].find(Boolean) ?? "");
  }
  if (n.kind === "endpoint" && n.url) {
    try {
      return new URL(n.url).pathname || "/";
    } catch {
      /* invalid URL: fall back to the full label */
    }
  }
  return n.label;
}

// Folding: full graph -> currently-visible node/edge set (top-down cascading fold).
export function computeVisible(
  nodes: CoverageGraphNode[],
  edges: CoverageGraphEdge[],
  expanded: Map<string, number>,
): { renderNodes: RenderNode[]; renderEdges: CoverageGraphEdge[] } {
  const byKey = new Map(nodes.map((n) => [n.key, n]));
  const parentOf = new Map<string, string>();
  const childrenOf = new Map<string, string[]>();
  for (const e of edges) {
    if (!byKey.has(e.src) || !byKey.has(e.dst) || e.src === e.dst) continue;
    if (!parentOf.has(e.src)) parentOf.set(e.src, e.dst);
    const arr = childrenOf.get(e.dst);
    if (arr) arr.push(e.src);
    else childrenOf.set(e.dst, [e.src]);
  }

  const renderNodes: RenderNode[] = [];
  const visible = new Set<string>();
  const folded = new Set<string>();
  const foldNodes: FoldNode[] = [];

  function runBfs(seeds: string[]) {
    const queue: string[] = [];
    for (const s of seeds) {
      if (!visible.has(s)) {
        visible.add(s);
        queue.push(s);
      }
    }
    const maybeFolded: string[] = [];

    for (let qi = 0; qi < queue.length; qi++) {
      const parent = queue[qi];
      const kids = childrenOf.get(parent) ?? [];
      if (kids.length === 0) continue;
      const groups = new Map<CoverageKind, CoverageGraphNode[]>();
      for (const ck of kids) {
        const cn = byKey.get(ck);
        if (!cn) continue;
        const g = groups.get(cn.kind);
        if (g) g.push(cn);
        else groups.set(cn.kind, [cn]);
      }
      for (const [kind, arr] of groups) {
        arr.sort(sortChildren);
        const groupId = `${parent}::${kind}`;
        const shown = expanded.get(groupId) ?? FOLD_LIMIT;
        const visibleChildren = arr.slice(0, shown);
        const hidden = arr.slice(shown);
        for (const c of visibleChildren) {
          if (!visible.has(c.key)) {
            visible.add(c.key);
            queue.push(c.key);
          }
        }
        if (hidden.length > 0) {
          foldNodes.push({ fold: true, key: `fold:${groupId}`, groupId, parentKey: parent, kind, hidden });
          for (const h of hidden) maybeFolded.push(h.key);
        }
      }
    }

    // Mark folded nodes and their descendants after BFS so unfolded multi-parent paths take precedence.
    while (maybeFolded.length > 0) {
      const k = maybeFolded.pop();
      if (!k || visible.has(k) || folded.has(k)) continue;
      folded.add(k);
      for (const ck of childrenOf.get(k) ?? []) {
        if (!visible.has(ck) && !folded.has(ck)) maybeFolded.push(ck);
      }
    }
  }

  // Pass 1: natural roots (nodes with no incoming parent edge).
  runBfs(nodes.filter((n) => !parentOf.has(n.key)).map((n) => n.key));

  // Pass 2: seed any pure cyclic components not reachable from any root and not folded away.
  for (const n of nodes) {
    if (!visible.has(n.key) && !folded.has(n.key)) {
      runBfs([n.key]);
    }
  }

  for (const n of nodes) {
    if (visible.has(n.key)) renderNodes.push({ fold: false, key: n.key, kind: n.kind, node: n });
  }
  const renderEdges: CoverageGraphEdge[] = edges.filter((e) => visible.has(e.src) && visible.has(e.dst));
  for (const f of foldNodes) {
    renderNodes.push(f);
    renderEdges.push({ src: f.key, dst: f.parentKey });
  }
  return { renderNodes, renderEdges };
}

// Deterministic left-to-right tidy-tree layout for visible coverage nodes.
// Edge orientation: e.src is the CHILD and e.dst is the PARENT.
export function layoutCoverageGraph(
  renderNodes: RenderNode[],
  renderEdges: CoverageGraphEdge[],
): Map<string, { x: number; y: number }> {
  const pos = new Map<string, { x: number; y: number }>();
  if (renderNodes.length === 0) return pos;

  const byKey = new Map<string, RenderNode>();
  for (const rn of renderNodes) byKey.set(rn.key, rn);

  const parentOf = new Map<string, string>();
  const childrenOf = new Map<string, string[]>();
  const seenEdge = new Set<string>();

  for (const e of renderEdges) {
    if (!byKey.has(e.src) || !byKey.has(e.dst) || e.src === e.dst) continue;
    const ek = `${e.src}\0${e.dst}`;
    if (seenEdge.has(ek)) continue;
    seenEdge.add(ek);
    if (!parentOf.has(e.src)) parentOf.set(e.src, e.dst);
    const arr = childrenOf.get(e.dst);
    if (arr) arr.push(e.src);
    else childrenOf.set(e.dst, [e.src]);
  }

  for (const [parentKey, kids] of childrenOf) {
    kids.sort((ak, bk) => {
      const a = byKey.get(ak);
      const b = byKey.get(bk);
      if (!a || !b) return ak.localeCompare(bk);
      if (a.kind !== b.kind) return a.kind.localeCompare(b.kind);
      if (a.fold !== b.fold) return a.fold ? 1 : -1;
      if (!a.fold && !b.fold) return sortChildren(a.node, b.node);
      return ak.localeCompare(bk);
    });
    childrenOf.set(parentKey, kids);
  }

  const visited = new Set<string>();
  let nextSlotY = 0;

  function placeTree(rootKey: string) {
    if (visited.has(rootKey)) return;
    visited.add(rootKey);
    const stack: Array<{ key: string; depth: number; kids: string[]; idx: number; childYs: number[] }> = [
      { key: rootKey, depth: 0, kids: childrenOf.get(rootKey) ?? [], idx: 0, childYs: [] },
    ];
    while (stack.length > 0) {
      const top = stack[stack.length - 1];
      if (top.idx < top.kids.length) {
        const ck = top.kids[top.idx++];
        if (!visited.has(ck)) {
          visited.add(ck);
          stack.push({ key: ck, depth: top.depth + 1, kids: childrenOf.get(ck) ?? [], idx: 0, childYs: [] });
        }
        continue;
      }
      let y: number;
      if (top.childYs.length > 0) {
        y = (top.childYs[0] + top.childYs[top.childYs.length - 1]) / 2;
      } else {
        y = nextSlotY;
        nextSlotY += LAYOUT_ROW_GAP;
      }
      pos.set(top.key, { x: top.depth * LAYOUT_COL_GAP, y });
      stack.pop();
      if (stack.length > 0) {
        stack[stack.length - 1].childYs.push(y);
      }
    }
  }

  let hasPlacedAny = false;

  // Pass 1: natural roots (nodes with no incoming parent edge).
  for (const rn of renderNodes) {
    if (!parentOf.has(rn.key) && !visited.has(rn.key)) {
      if (hasPlacedAny) nextSlotY += LAYOUT_ROOT_GAP;
      placeTree(rn.key);
      hasPlacedAny = true;
    }
  }

  // Pass 2: fallback for unvisited cyclic components so no visible node is dropped or stacked at (0,0).
  for (const rn of renderNodes) {
    if (!visited.has(rn.key)) {
      if (hasPlacedAny) nextSlotY += LAYOUT_ROOT_GAP;
      placeTree(rn.key);
      hasPlacedAny = true;
    }
  }

  return pos;
}
