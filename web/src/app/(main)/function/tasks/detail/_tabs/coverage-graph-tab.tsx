"use client";
"use no memo";

import * as React from "react";

import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MiniMap,
  type NodeProps,
  type NodeTypes,
  Position,
  ReactFlow,
  ReactFlowProvider,
  type Edge as RFEdge,
  type Node as RFNode,
  useEdgesState,
  useNodesInitialized,
  useNodesState,
  useReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  AppWindow,
  Building2,
  Globe,
  Link2,
  type LucideIcon,
  MoreHorizontalIcon,
  Radio,
  RefreshCw,
  Server,
  Waypoints,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import {
  computeVisible,
  FOLD_LIMIT,
  FOLD_STEP,
  type FoldNode,
  graphLabel,
  layoutCoverageGraph,
  type RenderNode,
  trunc,
} from "@/lib/coverage-graph-layout";
import { statusMeta } from "@/lib/status";
import type { CoverageAssetRef, CoverageAssetRefs, CoverageGraphEdge, CoverageGraphNode } from "@/lib/types";
import { cn } from "@/lib/utils";

type Kind = CoverageGraphNode["kind"];

type KindMeta = { label: string; icon: LucideIcon; iconBg: string; hex: string; size: number };

const kindMeta: Record<Kind, KindMeta> = {
  company: { label: t("Company"), icon: Building2, iconBg: "bg-slate-500", hex: "#64748b", size: 46 },
  root_domain: { label: t("Root domain"), icon: Globe, iconBg: "bg-indigo-500", hex: "#6366f1", size: 38 },
  subdomain: { label: t("Subdomain"), icon: Waypoints, iconBg: "bg-blue-500", hex: "#3b82f6", size: 30 },
  ip: { label: "IP", icon: Server, iconBg: "bg-cyan-600", hex: "#0891b2", size: 28 },
  service: { label: t("Service"), icon: Radio, iconBg: "bg-amber-500", hex: "#f59e0b", size: 26 },
  app: { label: t("App"), icon: AppWindow, iconBg: "bg-fuchsia-500", hex: "#d946ef", size: 26 },
  endpoint: { label: t("Endpoint"), icon: Link2, iconBg: "bg-rose-500", hex: "#f43f5e", size: 20 },
};

// ---------------------------------------------------------------------------
// React Flow custom nodes (defined at module top level so nodeTypes is stable).
// ---------------------------------------------------------------------------
type AssetNodeData = { node: CoverageGraphNode };
type FoldNodeData = { fold: FoldNode };
type AssetRFNode = RFNode<AssetNodeData, "asset">;
type FoldRFNode = RFNode<FoldNodeData, "fold">;
type CoverageRFNode = AssetRFNode | FoldRFNode;

const AssetNode = React.memo(function AssetNode({ data, selected }: NodeProps<AssetRFNode>) {
  const n = data.node;
  const meta = kindMeta[n.kind];
  const Icon = meta.icon;
  const fullLabel = graphLabel(n) || meta.label;
  const shortLabel = trunc(fullLabel);
  const iconSize = meta.size >= 42 ? "size-5" : meta.size >= 34 ? "size-4" : meta.size >= 26 ? "size-3.5" : "size-3";

  const badgeClass = !n.in_scope
    ? "border border-dashed border-slate-400 bg-slate-200 text-slate-600 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-300"
    : n.tested
      ? cn(
          meta.iconBg,
          "text-white shadow-sm ring-2 ring-emerald-500 ring-offset-2 ring-offset-[#f0f2f7] dark:ring-offset-neutral-950",
        )
      : "border border-slate-500 bg-slate-400 text-white shadow-xs dark:border-slate-500 dark:bg-slate-600";

  return (
    <div className="group flex w-[168px] cursor-pointer flex-col items-center gap-1">
      <div
        style={{ width: meta.size, height: meta.size }}
        className={cn(
          "relative flex shrink-0 items-center justify-center rounded-full transition-shadow group-hover:shadow-md",
          badgeClass,
          selected && "ring-2 ring-blue-500 ring-offset-2 ring-offset-[#f0f2f7] dark:ring-offset-neutral-950",
        )}
      >
        <Handle
          type="target"
          position={Position.Left}
          className="!size-1.5 !border-0 !bg-slate-400 opacity-0 transition-opacity group-hover:opacity-100 dark:!bg-slate-500"
        />
        <Icon className={iconSize} />
        <Handle
          type="source"
          position={Position.Right}
          className="!size-1.5 !border-0 !bg-slate-400 opacity-0 transition-opacity group-hover:opacity-100 dark:!bg-slate-500"
        />
      </div>
      <span
        title={fullLabel}
        className="bg-card/90 text-foreground border-border/60 max-w-full truncate rounded border px-1.5 py-0.5 text-[10px] leading-tight font-medium shadow-xs backdrop-blur-xs"
      >
        {shortLabel}
      </span>
    </div>
  );
});

const FoldNodeComponent = React.memo(function FoldNodeComponent({ data, selected }: NodeProps<FoldRFNode>) {
  const { fold } = data;
  const label = t("{count} more {kind}", { count: fold.hidden.length, kind: kindMeta[fold.kind].label });

  return (
    <div className="group flex w-[168px] cursor-pointer flex-col items-center gap-1">
      <div
        className={cn(
          "relative flex size-7 shrink-0 items-center justify-center rounded-full border border-dashed border-slate-400 bg-slate-100 text-slate-500 transition-colors group-hover:bg-slate-200 dark:border-slate-600 dark:bg-slate-800/80 dark:text-slate-300 dark:group-hover:bg-slate-800",
          selected && "ring-2 ring-blue-500 ring-offset-2 ring-offset-[#f0f2f7] dark:ring-offset-neutral-950",
        )}
      >
        <Handle
          type="target"
          position={Position.Left}
          className="!size-1.5 !border-0 !bg-slate-400 opacity-0 transition-opacity group-hover:opacity-100 dark:!bg-slate-500"
        />
        <MoreHorizontalIcon className="size-3.5" />
      </div>
      <span
        title={label}
        className="bg-card/90 text-muted-foreground border-border/60 max-w-full truncate rounded border border-dashed px-1.5 py-0.5 text-[10px] leading-tight font-medium shadow-xs backdrop-blur-xs"
      >
        {label}
      </span>
    </div>
  );
});

const nodeTypes: NodeTypes = {
  asset: AssetNode,
  fold: FoldNodeComponent,
};

const FIT_VIEW_PADDING = { top: "204px", right: "32px", bottom: "32px", left: "184px" } as const;

// ---------------------------------------------------------------------------
// Drawers: asset nodes show details; fold nodes show the hidden list + "Show more".
// ---------------------------------------------------------------------------
function DetailRow({ label, children }: { label: string; children: React.ReactNode }) {
  if (children === undefined || children === null || children === "") return null;
  return (
    <div className="flex items-start gap-3 py-1 text-sm">
      <span className="text-muted-foreground w-16 shrink-0">{label}</span>
      <span className="text-foreground min-w-0 flex-1 break-words">{children}</span>
    </div>
  );
}

function RefList({ title, items }: { title: string; items: CoverageAssetRef[] }) {
  if (items.length === 0) return null;
  return (
    <div>
      <h4 className="text-muted-foreground mb-1 text-xs font-medium">
        {title} ({items.length})
      </h4>
      <div className="flex flex-col gap-1">
        {items.map((r) => (
          <div
            key={`${r.kind}-${r.id}`}
            className="flex flex-wrap items-start gap-2 rounded-md bg-muted/50 px-2 py-1.5 text-xs"
          >
            <span className="shrink-0 font-mono text-muted-foreground">#{r.id}</span>
            {r.state && (
              <span className="shrink-0 text-muted-foreground">
                {statusMeta(r.kind === "intent" ? "intent" : "node", r.state).label}
              </span>
            )}
            <span className="min-w-32 flex-1 break-words text-foreground">{r.summary || "—"}</span>
            {r.inherited && r.source_task_id && (
              <Badge variant="outline" className="shrink-0">
                {t("Source #{id} · read-only", { id: r.source_task_id })}
              </Badge>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

function AssetSheet({
  node,
  taskId,
  onOpenChange,
}: {
  node: CoverageGraphNode | null;
  taskId: string;
  onOpenChange: (open: boolean) => void;
}) {
  const meta = node ? kindMeta[node.kind] : null;
  const Icon = meta?.icon;
  const raw = node ? JSON.stringify(node, null, 2) : "";
  const [refs, setRefs] = React.useState<CoverageAssetRefs | null>(null);

  React.useEffect(() => {
    setRefs(null);
    if (!node?.asset_id) return;
    let cancelled = false;
    api
      .taskAssetRefs(taskId, node.asset_id)
      .then((r) => {
        if (!cancelled) setRefs(r);
      })
      .catch(() => {
        /* no refs or an error occurred: skip this section */
      });
    return () => {
      cancelled = true;
    };
  }, [node, taskId]);
  return (
    <Sheet open={node !== null} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-md">
        {node && meta && Icon && (
          <>
            <SheetHeader className="border-b p-4">
              <div className="flex items-center gap-2.5 pr-8">
                <span
                  className={cn("flex size-8 shrink-0 items-center justify-center rounded-lg shadow-sm", meta.iconBg)}
                >
                  <Icon className="size-4 text-white" />
                </span>
                <div className="min-w-0">
                  <SheetTitle className="leading-tight">{meta.label}</SheetTitle>
                  <span className="text-muted-foreground truncate font-mono text-xs" title={node.label}>
                    {node.label}
                  </span>
                </div>
              </div>
            </SheetHeader>
            <ScrollArea className="min-h-0 flex-1">
              <div className="flex w-full min-w-0 flex-col gap-4 p-4">
                <section>
                  <h4 className="text-muted-foreground mb-1 text-xs font-medium">{t("Properties")}</h4>
                  <DetailRow label={t("Type")}>{meta.label}</DetailRow>
                  <DetailRow label={t("Test status")}>
                    {node.in_scope ? (
                      node.tested ? (
                        <span className="text-emerald-600 dark:text-emerald-400">{t("Tested")}</span>
                      ) : (
                        <span className="text-neutral-500">{t("Untested")}</span>
                      )
                    ) : (
                      <span className="text-neutral-400">{t("Out of scope (connecting node)")}</span>
                    )}
                  </DetailRow>
                  <DetailRow label={t("Domain")}>{node.domain}</DetailRow>
                  <DetailRow label={t("Root domain")}>{node.root_domain}</DetailRow>
                  <DetailRow label="IP">{node.ip}</DetailRow>
                  <DetailRow label={t("Port")}>{node.port ? node.port : undefined}</DetailRow>
                  <DetailRow label="URL">
                    {node.url ? <span className="font-mono text-xs break-all">{node.url}</span> : undefined}
                  </DetailRow>
                  <DetailRow label={t("Title")}>{node.page_title}</DetailRow>
                  <DetailRow label={t("Status code")}>{node.status_code ? node.status_code : undefined}</DetailRow>
                  <DetailRow label={t("App")}>{node.app_name}</DetailRow>
                  <DetailRow label={t("Asset ID")}>
                    {node.asset_id ? <span className="font-mono text-xs">{node.asset_id}</span> : undefined}
                  </DetailRow>
                </section>
                {refs && (refs.intents.length > 0 || refs.facts.length > 0 || refs.findings.length > 0) && (
                  <section className="flex flex-col gap-3 border-t pt-3">
                    <RefList title={t("Related intents")} items={refs.intents} />
                    <RefList title={t("Related facts")} items={refs.facts} />
                    <RefList title={t("Related findings")} items={refs.findings} />
                  </section>
                )}
                <section className="border-t pt-3">
                  <h4 className="text-muted-foreground mb-1.5 text-xs font-medium">{t("Raw data")}</h4>
                  <pre className="bg-muted/50 text-foreground max-w-full overflow-hidden rounded-md border p-3 font-mono text-xs leading-relaxed break-all whitespace-pre-wrap">
                    {raw}
                  </pre>
                </section>
              </div>
            </ScrollArea>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

function FoldSheet({
  fold,
  onOpenChange,
  onShowMore,
  onPick,
}: {
  fold: FoldNode | null;
  onOpenChange: (open: boolean) => void;
  onShowMore: (groupId: string) => void;
  onPick: (n: CoverageGraphNode) => void;
}) {
  const meta = fold ? kindMeta[fold.kind] : null;
  const Icon = meta?.icon;
  return (
    <Sheet open={fold !== null} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-md">
        {fold && meta && Icon && (
          <>
            <SheetHeader className="border-b p-4">
              <SheetTitle className="text-base">
                {t("Hidden {kind} ({count})", { kind: meta.label, count: fold.hidden.length })}
              </SheetTitle>
              <p className="text-muted-foreground text-xs">
                {t('Tested items are shown first. Click "Show more" to pull the next batch into the graph.')}
              </p>
            </SheetHeader>
            <ScrollArea className="min-h-0 flex-1">
              <div className="flex flex-col gap-1 p-3">
                {fold.hidden.map((n) => (
                  <button
                    key={n.key}
                    type="button"
                    onClick={() => onPick(n)}
                    className="hover:bg-accent flex items-center gap-2 rounded-md px-2 py-1.5 text-left text-sm"
                  >
                    <span
                      className={cn(
                        "flex size-5 shrink-0 items-center justify-center rounded",
                        n.tested ? meta.iconBg : "bg-neutral-400 dark:bg-neutral-600",
                      )}
                    >
                      <Icon className="size-3 text-white" />
                    </span>
                    <span className="min-w-0 flex-1 truncate font-mono text-xs" title={n.label}>
                      {n.label}
                    </span>
                    {n.tested && <span className="size-1.5 shrink-0 rounded-full bg-emerald-500" />}
                  </button>
                ))}
              </div>
            </ScrollArea>
            <div className="border-t p-3">
              <Button className="w-full" variant="outline" onClick={() => onShowMore(fold.groupId)}>
                {t("Show more (+{count})", { count: FOLD_STEP })}
              </Button>
            </div>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

// ---------------------------------------------------------------------------
function GraphInner({ taskId, coverageEnabled = true }: { taskId: string; coverageEnabled?: boolean }) {
  const [data, setData] = React.useState<{
    nodes: CoverageGraphNode[];
    edges: CoverageGraphEdge[];
  } | null>(null);
  const [expanded, setExpanded] = React.useState<Map<string, number>>(new Map());
  const [selectedAsset, setSelectedAsset] = React.useState<CoverageGraphNode | null>(null);
  const [selectedFoldId, setSelectedFoldId] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(true);

  const [rfNodes, setRfNodes, onNodesChange] = useNodesState<CoverageRFNode>([]);
  const [rfEdges, setRfEdges, onEdgesChange] = useEdgesState<RFEdge>([]);
  const { fitView } = useReactFlow();
  const nodesInitialized = useNodesInitialized();

  const [committedSig, setCommittedSig] = React.useState("");
  const [needsFit, setNeedsFit] = React.useState(true);

  const requestIdRef = React.useRef(0);
  const lastSigRef = React.useRef("");

  const fetchGraph = React.useCallback(() => {
    const reqId = ++requestIdRef.current;
    setLoading(true);
    api
      .taskCoverageGraph(taskId)
      .then((g) => {
        if (requestIdRef.current !== reqId) return;
        // Asset coverage disabled (B1): the graph still renders (in-scope assets/company links remain visible), but
        // tested state is flattened away — no test progress and no tested highlight.
        const nodes = coverageEnabled ? (g.nodes ?? []) : (g.nodes ?? []).map((n) => ({ ...n, tested: false }));
        setNeedsFit(true);
        setData({ nodes, edges: g.edges ?? [] });
      })
      .catch(() => {
        /* keep the previous data */
      })
      .finally(() => {
        if (requestIdRef.current === reqId) setLoading(false);
      });
  }, [taskId, coverageEnabled]);

  React.useEffect(() => {
    fetchGraph();
    return () => {
      requestIdRef.current++;
    };
  }, [fetchGraph]);

  const { renderNodes, renderEdges } = React.useMemo(
    () =>
      data
        ? computeVisible(data.nodes, data.edges, expanded)
        : { renderNodes: [] as RenderNode[], renderEdges: [] as CoverageGraphEdge[] },
    [data, expanded],
  );

  // Structure signature: rebuild React Flow nodes/edges and run layout only when visible items or tested/fold counts change.
  const sig = React.useMemo(
    () =>
      `${renderNodes
        .map((n) => `${n.key}:${n.fold ? `f${n.hidden.length}` : n.node.tested ? "t" : "u"}`)
        .sort()
        .join(",")}|${renderEdges
        .map((e) => `${e.dst}>${e.src}`)
        .sort()
        .join(",")}`,
    [renderNodes, renderEdges],
  );

  React.useEffect(() => {
    if (sig === lastSigRef.current) return;
    lastSigRef.current = sig;

    const positions = layoutCoverageGraph(renderNodes, renderEdges);
    setRfNodes(
      renderNodes.map((rn): CoverageRFNode => {
        const position = positions.get(rn.key) ?? { x: 0, y: 0 };
        if (rn.fold) {
          return {
            id: rn.key,
            type: "fold",
            position,
            data: { fold: rn },
            sourcePosition: Position.Right,
            targetPosition: Position.Left,
          };
        }
        return {
          id: rn.key,
          type: "asset",
          position,
          data: { node: rn.node },
          sourcePosition: Position.Right,
          targetPosition: Position.Left,
        };
      }),
    );
    // Edge orientation: e.dst is parent (source) and e.src is child (target).
    setRfEdges(
      renderEdges.map((e, i) => {
        const isFold = e.src.startsWith("fold:");
        return {
          id: `e${i}-${e.dst}-${e.src}`,
          source: e.dst,
          target: e.src,
          type: "default",
          style: {
            stroke: "#94a3b8",
            strokeWidth: 1.25,
            strokeOpacity: isFold ? 0.5 : 0.6,
            strokeDasharray: isFold ? "4 4" : undefined,
          },
        } satisfies RFEdge;
      }),
    );
    setCommittedSig(sig);
  }, [sig, renderNodes, renderEdges, setRfNodes, setRfEdges]);

  // Fit viewport cleanly on initial load and manual refresh after the new rfNodes commit and measure,
  // while keeping viewport steady on "Show more".
  React.useEffect(() => {
    if (!needsFit || !nodesInitialized || rfNodes.length === 0 || committedSig !== sig) {
      return;
    }
    const frame = requestAnimationFrame(() => {
      setNeedsFit(false);
      void fitView({ padding: FIT_VIEW_PADDING, duration: 200 });
    });
    return () => cancelAnimationFrame(frame);
  }, [needsFit, sig, committedSig, nodesInitialized, rfNodes.length, fitView]);

  const showMore = React.useCallback((groupId: string) => {
    setExpanded((prev) => {
      const m = new Map(prev);
      m.set(groupId, (m.get(groupId) ?? FOLD_LIMIT) + FOLD_STEP);
      return m;
    });
  }, []);

  const selectedFold =
    selectedFoldId != null
      ? ((renderNodes.find((n) => n.fold && n.key === selectedFoldId) as FoldNode | undefined) ?? null)
      : null;
  React.useEffect(() => {
    if (selectedFoldId != null && !selectedFold) setSelectedFoldId(null);
  }, [selectedFoldId, selectedFold]);

  const total = data?.nodes.length ?? 0;
  const tested = data?.nodes.filter((n) => n.in_scope && n.tested).length ?? 0;
  const inScope = data?.nodes.filter((n) => n.in_scope).length ?? 0;

  return (
    <div className="relative h-full w-full">
      <ReactFlow
        nodes={rfNodes}
        edges={rfEdges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        onNodeClick={(_, node) => {
          if (node.type === "fold") {
            setSelectedFoldId(node.id);
          } else if (node.type === "asset") {
            setSelectedAsset((node.data as AssetNodeData).node);
          }
        }}
        nodeTypes={nodeTypes}
        onlyRenderVisibleElements
        nodesDraggable
        panOnDrag
        minZoom={0.1}
        proOptions={{ hideAttribution: true }}
        className="!bg-[#f0f2f7] dark:!bg-neutral-950"
      >
        <Background
          variant={BackgroundVariant.Dots}
          gap={16}
          size={1}
          className="text-neutral-400/50 dark:text-neutral-700/60"
        />
        <Controls
          position="bottom-right"
          showInteractive={false}
          fitViewOptions={{ padding: FIT_VIEW_PADDING }}
          className="!rounded-lg !border !shadow-sm [&>button]:!border-border [&>button]:!bg-card [&>button:hover]:!bg-accent [&_svg]:!fill-foreground"
        />
        <MiniMap
          position="bottom-left"
          pannable
          zoomable
          className="!bg-card !h-[120px] !w-[168px] !rounded-lg !border !shadow-sm"
          maskColor="rgb(148 163 184 / 0.18)"
          nodeColor={(node) => {
            if (node.type === "fold") return "#cbd5e1";
            const asset = (node.data as AssetNodeData | undefined)?.node;
            if (!asset || !asset.in_scope) return "#cbd5e1";
            return asset.tested ? (kindMeta[asset.kind]?.hex ?? "#10b981") : "#94a3b8";
          }}
          nodeStrokeWidth={0}
          nodeBorderRadius={999}
        />
      </ReactFlow>

      {/* Legend + stats + refresh (overlay) */}
      <div className="bg-card/95 pointer-events-auto absolute top-3 left-3 z-10 flex max-w-[340px] flex-col gap-2.5 rounded-lg border p-3 text-xs shadow-sm backdrop-blur">
        <div className="flex items-center justify-between gap-3">
          {total > 0 ? (
            <span className="text-muted-foreground">
              {t("In scope")} <span className="text-foreground font-semibold tabular-nums">{inScope}</span>
              {coverageEnabled && (
                <>
                  {" "}
                  · {t("Tested")}{" "}
                  <span className="font-semibold tabular-nums text-emerald-600 dark:text-emerald-400">{tested}</span>
                </>
              )}
            </span>
          ) : (
            <span className="text-muted-foreground">
              {loading ? t("Loading…") : t("No in-scope assets yet (anchor the task scope first)")}
            </span>
          )}
          <Button variant="ghost" size="icon" className="size-6" onClick={fetchGraph} title={t("Refresh")}>
            <RefreshCw className={cn("size-3.5", loading && "animate-spin")} />
          </Button>
        </div>
        <div className="flex flex-wrap gap-x-3 gap-y-1.5">
          {(Object.keys(kindMeta) as Kind[]).map((k) => {
            const m = kindMeta[k];
            const Icon = m.icon;
            return (
              <span key={k} className="text-foreground inline-flex items-center gap-1.5">
                <span className={cn("flex size-4 items-center justify-center rounded", m.iconBg)}>
                  <Icon className="size-2.5 text-white" />
                </span>
                {m.label}
              </span>
            );
          })}
        </div>
        <div className="border-border/60 text-muted-foreground flex flex-wrap gap-x-3 gap-y-1.5 border-t pt-2">
          {coverageEnabled && (
            <>
              <span className="inline-flex items-center gap-1.5">
                <span className="size-3 rounded-full bg-emerald-500" /> {t("Tested (highlighted)")}
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="size-3 rounded-full bg-neutral-400" /> {t("Untested")}
              </span>
            </>
          )}
          <span className="inline-flex items-center gap-1.5">
            <span className="size-3 rounded-full border border-dashed border-neutral-400 bg-neutral-200" />{" "}
            {t("Out of scope")}
          </span>
        </div>
        <p className="text-muted-foreground/80 border-border/60 border-t pt-2 leading-relaxed">
          {t(
            'Force-directed layout; drag nodes and scroll to zoom. The gray "⋯" is a fold node — click it to expand more.',
          )}
        </p>
      </div>

      <AssetSheet node={selectedAsset} taskId={taskId} onOpenChange={(o) => !o && setSelectedAsset(null)} />
      <FoldSheet
        fold={selectedFold}
        onOpenChange={(o) => !o && setSelectedFoldId(null)}
        onShowMore={showMore}
        onPick={(n) => {
          setSelectedFoldId(null);
          setSelectedAsset(n);
        }}
      />
    </div>
  );
}

export function CoverageGraphTab({ taskId, coverageEnabled = true }: { taskId: string; coverageEnabled?: boolean }) {
  return (
    <Card>
      <CardContent className="p-0">
        <div className="h-[72vh] w-full overflow-hidden rounded-xl">
          <ReactFlowProvider>
            <GraphInner taskId={taskId} coverageEnabled={coverageEnabled} />
          </ReactFlowProvider>
        </div>
      </CardContent>
    </Card>
  );
}
