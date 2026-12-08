"use client";

import * as React from "react";
import {
  ArrowDownWideNarrowIcon, ArrowUpNarrowWideIcon, ChevronLeftIcon, ChevronRightIcon, DownloadIcon,
  EraserIcon, FilterXIcon, ListChecksIcon, Loader2Icon, RadioTowerIcon, SearchIcon,
  SlidersHorizontalIcon, Trash2Icon, UploadIcon, XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { ConfirmDialog } from "@/components/confirm-dialog";
import { HttpCodeBlock } from "@/components/http-code-block";
import { LinkTrafficDialog } from "@/components/link-traffic-dialog";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { SortableHead } from "@/components/ui/sortable-head";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { errorMessage } from "@/hooks/use-async-action";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { fmtBytes, fmtShortTime } from "@/lib/format";
import { setVisibleInterval } from "@/lib/polling";
import { useStoredSortPreference } from "@/lib/sort-preference";
import type { TrafficDetail, TrafficExchange, TrafficHARImportResult, TrafficHost, TrafficResp } from "@/lib/types";
import { cn } from "@/lib/utils";

import { ReplayPanel } from "./_components/replay-panel";
import { StreamMessagesPanel } from "./_components/stream-messages";
import { TamperHooksPanel } from "./_components/tamper-hooks-panel";

const statusTone = (status: number) =>
  status >= 500 ? "text-red-500" : status >= 400 ? "text-amber-500" : status >= 300 ? "text-blue-500" : status >= 200 ? "text-emerald-500" : "text-muted-foreground";

function requestWithHost(raw: string, exchange: TrafficExchange): string {
  if (!raw.trim() || /^host\s*:/im.test(raw)) return raw;
  let host = exchange.host;
  try { host = new URL(exchange.url).host || host; } catch { /* legacy/relative URL */ }
  const nl = raw.includes("\r\n") ? "\r\n" : "\n", end = raw.indexOf(nl);
  return end < 0 ? `${raw}${nl}Host: ${host}` : `${raw.slice(0, end + nl.length)}Host: ${host}${nl}${raw.slice(end + nl.length)}`;
}

const METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];
const PAGE_SIZES = [25, 50, 100, 200];
const SORT_FIELDS = ["ts", "status", "resp_len"] as const;
type SortField = (typeof SORT_FIELDS)[number];
const STATUS_BUCKETS = ["2xx", "3xx", "4xx", "5xx"];

type TextFilters = { host: string; query: string; body: string; path: string; respMin: string; respMax: string };
const EMPTY_TEXT_FILTERS: TextFilters = { host: "", query: "", body: "", path: "", respMin: "", respMax: "" };

const SelectFilter = ({ value, onChange, placeholder, width, options }: {
  value: string; onChange: (v: string) => void; placeholder?: string; width: string; options: { value: string; label: string }[];
}) => (
  <Select value={value} onValueChange={onChange}>
    <SelectTrigger size="sm" className={width}><SelectValue placeholder={placeholder} /></SelectTrigger>
    <SelectContent>{options.map((o) => <SelectItem key={o.value} value={o.value}>{o.label}</SelectItem>)}</SelectContent>
  </Select>
);

export default function TrafficPage() {
  const [viewTab, setViewTab] = React.useState<"exchanges" | "hooks">("exchanges");
  const [selectedFlows, setSelectedFlows] = React.useState<Set<string>>(() => new Set());
  const [linking, setLinking] = React.useState(false);
  const [page, setPage] = React.useState(0);
  const [size, setSize] = React.useState(50);

  const [raw, setRaw] = React.useState<TextFilters>(EMPTY_TEXT_FILTERS);
  const [debounced, setDebounced] = React.useState<TextFilters>(EMPTY_TEXT_FILTERS);
  const [method, setMethod] = React.useState("all");
  const [statusFilter, setStatusFilter] = React.useState("all");
  const [rewrittenFilter, setRewrittenFilter] = React.useState("all");
  const [advancedOpen, setAdvancedOpen] = React.useState(false);
  const [sort, setSort] = useStoredSortPreference<SortField>("traffic-sort", SORT_FIELDS, "ts", "desc");

  const [traffic, setTraffic] = React.useState<TrafficResp | null>(null);
  const [selected, setSelected] = React.useState<TrafficExchange | null>(null);
  const [detail, setDetail] = React.useState<TrafficDetail | null>(null);
  const [detailLoading, setDetailLoading] = React.useState(false);
  const [detailTab, setDetailTab] = React.useState("request");
  const streamKind = detail?.stream_kind === "websocket" || detail?.stream_kind === "sse" ? detail.stream_kind : null;
  const hasStream = streamKind !== null;

  const [hosts, setHosts] = React.useState<TrafficHost[]>([]);
  const [selectedHosts, setSelectedHosts] = React.useState<string[]>([]);
  const [pickerOpen, setPickerOpen] = React.useState(false);
  const [hostSortDir, setHostSortDir] = React.useState<"asc" | "desc">("desc");
  const [deleteMode, setDeleteMode] = React.useState<"filter" | "selected" | "all" | null>(null);
  const [deleting, setDeleting] = React.useState(false);
  const [reloadTick, setReloadTick] = React.useState(0);

  const harInputRef = React.useRef<HTMLInputElement | null>(null);
  const [har, setHar] = React.useState({ importing: false, exporting: false, summary: null as TrafficHARImportResult | null, error: null as string | null });
  const patchHar = (p: Partial<typeof har>) => setHar((cur) => ({ ...cur, ...p }));
  const setField = (k: keyof TextFilters, v: string) => setRaw((cur) => ({ ...cur, [k]: v }));

  React.useEffect(() => {
    const tid = setTimeout(() => setDebounced({
      host: raw.host.trim(), query: raw.query.trim(), body: raw.body.trim(),
      path: raw.path.trim(), respMin: raw.respMin.trim(), respMax: raw.respMax.trim(),
    }), 300);
    return () => clearTimeout(tid);
  }, [raw]);

  const advancedFilterCount = (debounced.body ? 1 : 0) + (debounced.path ? 1 : 0) + (debounced.respMin || debounced.respMax ? 1 : 0) + (statusFilter !== "all" ? 1 : 0) + (rewrittenFilter !== "all" ? 1 : 0);

  const resetAdvancedFilters = () => {
    setRaw((c) => ({ ...c, body: "", path: "", respMin: "", respMax: "" }));
    setDebounced((c) => ({ ...c, body: "", path: "", respMin: "", respMax: "" }));
    setStatusFilter("all"); setRewrittenFilter("all");
  };

  // biome-ignore lint/correctness/useExhaustiveDependencies: these values intentionally trigger a page reset.
  React.useEffect(() => { setPage(0); }, [debounced, method, size, statusFilter, rewrittenFilter, sort]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadTick is an explicit manual-refetch trigger.
  React.useEffect(() => {
    let alive = true;
    const load = () =>
      api.traffic(page, size, debounced.host, method, debounced.query, {
        body: debounced.body, path: debounced.path, status: statusFilter, rewritten: rewrittenFilter,
        respMin: debounced.respMin, respMax: debounced.respMax, sort: sort.field, order: sort.direction,
      }).then((r) => { if (alive) setTraffic(r); }).catch(() => {});
    void load();
    const stopPolling = setVisibleInterval(() => (page === 0 ? load() : undefined), 5000, { topics: ["traffic"] });
    return () => { alive = false; stopPolling(); };
  }, [page, size, debounced, method, statusFilter, rewrittenFilter, sort, reloadTick]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadTick triggers manual refresh.
  React.useEffect(() => {
    let alive = true;
    api.trafficHosts().then((r) => { if (alive) setHosts(r.hosts ?? []); }).catch(() => {});
    return () => { alive = false; };
  }, [reloadTick]);

  const allSelected = hosts.length > 0 && hosts.every((h) => selectedHosts.includes(h.host));
  const sortedHosts = React.useMemo(
    () => [...hosts].sort((a, b) => (hostSortDir === "asc" ? a.count - b.count : b.count - a.count) || a.host.localeCompare(b.host)),
    [hosts, hostSortDir],
  );

  const purging = deleteMode === "all";
  const deleteTitle = deleteMode ? {
    all: t("Purge all traffic records?"),
    selected: t("Delete all traffic for the {count} selected targets?", { count: selectedHosts.length }),
    filter: t("Delete all traffic for this target?"),
  }[deleteMode] : "";

  const confirmDelete = async () => {
    if (!deleteMode) return;
    setDeleting(true);
    const mode = deleteMode;
    try {
      const r: { deleted: number; reclaimed?: number } = mode === "all" ? await api.trafficDeleteAll() : mode === "selected" ? await api.trafficDeleteHosts(selectedHosts) : await api.trafficDeleteHost(debounced.host);
      setDeleteMode(null); setSelected(null); setDetail(null);
      if (mode !== "filter") { setSelectedHosts([]); setPickerOpen(false); }
      if (mode === "all") {
        const reclaimed = r.reclaimed ?? 0;
        toast.success(reclaimed > 0 ? t("Purged {count} traffic records, freeing {size} of storage", { count: r.deleted, size: fmtBytes(reclaimed) }) : t("Purged {count} traffic records", { count: r.deleted }));
      }
      setPage(0); setReloadTick((n) => n + 1);
    } catch (e) {
      toast.error(mode === "all" ? t("Purge failed: {error}", { error: errorMessage(e) }) : t("Delete failed: {error}", { error: errorMessage(e) }));
    } finally { setDeleting(false); }
  };

  React.useEffect(() => {
    setDetailTab("request");
    if (!selected) { setDetail(null); return; }
    let alive = true;
    setDetailLoading(true); setDetail(null);
    api.trafficExchange(selected.id)
      .then((d) => { if (!alive) return; setDetail(d); if (d.stream_kind === "websocket" || d.stream_kind === "sse") setDetailTab("stream"); })
      .catch(() => { if (alive) setDetail({ req: t("(failed to load the messages)"), resp: "" }); })
      .finally(() => { if (alive) setDetailLoading(false); });
    return () => { alive = false; };
  }, [selected]);

  const toggleSort = (field: SortField) =>
    setSort((prev) => prev.field === field ? { field, direction: prev.direction === "asc" ? "desc" : "asc" } : { field, direction: "desc" });

  const toggleFlows = (ids: string[], checked: boolean) =>
    setSelectedFlows((prev) => { const next = new Set(prev); for (const id of ids) { if (checked) next.add(id); else next.delete(id); } return next; });

  const handleHarFileChange = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    patchHar({ error: null, summary: null });
    if (file.size > 32 * 1024 * 1024) { const msg = t("HAR file exceeds the 32 MiB limit"); patchHar({ error: msg }); toast.error(msg); return; }
    patchHar({ importing: true });
    try {
      const res = await api.trafficImportHAR(await file.text());
      patchHar({ summary: res });
      const summary = t("HAR import complete: {imported} imported, {skipped} skipped, {failed} failed", { imported: res.imported, skipped: res.skipped, failed: res.failed });
      if (res.failed > 0 || res.truncated) toast.warning(summary); else toast.success(summary);
      setPage(0); setReloadTick((n) => n + 1);
    } catch (e) { const msg = t("HAR import failed: {error}", { error: errorMessage(e) }); patchHar({ error: msg }); toast.error(msg); }
    finally { patchHar({ importing: false }); }
  };

  const handleHarExport = async () => {
    patchHar({ exporting: true });
    try {
      const meta = await api.trafficExportHAR({
        host: debounced.host, method, q: debounced.query, body: debounced.body, path: debounced.path,
        status: statusFilter, rewritten: rewrittenFilter, respMin: debounced.respMin, respMax: debounced.respMax,
      });
      if (meta.truncated) toast.warning(t("Exported {exported} of {matched} matching exchanges (truncated: {reason})", { exported: meta.exported, matched: meta.matched, reason: meta.truncatedReason ?? "limit" }));
      else toast.success(t("Exported {count} exchanges to HAR", { count: meta.exported }));
    } catch (e) { toast.error(errorMessage(e)); }
    finally { patchHar({ exporting: false }); }
  };

  const exchanges = React.useMemo(() => traffic?.exchanges ?? [], [traffic]);
  const total = traffic?.total ?? exchanges.length, pageCount = Math.max(1, Math.ceil(total / size));
  const rangeStart = total === 0 ? 0 : page * size + 1, rangeEnd = page * size + exchanges.length;

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{t("Traffic")}</h1>
          <p className="text-muted-foreground text-sm">{t("Global recording proxy · all HTTP traffic")}</p>
        </div>
        <div className="flex items-center gap-4 text-sm">
          <span className={cn("inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium", traffic?.enabled ? "border-emerald-500/20 bg-emerald-500/15 text-emerald-600 dark:text-emerald-400" : "border-transparent bg-muted text-muted-foreground")}>
            <RadioTowerIcon className="size-3.5" />{traffic?.enabled ? t("Recording") : t("Disabled")}
          </span>
          {traffic?.proxy && <span className="font-mono text-xs text-muted-foreground">{traffic.proxy}</span>}
          <span className="text-xs text-muted-foreground tabular-nums">{t("{count} records", { count: traffic?.count ?? 0 })}</span>
          <input ref={harInputRef} type="file" accept=".har,application/json" className="hidden" onChange={(e) => void handleHarFileChange(e)} />
          <Button variant="outline" size="sm" className="h-8" disabled={har.importing} onClick={() => harInputRef.current?.click()}>
            {har.importing ? <Loader2Icon className="size-3.5 animate-spin" /> : <UploadIcon className="size-3.5" />}{har.importing ? t("Importing HAR…") : t("Import HAR")}
          </Button>
          <Button variant="outline" size="sm" className="h-8" disabled={har.exporting || !traffic?.count} onClick={() => void handleHarExport()}>
            {har.exporting ? <Loader2Icon className="size-3.5 animate-spin" /> : <DownloadIcon className="size-3.5" />}{har.exporting ? t("Exporting HAR…") : t("Export HAR")}
          </Button>
        </div>
      </div>

      <Tabs value={viewTab} onValueChange={(v) => setViewTab(v as "exchanges" | "hooks")} className="flex min-h-0 flex-1 flex-col gap-4">
        <TabsList className="w-fit">
          <TabsTrigger value="exchanges">{t("Exchanges")}</TabsTrigger>
          <TabsTrigger value="hooks">{t("Hooks")}</TabsTrigger>
        </TabsList>

        <TabsContent value="hooks" className="mt-0 flex min-h-0 flex-1 flex-col gap-4"><TamperHooksPanel recentExchanges={exchanges} /></TabsContent>

        <TabsContent value="exchanges" className="mt-0 flex min-h-0 flex-1 flex-col gap-4">
          {har.error && (
            <Alert variant="destructive" className="flex items-center justify-between gap-2 py-2">
              <AlertDescription className="text-xs">{har.error}</AlertDescription>
              <Button variant="ghost" size="icon-xs" aria-label={t("Dismiss")} onClick={() => patchHar({ error: null })}><XIcon className="size-3.5" /></Button>
            </Alert>
          )}
          {har.summary && (
            <Alert className="flex items-start justify-between gap-2 py-2">
              <AlertDescription className="space-y-1 text-xs">
                <p>{t("HAR import complete: {imported} imported, {skipped} skipped, {failed} failed", { imported: har.summary.imported, skipped: har.summary.skipped, failed: har.summary.failed })}</p>
                {har.summary.truncated && <p className="text-amber-600 dark:text-amber-400">{t("HAR import stopped early at the 32 MiB decoded body cap.")}</p>}
                {!!har.summary.errors?.length && (
                  <ul className="list-disc pl-4 text-muted-foreground">
                    {har.summary.errors.slice(0, 5).map((item) => <li key={`${item.index}-${item.reason}`} className="font-mono">#{item.index}: {item.reason}</li>)}
                  </ul>
                )}
              </AlertDescription>
              <Button variant="ghost" size="icon-xs" aria-label={t("Dismiss")} onClick={() => patchHar({ summary: null })}><XIcon className="size-3.5" /></Button>
            </Alert>
          )}

          <div className="flex flex-wrap items-center gap-2">
            <Popover open={pickerOpen} onOpenChange={setPickerOpen}>
              <PopoverTrigger asChild>
                <Button variant="outline" size="sm" className="h-8">
                  <ListChecksIcon className="size-3.5" />
                  {selectedHosts.length > 0 ? t("Select targets ({count})", { count: selectedHosts.length }) : t("Select targets…")}
                </Button>
              </PopoverTrigger>
              <PopoverContent className="w-[calc(100vw-2rem)] p-0 data-open:animate-none data-closed:animate-none sm:w-80" align="start" collisionPadding={16}>
                <div className="flex items-center justify-between border-b px-3 py-2">
                  <span className="text-xs font-medium text-muted-foreground">{t("Batch delete by target")}</span>
                  {hosts.length > 0 && (
                    <div className="flex items-center gap-1">
                      <Tooltip>
                        <TooltipTrigger asChild>
                          <Button variant="ghost" size="icon-xs" onClick={() => setHostSortDir((d) => (d === "desc" ? "asc" : "desc"))}
                            aria-label={hostSortDir === "desc" ? t("Packet count is currently descending; click to switch to ascending") : t("Packet count is currently ascending; click to switch to descending")}>
                            {hostSortDir === "desc" ? <ArrowDownWideNarrowIcon /> : <ArrowUpNarrowWideIcon />}
                          </Button>
                        </TooltipTrigger>
                        <TooltipContent>{hostSortDir === "desc" ? t("By packet count, descending") : t("By packet count, ascending")}</TooltipContent>
                      </Tooltip>
                      <Button variant="ghost" size="sm" className="h-6 px-2 text-xs" onClick={() => setSelectedHosts(allSelected ? [] : hosts.map((h) => h.host))}>
                        {allSelected ? t("Clear all") : t("Select all")}
                      </Button>
                    </div>
                  )}
                </div>
                <div className="max-h-64 overflow-y-auto">
                  {hosts.length === 0 ? <div className="px-3 py-6 text-center text-xs text-muted-foreground">{t("No traffic records")}</div> : sortedHosts.map((h, i) => (
                    <label key={h.host} htmlFor={`traffic-host-${i}`} className="flex cursor-pointer items-center gap-2 px-3 py-1.5 text-xs hover:bg-accent">
                      <Checkbox id={`traffic-host-${i}`} checked={selectedHosts.includes(h.host)} onCheckedChange={() => setSelectedHosts((p) => p.includes(h.host) ? p.filter((x) => x !== h.host) : [...p, h.host])} />
                      <span className="truncate font-mono">{h.host}</span>
                      <span className="ml-auto shrink-0 tabular-nums text-muted-foreground">{h.count}</span>
                    </label>
                  ))}
                </div>
                <div className="border-t p-2">
                  <Button variant="destructive" size="sm" className="w-full" disabled={selectedHosts.length === 0} onClick={() => { setDeleteMode("selected"); setPickerOpen(false); }}>
                    {t("Delete selected ({count})", { count: selectedHosts.length })}
                  </Button>
                </div>
              </PopoverContent>
            </Popover>

            <Input placeholder="host…" value={raw.host} onChange={(e) => setField("host", e.target.value)} className="h-8 w-48" />
            <Button variant="destructive" size="sm" className="h-8" disabled={!debounced.host || deleting} title={debounced.host ? undefined : t("Select a target on the left or enter a host first")} onClick={() => setDeleteMode("filter")}>
              <Trash2Icon className="size-3.5" />{t("Delete this target")}
            </Button>
            <Button variant="outline" size="sm" className="h-8 text-destructive hover:bg-destructive/10 hover:text-destructive" disabled={!traffic?.count || deleting} title={traffic?.count ? t("Delete all traffic and compact storage") : t("No traffic records yet")} onClick={() => setDeleteMode("all")}>
              <EraserIcon className="size-3.5" />{t("Purge all")}
            </Button>
            <div className="relative max-w-sm flex-1">
              <SearchIcon className="absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
              <Input placeholder={t("Search everything (URL / method / type / status…)")} value={raw.query} onChange={(e) => setField("query", e.target.value)} className="h-8 pl-8" />
            </div>
            <SelectFilter value={method} onChange={setMethod} placeholder={t("Method")} width="w-32" options={[{ value: "all", label: t("All methods") }, ...METHODS.map((m) => ({ value: m, label: m }))]} />
            <SelectFilter value={String(size)} onChange={(v) => setSize(Number(v))} width="w-28" options={PAGE_SIZES.map((n) => ({ value: String(n), label: t("{count} / page", { count: n }) }))} />
            <Button variant={advancedOpen || advancedFilterCount > 0 ? "secondary" : "outline"} size="sm" className="h-8 gap-1.5" aria-expanded={advancedOpen} onClick={() => setAdvancedOpen((v) => !v)}>
              <SlidersHorizontalIcon className="size-3.5" />{t("Advanced filters")}
              {advancedFilterCount > 0 && <Badge variant="default" className="px-1.5 py-0 text-[10px] tabular-nums">{advancedFilterCount}</Badge>}
            </Button>

            <div className="ml-auto flex items-center gap-2 text-xs text-muted-foreground">
              <span className="tabular-nums">{rangeStart}–{rangeEnd} / {total}</span>
              <Button variant="outline" size="icon" className="size-8" disabled={page <= 0} onClick={() => setPage((p) => Math.max(0, p - 1))}><ChevronLeftIcon /></Button>
              <span className="tabular-nums">{page + 1} / {pageCount}</span>
              <Button variant="outline" size="icon" className="size-8" disabled={page + 1 >= pageCount} onClick={() => setPage((p) => Math.min(pageCount - 1, p + 1))}><ChevronRightIcon /></Button>
            </div>
          </div>

          {advancedOpen && (
            <div className="flex flex-wrap items-center gap-2 rounded-md border bg-muted/30 px-2 py-1.5">
              <span className="pl-1 text-xs font-medium text-muted-foreground">{t("Advanced filters")}</span>
              <Input placeholder={t("Response content (body keyword, ≥3 chars)")} value={raw.body} onChange={(e) => setField("body", e.target.value)} className="h-8 w-56" />
              <Input placeholder={t("Path (e.g. /api/user/…)")} value={raw.path} onChange={(e) => setField("path", e.target.value)} className="h-8 w-52" />
              <SelectFilter value={statusFilter} onChange={setStatusFilter} placeholder={t("Status")} width="w-28" options={[{ value: "all", label: t("All statuses") }, ...STATUS_BUCKETS.map((s) => ({ value: s, label: s }))]} />
              <SelectFilter value={rewrittenFilter} onChange={setRewrittenFilter} placeholder={t("Rewritten")} width="w-32" options={[{ value: "all", label: t("All traffic") }, { value: "rewritten", label: t("Rewritten") }, { value: "original", label: t("Original") }]} />
              <div className="flex items-center gap-1 text-xs text-muted-foreground">
                <span>{t("Response size")}</span>
                <Input type="number" min={0} placeholder={t("Min (B)")} value={raw.respMin} onChange={(e) => setField("respMin", e.target.value)} className="h-8 w-24" />
                <span>–</span>
                <Input type="number" min={0} placeholder={t("Max (B)")} value={raw.respMax} onChange={(e) => setField("respMax", e.target.value)} className="h-8 w-24" />
              </div>
              {advancedFilterCount > 0 && <Button variant="ghost" size="sm" className="h-8" onClick={resetAdvancedFilters}><FilterXIcon className="size-3.5" />{t("Clear filters")}</Button>}
            </div>
          )}

          {selectedFlows.size > 0 && (
            <div className="flex flex-wrap items-center gap-2 rounded-md border bg-muted/40 px-3 py-1.5">
              <span className="text-xs font-medium tabular-nums">{t("{count} flows selected", { count: selectedFlows.size })}</span>
              <Button variant="outline" size="sm" onClick={() => setLinking(true)}>{t("Link to finding")}</Button>
              <Button variant="ghost" size="sm" onClick={() => setSelectedFlows(new Set())}>{t("Clear selection")}</Button>
            </div>
          )}

          <div className="flex h-[calc(100vh-15rem)] min-h-0 flex-col">
            <Card className="flex min-h-0 flex-1 flex-col overflow-hidden py-0">
              <div className="min-h-0 flex-1 overflow-auto">
                <Table>
                  <TableHeader className="sticky top-0 z-10 bg-card">
                    <TableRow>
                      <TableHead className="w-10">
                        <Checkbox aria-label={t("Select this page's traffic")} checked={exchanges.length > 0 && exchanges.every((e) => selectedFlows.has(e.id))} onCheckedChange={(c) => toggleFlows(exchanges.map((e) => e.id), c === true)} />
                      </TableHead>
                      <SortableHead field="ts" label={t("Time")} activeField={sort.field} direction={sort.direction} onSort={toggleSort} className="w-36" />
                      <TableHead className="w-44">Host</TableHead>
                      <TableHead className="w-20">{t("Method")}</TableHead>
                      <TableHead>URL</TableHead>
                      <SortableHead field="status" label={t("Status")} activeField={sort.field} direction={sort.direction} onSort={toggleSort} className="w-20" />
                      <TableHead className="w-36">Content-Type</TableHead>
                      <SortableHead field="resp_len" label={t("Response size")} activeField={sort.field} direction={sort.direction} onSort={toggleSort} align="right" className="w-24 text-right" />
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {exchanges.map((e) => (
                      <TableRow key={e.id} className={cn("cv-row cursor-pointer", selected?.id === e.id && "bg-accent hover:bg-accent")} onClick={() => setSelected(e)}>
                        <TableCell><Checkbox aria-label={t("Select traffic {id}", { id: e.id })} checked={selectedFlows.has(e.id)} onClick={(ev) => ev.stopPropagation()} onCheckedChange={(c) => toggleFlows([e.id], c === true)} /></TableCell>
                        <TableCell className="text-xs text-muted-foreground tabular-nums">{fmtShortTime(e.ts, "")}</TableCell>
                        <TableCell className="font-mono text-xs">{e.host}</TableCell>
                        <TableCell><Badge className="shrink-0 font-mono">{e.method}</Badge></TableCell>
                        <TableCell className="max-w-0">
                          <div className="flex items-center gap-1.5">
                            <span className="min-w-0 truncate font-mono text-xs">{e.url}</span>
                            {e.rewritten && <Badge variant="outline" className="shrink-0 border-amber-500/30 bg-amber-500/10 px-1.5 py-0 text-[10px] font-medium text-amber-600 dark:text-amber-400">{t("Rewritten")}</Badge>}
                          </div>
                        </TableCell>
                        <TableCell><span className={cn("font-mono text-xs font-semibold tabular-nums", statusTone(e.status))}>{e.status}</span></TableCell>
                        <TableCell className="text-xs text-muted-foreground">{e.content_type}</TableCell>
                        <TableCell className="text-right text-xs tabular-nums">{fmtBytes(e.resp_len)}</TableCell>
                      </TableRow>
                    ))}
                    {exchanges.length === 0 && (
                      <TableRow><TableCell colSpan={8} className="py-12 text-center text-sm text-muted-foreground">{traffic === null ? t("Loading…") : t("No matching traffic.")}</TableCell></TableRow>
                    )}
                  </TableBody>
                </Table>
              </div>
            </Card>
          </div>

          {linking && <LinkTrafficDialog trafficIds={[...selectedFlows]} onClose={() => setLinking(false)} onBound={() => setSelectedFlows(new Set())} />}

          <Sheet open={selected !== null} onOpenChange={(o) => !o && setSelected(null)}>
            <SheetContent className="w-full! max-w-none! gap-0 p-0 sm:w-[48rem]! sm:max-w-[48rem]!">
              {selected && (
                <>
                  <SheetHeader className="border-b px-5 py-4">
                    <div className="flex items-center gap-2 pr-8">
                      <Badge className="shrink-0 font-mono">{selected.method}</Badge>
                      <Badge variant="secondary" className={cn("font-mono tabular-nums", statusTone(selected.status))}>{selected.status}</Badge>
                      {selected.rewritten && <Badge variant="outline" className="border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-400">{t("Rewritten")}</Badge>}
                      <span className="ml-auto text-xs text-muted-foreground tabular-nums">{fmtShortTime(selected.ts, "")}</span>
                    </div>
                    <SheetTitle className="break-all font-mono">{selected.host}</SheetTitle>
                    <SheetDescription className="break-all font-mono">{selected.url}</SheetDescription>
                  </SheetHeader>
                  <Tabs value={detailTab} onValueChange={setDetailTab} className="min-h-0 flex-1 gap-0">
                    <TabsList className={cn("mx-5 mt-4 grid w-auto", hasStream ? "grid-cols-4" : "grid-cols-3")}>
                      <TabsTrigger value="request">{t("Request")}</TabsTrigger>
                      <TabsTrigger value="response">{t("Response")}</TabsTrigger>
                      {hasStream && (
                        <TabsTrigger value="stream">{t("Stream")}{(detail?.stream_count ?? 0) > 0 && <span className="text-muted-foreground text-xs tabular-nums">{detail?.stream_count}</span>}</TabsTrigger>
                      )}
                      {hasStream ? (
                        <span title={t("stream replay is not supported")} className="flex"><TabsTrigger value="replay" disabled>{t("Replay")}</TabsTrigger></span>
                      ) : <TabsTrigger value="replay">{t("Replay")}</TabsTrigger>}
                    </TabsList>
                    {(["request", "response"] as const).map((pane) => (
                      <TabsContent key={pane} value={pane} className="min-h-0 overflow-auto">
                        {detailLoading ? <div className="flex items-center gap-2 p-5 text-xs text-muted-foreground"><Loader2Icon className="size-3.5 animate-spin" />{t("Loading messages…")}</div>
                          : <HttpCodeBlock raw={pane === "request" ? requestWithHost(detail?.req ?? "", selected) : (detail?.resp ?? "")} />}
                      </TabsContent>
                    ))}
                    {streamKind && <TabsContent value="stream" className="min-h-0 overflow-auto"><StreamMessagesPanel exchangeId={selected.id} kind={streamKind} /></TabsContent>}
                    {!hasStream && (
                      <TabsContent value="replay" forceMount className="min-h-0 overflow-auto data-[state=inactive]:hidden">
                        {detailLoading || !detail ? <div className="flex items-center gap-2 p-5 text-muted-foreground text-xs"><Loader2Icon className="size-3.5 animate-spin" />{t("Loading…")}</div>
                          : <ReplayPanel exchange={selected} raw={requestWithHost(detail.req, selected)} methods={METHODS} onRecorded={() => setReloadTick((n) => n + 1)} />}
                      </TabsContent>
                    )}
                  </Tabs>
                </>
              )}
            </SheetContent>
          </Sheet>

          <ConfirmDialog
            open={deleteMode !== null} onOpenChange={(o) => !o && setDeleteMode(null)} title={deleteTitle} destructive busy={deleting} onConfirm={confirmDelete}
            confirmLabel={deleting ? (purging ? t("Purging…") : t("Deleting…")) : purging ? t("Confirm purge") : t("Confirm delete")}
            description={
              deleteMode === "all" ? (
                <>
                  {t("This will permanently delete all {count} traffic records (including raw requests/responses), ignoring the current filters. This action cannot be undone. Traffic evidence already bound to findings lives in a separate evidence store and is unaffected.", { count: traffic?.count ?? 0 })}
                  <br />
                  <span className="text-muted-foreground">{t("Purging also compacts storage, returning the index's disk space to the system; traffic recording pauses briefly during this time.")}</span>
                </>
              ) : deleteMode === "selected" ? (
                t("This will permanently delete all traffic records for {count} targets ({hosts}), including raw requests/responses. This action cannot be undone.", {
                  count: selectedHosts.length, hosts: `${selectedHosts.slice(0, 3).join(", ")}${selectedHosts.length > 3 ? "…" : ""}`,
                })
              ) : deleteMode === "filter" ? (
                t("This will permanently delete all traffic records for hosts containing {host} (including raw requests/responses). This action cannot be undone.", { host: debounced.host })
              ) : undefined
            }
          />
        </TabsContent>
      </Tabs>
    </div>
  );
}
