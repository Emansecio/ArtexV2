"use client";

import * as React from "react";
import Link from "next/link";
import {
  ArrowUpRightIcon, BugIcon, ChevronRightIcon, CircleCheckIcon, ClockIcon,
  DownloadIcon, FileUpIcon, FilterXIcon, InfoIcon, SearchIcon,
  ShieldAlertIcon, ShieldCheckIcon, SlidersHorizontalIcon, TriangleAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

import { FindingRetestDialog } from "@/components/finding-retest-dialog";
import { StatusBadge } from "@/components/status-badge";
import { TablePagination } from "@/components/table-pagination";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { errorMessage } from "@/hooks/use-async-action";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { createLatestRequestGate, setVisibleInterval } from "@/lib/polling";
import { statusMeta } from "@/lib/status";
import type {
  ActiveFindingRetest, Finding, FindingAssetNode, FindingGroup, FindingReportState,
  FindingStats, FindingStatus, Severity, VerificationStatus,
} from "@/lib/types";
import { cn } from "@/lib/utils";

import { AssetTree, assetPathOf } from "./_components/asset-tree";
import {
  FINDING_REPORT_STATES, FINDING_STATUSES, type FindingEdit, type FindingReport,
  FindingsTable, findingRowKey, fmtTime, getReportStateMeta, getVerificationMeta,
  isSameFinding, SEVERITIES, UNASSIGNED_TASK, VERIFICATION_STATUSES,
} from "./_components/findings-table";

const FINDING_LIST_PREFERENCE_KEY = "artex_finding_list_preferences";
type FindingView = "flat" | "grouped" | "asset";
const FINDING_VIEWS: FindingView[] = ["flat", "grouped", "asset"];

interface AssetTreeState {
  nodes: FindingAssetNode[]; findingTotal: number; truncated: boolean; droppedKinds: string[]; loaded: boolean; loading: boolean;
}
interface GroupFindingsState {
  items: Finding[]; total: number; page: number; pageSize: number; loaded: boolean; loading: boolean;
}
interface FlatFindingsState {
  items: Finding[]; total: number; loaded: boolean; loading: boolean;
}

const EMPTY_ASSET_TREE: AssetTreeState = { nodes: [], findingTotal: 0, truncated: false, droppedKinds: [], loaded: false, loading: false };
const EMPTY_FLAT_STATE: FlatFindingsState = { items: [], total: 0, loaded: false, loading: false };
const EMPTY_STATS: FindingStats = { total: 0, pending: 0, submitted: 0, accepted: 0, critical: 0, high: 0, medium: 0, low: 0, vulnclasses: [], tasks: [] };
const findingGroupKey = (g: FindingGroup) => (g.task_id === null ? UNASSIGNED_TASK : String(g.task_id));

export default function FindingsPage() {
  const [view, setView] = React.useState<FindingView>("flat");
  const [severity, setSeverity] = React.useState<"all" | Severity>("all");
  const [status, setStatus] = React.useState<"all" | FindingStatus>("all");
  const [reportState, setReportState] = React.useState<"all" | FindingReportState>("all");
  const [verificationStatus, setVerificationStatus] = React.useState<"all" | VerificationStatus>("all");
  const [excludeQuarantined, setExcludeQuarantined] = React.useState(false);
  const [verifyingId, setVerifyingId] = React.useState<string | null>(null);
  const [vulnclass, setVulnclass] = React.useState<string>("all");
  const [task, setTask] = React.useState<string>("all");
  const [sort, setSort] = React.useState<"severity" | "time">("severity");
  const [search, setSearch] = React.useState("");
  const [query, setQuery] = React.useState("");
  const [expanded, setExpanded] = React.useState<string | null>(null);
  const [flat, setFlat] = React.useState<FlatFindingsState>(EMPTY_FLAT_STATE);
  const [flatPage, setFlatPage] = React.useState(1);
  const [flatPageSize, setFlatPageSize] = React.useState(20);
  const [assetTree, setAssetTree] = React.useState<AssetTreeState>(EMPTY_ASSET_TREE);
  const [assetScope, setAssetScope] = React.useState<string | null>(null);
  const [groups, setGroups] = React.useState<FindingGroup[]>([]);
  const [groupTotal, setGroupTotal] = React.useState(0);
  const [expandedGroups, setExpandedGroups] = React.useState<Set<string>>(() => new Set());
  const [groupFindings, setGroupFindings] = React.useState<Record<string, GroupFindingsState>>({});
  const [total, setTotal] = React.useState(0);
  const [stats, setStats] = React.useState<FindingStats>(EMPTY_STATS);
  const [statsLoaded, setStatsLoaded] = React.useState(false);
  const [preferencesHydrated, setPreferencesHydrated] = React.useState(false);
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(10);
  const [deepenFinding, setDeepenFinding] = React.useState<Finding | null>(null);
  const [retestFinding, setRetestFinding] = React.useState<Finding | null>(null);
  const [activeRetests, setActiveRetests] = React.useState<Record<string, ActiveFindingRetest>>({});
  const [deepenDescription, setDeepenDescription] = React.useState("");
  const [deepening, setDeepening] = React.useState(false);
  const [selectedIds, setSelectedIds] = React.useState<Set<string>>(() => new Set());
  const [bulkBusy, setBulkBusy] = React.useState(false);
  const [exportOpen, setExportOpen] = React.useState(false);
  const [exportScope, setExportScope] = React.useState<"filtered" | "all" | "selected">("filtered");
  const [exportFormat, setExportFormat] = React.useState<"md-single" | "md-zip" | "csv" | "json">("md-single");
  const [exporting, setExporting] = React.useState(false);
  const [reports, setReports] = React.useState<Record<string, FindingReport>>({});
  const [edit, setEdit] = React.useState<FindingEdit | null>(null);
  const [saving, setSaving] = React.useState(false);

  const activeRetestFingerprint = Object.values(activeRetests).map((i) => i.id).join(",");
  const retestRefreshVersion = React.useRef(0);
  const filterFingerprint = JSON.stringify([severity, status, reportState, verificationStatus, excludeQuarantined, vulnclass, task, sort, query]);
  const activeFilterFingerprint = React.useRef(filterFingerprint);
  activeFilterFingerprint.current = filterFingerprint;

  const baseFilters = React.useMemo(() => ({
    severity, status, reportState, verificationStatus,
    excludeQuarantined: (excludeQuarantined && verificationStatus !== "false_positive" && status !== "false_positive") || undefined,
    vulnclass, task, query, sort,
  }), [excludeQuarantined, query, reportState, severity, sort, status, task, verificationStatus, vulnclass]);

  React.useEffect(() => {
    let disposed = false, failed = false;
    let timer: ReturnType<typeof setTimeout>;
    async function refreshRetests() {
      const version = retestRefreshVersion.current;
      try {
        const rows = await api.activeFindingRetests();
        if (disposed || version !== retestRefreshVersion.current) return;
        setActiveRetests(Object.fromEntries(rows.map((item) => [item.finding_id, item])));
        failed = false;
      } catch (error) {
        if (!disposed && !failed) toast.error(t("Failed to load retest status: {error}", { error: errorMessage(error) }));
        failed = true;
      } finally { if (!disposed) timer = setTimeout(() => void refreshRetests(), 3000); }
    }
    void refreshRetests();
    return () => { disposed = true; clearTimeout(timer); };
  }, []);

  React.useEffect(() => {
    const raw = getLocalStorageValue(FINDING_LIST_PREFERENCE_KEY);
    if (raw) {
      try {
        const p = JSON.parse(raw) as Record<string, unknown>;
        if (FINDING_VIEWS.includes(p.view as FindingView)) setView(p.view as FindingView);
        if (p.severity === "all" || SEVERITIES.includes(p.severity as Severity)) setSeverity(p.severity as "all" | Severity);
        if (p.status === "all" || FINDING_STATUSES.includes(p.status as FindingStatus)) setStatus(p.status as "all" | FindingStatus);
        if (p.reportState === "all" || FINDING_REPORT_STATES.includes(p.reportState as FindingReportState)) setReportState(p.reportState as "all" | FindingReportState);
        if (p.verificationStatus === "all" || VERIFICATION_STATUSES.includes(p.verificationStatus as VerificationStatus)) setVerificationStatus(p.verificationStatus as "all" | VerificationStatus);
        if (typeof p.excludeQuarantined === "boolean") setExcludeQuarantined(p.excludeQuarantined);
        if (typeof p.vulnclass === "string" && p.vulnclass) setVulnclass(p.vulnclass);
        if (typeof p.task === "string" && p.task) setTask(p.task);
        if (p.sort === "severity" || p.sort === "time") setSort(p.sort);
      } catch {}
    }
    setPreferencesHydrated(true);
  }, []);

  React.useEffect(() => {
    if (!preferencesHydrated) return;
    setLocalStorageValue(FINDING_LIST_PREFERENCE_KEY, JSON.stringify({
      view, severity, status, reportState, verificationStatus, excludeQuarantined, vulnclass, task, sort,
    }));
  }, [excludeQuarantined, preferencesHydrated, reportState, severity, sort, status, task, verificationStatus, view, vulnclass]);

  React.useEffect(() => {
    const timer = window.setTimeout(() => setQuery(search.trim()), 300);
    return () => window.clearTimeout(timer);
  }, [search]);

  const setFindings = React.useCallback((update: (current: Finding[]) => Finding[]) => {
    setFlat((cur) => ({ ...cur, items: update(cur.items) }));
    setGroupFindings((cur) => {
      const next: Record<string, GroupFindingsState> = {};
      for (const [k, st] of Object.entries(cur)) next[k] = { ...st, items: update(st.items) };
      return next;
    });
  }, []);

  const refreshStats = React.useCallback(() => { api.findingStats().then(setStats).catch(() => {}); }, []);

  const toggleSelected = React.useCallback((id: string, checked: boolean) => {
    setSelectedIds((prev) => { const n = new Set(prev); if (checked) n.add(id); else n.delete(id); return n; });
  }, []);
  const toggleSelectedPage = React.useCallback((ids: string[], checked: boolean) => {
    setSelectedIds((prev) => { const n = new Set(prev); for (const id of ids) if (checked) n.add(id); else n.delete(id); return n; });
  }, []);

  const activeAssetScope = view === "asset" ? assetScope : null;
  function openExport() { setExportScope(selectedIds.size > 0 ? "selected" : "filtered"); setExportOpen(true); }

  async function doExport() {
    setExporting(true);
    try {
      await api.exportFindings({
        format: exportFormat, scope: exportScope,
        filters: { ...baseFilters, assetScope: activeAssetScope ?? undefined },
        ids: [...selectedIds],
      });
      setExportOpen(false);
      toast.success(t("Export download started"));
    } catch (e) { toast.error(t("Export failed: {error}", { error: errorMessage(e) })); }
    finally { setExporting(false); }
  }

  const [flatLoadGate] = React.useState(createLatestRequestGate);
  const assetTreeRequest = React.useRef(0);
  const groupRequests = React.useRef<Record<string, number>>({});
  const groupsRequest = React.useRef(0);
  const expandedGroupsRef = React.useRef(expandedGroups);
  const groupFindingsRef = React.useRef(groupFindings);
  const visibleGroupKeysRef = React.useRef<Set<string>>(new Set());
  expandedGroupsRef.current = expandedGroups;
  groupFindingsRef.current = groupFindings;
  visibleGroupKeysRef.current = new Set(groups.map(findingGroupKey));

  const loadFlat = React.useCallback(async (opts?: { background?: boolean }) => {
    const requestFilter = filterFingerprint;
    if (activeFilterFingerprint.current !== requestFilter) return;
    const seq = flatLoadGate.begin(opts);
    if (seq === null) return;
    setFlat((current) => ({ ...current, loading: true }));
    try {
      const result = await api.findingsPage({ page: flatPage, pageSize: flatPageSize, ...baseFilters, assetScope: activeAssetScope ?? undefined });
      if (!flatLoadGate.isCurrent(seq) || activeFilterFingerprint.current !== requestFilter) return;
      setFlat({ items: result.items, total: result.total, loaded: true, loading: false });
    } catch {
      if (!flatLoadGate.isCurrent(seq) || activeFilterFingerprint.current !== requestFilter) return;
      setFlat((current) => ({ ...current, loading: false }));
    } finally { flatLoadGate.finish(seq); }
  }, [activeAssetScope, baseFilters, filterFingerprint, flatLoadGate, flatPage, flatPageSize]);

  const loadAssetTree = React.useCallback(async () => {
    const requestFilter = filterFingerprint;
    if (activeFilterFingerprint.current !== requestFilter) return;
    const request = ++assetTreeRequest.current;
    setAssetTree((cur) => ({ ...cur, loading: true }));
    try {
      const result = await api.findingAssetTree(baseFilters);
      if (request !== assetTreeRequest.current || activeFilterFingerprint.current !== requestFilter) return;
      setAssetTree({
        nodes: result.nodes ?? [], findingTotal: result.finding_total ?? 0,
        truncated: Boolean(result.truncated), droppedKinds: result.dropped_kinds ?? [], loaded: true, loading: false,
      });
    } catch (e) {
      if (request !== assetTreeRequest.current || activeFilterFingerprint.current !== requestFilter) return;
      setAssetTree((cur) => ({ ...cur, loading: false }));
      toast.error(t("Failed to load the asset tree: {error}", { error: errorMessage(e) }));
    }
  }, [baseFilters, filterFingerprint]);

  const refreshGroups = React.useCallback(async () => {
    const requestFilter = filterFingerprint;
    if (activeFilterFingerprint.current !== requestFilter) return;
    const request = ++groupsRequest.current;
    try {
      const result = await api.findingGroups({ page, pageSize, ...baseFilters });
      if (request !== groupsRequest.current || activeFilterFingerprint.current !== requestFilter) return;
      setGroups(result.items); setGroupTotal(result.total); setTotal(result.finding_total);
    } catch {}
  }, [baseFilters, filterFingerprint, page, pageSize]);

  const loadGroup = React.useCallback(async (key: string, groupPage: number, groupPageSize: number) => {
    const request = (groupRequests.current[key] ?? 0) + 1;
    const requestFilter = filterFingerprint;
    if (activeFilterFingerprint.current !== requestFilter) return;
    groupRequests.current[key] = request;
    setGroupFindings((cur) => ({
      ...cur,
      [key]: { items: cur[key]?.items ?? [], total: cur[key]?.total ?? 0, page: groupPage, pageSize: groupPageSize, loaded: cur[key]?.loaded ?? false, loading: true },
    }));
    try {
      const result = await api.findingsPage({ page: groupPage, pageSize: groupPageSize, ...baseFilters, task: key });
      if (groupRequests.current[key] !== request || activeFilterFingerprint.current !== requestFilter) return;
      setGroupFindings((cur) => ({
        ...cur,
        [key]: { items: result.items, total: result.total, page: result.page, pageSize: result.page_size, loaded: true, loading: false },
      }));
    } catch {
      if (groupRequests.current[key] !== request || activeFilterFingerprint.current !== requestFilter) return;
      setGroupFindings((cur) => ({
        ...cur,
        [key]: { ...(cur[key] ?? { items: [], total: 0, page: groupPage, pageSize: groupPageSize, loaded: false }), loading: false },
      }));
    }
  }, [baseFilters, filterFingerprint]);

  React.useEffect(() => {
    for (const [key, st] of Object.entries(groupFindings)) {
      if (!st.loaded || st.loading) continue;
      const lastPage = Math.max(1, Math.ceil(st.total / st.pageSize));
      if (st.page > lastPage) void loadGroup(key, lastPage, st.pageSize);
    }
  }, [groupFindings, loadGroup]);

  const toggleGroup = React.useCallback((key: string) => {
    const opening = !expandedGroups.has(key);
    const next = new Set(expandedGroups);
    if (opening) next.add(key); else next.delete(key);
    setExpandedGroups(next);
    const st = groupFindings[key];
    if (opening && !st?.loaded && !st?.loading) void loadGroup(key, st?.page ?? 1, st?.pageSize ?? 10);
  }, [expandedGroups, groupFindings, loadGroup]);

  const refreshAfterMutation = React.useCallback((finding: Finding, removed = false) => {
    if (view === "asset") { void loadFlat(); void loadAssetTree(); return; }
    if (view === "flat") { void loadFlat(); return; }
    void refreshGroups();
    const key = finding.task_id ?? UNASSIGNED_TASK;
    const st = groupFindingsRef.current[key];
    if (st?.loaded) {
      const lastPage = Math.max(1, Math.ceil(Math.max(0, st.total - (removed ? 1 : 0)) / st.pageSize));
      void loadGroup(key, Math.min(st.page, lastPage), st.pageSize);
    }
  }, [loadAssetTree, loadFlat, loadGroup, refreshGroups, view]);

  React.useEffect(() => {
    void filterFingerprint;
    setPage(1); setExpanded(null); setExpandedGroups(new Set()); setGroupFindings({});
    setFlatPage(1); setFlat(EMPTY_FLAT_STATE); setAssetScope(null); setAssetTree(EMPTY_ASSET_TREE);
  }, [filterFingerprint]);

  React.useEffect(() => { void assetScope; setFlatPage(1); }, [assetScope]);

  React.useEffect(() => {
    if (!preferencesHydrated || view !== "asset") return;
    void activeRetestFingerprint;
    void loadAssetTree();
  }, [activeRetestFingerprint, loadAssetTree, preferencesHydrated, view]);

  React.useEffect(() => {
    if (!preferencesHydrated) return;
    void activeRetestFingerprint;
    const refresh = (opts?: { background?: boolean }) => {
      if (view === "flat" || view === "asset") {
        return loadFlat(opts);
      }
      const pending: Promise<unknown>[] = [refreshGroups()];
      for (const key of expandedGroupsRef.current) {
        if (!visibleGroupKeysRef.current.has(key)) continue;
        const st = groupFindingsRef.current[key];
        if (st?.loaded && !st.loading) pending.push(loadGroup(key, st.page, st.pageSize));
      }
      return Promise.allSettled(pending);
    };
    void refresh();
    if (view === "asset") {
      return () => { flatLoadGate.reset(); };
    }
    const stopPolling = setVisibleInterval(() => refresh({ background: true }), 5000);
    return () => { stopPolling(); flatLoadGate.reset(); };
  }, [activeRetestFingerprint, flatLoadGate, loadFlat, loadGroup, preferencesHydrated, refreshGroups, view]);

  React.useEffect(() => {
    const lastPage = Math.max(1, Math.ceil(groupTotal / pageSize));
    if (page > lastPage) setPage(lastPage);
  }, [groupTotal, page, pageSize]);

  React.useEffect(() => {
    if (!flat.loaded) return;
    const lastPage = Math.max(1, Math.ceil(flat.total / flatPageSize));
    if (flatPage > lastPage) setFlatPage(lastPage);
  }, [flat.loaded, flat.total, flatPage, flatPageSize]);

  React.useEffect(() => {
    let alive = true;
    const load = () =>
      api.findingStats().then((s) => { if (alive) { setStats(s); setStatsLoaded(true); } }).catch(() => {});
    void load();
    const stopPolling = setVisibleInterval(load, 5000);
    return () => { alive = false; stopPolling(); };
  }, []);

  React.useEffect(() => {
    if (!statsLoaded) return;
    if (vulnclass !== "all" && !stats.vulnclasses.includes(vulnclass)) setVulnclass("all");
    if (task !== "all" && task !== UNASSIGNED_TASK && !(stats.tasks ?? []).some((o) => String(o.id) === task)) setTask("all");
  }, [stats, statsLoaded, task, vulnclass]);

  const updateStatus = React.useCallback(async (f: Finding, next: FindingStatus) => {
    if (!f.finding_id || next === f.status) return;
    const prev = f.status;
    setFindings((cur) => cur.map((x) => (isSameFinding(x, f) ? { ...x, status: next } : x)));
    try {
      await api.setFindingStatus(f.finding_id, next);
      toast.success(t('Marked as "{label}"', { label: statusMeta("finding", next).label }));
      refreshStats();
      if (status !== "all" && next !== status) {
        setFindings((cur) => cur.filter((x) => !isSameFinding(x, f)));
        setTotal((v) => Math.max(0, v - 1));
        setFlat((cur) => ({ ...cur, total: Math.max(0, cur.total - 1) }));
      }
      refreshAfterMutation(f);
    } catch (e) {
      setFindings((cur) => cur.map((x) => (isSameFinding(x, f) ? { ...x, status: prev } : x)));
      toast.error(t("Update failed: {error}", { error: errorMessage(e) }));
    }
  }, [refreshAfterMutation, refreshStats, setFindings, status]);

  const updateReportState = React.useCallback(async (f: Finding, next: FindingReportState) => {
    if (!f.finding_id || next === (f.report_state ?? "none")) return;
    const prev = f.report_state ?? "none";
    setFindings((cur) => cur.map((x) => (isSameFinding(x, f) ? { ...x, report_state: next } : x)));
    try {
      await api.setFindingReportState(f.finding_id, next);
      toast.success(t('Report stage set to "{label}"', { label: getReportStateMeta(next).label }));
      refreshStats();
      if (reportState !== "all" && next !== reportState) {
        setFindings((cur) => cur.filter((x) => !isSameFinding(x, f)));
        setTotal((v) => Math.max(0, v - 1));
        setFlat((cur) => ({ ...cur, total: Math.max(0, cur.total - 1) }));
      }
      refreshAfterMutation(f);
    } catch (e) {
      setFindings((cur) => cur.map((x) => (isSameFinding(x, f) ? { ...x, report_state: prev } : x)));
      toast.error(t("Update failed: {error}", { error: errorMessage(e) }));
    }
  }, [refreshAfterMutation, refreshStats, reportState, setFindings]);

  const refreshAfterBulkMutation = React.useCallback(() => {
    if (view === "flat" || view === "asset") { void loadFlat(); if (view === "asset") void loadAssetTree(); return; }
    void refreshGroups();
    for (const key of expandedGroupsRef.current) {
      if (!visibleGroupKeysRef.current.has(key)) continue;
      const st = groupFindingsRef.current[key];
      if (st?.loaded) void loadGroup(key, st.page, st.pageSize);
    }
  }, [loadAssetTree, loadFlat, loadGroup, refreshGroups, view]);

  const runBulk = React.useCallback(async (work: (ids: string[]) => Promise<string>, errFmt: (error: string) => string) => {
    if (selectedIds.size === 0 || bulkBusy) return;
    setBulkBusy(true);
    try {
      const msg = await work([...selectedIds]);
      setSelectedIds(new Set());
      toast.success(msg);
      refreshAfterBulkMutation();
      refreshStats();
    } catch (e) { toast.error(errFmt(errorMessage(e))); }
    finally { setBulkBusy(false); }
  }, [bulkBusy, refreshAfterBulkMutation, refreshStats, selectedIds]);

  const applyBulkStatus = React.useCallback(
    (next: FindingStatus) => runBulk(
      async (ids) => t('Marked {count} findings as "{label}"', { count: (await api.bulkSetFindingStatus(ids, next)).updated, label: statusMeta("finding", next).label }),
      (error) => t("Bulk update failed: {error}", { error }),
    ), [runBulk]);

  const applyBulkReportState = React.useCallback(
    (next: FindingReportState) => runBulk(
      async (ids) => t('Set report stage of {count} findings to "{label}"', { count: (await api.bulkSetFindingReportState(ids, next)).updated, label: getReportStateMeta(next).label }),
      (error) => t("Bulk update failed: {error}", { error }),
    ), [runBulk]);

  const applyBulkVerify = React.useCallback(
    () => runBulk(async (ids) => {
      const r = await api.bulkVerifyFindings(ids.slice(0, 25), "oracle");
      return t("Verification complete: {verified} verified, {review} needs review, {fp} false positive", {
        verified: r.verified, review: r.needs_review, fp: r.false_positive,
      });
    }, (error) => t("Bulk verification failed: {error}", { error })), [runBulk]);

  const verifySingleFinding = React.useCallback(async (f: Finding) => {
    if (!f.finding_id || verifyingId) return;
    setVerifyingId(f.finding_id);
    try {
      const res = await api.verifyFinding(f.finding_id, "oracle");
      if (res.finding) setFindings((cur) => cur.map((x) => (isSameFinding(x, f) ? { ...x, ...res.finding } : x)));
      toast.success(t("Oracle completed: {verdict}", { verdict: res.oracle?.verdict || res.finding?.verification_status || "done" }));
      refreshStats();
      refreshAfterMutation(f);
    } catch (e) { toast.error(t("Verification failed: {error}", { error: errorMessage(e) })); }
    finally { setVerifyingId(null); }
  }, [refreshAfterMutation, refreshStats, setFindings, verifyingId]);

  const applyBulkExportPlaybooks = React.useCallback(async () => {
    if (selectedIds.size === 0 || bulkBusy) return;
    const ids = [...selectedIds];
    setBulkBusy(true);
    let exported = 0, unchanged = 0, skipped = 0, failed = 0;
    const succeededIds: string[] = [];
    const flushSucceeded = () => {
      if (!succeededIds.length) return;
      setSelectedIds((prev) => { const n = new Set(prev); for (const id of succeededIds) n.delete(id); return n; });
      refreshAfterBulkMutation();
    };
    try {
      for (let i = 0; i < ids.length; i += 100) {
        const r = await api.bulkExportFindingPlaybooks(ids.slice(i, i + 100));
        exported += r.exported; unchanged += r.unchanged; skipped += r.skipped; failed += r.failed;
        for (const item of r.results ?? []) if (item.ok) succeededIds.push(String(item.id));
      }
      flushSucceeded();
      const msg = t("KB export: {exported} saved, {unchanged} unchanged, {skipped} skipped, {failed} failed", { exported, unchanged, skipped, failed });
      if (failed > 0 && exported === 0 && unchanged === 0) toast.error(msg);
      else if (failed > 0 || (exported === 0 && unchanged === 0)) toast.warning(msg);
      else toast.success(msg);
    } catch (e) {
      flushSucceeded();
      toast.error(t("KB bulk export failed: {error}", { error: errorMessage(e) }));
    } finally { setBulkBusy(false); }
  }, [bulkBusy, refreshAfterBulkMutation, selectedIds]);

  const fetchReport = React.useCallback((f: Finding) => {
    if (!f.finding_id) return;
    const key = findingRowKey(f);
    setReports((r) => ({ ...r, [key]: { status: "loading", text: "" } }));
    api.getFinding(f.finding_id)
      .then((full) => setReports((r) => ({ ...r, [key]: { status: "done", text: full.report ?? "" } })))
      .catch(() => setReports((r) => ({ ...r, [key]: { status: "error", text: "" } })));
  }, []);

  const toggleRow = React.useCallback((f: Finding) => {
    const key = findingRowKey(f), willOpen = expanded !== key;
    setExpanded(willOpen ? key : null);
    if (!willOpen) { setEdit(null); return; }
    setEdit({ name: f.name ?? "", vulnclass: f.vulnclass, severity: f.severity });
    if (!f.finding_id || (reports[key] && reports[key].status !== "error")) return;
    fetchReport(f);
  }, [expanded, fetchReport, reports]);

  const saveEdit = React.useCallback(async (f: Finding) => {
    if (!f.finding_id || !edit) return;
    setSaving(true);
    try {
      const updated = await api.updateFinding(f.finding_id, {
        name: edit.name.trim(), vulnclass: edit.vulnclass.trim(), severity: edit.severity,
      });
      setFindings((cur) => cur.map((x) => (isSameFinding(x, f) ? { ...x, name: updated.name, vulnclass: updated.vulnclass, severity: updated.severity } : x)));
      toast.success(t("Saved"));
      refreshStats();
      refreshAfterMutation(f);
    } catch (e) { toast.error(t("Save failed: {error}", { error: errorMessage(e) })); }
    finally { setSaving(false); }
  }, [edit, refreshAfterMutation, refreshStats, setFindings]);

  const deleteFinding = React.useCallback(async (f: Finding) => {
    if (!f.finding_id) return;
    try {
      await api.deleteFinding(f.finding_id);
      setFindings((cur) => cur.filter((x) => !isSameFinding(x, f)));
      setSelectedIds((cur) => { const n = new Set(cur); n.delete(f.finding_id as string); return n; });
      setTotal((v) => Math.max(0, v - 1));
      setFlat((cur) => ({ ...cur, total: Math.max(0, cur.total - 1) }));
      const rowKey = findingRowKey(f);
      setExpanded((cur) => (cur === rowKey ? null : cur));
      toast.success(t("Vulnerability deleted"));
      refreshStats();
      refreshAfterMutation(f, true);
    } catch (e) { toast.error(t("Delete failed: {error}", { error: errorMessage(e) })); }
  }, [refreshAfterMutation, refreshStats, setFindings]);

  const openDeepen = React.useCallback((f: Finding) => { setDeepenFinding(f); setDeepenDescription(""); }, []);

  async function submitDeepen() {
    if (!deepenFinding?.finding_id || !deepenDescription.trim() || deepening) return;
    setDeepening(true);
    try {
      const res = await api.deepenFinding(deepenFinding.finding_id, deepenDescription.trim());
      toast.success(res.queued
        ? t("Deepen intent #{id} has entered the task queue", { id: res.intent_id })
        : t("Created high-priority worker intent #{id}", { id: res.intent_id }));
      refreshAfterMutation(deepenFinding);
      setDeepenFinding(null); setDeepenDescription("");
    } catch (error) { toast.error(t("Submit failed: {error}", { error: errorMessage(error) })); }
    finally { setDeepening(false); }
  }

  const statCards = [
    { label: t("Total findings"), value: stats.total, icon: BugIcon, active: severity === "all" && status === "all" && reportState === "all", onClick: () => { setSeverity("all"); setStatus("all"); setReportState("all"); } },
    { label: t("Pending"), value: stats.pending, tone: "text-amber-500", icon: ClockIcon, active: status === "pending", onClick: () => setStatus((c) => (c === "pending" ? "all" : "pending")) },
    { label: t("Submitted"), value: stats.submitted, tone: "text-amber-500", icon: FileUpIcon, active: reportState === "submitted", onClick: () => setReportState((c) => (c === "submitted" ? "all" : "submitted")) },
    { label: t("Accepted"), value: stats.accepted, tone: "text-emerald-500", icon: CircleCheckIcon, active: reportState === "accepted", onClick: () => setReportState((c) => (c === "accepted" ? "all" : "accepted")) },
    { label: t("Critical"), value: stats.critical, tone: "text-rose-600", icon: ShieldAlertIcon, active: severity === "critical", onClick: () => setSeverity((c) => (c === "critical" ? "all" : "critical")) },
    { label: t("High"), value: stats.high, tone: "text-red-500", icon: TriangleAlertIcon, active: severity === "high", onClick: () => setSeverity((c) => (c === "high" ? "all" : "high")) },
    { label: t("Medium"), value: stats.medium, tone: "text-amber-500", icon: TriangleAlertIcon, active: severity === "medium", onClick: () => setSeverity((c) => (c === "medium" ? "all" : "medium")) },
    { label: t("Low"), value: stats.low, tone: "text-slate-500", icon: InfoIcon, active: severity === "low", onClick: () => setSeverity((c) => (c === "low" ? "all" : "low")) },
  ];
  const secondaryFilterCount =
    Number(reportState !== "all") + Number(verificationStatus !== "all") + Number(excludeQuarantined) + Number(vulnclass !== "all") + Number(task !== "all");
  const hasAnyFilter = Boolean(search.trim()) || severity !== "all" || status !== "all" || secondaryFilterCount > 0;
  const resetAllFilters = () => {
    setSearch(""); setSeverity("all"); setStatus("all"); setReportState("all");
    setVerificationStatus("all"); setExcludeQuarantined(false); setVulnclass("all"); setTask("all");
  };

  const filteredTotal = view === "grouped" ? total : flat.total;
  const assetPath = React.useMemo(() => (view === "asset" ? assetPathOf(assetTree.nodes, assetScope) : []), [assetScope, assetTree.nodes, view]);

  const rowProps = {
    selectedIds, onToggleSelected: toggleSelected, onToggleSelectedPage: toggleSelectedPage,
    expandedKey: expanded, onToggleRow: toggleRow, reports, onRetryReport: fetchReport,
    edit, onEditChange: setEdit, saving, onSave: saveEdit, onStatusChange: updateStatus,
    onReportStateChange: updateReportState, onRetest: setRetestFinding, onVerify: verifySingleFinding,
    verifyingId, activeRetests, onDeepen: openDeepen, onDelete: deleteFinding,
  };

  const flatListCard = (
    <Card className="gap-0 py-0">
      <CardContent className="px-0">
        {flat.loading && !flat.loaded ? (
          <div className="flex min-h-36 items-center justify-center"><Spinner /></div>
        ) : (
          <>
            <FindingsTable items={flat.items} selectAllLabel={t("Select all on this page")} {...rowProps} />
            <TablePagination page={flatPage} pageSize={flatPageSize} total={flat.total} onPageChange={setFlatPage}
              onPageSizeChange={(n) => { setFlatPageSize(n); setFlatPage(1); }} pageSizeOptions={[10, 20, 50, 100]} />
          </>
        )}
      </CardContent>
    </Card>
  );

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{t("Findings")}</h1>
          <p className="text-muted-foreground text-sm">{t("Cross-task vulnerability overview")}</p>
        </div>
        <Tabs value={view} onValueChange={(v) => setView(v as FindingView)}>
          <TabsList>
            <TabsTrigger value="flat">{t("All findings")}</TabsTrigger>
            <TabsTrigger value="grouped">{t("By task")}</TabsTrigger>
            <TabsTrigger value="asset">{t("By asset")}</TabsTrigger>
          </TabsList>
        </Tabs>
      </div>

      <div className="flex flex-1 flex-col gap-4 md:gap-6">
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-8">
          {statCards.map((stat) => {
            const StatIcon = stat.icon;
            return (
              <button key={stat.label} type="button" onClick={stat.onClick} className="text-left">
                <Card className={cn("h-full gap-1 py-4 transition-colors hover:border-primary/40", stat.active && "border-primary/60 ring-1 ring-primary/30")}>
                  <CardHeader className="px-4">
                    <CardDescription>{stat.label}</CardDescription>
                    <CardTitle className={cn("flex items-center gap-2 text-2xl tabular-nums", stat.tone)}>
                      <StatIcon className="size-5" aria-hidden="true" />{stat.value}
                    </CardTitle>
                  </CardHeader>
                </Card>
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {([
            ["all", t("All verification"), stats.total],
            ["needs_review", t("Needs review"), stats.needs_review ?? 0],
            ["verified", t("Verified"), stats.verified ?? 0],
            ["candidate", t("Verifying"), stats.candidate ?? 0],
            ["unverified", t("Unverified"), stats.unverified ?? 0],
            ["false_positive", t("False positive"), stats.false_positive ?? 0],
          ] as const).map(([val, label, count]) => (
            <Button key={val} type="button" size="sm" variant={verificationStatus === val ? "default" : "outline"}
              className="h-7 gap-1.5 rounded-full px-3 text-xs" onClick={() => { setVerificationStatus(val); if (val === "false_positive") setExcludeQuarantined(false); }}>
              <span>{label}</span>
              <span className="rounded-full bg-background/20 px-1.5 text-[11px] tabular-nums">{count}</span>
            </Button>
          ))}
          <Button type="button" size="sm" variant={excludeQuarantined ? "secondary" : "ghost"} className="ml-auto h-7 text-xs"
            onClick={() => setExcludeQuarantined((v) => !v)}>
            {excludeQuarantined ? t("Hiding false positives") : t("Hide false positives")}
          </Button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <InputGroup className="w-full sm:w-72">
            <InputGroupInput type="search" value={search} onChange={(e) => setSearch(e.target.value)}
              placeholder={t("Search findings")} aria-label={t("Search findings")} />
            <InputGroupAddon><SearchIcon aria-hidden="true" /></InputGroupAddon>
          </InputGroup>

          <ToggleGroup type="single" value={severity} onValueChange={(v) => v && setSeverity(v as "all" | Severity)} variant="outline" size="sm" spacing={0}>
            {([["all", t("All")], ["critical", t("Critical")], ["high", t("High")], ["medium", t("Medium")], ["low", t("Low")]] as const).map(([val, label]) => (
              <ToggleGroupItem key={val} value={val} aria-label={t("Filter by {label} severity", { label })}>{label}</ToggleGroupItem>
            ))}
          </ToggleGroup>

          <Select value={status} onValueChange={(v) => setStatus(v as "all" | FindingStatus)}>
            <SelectTrigger size="sm" className="w-32"><SelectValue placeholder={t("Status")} /></SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t("All statuses")}</SelectItem>
              {FINDING_STATUSES.map((st) => <SelectItem key={st} value={st}>{statusMeta("finding", st).label}</SelectItem>)}
            </SelectContent>
          </Select>

          <Popover>
            <PopoverTrigger asChild>
              <Button size="sm" variant="outline" className="gap-1.5">
                <SlidersHorizontalIcon className="size-3.5" />{t("Filters")}
                {secondaryFilterCount > 0 && <Badge variant="secondary" className="px-1.5 py-0 text-[10px] tabular-nums">{secondaryFilterCount}</Badge>}
              </Button>
            </PopoverTrigger>
            <PopoverContent align="start" className="grid w-80 gap-3 p-4">
              {([
                { label: t("Report stage"), value: reportState, onChange: (v: string) => setReportState(v as "all" | FindingReportState), allLabel: t("All report stages"), items: FINDING_REPORT_STATES.map((st) => [st, getReportStateMeta(st).label] as const) },
                { label: t("Verification"), value: verificationStatus, onChange: (v: string) => setVerificationStatus(v as "all" | VerificationStatus), allLabel: t("All verification states"), items: VERIFICATION_STATUSES.map((st) => [st, getVerificationMeta(st)?.label ?? st] as const) },
                { label: t("Vulnerability type"), value: vulnclass, onChange: setVulnclass, allLabel: t("All types"), items: stats.vulnclasses.map((vc) => [vc, vc] as const) },
              ]).map((f) => (
                <div key={f.label} className="grid gap-1.5">
                  <span className="text-xs font-medium text-muted-foreground">{f.label}</span>
                  <Select value={f.value} onValueChange={f.onChange}>
                    <SelectTrigger size="sm" className="w-full"><SelectValue placeholder={f.label} /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">{f.allLabel}</SelectItem>
                      {f.items.map(([v, text]) => <SelectItem key={v} value={v}>{text}</SelectItem>)}
                    </SelectContent>
                  </Select>
                </div>
              ))}
              <div className="grid gap-1.5">
                <span className="text-xs font-medium text-muted-foreground">{t("Task")}</span>
                <Select value={task} onValueChange={setTask}>
                  <SelectTrigger size="sm" className="w-full"><SelectValue placeholder={t("Task")} /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">{t("All tasks")}</SelectItem>
                    <SelectItem value={UNASSIGNED_TASK}>{t("Unlinked / task deleted")}</SelectItem>
                    {(stats.tasks ?? []).map((opt) => {
                      const id = String(opt.id);
                      const label = opt.name || opt.description || t("Task #{id} (deleted)", { id });
                      return (
                        <SelectItem key={id} value={id}>
                          <span className="flex w-full items-center gap-2">
                            <span className="max-w-[14rem] truncate" title={label}>{label}</span>
                            <span className="inline-flex items-center gap-1 text-muted-foreground tabular-nums">
                              <BugIcon className="size-3.5" aria-hidden="true" />{opt.count}
                            </span>
                          </span>
                        </SelectItem>
                      );
                    })}
                  </SelectContent>
                </Select>
              </div>
            </PopoverContent>
          </Popover>

          <Select value={sort} onValueChange={(v) => setSort(v as "severity" | "time")}>
            <SelectTrigger size="sm" className="w-36"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="severity">{t("By severity")}</SelectItem>
              <SelectItem value="time">{t("By time")}</SelectItem>
            </SelectContent>
          </Select>

          {hasAnyFilter && (
            <Button size="sm" variant="ghost" onClick={resetAllFilters}>
              <FilterXIcon className="size-3.5" />{t("Clear filters")}
            </Button>
          )}

          <div className="ml-auto flex items-center gap-3">
            {selectedIds.size > 0 && (
              <div className="flex items-center gap-2">
                <span className="text-xs text-muted-foreground tabular-nums">{t("{count} selected", { count: selectedIds.size })}</span>
                <Select value="" onValueChange={(v) => { if (v) void applyBulkStatus(v as FindingStatus); }} disabled={bulkBusy}>
                  <SelectTrigger size="sm" className="w-40" aria-label={t("Set the status of the selected findings")}>
                    <SelectValue placeholder={bulkBusy ? t("Updating…") : t("Set status")} />
                  </SelectTrigger>
                  <SelectContent>
                    {FINDING_STATUSES.map((st) => <SelectItem key={st} value={st}>{statusMeta("finding", st).label}</SelectItem>)}
                  </SelectContent>
                </Select>
                <Select value="" onValueChange={(v) => { if (v) void applyBulkReportState(v as FindingReportState); }} disabled={bulkBusy}>
                  <SelectTrigger size="sm" className="w-44" aria-label={t("Set the report stage of the selected findings")}>
                    <SelectValue placeholder={bulkBusy ? t("Updating…") : t("Set report stage")} />
                  </SelectTrigger>
                  <SelectContent>
                    {FINDING_REPORT_STATES.map((st) => <SelectItem key={st} value={st}>{getReportStateMeta(st).label}</SelectItem>)}
                  </SelectContent>
                </Select>
                <Button size="sm" variant="outline" disabled={bulkBusy} onClick={() => void applyBulkVerify()}>
                  <ShieldCheckIcon className="size-3.5" />{t("Run oracle")}
                </Button>
                <Button size="sm" variant="outline" disabled={bulkBusy} onClick={() => void applyBulkExportPlaybooks()}>
                  {t("Save to KB")}
                </Button>
              </div>
            )}
            <Button size="sm" variant="outline" onClick={openExport}><DownloadIcon /> {t("Export")}</Button>
          </div>
        </div>

        {view === "flat" && flatListCard}

        {view === "asset" && (
          <div className="grid min-h-0 items-start gap-4 lg:grid-cols-[20rem_minmax(0,1fr)] xl:grid-cols-[24rem_minmax(0,1fr)]">
            <Card className="gap-0 py-3 lg:sticky lg:top-4">
              <CardContent className="flex flex-col px-3">
                {assetTree.loading && !assetTree.loaded ? (
                  <div className="flex min-h-36 items-center justify-center"><Spinner /></div>
                ) : (
                  <AssetTree nodes={assetTree.nodes} selected={assetScope} onSelect={setAssetScope}
                    loading={assetTree.loading} truncated={assetTree.truncated} droppedKinds={assetTree.droppedKinds}
                    findingTotal={assetTree.findingTotal} onRefresh={() => void loadAssetTree()} />
                )}
              </CardContent>
            </Card>
            <div className="flex min-w-0 flex-col gap-2">
              <div className="flex min-w-0 flex-wrap items-center gap-1 text-sm text-muted-foreground">
                <button type="button" className={cn("hover:text-foreground", assetScope === null && "font-medium text-foreground")}
                  onClick={() => setAssetScope(null)}>{t("All assets")}</button>
                {assetPath.map((node) => (
                  <React.Fragment key={node.key}>
                    <ChevronRightIcon className="size-3.5 shrink-0" aria-hidden="true" />
                    <button type="button" title={node.label} onClick={() => setAssetScope(node.key)}
                      className={cn("max-w-[16rem] truncate hover:text-foreground", node.key === assetScope && "font-medium text-foreground")}>
                      {node.display}
                    </button>
                  </React.Fragment>
                ))}
                <span className="ml-auto shrink-0 text-xs tabular-nums">{t("{count} in total", { count: flat.total })}</span>
              </div>
              {flatListCard}
            </div>
          </div>
        )}

        {view === "grouped" && (
          <div className="flex flex-col gap-3">
            {groups.map((group) => {
              const key = findingGroupKey(group);
              const groupOpen = expandedGroups.has(key);
              const st = groupFindings[key] ?? { items: [], total: group.count, page: 1, pageSize: 10, loaded: false, loading: false };
              return (
                <Card key={key} className="gap-0 py-0">
                  <CardHeader className="px-4 py-3">
                    <div className="flex min-w-0 flex-wrap items-center gap-3">
                      <button type="button" className="flex min-w-0 flex-1 items-center gap-3 text-left"
                        aria-expanded={groupOpen} onClick={() => toggleGroup(key)}>
                        <ChevronRightIcon className={cn("size-4 shrink-0 text-muted-foreground transition-transform", groupOpen && "rotate-90")} />
                        <div className="flex min-w-0 flex-col gap-1">
                          <CardTitle className="truncate text-sm">
                            {group.task_id === null ? t("Unlinked / task deleted")
                              : group.task_name ? t("{name} (task #{id})", { name: group.task_name, id: group.task_id })
                                : t("Task #{id}", { id: group.task_id })}
                          </CardTitle>
                          <CardDescription className="truncate" title={group.task_description}>
                            {group.task_description || t("Source task unavailable")}
                          </CardDescription>
                        </div>
                      </button>
                      <div className="flex flex-wrap items-center gap-2">
                        {group.task_status && <StatusBadge domain="task" value={group.task_status} dot />}
                        {SEVERITIES.map((level) => group[level] > 0 ? (
                          <span key={level} className="inline-flex items-center gap-1">
                            <StatusBadge domain="severity" value={level} dot />
                            <span className="text-xs tabular-nums text-muted-foreground">{group[level]}</span>
                          </span>
                        ) : null)}
                        <span className="text-xs tabular-nums text-muted-foreground">{fmtTime(group.last_found_at)}</span>
                        {group.task_id !== null && (
                          <Button size="icon-sm" variant="ghost" asChild>
                            <Link href={`/function/tasks/detail?id=${group.task_id}`} aria-label={t("View task #{id}", { id: group.task_id })}>
                              <ArrowUpRightIcon />
                            </Link>
                          </Button>
                        )}
                      </div>
                    </div>
                  </CardHeader>
                  {groupOpen && (
                    <CardContent className="px-0">
                      {st.loading && !st.loaded ? (
                        <div className="flex min-h-36 items-center justify-center"><Spinner /></div>
                      ) : (
                        <>
                          <FindingsTable items={st.items} selectAllLabel={t("Select all on this page in this group")} {...rowProps} />
                          <TablePagination page={st.page} pageSize={st.pageSize} total={st.total}
                            onPageChange={(p) => void loadGroup(key, p, st.pageSize)}
                            onPageSizeChange={(n) => void loadGroup(key, 1, n)} />
                        </>
                      )}
                    </CardContent>
                  )}
                </Card>
              );
            })}
            {groups.length === 0 && (
              <Card><CardContent className="py-12 text-center text-sm text-muted-foreground">{t("No matching findings.")}</CardContent></Card>
            )}
            <TablePagination page={page} pageSize={pageSize} total={groupTotal} onPageChange={setPage}
              onPageSizeChange={(n) => { setPageSize(n); setPage(1); }} pageSizeOptions={[5, 10, 20]} />
          </div>
        )}
      </div>

      {retestFinding?.finding_id && (
        <FindingRetestDialog
          key={retestFinding.finding_id}
          findingId={retestFinding.finding_id}
          findingName={retestFinding.name || retestFinding.vulnclass || retestFinding.summary}
          onStarted={(retest) => {
            const fid = retestFinding.finding_id;
            if (!fid || retest.conversation_id == null || !["pending", "running"].includes(retest.status)) return;
            retestRefreshVersion.current++;
            setActiveRetests((cur) => ({
              ...cur,
              [fid]: { id: retest.id, finding_id: fid, conversation_id: retest.conversation_id!, status: retest.status === "pending" ? "pending" : "running" },
            }));
          }}
          onClose={() => setRetestFinding(null)}
        />
      )}

      <Dialog open={deepenFinding !== null} onOpenChange={(o) => { if (!o && !deepening) { setDeepenFinding(null); setDeepenDescription(""); } }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("Deepen exploitation")}</DialogTitle>
            <DialogDescription className="break-words">
              {t("A priority-10 worker intent will be created in the original task #{id} to run secondary verification based on this vulnerability:", { id: deepenFinding?.task_id ?? "" })}{" "}
              {deepenFinding?.name || deepenFinding?.vulnclass || deepenFinding?.summary}
            </DialogDescription>
          </DialogHeader>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="finding-deepen-description">{t("Exploitation description")}</FieldLabel>
              <Textarea id="finding-deepen-description" value={deepenDescription} onChange={(e) => setDeepenDescription(e.target.value)}
                maxLength={4000} disabled={deepening}
                placeholder={t("Describe the exploitation path to verify, boundary conditions, targets, or expected evidence")} />
              <FieldDescription className="flex justify-between gap-3">
                <span>{t("The new intent inherits this vulnerability's asset anchors.")}</span>
                <span className="shrink-0 tabular-nums">{deepenDescription.length} / 4000</span>
              </FieldDescription>
            </Field>
          </FieldGroup>
          <DialogFooter>
            <Button variant="outline" onClick={() => { setDeepenFinding(null); setDeepenDescription(""); }} disabled={deepening}>{t("Cancel")}</Button>
            <Button onClick={submitDeepen} disabled={deepening || !deepenDescription.trim()}>
              {deepening && <Spinner data-icon="inline-start" />}{t("Create deepen intent")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={exportOpen} onOpenChange={setExportOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("Export findings")}</DialogTitle>
            <DialogDescription>{t("Choose the export scope and format; the browser downloads the file automatically once generated.")}</DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-5 py-1">
            <div className="flex flex-col gap-2">
              <span className="text-xs text-muted-foreground">{t("Export scope")}</span>
              <RadioGroup value={exportScope} onValueChange={(v) => setExportScope(v as typeof exportScope)}>
                {([
                  ["filtered", t("Export the current filter results ({count} items)", { count: filteredTotal }), false],
                  ["all", t("Export all"), false],
                  ["selected", t("Export the {count} selected items", { count: selectedIds.size }), selectedIds.size === 0],
                ] as const).map(([val, label, disabled]) => (
                  <label key={val} htmlFor={`export-scope-${val}`} className={cn("flex items-center gap-2 text-sm", disabled && "text-muted-foreground")}>
                    <RadioGroupItem id={`export-scope-${val}`} value={val} disabled={disabled} /> {label}
                  </label>
                ))}
              </RadioGroup>
            </div>
            <div className="flex flex-col gap-2">
              <span className="text-xs text-muted-foreground">{t("Export format")}</span>
              <RadioGroup value={exportFormat} onValueChange={(v) => setExportFormat(v as typeof exportFormat)}>
                {([
                  ["md-single", t("Markdown summary report (a single .md file)")],
                  ["md-zip", t("Markdown per finding (one .md per vulnerability, packaged as .zip)")],
                  ["csv", t("CSV table (.csv)")],
                  ["json", "JSON (.json)"],
                ] as const).map(([val, label]) => (
                  <label key={val} htmlFor={`export-format-${val}`} className="flex items-center gap-2 text-sm">
                    <RadioGroupItem id={`export-format-${val}`} value={val} /> {label}
                  </label>
                ))}
              </RadioGroup>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setExportOpen(false)} disabled={exporting}>{t("Cancel")}</Button>
            <Button onClick={doExport} disabled={exporting || (exportScope === "selected" && selectedIds.size === 0)}>
              <DownloadIcon /> {exporting ? t("Exporting…") : t("Export")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
