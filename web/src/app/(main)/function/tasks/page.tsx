"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  DndContext, type DragEndEvent, DragOverlay, type DragStartEvent,
  KeyboardSensor, PointerSensor, useDraggable, useDroppable, useSensor, useSensors,
} from "@dnd-kit/core";
import {
  AlertTriangleIcon, ArchiveIcon, ArrowDownIcon, ArrowUpDownIcon, ArrowUpIcon, CheckIcon, ChevronRightIcon,
  ExternalLinkIcon, FolderIcon, FolderInputIcon, FolderPlusIcon, GlobeIcon, GripVerticalIcon,
  Link2Icon, ListIcon, Loader2Icon, MoreHorizontalIcon, NetworkIcon, PaperclipIcon, PauseIcon,
  PencilIcon, PinIcon, PinOffIcon, PlayIcon, PlusIcon, SaveIcon, SearchIcon,
  SlidersHorizontalIcon, SparklesIcon, StarIcon, TagsIcon, TargetIcon, Trash2Icon, TrashIcon, Undo2Icon, XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { AssetInterceptRulesEditor } from "@/components/asset-intercept-rules-editor";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { FolderPickerDialog } from "@/components/folder-picker-dialog";
import { MentionTextarea } from "@/components/mention-textarea";
import { RoleLLMSelectors, type TaskAgentRole } from "@/components/role-llm-selectors";
import { StatusBadge } from "@/components/status-badge";
import { TablePagination } from "@/components/table-pagination";
import { TaskLLMProfileChain } from "@/components/task-llm-profile-chain";
import { TaskTemplateControls } from "@/components/task-template-controls";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import {
  Combobox, ComboboxChip, ComboboxChips, ComboboxChipsInput, ComboboxContent,
  ComboboxEmpty, ComboboxItem, ComboboxList, ComboboxValue,
} from "@/components/ui/combobox";
import {
  Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader,
  DialogTitle, DialogTrigger,
} from "@/components/ui/dialog";
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator,
  DropdownMenuSub, DropdownMenuSubContent, DropdownMenuSubTrigger, DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import {
  Field, FieldContent, FieldDescription, FieldGroup, FieldLabel, FieldLegend, FieldSet,
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemMedia, ItemTitle } from "@/components/ui/item";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  Sheet, SheetClose, SheetContent, SheetDescription, SheetFooter, SheetHeader,
  SheetTitle, SheetTrigger,
} from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { applyTaskPreset, hasConfiguredLLM } from "@/lib/ux-helpers";
import {
  appendUploadsToBrief,
  type BriefTargetKind,
  extractBriefTargets,
  folderAliasFromPath,
  mergeReferenceDirs,
} from "@/lib/brief-extract";
import { fmtBytes, fmtTokens } from "@/lib/format";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { canPickDirectoriesNatively, pickDirectoriesNative, subscribeNativeDrop } from "@/lib/native-bridge";
import { createLatestRequestGate, setVisibleInterval } from "@/lib/polling";
import { type SortDirection, useStoredSortPreference } from "@/lib/sort-preference";
import { buildTaskGroups, parseCollapsedGroupKeys, type TaskViewMode, toggleCollapsedGroupKey } from "@/lib/task-groups";
import { parseTaskMaxWorkersInput } from "@/lib/task-workers";
import type {
  AssetInterceptRuleInput, ChatAttachment, Company, DeleteTaskOptions, DeleteTaskResult,
  LLMProfile, Task, TaskArchive, TaskArchiveState, TaskCategory, TaskCredentialInput, TaskStatus,
} from "@/lib/types";
import { cn } from "@/lib/utils";
import { NewGroupButton, TaskGroupHeaderRow } from "./_components/task-group-header-row";

const POLL_MS = 10_000;
const MAX_SOURCE_TASKS = 8;
const UNCATEGORIZED_VALUE = "uncategorized";
const TASK_VIEW_MODE_PREFERENCE_KEY = "artex_tasks_view_mode";
const TASK_COLLAPSED_GROUPS_KEY = "artex_tasks_collapsed_groups";
const TASK_SORT_PREFERENCE_KEY = "artex_task_list_sort";
const TASK_FILTER_PREFERENCE_KEY = "artex_task_list_filters";

type TaskSortField = "id" | "created" | "duration" | "status";
const TASK_SORT_FIELDS: readonly TaskSortField[] = ["id", "created", "duration", "status"];
const STATUS_ORDER: readonly TaskStatus[] = ["created", "queued", "running", "paused", "done", "failed", "timeout"];
const TASK_STATUS_RANK = new Map(STATUS_ORDER.map((status, index) => [status, index]));
const PAUSABLE_STATUSES = new Set<TaskStatus>(["created", "queued", "running"]);
const ARCHIVABLE_STATUSES = new Set<TaskStatus>(["paused", "done", "failed", "timeout"]);
const ARCHIVE_PROCESSING_STATES = new Set<TaskArchiveState>([
  "archive_queued", "archiving", "restore_queued", "restoring", "delete_queued", "deleting",
]);
const ARCHIVE_FAILED_STATES = new Set<TaskArchiveState>(["archive_failed", "restore_failed", "delete_failed"]);

function fmtDuration(sec: number): string {
  if (sec <= 0) return "—";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (d > 0) return t("{d}d {h}h", { d, h });
  if (h > 0) return t("{h}h {m}m", { h, m });
  if (m > 0) return t("{m}m {s}s", { m, s });
  return t("{s}s", { s });
}

function taskDuration(task: Task, nowSec: number): number {
  const start = task.created_unix ?? 0;
  if (!start) return 0;
  const end =
    task.status === "running"
      ? nowSec
      : task.completed_unix && task.completed_unix > 0
        ? task.completed_unix
        : (task.last_activity_unix ?? 0);
  return end > start ? end - start : 0;
}

type DeleteCounts = Omit<DeleteTaskResult, "deleted" | "cleanup_warning">;

function deleteDetails(r: DeleteCounts): string[] {
  const d: string[] = [];
  if (r.assets_deleted > 0) d.push(t("Deleted {count} assets", { count: r.assets_deleted }));
  if (r.assets_detached > 0) d.push(t("Detached {count} shared assets", { count: r.assets_detached }));
  if (r.traffic_deleted > 0) d.push(t("Deleted {count} traffic records", { count: r.traffic_deleted }));
  if (r.files_deleted) d.push(t("Deleted task files"));
  if (r.findings_deleted > 0) d.push(t("Deleted {count} findings", { count: r.findings_deleted }));
  if (r.llm_records_deleted > 0) d.push(t("Deleted {count} LLM request/response records", { count: r.llm_records_deleted }));
  return d;
}

function deleteSummary(r: DeleteTaskResult): string {
  const d = deleteDetails(r);
  return d.length > 0 ? t("Task deleted ({details})", { details: d.join(", ") }) : t("Task deleted");
}

function fmtDateTime(unix?: number): string {
  if (!unix || unix <= 0) return "—";
  const d = new Date(unix * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

const taskControlAction = (status: TaskStatus): "pause" | "resume" | null =>
  status === "paused" ? "resume" : PAUSABLE_STATUSES.has(status) ? "pause" : null;

const taskIsPinned = (task: Task): boolean => task.pinned ?? Boolean(task.pinned_at);
const compareTaskIDs = (l: string, r: string): number => l.localeCompare(r, undefined, { numeric: true, sensitivity: "base" });

function taskCreatedUnix(task: Task): number {
  if (task.created_unix) return task.created_unix;
  const parsed = Date.parse(task.created_at);
  return Number.isNaN(parsed) ? 0 : Math.floor(parsed / 1000);
}

function compareTasks(l: Task, r: Task, field: TaskSortField, dir: SortDirection, nowSec: number): number {
  const lp = taskIsPinned(l), rp = taskIsPinned(r);
  if (lp !== rp) return lp ? -1 : 1;
  if (lp && l.pinned_at !== r.pinned_at) return (r.pinned_at ?? "").localeCompare(l.pinned_at ?? "");
  let c = 0;
  if (field === "created") c = taskCreatedUnix(l) - taskCreatedUnix(r);
  else if (field === "duration") c = taskDuration(l, nowSec) - taskDuration(r, nowSec);
  else if (field === "status") c = (TASK_STATUS_RANK.get(l.status) ?? 0) - (TASK_STATUS_RANK.get(r.status) ?? 0);
  else c = compareTaskIDs(l.id, r.id);
  return c !== 0 ? (dir === "asc" ? c : -c) : -compareTaskIDs(l.id, r.id);
}

function archiveBlockReason(task: Task): string {
  if (task.queued) return t("Queued tasks must be paused first");
  if (!ARCHIVABLE_STATUSES.has(task.status)) return t("Running or unfinished tasks must be paused first");
  if (task.archive_blocked_by_task_id) {
    return t("The task is directly inherited by unarchived task #{id}; archive the dependent task first", {
      id: task.archive_blocked_by_task_id,
    });
  }
  return "";
}

function archiveStateLabel(state: TaskArchiveState): string {
  const labels: Record<TaskArchiveState, string> = {
    archive_queued: t("Archive queued"),
    archiving: t("Archiving"),
    archive_failed: t("Archive failed"),
    ready: t("Restorable"),
    restore_queued: t("Restore queued"),
    restoring: t("Restoring"),
    restore_failed: t("Restore failed"),
    delete_queued: t("Delete queued"),
    deleting: t("Deleting"),
    delete_failed: t("Delete failed"),
  };
  return labels[state];
}

const formatArchiveBytes = (bytes: number): string => (bytes <= 0 ? "—" : fmtBytes(bytes));
const archiveDataTotal = (a: TaskArchive): number => Object.values(a.data_counts).reduce((s, v) => s + (Number(v) || 0), 0);

function archiveCompressionLabel(a: TaskArchive): string {
  if (a.original_size <= 0 || a.compressed_size <= 0) return "—";
  const saved = Math.max(0, 100 - (a.compressed_size / a.original_size) * 100);
  return t("{size} · saves {percent}%", { size: formatArchiveBytes(a.compressed_size), percent: saved.toFixed(0) });
}

function archiveDate(value?: string): string {
  if (!value) return "—";
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString(intlLocale);
}

export default function TasksPage() {
  const router = useRouter();
  const [activeTab, setActiveTab] = React.useState("current");
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [categories, setCategories] = React.useState<TaskCategory[]>([]);
  const [categoriesLoaded, setCategoriesLoaded] = React.useState(false);
  const [query, setQuery] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState<TaskStatus | "all">("all");
  const [categoryFilter, setCategoryFilter] = React.useState("all");
  const [viewMode, setViewMode] = React.useState<TaskViewMode>("list");
  const [collapsedGroups, setCollapsedGroups] = React.useState<Set<string>>(() => new Set());
  const [viewHydrated, setViewHydrated] = React.useState(false);
  const [filtersHydrated, setFiltersHydrated] = React.useState(false);
  const [deleteTarget, setDeleteTarget] = React.useState<Task | null>(null);
  const [archiveTarget, setArchiveTarget] = React.useState<Task | null>(null);
  const [sortPreference, setSortPreference] = useStoredSortPreference(TASK_SORT_PREFERENCE_KEY, TASK_SORT_FIELDS, "id", "desc");
  const { field: sortField, direction: sortDirection } = sortPreference;
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(20);
  const [nowSec, setNowSec] = React.useState(() => Math.floor(Date.now() / 1000));
  const [batchControlling, setBatchControlling] = React.useState<"pause" | "resume" | null>(null);
  const [movingCategory, setMovingCategory] = React.useState(false);
  const [selectedIds, setSelectedIds] = React.useState<Set<string>>(() => new Set());
  const [createOpen, setCreateOpen] = React.useState(false);

  React.useEffect(() => {
    const raw = getLocalStorageValue(TASK_FILTER_PREFERENCE_KEY);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as { status?: unknown; category?: unknown };
        if (parsed.status === "all" || STATUS_ORDER.includes(parsed.status as TaskStatus)) {
          setStatusFilter(parsed.status as TaskStatus | "all");
        }
        if (typeof parsed.category === "string" && (parsed.category === "all" || parsed.category === UNCATEGORIZED_VALUE || /^\d+$/.test(parsed.category))) {
          setCategoryFilter(parsed.category);
        }
      } catch {}
    }
    setFiltersHydrated(true);
    const rawMode = getLocalStorageValue(TASK_VIEW_MODE_PREFERENCE_KEY);
    if (rawMode === "list" || rawMode === "grouped") setViewMode(rawMode);
    setCollapsedGroups(parseCollapsedGroupKeys(getLocalStorageValue(TASK_COLLAPSED_GROUPS_KEY)));
    setViewHydrated(true);
  }, []);

  React.useEffect(() => {
    if (filtersHydrated) setLocalStorageValue(TASK_FILTER_PREFERENCE_KEY, JSON.stringify({ status: statusFilter, category: categoryFilter }));
  }, [categoryFilter, filtersHydrated, statusFilter]);

  React.useEffect(() => {
    if (viewHydrated) setLocalStorageValue(TASK_VIEW_MODE_PREFERENCE_KEY, viewMode);
  }, [viewHydrated, viewMode]);

  React.useEffect(() => {
    if (viewHydrated) setLocalStorageValue(TASK_COLLAPSED_GROUPS_KEY, JSON.stringify([...collapsedGroups]));
  }, [collapsedGroups, viewHydrated]);

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return tasks.filter((item) => {
      if (statusFilter !== "all" && item.status !== statusFilter) return false;
      if (categoryFilter === UNCATEGORIZED_VALUE && item.category_id != null) return false;
      if (categoryFilter !== "all" && categoryFilter !== UNCATEGORIZED_VALUE && String(item.category_id) !== categoryFilter) return false;
      if (!q) return true;
      return (
        (item.name ?? "").toLowerCase().includes(q) ||
        (item.category_name ?? "").toLowerCase().includes(q) ||
        item.description.toLowerCase().includes(q) ||
        item.goal.toLowerCase().includes(q) ||
        item.id.toLowerCase().includes(q)
      );
    });
  }, [tasks, query, statusFilter, categoryFilter]);

  const sortNowSec = sortField === "duration" ? nowSec : 0;
  const ordered = React.useMemo(
    () => [...filtered].sort((l, r) => compareTasks(l, r, sortField, sortDirection, sortNowSec)),
    [filtered, sortDirection, sortField, sortNowSec],
  );

  const sortTasksBy = React.useCallback(
    (field: TaskSortField) =>
      setSortPreference((cur) => (cur.field !== field ? { field, direction: "desc" } : { field, direction: cur.direction === "asc" ? "desc" : "asc" })),
    [setSortPreference],
  );

  // biome-ignore lint/correctness/useExhaustiveDependencies: filters reset pagination
  React.useEffect(() => { setPage(1); }, [query, statusFilter, categoryFilter, sortField, sortDirection]);

  const paginated = React.useMemo(() => ordered.slice((page - 1) * pageSize, page * pageSize), [ordered, page, pageSize]);
  const taskGroups = React.useMemo(
    () => (viewMode !== "grouped" ? [] : buildTaskGroups(ordered, categories, { includeEmptyGroups: query.trim() === "" && statusFilter === "all", selectedCategoryFilter: categoryFilter })),
    [categories, categoryFilter, ordered, query, statusFilter, viewMode],
  );
  const toggleGroupCollapsed = React.useCallback((key: string) => setCollapsedGroups((prev) => toggleCollapsedGroupKey(prev, key)), []);

  React.useEffect(() => {
    setSelectedIds((prev) => {
      if (prev.size === 0) return prev;
      const live = new Set(tasks.map((item) => item.id));
      const next = new Set([...prev].filter((id) => live.has(id)));
      return next.size === prev.size ? prev : next;
    });
  }, [tasks]);

  const toggleSelectedMany = React.useCallback((ids: string[], checked: boolean) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      for (const id of ids) checked ? next.add(id) : next.delete(id);
      return next;
    });
  }, []);
  const toggleSelected = React.useCallback((id: string, checked: boolean) => toggleSelectedMany([id], checked), [toggleSelectedMany]);

  const visibleSelectionIds = React.useMemo(
    () => (viewMode === "grouped" ? ordered : paginated).map((item) => item.id),
    [ordered, paginated, viewMode],
  );
  const pageSelectedCount = React.useMemo(() => visibleSelectionIds.filter((id) => selectedIds.has(id)).length, [visibleSelectionIds, selectedIds]);
  const headerChecked: boolean | "indeterminate" =
    visibleSelectionIds.length > 0 && pageSelectedCount === visibleSelectionIds.length
      ? true
      : pageSelectedCount > 0
        ? "indeterminate"
        : false;
  const toggleSelectedPage = React.useCallback((checked: boolean) => toggleSelectedMany(visibleSelectionIds, checked), [toggleSelectedMany, visibleSelectionIds]);

  const lastRef = React.useRef<string>("");
  const [loadGate] = React.useState(createLatestRequestGate);

  const load = React.useCallback(
    async (opts?: { background?: boolean }) => {
      const seq = loadGate.begin(opts);
      if (seq === null) return;
      try {
        const r = await api.tasks();
        if (!loadGate.isCurrent(seq)) return;
        const next = r.tasks.map((item) => (item.id === r.active ? { ...item, active: true } : item));
        const sig = JSON.stringify(next);
        if (sig === lastRef.current) return;
        lastRef.current = sig;
        setTasks(next);
      } catch {
      } finally {
        loadGate.finish(seq);
      }
    },
    [loadGate],
  );

  const loadCategories = React.useCallback(() => {
    api.taskCategories().then((next) => { setCategories(next); setCategoriesLoaded(true); }).catch(() => {});
  }, []);

  React.useEffect(() => {
    void load();
    loadCategories();
    const stopPolling = setVisibleInterval(() => load({ background: true }), POLL_MS);
    return () => {
      stopPolling();
      loadGate.reset();
    };
  }, [load, loadCategories, loadGate]);

  const refreshCategoriesAndTasks = React.useCallback(() => {
    lastRef.current = "";
    loadCategories();
    void load();
  }, [load, loadCategories]);

  const applyTaskCategoryMove = React.useCallback(
    (taskID: string, category: TaskCategory | null) => {
      loadGate.reset();
      setTasks((cur) => {
        const next = cur.map((task) => (task.id === taskID ? { ...task, category_id: category?.id, category_name: category?.name } : task));
        lastRef.current = JSON.stringify(next);
        return next;
      });
      loadCategories();
    },
    [loadCategories, loadGate],
  );

  const moveTaskToCategory = React.useCallback(async (task: Task, category: TaskCategory | null) => {
    if (task.category_id === category?.id || (task.category_id == null && category == null)) return;
    try {
      await api.updateTaskCategory(task.id, category?.id);
      applyTaskCategoryMove(task.id, category);
      toast.success(t('Task #{id} moved to "{category}"', { id: task.id, category: category?.name ?? t("Uncategorized") }));
    } catch (error) {
      toast.error(t("Failed to move task: {error}", { error: (error as Error).message }));
    }
  }, [applyTaskCategoryMove]);

  const createGroupInline = React.useCallback(async (name: string): Promise<boolean> => {
    try {
      const created = await api.createTaskCategory(name);
      setViewMode("grouped");
      setCollapsedGroups((prev) => {
        const key = `cat:${created.id}`;
        if (!prev.has(key)) return prev;
        const next = new Set(prev);
        next.delete(key);
        return next;
      });
      toast.success(t("Category created"));
      refreshCategoriesAndTasks();
      return true;
    } catch (error) {
      toast.error(t("Failed to create category: {error}", { error: (error as Error).message }));
      return false;
    }
  }, [refreshCategoriesAndTasks]);

  const renameGroupInline = React.useCallback(async (categoryId: number, name: string): Promise<boolean> => {
    try {
      await api.renameTaskCategory(categoryId, name);
      toast.success(t("Category updated"));
      refreshCategoriesAndTasks();
      return true;
    } catch (error) {
      toast.error(t("Failed to update category: {error}", { error: (error as Error).message }));
      return false;
    }
  }, [refreshCategoriesAndTasks]);

  const deleteGroupInline = React.useCallback(async (categoryId: number): Promise<boolean> => {
    try {
      await api.deleteTaskCategory(categoryId);
      toast.success(t("Category deleted; its tasks moved to Uncategorized"));
      refreshCategoriesAndTasks();
      return true;
    } catch (error) {
      toast.error(t("Failed to delete category: {error}", { error: (error as Error).message }));
      return false;
    }
  }, [refreshCategoriesAndTasks]);

  React.useEffect(() => {
    if (!categoriesLoaded || categoryFilter === "all" || categoryFilter === UNCATEGORIZED_VALUE) return;
    if (!categories.some((c) => String(c.id) === categoryFilter)) setCategoryFilter("all");
  }, [categories, categoriesLoaded, categoryFilter]);

  const hasRunning = React.useMemo(() => tasks.some((item) => item.status === "running"), [tasks]);
  React.useEffect(() => {
    if (!hasRunning || sortField !== "duration") return;
    setNowSec(Math.floor(Date.now() / 1000));
    const i = setInterval(() => setNowSec(Math.floor(Date.now() / 1000)), 1000);
    return () => clearInterval(i);
  }, [hasRunning, sortField]);

  const deleteTask = React.useCallback(async (id: string, options: DeleteTaskOptions) => {
    try {
      const result = await api.deleteTask(id, options);
      if (result.cleanup_warning) {
        toast.warning(t("{summary}; some external data cleanup did not finish: {warning}", { summary: deleteSummary(result), warning: result.cleanup_warning }));
      } else {
        toast.success(deleteSummary(result));
      }
      load();
    } catch (e) {
      toast.error(t("Delete failed: {error}", { error: (e as Error).message }));
      throw e;
    }
  }, [load]);

  const controlTask = React.useCallback(async (id: string, action: "pause" | "resume") => {
    try {
      const r = await api.controlTask(id, action);
      toast.success(action === "pause" ? t("Task #{id} paused", { id }) : r.queued ? t("Task #{id} resumed, queued", { id }) : t("Task #{id} resumed", { id }));
    } catch (e) {
      toast.error(action === "pause" ? t("Pause failed: {error}", { error: (e as Error).message }) : t("Resume failed: {error}", { error: (e as Error).message }));
    } finally {
      lastRef.current = "";
      load();
    }
  }, [load]);

  const renameTask = React.useCallback(async (task: Task, name: string) => {
    try {
      await api.renameTask(task.id, name);
      toast.success(t("Task #{id} renamed", { id: task.id }));
      lastRef.current = "";
      load();
    } catch (error) {
      toast.error(t("Rename failed: {error}", { error: (error as Error).message }));
      throw error;
    }
  }, [load]);

  const toggleTaskPinned = React.useCallback(async (task: Task) => {
    const pinned = taskIsPinned(task);
    try {
      await api.pinTask(task.id, !pinned);
      toast.success(pinned ? t("Task #{id} unpinned", { id: task.id }) : t("Task #{id} pinned", { id: task.id }));
      lastRef.current = "";
      load();
    } catch (error) {
      toast.error(pinned ? t("Unpin failed: {error}", { error: (error as Error).message }) : t("Pin failed: {error}", { error: (error as Error).message }));
      throw error;
    }
  }, [load]);

  const queueTaskArchive = React.useCallback(async (task: Task) => {
    try {
      await api.archiveTask(task.id);
      toast.success(t("Task #{id} queued for archiving", { id: task.id }));
      setActiveTab("archived");
      lastRef.current = "";
      load();
    } catch (error) {
      toast.error(t("Archive failed: {error}", { error: (error as Error).message }));
      throw error;
    }
  }, [load]);

  const deleteTasks = React.useCallback(async (ids: string[], options: DeleteTaskOptions, onProgress: (done: number) => void) => {
    const total: DeleteCounts = { assets_deleted: 0, assets_detached: 0, traffic_deleted: 0, files_deleted: false, findings_deleted: 0, llm_records_deleted: 0 };
    const deleted: string[] = [];
    const failed: { id: string; message: string }[] = [];
    const warnings: string[] = [];
    for (const id of ids) {
      try {
        const r = await api.deleteTask(id, options);
        total.assets_deleted += r.assets_deleted;
        total.assets_detached += r.assets_detached;
        total.traffic_deleted += r.traffic_deleted;
        total.files_deleted = total.files_deleted || r.files_deleted;
        total.findings_deleted += r.findings_deleted;
        total.llm_records_deleted += r.llm_records_deleted;
        if (r.cleanup_warning) warnings.push(`#${id}: ${r.cleanup_warning}`);
        deleted.push(id);
      } catch (e) {
        failed.push({ id, message: (e as Error).message });
      }
      onProgress(deleted.length + failed.length);
    }
    if (deleted.length > 0) {
      setSelectedIds((prev) => { const next = new Set(prev); for (const id of deleted) next.delete(id); return next; });
      const d = deleteDetails(total);
      const summary = d.length > 0 ? t("Deleted {count} tasks ({details})", { count: deleted.length, details: d.join(", ") }) : t("Deleted {count} tasks", { count: deleted.length });
      if (warnings.length > 0) toast.warning(t("{summary}; some external data cleanup did not finish: {warning}", { summary, warning: warnings.join("; ") }));
      else toast.success(summary);
    }
    if (failed.length > 0) {
      const head = failed.slice(0, 3).map((f) => `#${f.id} (${f.message})`).join("; ");
      toast.error(failed.length > 3 ? t("{count} tasks failed to delete: {details} and more", { count: failed.length, details: head }) : t("{count} tasks failed to delete: {details}", { count: failed.length, details: head }));
    }
    load();
  }, [load]);

  const selectedTasks = React.useMemo(() => tasks.filter((item) => selectedIds.has(item.id)), [tasks, selectedIds]);
  const pausableTaskIDs = React.useMemo(() => selectedTasks.filter((item) => taskControlAction(item.status) === "pause").map((item) => item.id), [selectedTasks]);
  const resumableTaskIDs = React.useMemo(() => selectedTasks.filter((item) => taskControlAction(item.status) === "resume").map((item) => item.id), [selectedTasks]);
  const archivableTaskIDs = React.useMemo(() => selectedTasks.filter((item) => ARCHIVABLE_STATUSES.has(item.status) && !item.queued).map((item) => item.id), [selectedTasks]);

  const archiveSelectedTasks = React.useCallback(async () => {
    if (archivableTaskIDs.length === 0) return;
    try {
      const r = await api.archiveTasks(archivableTaskIDs);
      const ok = r.items.filter((i) => i.ok), bad = r.items.filter((i) => !i.ok);
      if (ok.length > 0) toast.success(t("Queued {count} tasks for archiving", { count: ok.length }));
      if (bad.length > 0) {
        toast.error(t("{count} tasks could not be archived: {details}", { count: bad.length, details: bad.slice(0, 3).map((i) => `#${i.id} (${i.error || t("state changed")})`).join("; ") }));
      }
      setSelectedIds(new Set());
      setActiveTab("archived");
      lastRef.current = "";
      load();
    } catch (error) {
      toast.error(t("Archive failed: {error}", { error: (error as Error).message }));
      throw error;
    }
  }, [archivableTaskIDs, load]);

  const controlSelectedTasks = React.useCallback(async (action: "pause" | "resume", ids: string[]) => {
    if (ids.length === 0 || batchControlling) return;
    if (ids.length > 100) { toast.error(t("You can control at most 100 tasks at once")); return; }
    setBatchControlling(action);
    try {
      const r = await api.controlTasksBatch(ids, action);
      const ok = r.items.filter((i) => i.ok), bad = r.items.filter((i) => !i.ok);
      if (ok.length > 0) {
        toast.success(
          action === "pause"
            ? t("Paused {count} tasks", { count: ok.length })
            : ok.some((i) => i.queued)
              ? t("Resumed {count} tasks, some tasks were queued", { count: ok.length })
              : t("Resumed {count} tasks", { count: ok.length }),
        );
      }
      if (bad.length > 0) {
        const details = bad.slice(0, 3).map((i) => `#${i.id} (${i.error || t("state changed")})`).join("; ");
        toast.error(bad.length > 3 ? t("{count} tasks failed: {details} and more", { count: bad.length, details }) : t("{count} tasks failed: {details}", { count: bad.length, details }));
      }
      lastRef.current = "";
      load();
    } catch (error) {
      toast.error(action === "pause" ? t("Bulk pause failed: {error}", { error: (error as Error).message }) : t("Bulk resume failed: {error}", { error: (error as Error).message }));
    } finally {
      setBatchControlling(null);
    }
  }, [batchControlling, load]);

  const moveSelectedTasksCategory = React.useCallback(async (categoryID?: number) => {
    const ids = [...selectedIds];
    if (ids.length === 0 || movingCategory) return;
    if (ids.length > 100) { toast.error(t("You can change the category of at most 100 tasks at once")); return; }
    setMovingCategory(true);
    try {
      const r = await api.updateTasksCategory(ids, categoryID);
      const ok = r.items.filter((i) => i.ok), bad = r.items.filter((i) => !i.ok);
      const target = r.category?.name ?? t("Uncategorized");
      if (ok.length > 0) { toast.success(t('Moved {count} tasks to "{target}"', { count: ok.length, target })); setSelectedIds(new Set()); }
      if (bad.length > 0) {
        const details = bad.slice(0, 3).map((i) => `#${i.id} (${i.error || t("task no longer exists")})`).join("; ");
        toast.error(bad.length > 3 ? t("{count} tasks could not be moved: {details} and more", { count: bad.length, details }) : t("{count} tasks could not be moved: {details}", { count: bad.length, details }));
      }
      refreshCategoriesAndTasks();
    } catch (error) {
      toast.error(t("Failed to change category: {error}", { error: (error as Error).message }));
    } finally {
      setMovingCategory(false);
    }
  }, [movingCategory, refreshCategoriesAndTasks, selectedIds]);

  const statusCounts = React.useMemo(() => {
    const c: Record<TaskStatus | "all", number> = { all: tasks.length, created: 0, queued: 0, running: 0, paused: 0, done: 0, failed: 0, timeout: 0 };
    for (const item of tasks) c[item.status] = (c[item.status] ?? 0) + 1;
    return c;
  }, [tasks]);

  const statusPills = React.useMemo(() => {
    const base: { value: TaskStatus | "all"; label: string; count: number }[] = [
      { value: "all", label: t("All"), count: statusCounts.all },
      { value: "running", label: t("Running"), count: statusCounts.running },
      { value: "paused", label: t("Paused"), count: statusCounts.paused },
      { value: "done", label: t("Completed"), count: statusCounts.done },
      { value: "failed", label: t("Failed"), count: statusCounts.failed },
    ];
    if (statusCounts.queued > 0 || statusFilter === "queued") base.splice(2, 0, { value: "queued", label: t("Queued"), count: statusCounts.queued });
    if (statusCounts.timeout > 0 || statusFilter === "timeout") base.push({ value: "timeout", label: t("Timed out"), count: statusCounts.timeout });
    if (statusCounts.created > 0 || statusFilter === "created") base.push({ value: "created", label: t("Created"), count: statusCounts.created });
    return base;
  }, [statusCounts, statusFilter]);

  const openTaskDetail = React.useCallback((id: string) => router.push(`/function/tasks/detail?id=${encodeURIComponent(id)}`), [router]);

  const renderTaskRow = (task: Task, hideCategoryBadge = false) => (
    <TaskRow
      key={task.id}
      task={task}
      nowSec={sortField === "duration" && task.status === "running" ? nowSec : 0}
      categories={categories}
      hideCategoryBadge={hideCategoryBadge}
      onOpen={openTaskDetail}
      onRequestDelete={setDeleteTarget}
      onRequestArchive={setArchiveTarget}
      onControl={controlTask}
      onRename={renameTask}
      onTogglePinned={toggleTaskPinned}
      onMoveCategory={moveTaskToCategory}
      selected={selectedIds.has(task.id)}
      onSelectedChange={toggleSelected}
    />
  );

  const isZeroTasks = tasks.length === 0 && (viewMode !== "grouped" || categories.length === 0);
  const hasActiveFilters = query.trim() !== "" || categoryFilter !== "all" || statusFilter !== "all";
  const showEmptyState =
    isZeroTasks ||
    (viewMode === "list" && filtered.length === 0) ||
    (viewMode === "grouped" && taskGroups.length === 0);

  return (
    <Tabs value={activeTab} onValueChange={setActiveTab} className="gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-xl font-semibold tracking-tight">{t("Tasks")}</h1>
        <TabsList>
          <TabsTrigger value="current">{t("Current tasks")}</TabsTrigger>
          <TabsTrigger value="archived">{t("Archived")}</TabsTrigger>
        </TabsList>
      </div>
      <TabsContent value="current">
        <Card>
          <CardContent className="flex flex-col gap-3 px-0 pt-5">
            <div className="flex flex-wrap items-center gap-2 px-4 lg:px-6">
              <div className="relative w-full sm:max-w-xs">
                <SearchIcon className="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2" />
                <Input placeholder={t("Search description / goal / ID")} value={query} onChange={(e) => setQuery(e.target.value)} className="pl-8" />
                {query && (
                  <button type="button" onClick={() => setQuery("")} aria-label={t("Clear search")} className="text-muted-foreground hover:text-foreground absolute top-1/2 right-2 -translate-y-1/2">
                    <XIcon className="size-4" />
                  </button>
                )}
              </div>
              <Select value={categoryFilter} onValueChange={setCategoryFilter}>
                <SelectTrigger className="w-40"><SelectValue placeholder={t("Task category")} /></SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    <SelectItem value="all">{t("All categories")}</SelectItem>
                    <SelectItem value={UNCATEGORIZED_VALUE}>{t("Uncategorized")}</SelectItem>
                    {categories.map((c) => <SelectItem key={c.id} value={String(c.id)}>{c.name}</SelectItem>)}
                  </SelectGroup>
                </SelectContent>
              </Select>
              <div className="inline-flex items-center rounded-md border bg-muted/40 p-0.5" role="group" aria-label={t("Grouped")}>
                {(["list", "grouped"] as const).map((mode) => (
                  <button
                    key={mode}
                    type="button"
                    onClick={() => setViewMode(mode)}
                    aria-pressed={viewMode === mode}
                    className={cn(
                      "inline-flex h-7 items-center gap-1.5 rounded px-2 text-xs font-medium transition-colors",
                      viewMode === mode ? "bg-background text-foreground shadow-2xs" : "text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {mode === "list" ? <ListIcon className="size-3.5" /> : <FolderIcon className="size-3.5" />}
                    {mode === "list" ? t("List") : t("Grouped")}
                  </button>
                ))}
              </div>
              <NewGroupButton onCreate={createGroupInline} />
              <ConcurrencySettingsDialog />
              <CategoryManagementSheet categories={categories} tasks={tasks} onChanged={refreshCategoriesAndTasks} onTaskMoved={applyTaskCategoryMove} />
              <CreateTaskSheet open={createOpen} onOpenChange={setCreateOpen} tasks={tasks} categories={categories} onCreated={refreshCategoriesAndTasks} onCategoriesChanged={refreshCategoriesAndTasks} />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 px-4 lg:px-6">
              <div className="flex flex-wrap items-center gap-1" role="tablist" aria-label={t("Status")}>
                {statusPills.map((pill) => {
                  const active = statusFilter === pill.value;
                  return (
                    <button
                      key={pill.value}
                      type="button"
                      role="tab"
                      aria-selected={active}
                      onClick={() => setStatusFilter(pill.value)}
                      className={cn(
                        "inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium transition-colors",
                        active ? "bg-primary text-primary-foreground shadow-2xs" : "bg-muted/60 text-muted-foreground hover:bg-muted hover:text-foreground",
                      )}
                    >
                      <span>{pill.label}</span>
                      <span className={cn("rounded-full px-1.5 py-0.2 text-[10px] tabular-nums", active ? "bg-primary-foreground/20 text-primary-foreground" : "bg-background/80 text-muted-foreground")}>
                        {pill.count}
                      </span>
                    </button>
                  );
                })}
              </div>
              <span className="text-muted-foreground text-xs tabular-nums">{t("{shown}/{total} tasks", { shown: filtered.length, total: tasks.length })}</span>
            </div>

            {selectedIds.size > 0 && (
              <div className="mx-4 flex flex-wrap items-center gap-2 rounded-md border bg-muted/40 px-3 py-2 lg:mx-6">
                <span className="text-xs font-medium tabular-nums">{t("{count} selected", { count: selectedIds.size })}</span>
                <Button size="sm" variant="ghost" onClick={() => setSelectedIds(new Set())}>{t("Clear selection")}</Button>
                <div className="ml-auto flex flex-wrap items-center gap-2">
                  {pausableTaskIDs.length > 0 && (
                    <Button size="sm" variant="outline" disabled={batchControlling !== null} onClick={() => void controlSelectedTasks("pause", pausableTaskIDs)}>
                      {batchControlling === "pause" ? <Spinner data-icon="inline-start" /> : <PauseIcon data-icon="inline-start" />}
                      {t("Pause {count}", { count: pausableTaskIDs.length })}
                    </Button>
                  )}
                  {resumableTaskIDs.length > 0 && (
                    <Button size="sm" variant="outline" disabled={batchControlling !== null} onClick={() => void controlSelectedTasks("resume", resumableTaskIDs)}>
                      {batchControlling === "resume" ? <Spinner data-icon="inline-start" /> : <PlayIcon data-icon="inline-start" />}
                      {t("Resume {count}", { count: resumableTaskIDs.length })}
                    </Button>
                  )}
                  {archivableTaskIDs.length > 0 && (
                    <ArchiveConfirmDialog
                      count={archivableTaskIDs.length}
                      onConfirm={archiveSelectedTasks}
                      trigger={<Button size="sm" variant="outline"><ArchiveIcon data-icon="inline-start" />{t("Archive {count}", { count: archivableTaskIDs.length })}</Button>}
                    />
                  )}
                  <MoveTasksCategoryDialog categories={categories} count={selectedIds.size} moving={movingCategory} onMove={moveSelectedTasksCategory} />
                  <BulkDeleteTasksDialog ids={[...selectedIds]} onDelete={deleteTasks} />
                </div>
              </div>
            )}

            {showEmptyState ? (
              <Empty className="mx-4 border py-14 lg:mx-6">
                <EmptyHeader>
                  <EmptyMedia variant="icon">
                    {isZeroTasks ? <TargetIcon /> : <SearchIcon />}
                  </EmptyMedia>
                  <EmptyTitle>{isZeroTasks ? t("No tasks yet") : t("No matching tasks.")}</EmptyTitle>
                  <EmptyDescription>
                    {isZeroTasks
                      ? t("Start a task with a URL, IP, or local folder. ARTEX maps the target and verifies findings automatically.")
                      : t("Try adjusting your search or status filters.")}
                  </EmptyDescription>
                </EmptyHeader>
                <EmptyContent>
                  {isZeroTasks ? (
                    <Button size="sm" onClick={() => setCreateOpen(true)}>
                      <PlusIcon /> {t("New task")}
                    </Button>
                  ) : hasActiveFilters ? (
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        setQuery("");
                        setCategoryFilter("all");
                        setStatusFilter("all");
                      }}
                    >
                      {t("Clear filters")}
                    </Button>
                  ) : null}
                </EmptyContent>
              </Empty>
            ) : (
              <Table className="**:data-[slot='table-cell']:px-4 **:data-[slot='table-head']:px-4">
                <TableHeader className="[&_tr]:border-t">
                  <TableRow>
                    <TableHead className="w-10">
                      <Checkbox checked={headerChecked} onCheckedChange={(c) => toggleSelectedPage(c === true)} aria-label={t("Select all tasks on this page")} />
                    </TableHead>
                    <SortableTaskHead field="id" label={t("Task")} activeField={sortField} direction={sortDirection} onSort={sortTasksBy} />
                    <SortableTaskHead field="status" label={t("Status")} activeField={sortField} direction={sortDirection} className="w-40" onSort={sortTasksBy} />
                    <TableHead className="w-28">{t("Progress")}</TableHead>
                    <TableHead className="w-32" title={t("Critical / High / Medium / Low")}>{t("Findings")}</TableHead>
                    <SortableTaskHead field="duration" label={t("Runtime")} activeField={sortField} direction={sortDirection} align="right" className="w-36" onSort={sortTasksBy} />
                    <TableHead className="w-24 text-right">{t("Actions")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {viewMode === "grouped"
                    ? taskGroups.map((group) => {
                        const isCollapsed = collapsedGroups.has(group.key);
                        return (
                          <React.Fragment key={group.key}>
                            <TaskGroupHeaderRow
                              group={group}
                              collapsed={isCollapsed}
                              selectedIds={selectedIds}
                              onToggleCollapse={toggleGroupCollapsed}
                              onToggleSelectGroup={toggleSelectedMany}
                              onRenameGroup={renameGroupInline}
                              onDeleteGroup={deleteGroupInline}
                            />
                            {!isCollapsed &&
                              (group.tasks.length > 0 ? (
                                group.tasks.map((task) => renderTaskRow(task, true))
                              ) : (
                                <TableRow className="hover:bg-transparent">
                                  <TableCell colSpan={7} className="py-3 pl-12 text-xs text-muted-foreground">{t("No tasks in this group yet")}</TableCell>
                                </TableRow>
                              ))}
                          </React.Fragment>
                        );
                      })
                    : paginated.map((task) => renderTaskRow(task))}
                </TableBody>
              </Table>
            )}
            {viewMode === "list" && (
              <TablePagination page={page} pageSize={pageSize} total={filtered.length} onPageChange={setPage} onPageSizeChange={(s) => { setPageSize(s); setPage(1); }} />
            )}
          </CardContent>
        </Card>
        <DeleteTaskDialog task={deleteTarget} onOpenChange={(o) => !o && setDeleteTarget(null)} onDelete={deleteTask} />
        <ControlledArchiveConfirmDialog task={archiveTarget} onOpenChange={(o) => !o && setArchiveTarget(null)} onConfirm={queueTaskArchive} />
      </TabsContent>
      <TabsContent value="archived">
        <TaskArchivesPanel onChanged={load} />
      </TabsContent>
    </Tabs>
  );
}

function SortableTaskHead({
  field, label, activeField, direction, align = "left", className, onSort,
}: {
  field: TaskSortField; label: string; activeField: TaskSortField; direction: SortDirection;
  align?: "left" | "right"; className?: string; onSort: (field: TaskSortField) => void;
}) {
  const active = activeField === field;
  const ariaSort: React.AriaAttributes["aria-sort"] = !active ? "none" : direction === "asc" ? "ascending" : "descending";
  const actionLabel = !active
    ? t("Sort by {label} descending", { label })
    : direction === "asc"
      ? t("{label} is currently ascending; click to toggle sort direction", { label })
      : t("{label} is currently descending; click to toggle sort direction", { label });
  const icon = !active ? (
    <ArrowUpDownIcon className="size-3.5 opacity-40 transition-opacity group-hover/sort:opacity-100" />
  ) : direction === "asc" ? (
    <ArrowUpIcon className="size-3.5" />
  ) : (
    <ArrowDownIcon className="size-3.5" />
  );
  return (
    <TableHead className={className} aria-sort={ariaSort}>
      <button type="button" className={cn("group/sort inline-flex h-full w-full items-center gap-1 outline-none focus-visible:underline", align === "right" && "justify-end")} aria-label={actionLabel} onClick={() => onSort(field)}>
        <span>{label}</span>
        {icon}
      </button>
    </TableHead>
  );
}

function ConcurrencySettingsDialog() {
  const [open, setOpen] = React.useState(false);
  const [enabled, setEnabled] = React.useState(false);
  const [limit, setLimit] = React.useState("5");
  const [loading, setLoading] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    if (!open) return;
    setLoading(true);
    api.settings().then((s) => { setEnabled(!!s.task_concurrency_enabled); setLimit(String(s.task_concurrency_limit ?? 5)); }).catch(() => {}).finally(() => setLoading(false));
  }, [open]);

  async function save() {
    const nextLimit = Math.max(1, Math.floor(Number(limit) || 5));
    setSaving(true);
    try {
      await api.setSettings({ task_concurrency_enabled: enabled, task_concurrency_limit: nextLimit });
      toast.success(enabled ? t("Concurrency limit enabled: at most {count} tasks can run simultaneously", { count: nextLimit }) : t("Task concurrency limit disabled"));
      setOpen(false);
    } catch (error) {
      toast.error(t("Save failed: {error}", { error: (error as Error).message }));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button size="sm" variant="outline" className="ml-auto" aria-label={t("Task concurrency settings")}>
          <SlidersHorizontalIcon /> {t("Concurrency")}
        </Button>
      </DialogTrigger>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{t("Task concurrency limit")}</DialogTitle>
          <DialogDescription>
            {t("Limit how many tasks can run simultaneously. Once the limit is reached, new tasks queue in creation order and start automatically as slots free up.")}
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-5 py-2">
          <div className="flex items-center justify-between gap-4">
            <div className="grid gap-1">
              <Label htmlFor="task-concurrency-enabled">{t("Limit concurrent tasks")}</Label>
              <span className="text-muted-foreground text-xs">{t("Off by default (unlimited)")}</span>
            </div>
            <Switch id="task-concurrency-enabled" checked={enabled} onCheckedChange={setEnabled} disabled={loading} />
          </div>
          {enabled && (
            <div className="grid gap-2">
              <Label htmlFor="task-concurrency-limit">{t("Max concurrent tasks")}</Label>
              <Input id="task-concurrency-limit" type="number" min={1} className="w-32" value={limit} onChange={(e) => setLimit(e.target.value)} disabled={loading} />
            </div>
          )}
        </div>
        <DialogFooter>
          <DialogClose asChild><Button variant="outline">{t("Cancel")}</Button></DialogClose>
          <Button onClick={save} disabled={loading || saving}>{saving && <Loader2Icon className="animate-spin" />} {t("Save")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

const LiveTaskDuration = React.memo(function LiveTaskDuration({ task, forcedNowSec }: { task: Task; forcedNowSec: number }) {
  const [localNow, setLocalNow] = React.useState(() => Math.floor(Date.now() / 1000));
  const live = task.status === "running" && forcedNowSec === 0;
  React.useEffect(() => {
    if (!live) return;
    setLocalNow(Math.floor(Date.now() / 1000));
    const id = setInterval(() => setLocalNow(Math.floor(Date.now() / 1000)), 1000);
    return () => clearInterval(id);
  }, [live]);
  const secs = taskDuration(task, forcedNowSec || localNow);
  if (secs <= 0) return <span className="text-muted-foreground">—</span>;
  return <span className={task.status === "running" ? "text-foreground" : "text-muted-foreground"}>{fmtDuration(secs)}</span>;
});

const TaskRow = React.memo(function TaskRow({
  task, nowSec, categories, hideCategoryBadge = false, onOpen, onRequestDelete, onRequestArchive,
  onControl, onRename, onTogglePinned, onMoveCategory, selected, onSelectedChange,
}: {
  task: Task; nowSec: number; categories: TaskCategory[]; hideCategoryBadge?: boolean;
  onOpen: (id: string) => void; onRequestDelete: (task: Task) => void; onRequestArchive: (task: Task) => void;
  onControl: (id: string, action: "pause" | "resume") => Promise<void>;
  onRename: (task: Task, name: string) => Promise<void>; onTogglePinned: (task: Task) => Promise<void>;
  onMoveCategory: (task: Task, category: TaskCategory | null) => Promise<void>;
  selected: boolean; onSelectedChange: (id: string, checked: boolean) => void;
}) {
  const pinned = taskIsPinned(task);
  const archiveReason = archiveBlockReason(task);
  const subtitle = (task.goal || task.description || "").trim();
  const goalsTotal = typeof task.goals_total === "number" ? task.goals_total : 0;
  const goalsMet = task.goals_met ?? 0;
  const goalsPct = goalsTotal > 0 ? Math.min(100, Math.round((goalsMet / goalsTotal) * 100)) : 0;
  const totalTokens = task.tokens ? task.tokens.input_tokens + task.tokens.output_tokens : 0;
  const f = task.findings;
  const findingPills = f
    ? [
        { n: f.critical, code: "C", cls: "bg-rose-500/15 text-rose-600 dark:text-rose-400" },
        { n: f.high, code: "H", cls: "bg-red-500/15 text-red-600 dark:text-red-400" },
        { n: f.medium, code: "M", cls: "bg-amber-500/15 text-amber-600 dark:text-amber-400" },
        { n: f.low, code: "L", cls: "bg-slate-500/15 text-slate-600 dark:text-slate-400" },
      ].filter((p) => p.n > 0)
    : [];

  return (
    <TableRow
      className="group cursor-pointer border-border/60"
      data-state={selected ? "selected" : undefined}
      onClick={(e) => { if (!(e.target as HTMLElement | null)?.closest("a, button, input, [role='checkbox'], [role='menuitem']")) onOpen(task.id); }}
    >
      <TableCell>
        <Checkbox checked={selected} onCheckedChange={(c) => onSelectedChange(task.id, c === true)} aria-label={t("Select task {id}", { id: task.id })} />
      </TableCell>
      <TableCell className="max-w-md py-3">
        <div className="flex min-w-0 flex-col gap-1">
          <div className="flex min-w-0 items-center gap-1.5">
            <TaskNameEditor task={task} onRename={onRename} />
            <code className="bg-muted text-muted-foreground shrink-0 rounded px-1.5 py-0.5 font-mono text-[10px]">#{task.id}</code>
            {!hideCategoryBadge && task.category_name && (
              <Badge variant="outline" className="h-5 max-w-28 shrink-0 truncate px-1.5 text-[10px] font-normal">{task.category_name}</Badge>
            )}
            {task.active && <StarIcon className="size-3.5 shrink-0 fill-amber-400 text-amber-400" />}
            {pinned && <PinIcon className="text-primary size-3.5 shrink-0" aria-label={t("Pinned")} />}
          </div>
          {subtitle && <p className="text-muted-foreground line-clamp-1 text-xs" title={subtitle}>{subtitle}</p>}
        </div>
      </TableCell>
      <TableCell>
        <div className="flex flex-wrap items-center gap-1.5">
          <StatusBadge domain="task" value={task.status} endReason={task.end_reason} dot />
          {task.in_flight && task.in_flight > 0 ? (
            <span className="inline-flex items-center gap-1 rounded-md bg-blue-500/10 px-1.5 py-0.5 text-[11px] font-medium tabular-nums text-blue-600 dark:text-blue-400" title={t("Running workers")}>
              <span className="size-1.5 motion-safe:animate-pulse rounded-full bg-blue-500" />
              {task.in_flight}
            </span>
          ) : null}
        </div>
      </TableCell>
      <TableCell>
        {goalsTotal > 0 ? (
          <div className="flex items-center gap-2">
            <Progress value={goalsPct} className="h-1.5 w-14" />
            <span className="text-muted-foreground text-xs tabular-nums">{goalsMet}/{goalsTotal}</span>
          </div>
        ) : (
          <span className="text-muted-foreground text-xs">—</span>
        )}
      </TableCell>
      <TableCell>
        {findingPills.length === 0 ? (
          <span className="text-muted-foreground text-xs">—</span>
        ) : (
          <div className="flex flex-wrap items-center gap-1" title={t("Critical / High / Medium / Low")}>
            {findingPills.map((p) => (
              <span key={p.code} className={cn("inline-flex items-center rounded px-1.5 py-0.5 text-[11px] font-medium tabular-nums", p.cls)}>
                {p.n}{p.code}
              </span>
            ))}
          </div>
        )}
      </TableCell>
      <TableCell className="text-right whitespace-nowrap">
        <div className="flex flex-col items-end gap-0.5">
          <div className="flex items-center gap-1.5 text-xs tabular-nums">
            <LiveTaskDuration task={task} forcedNowSec={nowSec} />
            {task.tokens && totalTokens > 0 && (
              <span
                className="text-muted-foreground rounded bg-muted/70 px-1 py-0.2 text-[10px]"
                title={t("Input {input} · Cache {cache} · Output {output}", { input: task.tokens.input_tokens, cache: task.tokens.cache_read_tokens, output: task.tokens.output_tokens })}
              >
                {fmtTokens(totalTokens)}
              </span>
            )}
          </div>
          <span className="text-muted-foreground text-[11px] tabular-nums">{fmtDateTime(task.created_unix)}</span>
        </div>
      </TableCell>
      <TableCell className="text-right">
        <div className="flex items-center justify-end gap-0.5">
          <TaskControlButton task={task} onControl={onControl} />
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button size="icon" variant="ghost" aria-label={t("Actions")} title={t("Actions")}><MoreHorizontalIcon /></Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-44">
              <DropdownMenuItem onSelect={() => onOpen(task.id)}><ExternalLinkIcon />{t("Open task")}</DropdownMenuItem>
              <DropdownMenuItem onSelect={() => void onTogglePinned(task)}>{pinned ? <PinOffIcon /> : <PinIcon />}{pinned ? t("Unpin") : t("Pin")}</DropdownMenuItem>
              <DropdownMenuSub>
                <DropdownMenuSubTrigger><FolderInputIcon />{t("Move to group")}</DropdownMenuSubTrigger>
                <DropdownMenuSubContent className="w-52">
                  <DropdownMenuItem onSelect={() => void onMoveCategory(task, null)} className="flex items-center justify-between gap-2">
                    <span className="truncate text-muted-foreground">{t("Uncategorized")}</span>
                    {task.category_id == null && <CheckIcon className="size-3.5 shrink-0 text-primary" />}
                  </DropdownMenuItem>
                  {categories.length > 0 && <DropdownMenuSeparator />}
                  {categories.length === 0 ? (
                    <DropdownMenuItem disabled>{t("No groups yet")}</DropdownMenuItem>
                  ) : (
                    categories.map((category) => (
                      <DropdownMenuItem key={category.id} onSelect={() => void onMoveCategory(task, category)} className="flex items-center justify-between gap-2">
                        <span className="truncate">{category.name}</span>
                        {task.category_id === category.id && <CheckIcon className="size-3.5 shrink-0 text-primary" />}
                      </DropdownMenuItem>
                    ))
                  )}
                </DropdownMenuSubContent>
              </DropdownMenuSub>
              <DropdownMenuItem disabled={Boolean(archiveReason)} title={archiveReason || undefined} onSelect={() => !archiveReason && onRequestArchive(task)}>
                <ArchiveIcon />{t("Archive")}
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem variant="destructive" onSelect={() => onRequestDelete(task)}><Trash2Icon />{t("Delete")}</DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </TableCell>
    </TableRow>
  );
});

function TaskNameEditor({ task, onRename }: { task: Task; onRename: (task: Task, name: string) => Promise<void> }) {
  const [editing, setEditing] = React.useState(false);
  const [name, setName] = React.useState(task.name ?? "");
  const [saving, setSaving] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement>(null);
  const cancelOnBlurRef = React.useRef(false);

  React.useEffect(() => { if (!editing) setName(task.name ?? ""); }, [editing, task.name]);

  async function finishEditing() {
    if (cancelOnBlurRef.current) { cancelOnBlurRef.current = false; setName(task.name ?? ""); setEditing(false); return; }
    const next = name.trim();
    if (!next || next === task.name?.trim()) { setName(task.name ?? ""); setEditing(false); return; }
    setSaving(true);
    try {
      await onRename(task, next);
      setEditing(false);
    } catch {
      requestAnimationFrame(() => inputRef.current?.focus());
    } finally {
      setSaving(false);
    }
  }

  if (editing) {
    return (
      <div className="flex min-w-0 items-center gap-1">
        <Input
          ref={inputRef}
          value={name}
          maxLength={200}
          autoFocus
          disabled={saving}
          aria-label={t("Task #{id} name", { id: task.id })}
          className="h-7 min-w-28 max-w-48 px-2 font-medium"
          onFocus={(e) => e.currentTarget.select()}
          onChange={(e) => setName(e.target.value)}
          onBlur={() => void finishEditing()}
          onKeyDown={(e) => {
            if (e.key === "Enter") { e.preventDefault(); e.currentTarget.blur(); }
            else if (e.key === "Escape") { e.preventDefault(); cancelOnBlurRef.current = true; e.currentTarget.blur(); }
          }}
        />
        {saving && <Spinner className="shrink-0" />}
      </div>
    );
  }

  return (
    <div className="flex min-w-0 items-center gap-1">
      <Link
        href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}
        className="min-w-0 truncate rounded-sm hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        title={task.name?.trim() ? task.name : task.description}
      >
        {task.name?.trim() ? task.name : <span className="text-muted-foreground">{t("Unnamed")}</span>}
      </Link>
      <Button
        type="button"
        variant="ghost"
        size="icon-xs"
        className="shrink-0 opacity-100 transition-opacity [@media(hover:hover)]:opacity-0 [@media(hover:hover)]:group-focus-within:opacity-100 [@media(hover:hover)]:group-hover:opacity-100"
        aria-label={t("Rename task #{id}", { id: task.id })}
        title={t("Rename")}
        onClick={() => { setName(task.name ?? ""); setEditing(true); }}
      >
        <PencilIcon />
      </Button>
    </div>
  );
}

function TaskControlButton({ task, onControl }: { task: Task; onControl: (id: string, action: "pause" | "resume") => Promise<void> }) {
  const [pending, setPending] = React.useState(false);
  const action = taskControlAction(task.status);
  const label = action === "resume" ? t("Resume task") : t("Pause task");
  return (
    <Button
      size="icon"
      variant="ghost"
      aria-label={label}
      title={action ? label : t("Cannot pause or resume in this state")}
      disabled={!action || pending}
      onClick={async () => {
        if (!action) return;
        setPending(true);
        try { await onControl(task.id, action); } finally { setPending(false); }
      }}
    >
      {pending ? <Loader2Icon className="animate-spin" /> : action === "resume" ? <PlayIcon /> : <PauseIcon />}
    </Button>
  );
}

function ArchiveConfirmDialog({ count, trigger, onConfirm }: { count: number; trigger: React.ReactNode; onConfirm: () => Promise<void> }) {
  const [open, setOpen] = React.useState(false);
  const [pending, setPending] = React.useState(false);
  return (
    <>
      <span onClick={() => setOpen(true)}>{trigger}</span>
      <ConfirmDialog
        open={open}
        onOpenChange={(n) => !pending && setOpen(n)}
        title={count === 1 ? t("Archive task") : t("Archive {count} tasks", { count })}
        description={t('Archiving stops task scheduling and compresses the graph, LLM history, files, and exclusive assets and traffic into local cold storage. Once archived, a task can be restored from "Archived".')}
        busy={pending}
        confirmLabel={<>{pending && <Spinner data-icon="inline-start" />}{t("Confirm archive")}</>}
        onConfirm={async () => {
          setPending(true);
          try { await onConfirm(); setOpen(false); } catch {} finally { setPending(false); }
        }}
      />
    </>
  );
}

function ControlledArchiveConfirmDialog({ task, onOpenChange, onConfirm }: { task: Task | null; onOpenChange: (open: boolean) => void; onConfirm: (task: Task) => Promise<void> }) {
  const [pending, setPending] = React.useState(false);
  return (
    <ConfirmDialog
      open={Boolean(task)}
      onOpenChange={(n) => !pending && onOpenChange(n)}
      title={task ? t("Archive task #{id}?", { id: task.id }) : t("Archive task")}
      description={t('Archiving stops task scheduling and compresses the graph, LLM history, files, and exclusive assets and traffic into local cold storage. Once archived, a task can be restored from "Archived".')}
      busy={pending}
      disabled={!task}
      confirmLabel={<>{pending && <Spinner data-icon="inline-start" />}{t("Confirm archive")}</>}
      onConfirm={async () => {
        if (!task) return;
        setPending(true);
        try { await onConfirm(task); onOpenChange(false); } catch {} finally { setPending(false); }
      }}
    />
  );
}

function ArchiveStateBadge({ state }: { state: TaskArchiveState }) {
  const variant = ARCHIVE_FAILED_STATES.has(state)
    ? "destructive"
    : ARCHIVE_PROCESSING_STATES.has(state)
      ? "default"
      : state === "ready"
        ? "secondary"
        : "outline";
  return <Badge variant={variant}>{archiveStateLabel(state)}</Badge>;
}

function ArchiveDeleteDialog({ archives, onConfirm, trigger }: { archives: TaskArchive[]; onConfirm: () => Promise<void>; trigger: React.ReactNode }) {
  const [open, setOpen] = React.useState(false);
  const [pending, setPending] = React.useState(false);
  const rows = archives.reduce((s, a) => s + archiveDataTotal(a), 0);
  const bytes = archives.reduce((s, a) => s + a.compressed_size, 0);
  return (
    <>
      <span onClick={() => setOpen(true)}>{trigger}</span>
      <ConfirmDialog
        open={open}
        onOpenChange={(n) => !pending && setOpen(n)}
        title={t("Permanently delete {count} task archives?", { count: archives.length })}
        description={t("About {size} of archive packages and {rows} related data snapshots will be permanently deleted. This action cannot be undone.", {
          size: formatArchiveBytes(bytes),
          rows: rows.toLocaleString(intlLocale),
        })}
        destructive
        busy={pending}
        confirmLabel={<>{pending && <Spinner data-icon="inline-start" />}{t("Delete permanently")}</>}
        onConfirm={async () => {
          setPending(true);
          try { await onConfirm(); setOpen(false); } catch {} finally { setPending(false); }
        }}
      />
    </>
  );
}

const ARCHIVE_STATE_FILTER_KEYS: TaskArchiveState[] = [
  "archive_queued", "archiving", "ready", "restore_queued", "restoring",
  "delete_queued", "deleting", "archive_failed", "restore_failed", "delete_failed",
];

function TaskArchivesPanel({ onChanged }: { onChanged: () => void }) {
  const [archives, setArchives] = React.useState<TaskArchive[]>([]);
  const [query, setQuery] = React.useState("");
  const [debouncedQuery, setDebouncedQuery] = React.useState("");
  const [stateFilter, setStateFilter] = React.useState("all");
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(20);
  const [total, setTotal] = React.useState(0);
  const [selected, setSelected] = React.useState<Set<number>>(() => new Set());
  const [loading, setLoading] = React.useState(true);
  const pendingRestoreIDs = React.useRef(new Set<number>());
  const [loadGate] = React.useState(createLatestRequestGate);

  React.useEffect(() => {
    const trimmed = query.trim();
    if (trimmed === debouncedQuery) return;
    const timer = setTimeout(() => { setDebouncedQuery(trimmed); setPage(1); }, 300);
    return () => clearTimeout(timer);
  }, [query, debouncedQuery]);

  const load = React.useCallback(
    async (opts?: { background?: boolean }) => {
      const seq = loadGate.begin(opts);
      if (seq === null) return;
      try {
        const result = await api.taskArchives({
          page,
          size: pageSize,
          q: debouncedQuery,
          state: stateFilter === "all" ? undefined : stateFilter,
        });
        if (!loadGate.isCurrent(seq)) return;
        setArchives(result.items);
        setTotal(result.total);
        setSelected((cur) => {
          const visible = new Set(result.items.map((a) => a.id));
          return new Set([...cur].filter((id) => visible.has(id)));
        });
        const pending = [...pendingRestoreIDs.current];
        if (pending.length > 0) {
          const states = await Promise.allSettled(pending.map((id) => api.taskArchive(id)));
          if (!loadGate.isCurrent(seq)) return;
          let restored = false;
          states.forEach((st, idx) => {
            if (st.status === "rejected" && st.reason instanceof Error && st.reason.message.includes("archive not found")) {
              pendingRestoreIDs.current.delete(pending[idx]);
              restored = true;
            }
          });
          if (restored) onChanged();
        }
      } catch (error) {
        if (!loadGate.isCurrent(seq)) return;
        if (!opts?.background) {
          toast.error(t("Failed to load the archive list: {error}", { error: (error as Error).message }));
        }
      } finally {
        if (loadGate.finish(seq)) {
          setLoading(false);
        }
      }
    },
    [debouncedQuery, loadGate, onChanged, page, pageSize, stateFilter],
  );

  React.useEffect(() => {
    void load();
    const stopPolling = setVisibleInterval(() => load({ background: true }), 2_000);
    return () => {
      stopPolling();
      loadGate.reset();
    };
  }, [load, loadGate]);

  const selectable = React.useMemo(() => archives.filter((a) => !ARCHIVE_PROCESSING_STATES.has(a.state)), [archives]);
  const selectedArchives = React.useMemo(() => archives.filter((a) => selected.has(a.id)), [archives, selected]);
  const restorable = selectedArchives.filter((a) => a.state === "ready" || a.state === "restore_failed");
  const deletable = selectedArchives.filter((a) => a.state === "ready" || a.state === "delete_failed");
  const selectedAll = selectable.length > 0 && selectable.every((a) => selected.has(a.id));
  const selectedSome = selectable.some((a) => selected.has(a.id));

  const afterAction = React.useCallback(() => { setSelected(new Set()); void load(); onChanged(); }, [load, onChanged]);

  async function restoreMany(items: TaskArchive[]) {
    try {
      const result = items.length === 1
        ? { items: [{ id: String(items[0].id), ok: true, queued: true, archive_id: (await api.restoreTaskArchive(items[0].id)).id }] }
        : await api.restoreTaskArchives(items.map((a) => a.id));
      const ok = result.items.filter((i) => i.ok).length;
      const bad = result.items.length - ok;
      for (const item of result.items) {
        const aid = Number(item.archive_id ?? item.id);
        if (item.ok && Number.isSafeInteger(aid) && aid > 0) pendingRestoreIDs.current.add(aid);
      }
      if (ok > 0) toast.success(t("Queued {count} tasks for restore", { count: ok }));
      if (bad > 0) toast.error(t("{count} tasks could not be restored", { count: bad }));
      afterAction();
    } catch (error) {
      toast.error(t("Restore failed: {error}", { error: (error as Error).message }));
    }
  }

  async function deleteMany(items: TaskArchive[]) {
    try {
      const result = items.length === 1
        ? { items: [{ id: String(items[0].id), ok: true, queued: true, archive_id: (await api.deleteTaskArchive(items[0].id)).id }] }
        : await api.deleteTaskArchives(items.map((a) => a.id));
      const ok = result.items.filter((i) => i.ok).length;
      const bad = result.items.length - ok;
      if (ok > 0) toast.success(t("Queued {count} archives for permanent deletion", { count: ok }));
      if (bad > 0) toast.error(t("{count} archives could not be deleted", { count: bad }));
      afterAction();
    } catch (error) {
      toast.error(t("Permanent delete failed: {error}", { error: (error as Error).message }));
      throw error;
    }
  }

  async function retry(a: TaskArchive) {
    try {
      if (a.state === "archive_failed") await api.archiveTask(String(a.task_id));
      if (a.state === "restore_failed") await api.restoreTaskArchive(a.id);
      if (a.state === "delete_failed") await api.deleteTaskArchive(a.id);
      toast.success(t("Re-queued for processing"));
      afterAction();
    } catch (error) {
      toast.error(t("Retry failed: {error}", { error: (error as Error).message }));
    }
  }

  return (
    <Card>
      <CardContent className="flex flex-col gap-4 px-0 pt-6">
        <div className="flex flex-wrap items-center gap-2 px-4 lg:px-6">
          <div className="relative w-full sm:max-w-xs">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input value={query} onChange={(e) => setQuery(e.target.value)} placeholder={t("Search task name / description / ID")} className="pl-8" />
          </div>
          <Select value={stateFilter} onValueChange={(v) => { setStateFilter(v); setPage(1); }}>
            <SelectTrigger className="w-36"><SelectValue placeholder={t("State")} /></SelectTrigger>
            <SelectContent>
              <SelectGroup>
                <SelectItem value="all">{t("All statuses")}</SelectItem>
                {ARCHIVE_STATE_FILTER_KEYS.map((k) => <SelectItem key={k} value={k}>{archiveStateLabel(k)}</SelectItem>)}
              </SelectGroup>
            </SelectContent>
          </Select>
          <span className="text-muted-foreground text-xs tabular-nums">{t("{count} archives", { count: total })}</span>
          {selectedArchives.length > 0 && (
            <>
              <span className="text-xs tabular-nums">{t("{count} selected", { count: selectedArchives.length })}</span>
              {restorable.length > 0 && (
                <Button size="sm" variant="outline" onClick={() => void restoreMany(restorable)}>
                  <Undo2Icon data-icon="inline-start" />{t("Restore {count}", { count: restorable.length })}
                </Button>
              )}
              {deletable.length > 0 && (
                <ArchiveDeleteDialog
                  archives={deletable}
                  onConfirm={() => deleteMany(deletable)}
                  trigger={<Button size="sm" variant="destructive"><Trash2Icon data-icon="inline-start" />{t("Permanently delete {count}", { count: deletable.length })}</Button>}
                />
              )}
            </>
          )}
        </div>
        {loading ? (
          <div className="flex justify-center py-20"><Spinner /></div>
        ) : archives.length === 0 ? (
          <Empty className="mx-4 border border-dashed lg:mx-6">
            <EmptyHeader>
              <EmptyTitle>{t("No task archives")}</EmptyTitle>
              <EmptyDescription>{t("Paused or terminal tasks can be archived from the current task list.")}</EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : (
          <Table className="**:data-[slot='table-cell']:px-4 **:data-[slot='table-head']:px-4">
            <TableHeader className="[&_tr]:border-t">
              <TableRow>
                <TableHead className="w-10">
                  <Checkbox
                    checked={selectedAll || (selectedSome ? "indeterminate" : false)}
                    onCheckedChange={(c) => setSelected(c === true ? new Set(selectable.map((a) => a.id)) : new Set())}
                    aria-label={t("Select the archives on this page")}
                  />
                </TableHead>
                <TableHead>{t("Task")}</TableHead>
                <TableHead>{t("Original status")}</TableHead>
                <TableHead>{t("Category")}</TableHead>
                <TableHead>{t("Archived at")}</TableHead>
                <TableHead>{t("Compressed size")}</TableHead>
                <TableHead>{t("Data records")}</TableHead>
                <TableHead className="min-w-44">{t("State")}</TableHead>
                <TableHead className="text-right">{t("Actions")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {archives.map((a) => {
                const processing = ARCHIVE_PROCESSING_STATES.has(a.state);
                const canRestore = a.state === "ready" || a.state === "restore_failed";
                const canDelete = a.state === "ready" || a.state === "delete_failed";
                return (
                  <TableRow key={a.id} data-state={selected.has(a.id) ? "selected" : undefined}>
                    <TableCell>
                      <Checkbox
                        checked={selected.has(a.id)}
                        disabled={processing}
                        onCheckedChange={(c) => setSelected((cur) => { const next = new Set(cur); c === true ? next.add(a.id) : next.delete(a.id); return next; })}
                        aria-label={t("Select task archive #{id}", { id: a.task_id })}
                      />
                    </TableCell>
                    <TableCell className="max-w-sm">
                      <div className="flex min-w-0 flex-col gap-0.5">
                        <span className="truncate font-medium">{a.task_name || a.task_description || t("Task #{id}", { id: a.task_id })}</span>
                        <span className="text-muted-foreground truncate text-xs">#{a.task_id} · {a.task_description}</span>
                      </div>
                    </TableCell>
                    <TableCell><StatusBadge domain="task" value={a.original_status} dot /></TableCell>
                    <TableCell className="text-muted-foreground">{a.category_name || t("Uncategorized")}</TableCell>
                    <TableCell className="text-muted-foreground whitespace-nowrap text-xs">{archiveDate(a.archived_at || a.requested_at)}</TableCell>
                    <TableCell className="whitespace-nowrap text-xs" title={t("Before compression: {size}", { size: formatArchiveBytes(a.original_size) })}>
                      {archiveCompressionLabel(a)}
                    </TableCell>
                    <TableCell className="text-xs tabular-nums">{archiveDataTotal(a).toLocaleString(intlLocale)}</TableCell>
                    <TableCell>
                      <div className="flex min-w-0 flex-col gap-1.5">
                        <ArchiveStateBadge state={a.state} />
                        {processing && <Progress value={a.progress} />}
                        {a.error && <p className="text-destructive text-xs [overflow-wrap:anywhere]">{a.error}</p>}
                        {[...new Set(a.warnings ?? [])].map((w) => <p key={w} className="text-amber-700 text-xs [overflow-wrap:anywhere] dark:text-amber-400">{w}</p>)}
                        <span className="text-muted-foreground text-xs">{t(a.phase)} · {a.progress}%</span>
                      </div>
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex justify-end gap-0.5">
                        {ARCHIVE_FAILED_STATES.has(a.state) && (
                          <Button size="icon" variant="ghost" onClick={() => void retry(a)} aria-label={t("Retry archive operation")} title={t("Retry")}><Undo2Icon /></Button>
                        )}
                        {canRestore && (
                          <Button size="icon" variant="ghost" onClick={() => void restoreMany([a])} aria-label={t("Restore task")} title={t("Restore task")}><Undo2Icon /></Button>
                        )}
                        {canDelete && (
                          <ArchiveDeleteDialog
                            archives={[a]}
                            onConfirm={() => deleteMany([a])}
                            trigger={<Button size="icon" variant="ghost" aria-label={t("Permanently delete archive")} title={t("Permanently delete")}><Trash2Icon /></Button>}
                          />
                        )}
                      </div>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
        <TablePagination page={page} pageSize={pageSize} total={total} onPageChange={setPage} onPageSizeChange={(s) => { setPageSize(s); setPage(1); }} />
      </CardContent>
    </Card>
  );
}

const emptyDeleteOptions = (): DeleteTaskOptions => ({
  delete_assets: false, delete_traffic: false, delete_files: false, delete_findings: false, delete_llm_records: false,
});

const DELETE_OPTION_KEYS: (keyof DeleteTaskOptions)[] = [
  "delete_assets", "delete_traffic", "delete_files", "delete_findings", "delete_llm_records",
];

function DeleteOptionFields({
  idPrefix, options, onOptionsChange, disabled,
}: {
  idPrefix: string; options: DeleteTaskOptions; onOptionsChange: React.Dispatch<React.SetStateAction<DeleteTaskOptions>>; disabled: boolean;
}) {
  const selectedCount = DELETE_OPTION_KEYS.filter((k) => options[k]).length;
  const allChecked: boolean | "indeterminate" = selectedCount === DELETE_OPTION_KEYS.length ? true : selectedCount > 0 ? "indeterminate" : false;
  const items: [keyof DeleteTaskOptions, string, string, string][] = [
    ["delete_assets", "assets", t("Related assets"), t("Delete assets that belong only to this task; shared assets are only detached from the current task.")],
    ["delete_traffic", "traffic", t("Related traffic"), t("Deleted by the related assets' exact hostnames; traffic of shared hosts still referenced by other tasks is kept.")],
    ["delete_files", "files", t("Task files"), t("Delete uploaded files, command output, and other artifacts in the task's working directory.")],
    ["delete_findings", "findings", t("Related findings"), t("Permanently delete the standalone finding records and finding reports produced by this task.")],
    ["delete_llm_records", "llm-records", t("LLM request/response records"), t("Permanently delete the LLM requests, responses, tokens, and error details recorded for this task.")],
  ];

  return (
    <FieldSet disabled={disabled}>
      <FieldLegend variant="label">{t("Also clean up related data")}</FieldLegend>
      <FieldGroup className="gap-3">
        <Field orientation="horizontal">
          <Checkbox
            id={`delete-all-${idPrefix}`}
            checked={allChecked}
            onCheckedChange={(c) => {
              const v = c === true;
              onOptionsChange({ delete_assets: v, delete_traffic: v, delete_files: v, delete_findings: v, delete_llm_records: v });
            }}
          />
          <FieldContent>
            <FieldLabel htmlFor={`delete-all-${idPrefix}`}>{t("Delete all")}</FieldLabel>
            <FieldDescription>{t("Check every related data type below, including assets, traffic, files, findings, and LLM request/response records.")}</FieldDescription>
          </FieldContent>
        </Field>
        {items.map(([key, slug, label, desc]) => (
          <Field key={key} orientation="horizontal">
            <Checkbox
              id={`delete-${slug}-${idPrefix}`}
              checked={options[key]}
              onCheckedChange={(c) => onOptionsChange((cur) => ({ ...cur, [key]: c === true }))}
            />
            <FieldContent>
              <FieldLabel htmlFor={`delete-${slug}-${idPrefix}`}>{label}</FieldLabel>
              <FieldDescription>{desc}</FieldDescription>
            </FieldContent>
          </Field>
        ))}
      </FieldGroup>
    </FieldSet>
  );
}

function DeleteTaskDialog({
  task, onOpenChange, onDelete,
}: {
  task: Task | null; onOpenChange: (open: boolean) => void; onDelete: (id: string, options: DeleteTaskOptions) => Promise<void>;
}) {
  const [deleting, setDeleting] = React.useState(false);
  const [options, setOptions] = React.useState<DeleteTaskOptions>(emptyDeleteOptions);
  React.useEffect(() => { if (task) setOptions(emptyDeleteOptions()); }, [task]);

  return (
    <ConfirmDialog
      open={Boolean(task)}
      onOpenChange={(n) => !deleting && onOpenChange(n)}
      title={task ? t("Delete task #{id}?", { id: task.id }) : t("Delete task")}
      description={
        task?.description
          ? t("“{description}” will be permanently deleted together with its execution records and exploration graph.", {
              description: task.description.length > 80 ? `${task.description.slice(0, 80)}…` : task.description,
            })
          : t("This task will be permanently deleted together with its execution records and exploration graph.")
      }
      destructive
      busy={deleting}
      disabled={!task}
      confirmLabel={<>{deleting && <Spinner data-icon="inline-start" />}{deleting ? t("Deleting") : t("Delete")}</>}
      onConfirm={async () => {
        if (!task) return;
        setDeleting(true);
        try { await onDelete(task.id, options); onOpenChange(false); } finally { setDeleting(false); }
      }}
    >
      {task && <DeleteOptionFields idPrefix={task.id} options={options} onOptionsChange={setOptions} disabled={deleting} />}
    </ConfirmDialog>
  );
}

function MoveTasksCategoryDialog({
  categories, count, moving, onMove,
}: {
  categories: TaskCategory[]; count: number; moving: boolean; onMove: (categoryID?: number) => Promise<void>;
}) {
  const [open, setOpen] = React.useState(false);
  const [target, setTarget] = React.useState(UNCATEGORIZED_VALUE);

  return (
    <Dialog open={open} onOpenChange={(n) => { if (!moving) { setOpen(n); if (n) setTarget(UNCATEGORIZED_VALUE); } }}>
      <DialogTrigger asChild>
        <Button size="sm" variant="outline"><FolderInputIcon data-icon="inline-start" /> {t("Change category")}</Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("Change the category of {count} selected tasks", { count })}</DialogTitle>
          <DialogDescription>
            {t('The target category applies to all selected tasks; choosing "Uncategorized" moves them out of their current category.')}
          </DialogDescription>
        </DialogHeader>
        <Field>
          <FieldLabel htmlFor="bulk-category">{t("Target category")}</FieldLabel>
          <Select value={target} onValueChange={setTarget} disabled={moving}>
            <SelectTrigger id="bulk-category" className="w-full"><SelectValue placeholder={t("Select a category")} /></SelectTrigger>
            <SelectContent>
              <SelectGroup>
                <SelectItem value={UNCATEGORIZED_VALUE}>{t("Uncategorized")}</SelectItem>
                {categories.map((c) => <SelectItem key={c.id} value={String(c.id)}>{c.name}</SelectItem>)}
              </SelectGroup>
            </SelectContent>
          </Select>
          {categories.length === 0 && <FieldDescription>{t('No categories yet; create one in "Category management" first.')}</FieldDescription>}
        </Field>
        <DialogFooter>
          <DialogClose asChild><Button variant="outline" disabled={moving}>{t("Cancel")}</Button></DialogClose>
          <Button disabled={moving} onClick={() => void onMove(target === UNCATEGORIZED_VALUE ? undefined : Number(target)).then(() => setOpen(false))}>
            {moving && <Spinner data-icon="inline-start" />}{t("Move")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function BulkDeleteTasksDialog({
  ids, onDelete,
}: {
  ids: string[]; onDelete: (ids: string[], options: DeleteTaskOptions, onProgress: (done: number) => void) => Promise<void>;
}) {
  const [open, setOpen] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);
  const [done, setDone] = React.useState(0);
  const [options, setOptions] = React.useState<DeleteTaskOptions>(emptyDeleteOptions);

  return (
    <>
      <Button size="sm" variant="outline" onClick={() => { setOptions(emptyDeleteOptions()); setDone(0); setOpen(true); }}>
        <Trash2Icon className="text-destructive" /> {t("Delete selected {count}", { count: ids.length })}
      </Button>
      <ConfirmDialog
        open={open}
        onOpenChange={(n) => !deleting && setOpen(n)}
        title={t("Delete {count} selected tasks?", { count: ids.length })}
        description={t("The execution records and exploration graphs of these tasks will be permanently deleted; the cleanup options below apply to all selected tasks.")}
        destructive
        busy={deleting}
        confirmLabel={
          <>
            {deleting && <Spinner data-icon="inline-start" />}
            {deleting ? t("Deleting {done}/{total}", { done, total: ids.length }) : t("Delete {count} tasks", { count: ids.length })}
          </>
        }
        onConfirm={async () => {
          setDeleting(true);
          setDone(0);
          try { await onDelete(ids, options, setDone); setOpen(false); } finally { setDeleting(false); }
        }}
      >
        <div className="max-h-[55vh] space-y-3 overflow-y-auto">
          <div className="text-muted-foreground flex flex-wrap gap-1 text-xs">
            {ids.slice(0, 30).map((id) => <code key={id} className="bg-muted rounded px-1.5 py-0.5 font-mono">#{id}</code>)}
            {ids.length > 30 && <span className="self-center">{t("…{count} in total", { count: ids.length })}</span>}
          </div>
          <DeleteOptionFields idPrefix="bulk" options={options} onOptionsChange={setOptions} disabled={deleting} />
        </div>
      </ConfirmDialog>
    </>
  );
}

function SourceTaskPicker({
  tasks, value, onValueChange, portalContainer,
}: {
  tasks: Task[]; value: string[]; onValueChange: (v: string[]) => void; portalContainer?: React.RefObject<HTMLElement | null>;
}) {
  const byID = React.useMemo(() => new Map(tasks.map((item) => [item.id, item])), [tasks]);
  const taskIDs = React.useMemo(() => tasks.map((item) => item.id), [tasks]);
  const atLimit = value.length >= MAX_SOURCE_TASKS;

  return (
    <Combobox
      items={taskIDs}
      itemToStringValue={(id) => { const item = byID.get(id); return item ? `${item.id} ${item.description} ${item.goal}` : id; }}
      multiple
      value={value}
      onValueChange={(next) => onValueChange(next.slice(0, MAX_SOURCE_TASKS))}
    >
      <ComboboxChips>
        <ComboboxValue>{value.map((id) => <ComboboxChip key={id}>#{id}</ComboboxChip>)}</ComboboxValue>
        <ComboboxChipsInput id="source-tasks" placeholder={atLimit ? t("Link up to {count} tasks", { count: MAX_SOURCE_TASKS }) : t("Search task ID, description, or goal")} disabled={atLimit} />
      </ComboboxChips>
      <ComboboxContent portalContainer={portalContainer}>
        <ComboboxEmpty>{t("No matching tasks")}</ComboboxEmpty>
        <ComboboxList>
          {(id) => {
            const item = byID.get(id);
            return (
              <ComboboxItem key={id} value={id} disabled={atLimit && !value.includes(id)}>
                <div className="flex min-w-0 flex-1 items-center gap-2">
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm font-medium">#{id} · {item?.description ?? t("Unknown task")}</p>
                    {item?.goal && <p className="text-muted-foreground truncate text-xs">{item.goal}</p>}
                  </div>
                  {item && <StatusBadge domain="task" value={item.status} endReason={item.end_reason} />}
                </div>
              </ComboboxItem>
            );
          }}
        </ComboboxList>
      </ComboboxContent>
    </Combobox>
  );
}

function CategoryPicker({
  categories, value, onValueChange, onCategoryCreated, portalContainer,
}: {
  categories: TaskCategory[]; value?: number; onValueChange: (id?: number) => void;
  onCategoryCreated: () => void; portalContainer?: React.RefObject<HTMLElement | null>;
}) {
  const [inputValue, setInputValue] = React.useState("");
  const [creating, setCreating] = React.useState(false);
  const [localExtra, setLocalExtra] = React.useState<TaskCategory[]>([]);

  const allCategories = React.useMemo(() => {
    const byID = new Map<number, TaskCategory>();
    for (const c of categories) byID.set(c.id, c);
    for (const c of localExtra) if (!byID.has(c.id)) byID.set(c.id, c);
    return [...byID.values()];
  }, [categories, localExtra]);

  const byID = React.useMemo(() => new Map(allCategories.map((c) => [String(c.id), c])), [allCategories]);
  const categoryIDs = React.useMemo(() => allCategories.map((c) => String(c.id)), [allCategories]);
  const selectedIDs = value != null ? [String(value)] : [];
  const trimmed = inputValue.trim();
  const lower = trimmed.toLowerCase();
  const matchCount = trimmed ? allCategories.filter((c) => c.name.toLowerCase().includes(lower)).length : allCategories.length;

  const createAndSelect = async () => {
    if (!trimmed || creating) return;
    const existing = allCategories.find((c) => c.name.toLowerCase() === lower);
    if (existing) { onValueChange(existing.id); setInputValue(""); return; }
    setCreating(true);
    try {
      const created = await api.createTaskCategory(trimmed);
      setLocalExtra((prev) => [...prev, created]);
      onValueChange(created.id);
      setInputValue("");
      onCategoryCreated();
      toast.success(t('Category "{name}" created', { name: created.name }));
    } catch (e) {
      toast.error(t("Failed to create category: {error}", { error: (e as Error).message }));
    } finally {
      setCreating(false);
    }
  };

  return (
    <Combobox
      items={categoryIDs}
      itemToStringValue={(id) => byID.get(id)?.name ?? id}
      multiple
      value={selectedIDs}
      onValueChange={(next: string[]) => { const last = next[next.length - 1]; onValueChange(last ? Number(last) : undefined); setInputValue(""); }}
      inputValue={inputValue}
      onInputValueChange={setInputValue}
    >
      <ComboboxChips>
        <ComboboxValue>{selectedIDs.map((id) => <ComboboxChip key={id}>{byID.get(id)?.name ?? t("Unknown category")}</ComboboxChip>)}</ComboboxValue>
        <ComboboxChipsInput
          id="task-category"
          placeholder={selectedIDs.length ? "" : t("Search categories, or type a new name and press Enter to create")}
          onKeyDown={(e) => { if (e.key === "Enter" && matchCount === 0 && trimmed) { e.preventDefault(); void createAndSelect(); } }}
        />
      </ComboboxChips>
      <ComboboxContent portalContainer={portalContainer}>
        <ComboboxList>{(id: string) => <ComboboxItem key={id} value={id}>{byID.get(id)?.name ?? id}</ComboboxItem>}</ComboboxList>
        {matchCount === 0 && (trimmed ? (
          <button type="button" disabled={creating} onClick={() => void createAndSelect()} className="flex w-full items-center gap-2 px-2 py-2 text-left text-sm hover:bg-accent hover:text-accent-foreground disabled:opacity-50">
            {creating ? <Spinner className="size-4" /> : <PlusIcon className="size-4" />}
            {t('Create category "{name}"', { name: trimmed })}
          </button>
        ) : (
          <div className="px-2 py-2 text-sm text-muted-foreground">{t("Type a name to search or create a category")}</div>
        ))}
      </ComboboxContent>
    </Combobox>
  );
}

function companyScopeSummary(company: Company): string {
  const rows = company.scope ?? [];
  if (rows.length === 0) return t("No asset scope configured");
  const labels: Record<string, string> = { domain: t("Domain"), ip: "IP", cidr: "CIDR", icp: "ICP", keyword: t("Keyword") };
  const preview = rows.slice(0, 3).map((r) => `${labels[r.kind] ?? r.kind}: ${r.raw || r.value || r.domain || r.net || ""}`);
  const more = rows.length > preview.length ? ` · ${t("{count} more", { count: rows.length - preview.length })}` : "";
  return `${preview.join(" · ")}${more}`;
}

function CompanyPicker({
  companies, value, onValueChange, portalContainer,
}: {
  companies: Company[]; value: number[]; onValueChange: (v: number[]) => void; portalContainer?: React.RefObject<HTMLElement | null>;
}) {
  const byID = React.useMemo(() => new Map(companies.map((c) => [String(c.id), c])), [companies]);
  const companyIDs = React.useMemo(() => companies.map((c) => String(c.id)), [companies]);
  const selectedIDs = React.useMemo(() => value.map(String), [value]);

  return (
    <Combobox
      items={companyIDs}
      itemToStringValue={(id) => { const c = byID.get(id); return c ? `${c.name} ${companyScopeSummary(c)}` : id; }}
      multiple
      value={selectedIDs}
      onValueChange={(next) => onValueChange(next.map(Number).filter(Number.isFinite))}
    >
      <ComboboxChips>
        <ComboboxValue>{selectedIDs.map((id) => <ComboboxChip key={id}>{byID.get(id)?.name ?? t("Company #{id}", { id })}</ComboboxChip>)}</ComboboxValue>
        <ComboboxChipsInput id="task-companies" placeholder={t("Search company name or asset scope")} />
      </ComboboxChips>
      <ComboboxContent portalContainer={portalContainer}>
        <ComboboxEmpty>{t("No matching companies")}</ComboboxEmpty>
        <ComboboxList>
          {(id) => {
            const c = byID.get(id);
            return (
              <ComboboxItem key={id} value={id}>
                <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                  <div className="flex min-w-0 items-center gap-2">
                    <span className="min-w-0 flex-1 truncate font-medium">{c?.name ?? t("Company #{id}", { id })}</span>
                    <span className="text-muted-foreground shrink-0 text-xs tabular-nums">{t("{count} assets", { count: c?.asset_count ?? 0 })}</span>
                  </div>
                  {c && <span className="text-muted-foreground truncate text-xs" title={companyScopeSummary(c)}>{companyScopeSummary(c)}</span>}
                </div>
              </ComboboxItem>
            );
          }}
        </ComboboxList>
      </ComboboxContent>
    </Combobox>
  );
}

type CategoryManagementView = number | "uncategorized" | "new";

function CategoryDropTarget({
  value, name, count, selected, disabled, onSelect,
}: {
  value: string; name: string; count: number; selected: boolean; disabled: boolean; onSelect: () => void;
}) {
  const { isOver, setNodeRef } = useDroppable({ id: `category:${value}`, disabled });
  return (
    <button
      ref={setNodeRef}
      type="button"
      className={cn(
        "min-w-0 rounded-md border border-transparent px-2.5 py-2 text-left transition-colors",
        selected ? "bg-accent text-accent-foreground" : "hover:bg-accent/50",
        isOver && "border-primary bg-primary/10 text-foreground",
      )}
      onClick={onSelect}
    >
      <span className="block truncate font-medium text-sm">{name}</span>
      <span className="block truncate text-muted-foreground text-xs">{isOver ? t("Release to move") : t("{count} tasks", { count })}</span>
    </button>
  );
}

function DraggableCategoryTask({ task, disabled, moving }: { task: Task; disabled: boolean; moving: boolean }) {
  const { attributes, isDragging, listeners, setNodeRef } = useDraggable({ id: `task:${task.id}`, disabled });
  return (
    <Item ref={setNodeRef} variant="outline" size="sm" className={cn(isDragging && "opacity-40")}>
      <ItemMedia className="group-has-data-[slot=item-description]/item:self-center group-has-data-[slot=item-description]/item:translate-y-0">
        {moving ? (
          <Spinner />
        ) : (
          <Button type="button" size="icon-xs" variant="ghost" className="touch-none cursor-grab active:cursor-grabbing" disabled={disabled} {...listeners} {...attributes} aria-label={t("Drag task #{id}", { id: task.id })} title={t("Drag task")}>
            <GripVerticalIcon />
          </Button>
        )}
      </ItemMedia>
      <ItemContent className="min-w-0">
        <ItemTitle className="w-full min-w-0">
          <Link href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`} className="truncate hover:underline">
            {task.name?.trim() || task.description || t("Task #{id}", { id: task.id })}
          </Link>
        </ItemTitle>
        <ItemDescription className="line-clamp-1">#{task.id} · {task.description}</ItemDescription>
      </ItemContent>
      <ItemActions><StatusBadge domain="task" value={task.status} endReason={task.end_reason} /></ItemActions>
    </Item>
  );
}

function CategoryManagementSheet({
  categories, tasks, onChanged, onTaskMoved,
}: {
  categories: TaskCategory[]; tasks: Task[]; onChanged: () => void; onTaskMoved: (taskID: string, category: TaskCategory | null) => void;
}) {
  const [open, setOpen] = React.useState(false);
  const [selectedView, setSelectedView] = React.useState<CategoryManagementView>("new");
  const [draftName, setDraftName] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [deleteOpen, setDeleteOpen] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);
  const [movingTaskID, setMovingTaskID] = React.useState<string | null>(null);
  const [activeTaskID, setActiveTaskID] = React.useState<string | null>(null);
  const wasOpen = React.useRef(false);
  const sensors = useSensors(useSensor(PointerSensor, { activationConstraint: { distance: 6 } }), useSensor(KeyboardSensor));

  React.useEffect(() => {
    if (open && !wasOpen.current) {
      const first = categories[0];
      if (first) { setSelectedView(first.id); setDraftName(first.name); }
      else if (tasks.some((item) => item.category_id == null)) { setSelectedView("uncategorized"); setDraftName(""); }
      else { setSelectedView("new"); setDraftName(""); }
    }
    wasOpen.current = open;
  }, [categories, open, tasks]);

  const selectedCategory = React.useMemo(
    () => (typeof selectedView === "number" ? (categories.find((c) => c.id === selectedView) ?? null) : null),
    [categories, selectedView],
  );
  const uncategorizedCount = React.useMemo(() => tasks.filter((item) => item.category_id == null).length, [tasks]);
  const visibleTasks = React.useMemo(
    () => (selectedView === "uncategorized" ? tasks.filter((i) => i.category_id == null) : typeof selectedView === "number" ? tasks.filter((i) => i.category_id === selectedView) : []),
    [selectedView, tasks],
  );
  const activeTask = React.useMemo(() => tasks.find((i) => i.id === activeTaskID) ?? null, [activeTaskID, tasks]);

  async function saveCategory() {
    const name = draftName.trim();
    if (!name || saving || selectedView === "uncategorized") return;
    setSaving(true);
    try {
      if (selectedView === "new") {
        const created = await api.createTaskCategory(name);
        setSelectedView(created.id);
        setDraftName(created.name);
        toast.success(t("Category created"));
      } else {
        const updated = await api.renameTaskCategory(selectedView, name);
        setDraftName(updated.name);
        toast.success(t("Category updated"));
      }
      onChanged();
    } catch (error) {
      toast.error(selectedView === "new" ? t("Failed to create category: {error}", { error: (error as Error).message }) : t("Failed to update category: {error}", { error: (error as Error).message }));
    } finally {
      setSaving(false);
    }
  }

  async function deleteCategory() {
    if (!selectedCategory || deleting) return;
    const deletedID = selectedCategory.id;
    setDeleting(true);
    try {
      await api.deleteTaskCategory(deletedID);
      const next = categories.find((c) => c.id !== deletedID);
      if (next) { setSelectedView(next.id); setDraftName(next.name); }
      else { setSelectedView("uncategorized"); setDraftName(""); }
      toast.success(t("Category deleted; its tasks moved to Uncategorized"));
      setDeleteOpen(false);
      onChanged();
    } catch (error) {
      toast.error(t("Failed to delete category: {error}", { error: (error as Error).message }));
    } finally {
      setDeleting(false);
    }
  }

  async function moveTask(task: Task, destination: string) {
    if (movingTaskID) return;
    const category = destination === "uncategorized" ? null : (categories.find((c) => c.id === Number(destination)) ?? null);
    if (destination !== "uncategorized" && !category) { toast.error(t("Target category does not exist; refresh and try again")); return; }
    if (task.category_id === category?.id || (task.category_id == null && category == null)) return;
    setMovingTaskID(task.id);
    try {
      await api.updateTaskCategory(task.id, category?.id);
      onTaskMoved(task.id, category);
      toast.success(t('Task #{id} moved to "{category}"', { id: task.id, category: category?.name ?? t("Uncategorized") }));
    } catch (error) {
      toast.error(t("Failed to move task: {error}", { error: (error as Error).message }));
    } finally {
      setMovingTaskID(null);
    }
  }

  const handleDragStart = (e: DragStartEvent) => { const id = String(e.active.id); setActiveTaskID(id.startsWith("task:") ? id.slice(5) : null); };
  const handleDragEnd = (e: DragEndEvent) => {
    const id = String(e.active.id), taskID = id.startsWith("task:") ? id.slice(5) : null;
    setActiveTaskID(null);
    if (!taskID || !e.over) return;
    const dest = String(e.over.id);
    if (!dest.startsWith("category:")) return;
    const task = tasks.find((i) => i.id === taskID);
    if (task) void moveTask(task, dest.slice(9));
  };

  return (
    <>
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetTrigger asChild>
          <Button size="sm" variant="outline"><TagsIcon data-icon="inline-start" />{t("Category management")}</Button>
        </SheetTrigger>
        <SheetContent className="grid h-full w-full! max-w-none! grid-rows-[auto_minmax(0,1fr)_auto] gap-0 overflow-hidden p-0 sm:w-[48rem]! sm:max-w-[48rem]!">
          <SheetHeader className="border-b px-6 py-5">
            <SheetTitle>{t("Task category management")}</SheetTitle>
            <SheetDescription>
              {t("Categories are used for task filtering and archiving; edits never affect task execution, and deletion moves tasks to Uncategorized.")}
            </SheetDescription>
          </SheetHeader>
          <DndContext sensors={sensors} onDragStart={handleDragStart} onDragCancel={() => setActiveTaskID(null)} onDragEnd={handleDragEnd}>
            <div className="grid min-h-0 overflow-y-auto lg:grid-cols-[15rem_minmax(0,1fr)] lg:overflow-hidden">
              <div className="flex min-h-0 flex-col border-b p-3 lg:border-r lg:border-b-0">
                <Button type="button" variant="outline" className="w-full" onClick={() => { setSelectedView("new"); setDraftName(""); }}>
                  <PlusIcon data-icon="inline-start" />{t("New category")}
                </Button>
                <ScrollArea className="mt-2 max-h-44 lg:max-h-none lg:flex-1">
                  <div className="flex flex-col gap-1 pr-2">
                    <CategoryDropTarget value="uncategorized" name={t("Uncategorized")} count={uncategorizedCount} selected={selectedView === "uncategorized"} disabled={movingTaskID != null} onSelect={() => { setSelectedView("uncategorized"); setDraftName(""); }} />
                    {categories.map((c) => (
                      <CategoryDropTarget key={c.id} value={String(c.id)} name={c.name} count={c.task_count} selected={selectedView === c.id} disabled={movingTaskID != null} onSelect={() => { setSelectedView(c.id); setDraftName(c.name); }} />
                    ))}
                  </div>
                </ScrollArea>
              </div>
              <ScrollArea className="min-h-0">
                <FieldGroup className="p-6">
                  {selectedView !== "uncategorized" && (
                    <Field>
                      <FieldLabel htmlFor="task-category-name">{t("Category name")}</FieldLabel>
                      <Input id="task-category-name" value={draftName} onChange={(e) => setDraftName(e.target.value)} placeholder={t("e.g. External assessment")} maxLength={80} onKeyDown={(e) => { if (e.key === "Enter") void saveCategory(); }} />
                      <FieldDescription>
                        {selectedCategory
                          ? t("{count} tasks currently use this category. Renaming updates the task list accordingly.", { count: selectedCategory.task_count })
                          : t("Once created, it is usable in the create-task form and task list filters.")}
                      </FieldDescription>
                    </Field>
                  )}
                  {selectedView !== "new" && (
                    <Field>
                      <div className="flex min-w-0 flex-col gap-1">
                        <FieldLabel>{selectedCategory ? t("Category tasks") : t("Uncategorized tasks")}</FieldLabel>
                        <FieldDescription>
                          {selectedCategory
                            ? t("This category contains {count} tasks.", { count: visibleTasks.length })
                            : t("{count} tasks are not yet categorized.", { count: visibleTasks.length })}
                        </FieldDescription>
                      </div>
                      {visibleTasks.length === 0 ? (
                        <Empty className="min-h-36 border">
                          <EmptyHeader>
                            <EmptyTitle>{selectedCategory ? t("No tasks in this category") : t("No uncategorized tasks")}</EmptyTitle>
                            <EmptyDescription>{t("Content appears here once tasks are assigned.")}</EmptyDescription>
                          </EmptyHeader>
                        </Empty>
                      ) : (
                        <ItemGroup className="gap-2">
                          {visibleTasks.map((task) => <DraggableCategoryTask key={task.id} task={task} moving={movingTaskID === task.id} disabled={movingTaskID != null} />)}
                        </ItemGroup>
                      )}
                    </Field>
                  )}
                </FieldGroup>
              </ScrollArea>
            </div>
            <DragOverlay>
              {activeTask && (
                <Item variant="outline" size="sm" className="w-80 bg-background shadow-lg">
                  <ItemMedia className="group-has-data-[slot=item-description]/item:self-center group-has-data-[slot=item-description]/item:translate-y-0">
                    <GripVerticalIcon className="size-4 text-muted-foreground" />
                  </ItemMedia>
                  <ItemContent className="min-w-0">
                    <ItemTitle className="w-full min-w-0 truncate">{activeTask.name?.trim() || activeTask.description || t("Task #{id}", { id: activeTask.id })}</ItemTitle>
                    <ItemDescription className="line-clamp-1">#{activeTask.id}</ItemDescription>
                  </ItemContent>
                </Item>
              )}
            </DragOverlay>
          </DndContext>
          <SheetFooter className="border-t px-6 py-4 sm:flex-row sm:items-center">
            {selectedCategory && (
              <Button type="button" variant="destructive" className="sm:mr-auto" disabled={saving || deleting} onClick={() => setDeleteOpen(true)}>
                <Trash2Icon data-icon="inline-start" />{t("Delete category")}
              </Button>
            )}
            <Button type="button" variant="outline" onClick={() => setOpen(false)}>{t("Close")}</Button>
            {selectedView !== "uncategorized" && (
              <Button type="button" disabled={!draftName.trim() || saving || deleting} onClick={() => void saveCategory()}>
                {saving ? <Spinner data-icon="inline-start" /> : <SaveIcon data-icon="inline-start" />}
                {saving ? t("Saving") : selectedView === "new" ? t("Create category") : t("Save changes")}
              </Button>
            )}
          </SheetFooter>
        </SheetContent>
      </Sheet>
      <ConfirmDialog
        open={deleteOpen}
        onOpenChange={(n) => !deleting && setDeleteOpen(n)}
        title={t('Delete category "{name}"?', { name: selectedCategory?.name || t("Unnamed category") })}
        description={t('After the category is deleted, its {count} tasks move to "Uncategorized" automatically; task data is not deleted.', { count: selectedCategory?.task_count ?? 0 })}
        destructive
        busy={deleting}
        confirmLabel={<>{deleting && <Spinner data-icon="inline-start" />}{deleting ? t("Deleting") : t("Delete")}</>}
        onConfirm={deleteCategory}
      />
    </>
  );
}

function AccordionSection({ title, badgeCount = 0, subtitle, children }: { title: string; badgeCount?: number; subtitle: React.ReactNode; children: React.ReactNode }) {
  return (
    <Collapsible>
      <CollapsibleTrigger className="group flex w-full items-center gap-2 border-t pt-4 text-sm font-medium">
        <ChevronRightIcon className="text-muted-foreground size-4 transition-transform group-data-[state=open]:rotate-90" />
        {title}
        {badgeCount > 0 && <Badge variant="secondary" className="px-1.5 py-0 text-[10px] tabular-nums">{badgeCount}</Badge>}
        <span className="text-muted-foreground ml-auto text-xs font-normal">{subtitle}</span>
      </CollapsibleTrigger>
      <CollapsibleContent className="grid gap-5 pt-5">{children}</CollapsibleContent>
    </Collapsible>
  );
}

function CreateTaskSheet({
  open: controlledOpen, onOpenChange, tasks, categories, onCreated, onCategoriesChanged,
}: {
  open?: boolean; onOpenChange?: (open: boolean) => void; tasks: Task[]; categories: TaskCategory[]; onCreated: () => void; onCategoriesChanged: () => void;
}) {
  const [internalOpen, setInternalOpen] = React.useState(false);
  const open = controlledOpen ?? internalOpen;
  const setOpen = React.useCallback((next: boolean) => {
    if (onOpenChange) onOpenChange(next);
    else setInternalOpen(next);
  }, [onOpenChange]);
  const [name, setName] = React.useState("");
  const [categoryID, setCategoryID] = React.useState<number | undefined>(undefined);
  const [brief, setBrief] = React.useState("");
  const [goal, setGoal] = React.useState("");
  const [goalExpanded, setGoalExpanded] = React.useState(false);
  const [referenceDirs, setReferenceDirs] = React.useState<string[]>([]);
  const [attachments, setAttachments] = React.useState<ChatAttachment[]>([]);
  const [folderDialogOpen, setFolderDialogOpen] = React.useState(false);
  const [isDragOver, setIsDragOver] = React.useState(false);
  const [selectedTemplateID, setSelectedTemplateID] = React.useState<number | null>(null);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [profilesLoaded, setProfilesLoaded] = React.useState(false);
  const [activePresetId, setActivePresetId] = React.useState<string | null>(null);
  const lastAppliedPresetBriefRef = React.useRef<string | null>(null);
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [sourceTaskIDs, setSourceTaskIDs] = React.useState<string[]>([]);
  const [companyIDs, setCompanyIDs] = React.useState<number[]>([]);
  const [llmProfileIDs, setLLMProfileIDs] = React.useState<string[]>([]);
  const [llmRotate, setLLMRotate] = React.useState(false);
  const [roleLLMProfiles, setRoleLLMProfiles] = React.useState<Record<string, number>>({});
  const [maxWorkersInput, setMaxWorkersInput] = React.useState("");
  const [globalDefaultWorkers, setGlobalDefaultWorkers] = React.useState<number>(3);
  const [creating, setCreating] = React.useState(false);
  const [timeoutMin, setTimeoutMin] = React.useState("");
  const [heartbeatMin, setHeartbeatMin] = React.useState("10");
  const [seedFirstIntent, setSeedFirstIntent] = React.useState(false);
  const [coverageEnabled, setCoverageEnabled] = React.useState(true);
  const [globalStopLoss, setGlobalStopLoss] = React.useState({
    seconds: 0, tokens: 0, minFindings: 1, minSeverity: "", requireVerified: false, action: "stop" as "stop" | "pause",
  });
  const [slMode, setSlMode] = React.useState<"inherit" | "custom" | "disabled">("inherit");
  const [slMinutes, setSlMinutes] = React.useState("30");
  const [slTokensK, setSlTokensK] = React.useState("1500");
  const [slMinFindings, setSlMinFindings] = React.useState("1");
  const [slMinSeverity, setSlMinSeverity] = React.useState("any");
  const [slRequireVerified, setSlRequireVerified] = React.useState(false);
  const [slAction, setSlAction] = React.useState<"stop" | "pause">("stop");
  const [interceptRules, setInterceptRules] = React.useState<AssetInterceptRuleInput[]>([]);
  const [credentials, setCredentials] = React.useState<TaskCredentialInput[]>([]);
  const [uploading, setUploading] = React.useState(false);
  const draftIdRef = React.useRef<string>("");
  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const sheetContentRef = React.useRef<HTMLDivElement>(null);
  const detectedTargets = React.useMemo(() => extractBriefTargets(brief), [brief]);

  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const url = new URL(window.location.href);
    if (url.searchParams.get("new") !== "1") return;
    setOpen(true);
    url.searchParams.delete("new");
    window.history.replaceState(null, "", url);
  }, [setOpen]);

  React.useEffect(() => {
    let alive = true;
    api.llmProfiles()
      .then((list) => {
        if (!alive) return;
        setProfiles(list);
        setProfilesLoaded(true);
      })
      .catch(() => {});
    api.companies().then((list) => { if (alive) setCompanies(list); }).catch(() => { if (alive) setCompanies([]); });
    api.settings().then((s) => {
      if (!alive) return;
      if (s.workers && s.workers > 0) setGlobalDefaultWorkers(s.workers);
      const def = {
        seconds: s.stop_loss_seconds ?? 0,
        tokens: s.stop_loss_tokens ?? 0,
        minFindings: Math.max(1, s.stop_loss_min_findings ?? 1),
        minSeverity: s.stop_loss_min_severity ?? "",
        requireVerified: !!s.stop_loss_require_verified,
        action: (s.stop_loss_action === "pause" ? "pause" : "stop") as "stop" | "pause",
      };
      setGlobalStopLoss(def);
      if (def.seconds > 0 || def.tokens > 0) {
        setSlMinutes(String(Math.round(def.seconds / 60)));
        setSlTokensK(String(Math.round(def.tokens / 1000)));
        setSlMinFindings(String(def.minFindings));
        setSlMinSeverity(def.minSeverity || "any");
        setSlRequireVerified(def.requireVerified);
        setSlAction(def.action);
      }
    }).catch(() => {});
    return () => { alive = false; };
  }, []);

  const handleRoleOverrideChange = (role: TaskAgentRole, profileId: number | null) => {
    setRoleLLMProfiles((prev) => {
      const next = { ...prev };
      if (profileId && profileId > 0) next[role] = profileId;
      else delete next[role];
      return next;
    });
  };

  React.useEffect(() => {
    if (!open) return;
    return subscribeNativeDrop(({ dirs, files }) => {
      if (dirs.length > 0) {
        setReferenceDirs((prev) => mergeReferenceDirs(prev, dirs));
      }
      if (files.length > 0) {
        toast.info(
          dirs.length > 0
            ? t("Reference folders added. Drop standalone files separately or use Attach files to upload them.")
            : t("Use Attach files or drop files directly into the brief area to upload them."),
        );
      }
    });
  }, [open]);

  async function pickFiles(files: FileList | null) {
    if (!files || files.length === 0) return;
    if (!draftIdRef.current) {
      draftIdRef.current = globalThis.crypto?.randomUUID?.() ?? `d${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
    }
    setUploading(true);
    try {
      const r = await api.chatUpload("staging", draftIdRef.current, Array.from(files));
      setAttachments((prev) => {
        const seen = new Set(prev.map((a) => a.abs ?? a.path));
        return [...prev, ...r.attachments.filter((a) => !seen.has(a.abs ?? a.path))];
      });
    } catch (e) {
      toast.error(t("Upload failed: {error}", { error: (e as Error).message }));
    } finally {
      setUploading(false);
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
  }

  async function pickReferenceFolders() {
    if (canPickDirectoriesNatively()) {
      try {
        const dirs = await pickDirectoriesNative();
        if (dirs !== null) {
          if (dirs.length > 0) {
            setReferenceDirs((prev) => mergeReferenceDirs(prev, dirs));
          }
          return;
        }
      } catch (e) {
        toast.error(t("Failed to open folder picker: {error}", { error: (e as Error).message }));
      }
    }
    setFolderDialogOpen(true);
  }

  async function createTask() {
    if (!brief.trim() && !goal.trim()) {
      toast.error(t("Please describe the task brief or completion criteria"));
      return;
    }
    if (sourceTaskIDs.length > MAX_SOURCE_TASKS) { toast.error(t("Link up to {count} source tasks", { count: MAX_SOURCE_TASKS })); return; }
    const parsedWorkers = parseTaskMaxWorkersInput(maxWorkersInput);
    if (!parsedWorkers.ok) { toast.error(t("Enter a worker count of at least 1, or leave empty for global default")); return; }
    setCreating(true);
    try {
      const timeoutSec = Math.max(0, Math.floor(Number(timeoutMin) || 0)) * 60;
      const heartbeatSec = Math.max(10, Math.floor(Number(heartbeatMin) || 10)) * 60;
      const slMinNum = Math.max(0, Math.floor(Number(slMinutes) || 0));
      const slTokKNum = Math.max(0, Math.floor(Number(slTokensK) || 0));
      const slOverrides = slMode === "disabled"
        ? { stopLossSeconds: 0, stopLossTokens: 0 }
        : slMode === "custom"
          ? {
              stopLossSeconds: slMinNum > 0 ? Math.max(60, slMinNum * 60) : 0,
              stopLossTokens: slTokKNum > 0 ? Math.max(50000, slTokKNum * 1000) : 0,
              stopLossMinFindings: Math.max(1, Math.floor(Number(slMinFindings) || 1)),
              stopLossMinSeverity: slMinSeverity === "any" ? "" : slMinSeverity,
              stopLossRequireVerified: slRequireVerified,
              stopLossAction: slAction,
            }
          : {};
      const finalBrief = attachments.length > 0 ? appendUploadsToBrief(brief, attachments).trim() : brief.trim();
      const trimmedGoal = goal.trim();
      const effectiveDescription = finalBrief || trimmedGoal;
      const effectiveGoal = trimmedGoal || finalBrief;
      await api.createTask({
        name: name.trim(),
        categoryId: categoryID,
        brief: finalBrief,
        description: effectiveDescription,
        goal: effectiveGoal,
        referenceDirs,
        llmProfileIds: llmProfileIDs.map(Number),
        llmRotate,
        roleLlmProfiles: roleLLMProfiles,
        maxWorkers: parsedWorkers.value,
        sourceTaskIds: sourceTaskIDs,
        companyIds: companyIDs,
        timeoutSeconds: timeoutSec,
        seedFirstIntent,
        planHeartbeatSeconds: heartbeatSec,
        coverageEnabled,
        ...slOverrides,
        interceptRules: interceptRules.map((r) => ({ ...r, pattern: r.pattern.trim() })).filter((r) => r.pattern !== ""),
        credentials: credentials
          .map((c) => ({ domain: c.domain.trim(), username: c.username.trim(), password: c.password, note: c.note?.trim() ?? "" }))
          .filter((c) => c.domain !== "" && c.username !== ""),
      });
      toast.success(t("Task created"));
      setName(""); setCategoryID(undefined); setBrief(""); setGoal(""); setGoalExpanded(false);
      setReferenceDirs([]); setAttachments([]); setSelectedTemplateID(null);
      setActivePresetId(null); lastAppliedPresetBriefRef.current = null;
      setSourceTaskIDs([]); setCompanyIDs([]); setLLMProfileIDs([]); setLLMRotate(false); setRoleLLMProfiles({});
      setMaxWorkersInput(""); setTimeoutMin(""); setHeartbeatMin("10"); setSeedFirstIntent(false);
      setCoverageEnabled(true); setSlMode("inherit"); setInterceptRules([]); setCredentials([]);
      draftIdRef.current = ""; setOpen(false);
      onCreated();
    } catch (e) {
      toast.error(t("Create failed: {error}", { error: (e as Error).message }));
    } finally {
      setCreating(false);
    }
  }

  const updateCred = (idx: number, patch: Partial<TaskCredentialInput>) =>
    setCredentials((prev) => prev.map((x, j) => (j === idx ? { ...x, ...patch } : x)));

  const modelsBadge = llmProfileIDs.length + Object.values(roleLLMProfiles).filter((id) => id > 0).length + (maxWorkersInput.trim() ? 1 : 0);
  const scopeBadge = sourceTaskIDs.length + companyIDs.length + interceptRules.length + credentials.length;

  const targetKindIcon = (kind: BriefTargetKind) => {
    if (kind === "url") return <Link2Icon className="size-3 shrink-0 text-blue-500" />;
    if (kind === "ip") return <NetworkIcon className="size-3 shrink-0 text-emerald-500" />;
    if (kind === "path") return <FolderIcon className="size-3 shrink-0 text-amber-500" />;
    return <GlobeIcon className="size-3 shrink-0 text-violet-500" />;
  };

  const quickPresets = React.useMemo(
    () => [
      {
        id: "web-api",
        label: t("Web app / API"),
        brief: t(
          "Target: https://example.com\nScope: web application and API endpoints under this host.\nFocus: authentication, authorization (IDOR/BOLA), injection, and business logic flaws.\nRules: avoid destructive actions or denial of service.",
        ),
      },
      {
        id: "domain-recon",
        label: t("Domain & recon"),
        brief: t(
          "Target: example.com\nScope: subdomains, exposed services, and web entry points.\nFocus: attack surface mapping, misconfigurations, and high-impact CVEs.\nRules: stay strictly within the listed domain.",
        ),
      },
      {
        id: "local-audit",
        label: t("Local code audit"),
        brief: t(
          "Attach a local folder using Reference folder or @folder.\nFocus: trace user input to dangerous sinks, review auth/session handling, secrets, and injection risks.\nDeliverable: confirmed vulnerabilities with exact file paths and reproduction steps.",
        ),
      },
      {
        id: "internal-ad",
        label: t("Internal network / AD"),
        brief: t(
          "Target: 10.0.0.0/24 (adjust to your authorized subnet)\nFocus: service enumeration, Active Directory / ADCS misconfigurations, credential reuse, and controlled privilege escalation.\nRules: record any temporary artifacts and clean up on finish.",
        ),
      },
    ],
    [],
  );

  const handleApplyPreset = (preset: { id: string; brief: string }) => {
    const res = applyTaskPreset(brief, lastAppliedPresetBriefRef.current, preset.brief);
    setBrief(res.nextBrief);
    lastAppliedPresetBriefRef.current = res.nextBrief;
    setActivePresetId(preset.id);
    if (res.replacedManual) {
      toast.info(t("Preset applied to brief"), {
        action: {
          label: t("Undo"),
          onClick: () => {
            setBrief(res.previousBrief);
            lastAppliedPresetBriefRef.current = null;
            setActivePresetId(null);
          },
        },
      });
    }
  };

  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetTrigger asChild><Button size="sm"><PlusIcon /> {t("New task")}</Button></SheetTrigger>
      <SheetContent ref={sheetContentRef} side="right" className="w-full! max-w-none! gap-0 p-0 sm:w-[45vw]! sm:max-w-[45vw]!">
        <SheetHeader className="border-b p-6">
          <SheetTitle>{t("New task")}</SheetTitle>
          <SheetDescription>{t("Describe the target, scope, or attach local folders; advanced options can be expanded as needed.")}</SheetDescription>
        </SheetHeader>
        <div className="flex-1 overflow-y-auto p-6">
          <div className="grid gap-5">
            {profilesLoaded && !hasConfiguredLLM(profiles) && (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-xs">
                <span className="flex items-center gap-2 font-medium text-amber-700 dark:text-amber-300">
                  <AlertTriangleIcon className="size-4 shrink-0" />
                  {t("No LLM model is configured yet. Connect a provider before running tasks.")}
                </span>
                <Button asChild size="xs" variant="outline">
                  <Link href="/models">{t("Configure models")}</Link>
                </Button>
              </div>
            )}
            <TaskTemplateControls
              description={brief}
              goal={goal}
              categoryID={categoryID}
              interceptRules={interceptRules}
              selectedTemplateID={selectedTemplateID}
              onSelectedTemplateIDChange={setSelectedTemplateID}
              onApply={(tpl) => {
                const tplDesc = tpl.description ?? "";
                const tplGoal = tpl.goal ?? "";
                setBrief(tplDesc || tplGoal);
                setActivePresetId(null);
                lastAppliedPresetBriefRef.current = null;
                if (tplGoal.trim() && tplGoal.trim() !== tplDesc.trim()) {
                  setGoal(tplGoal);
                  setGoalExpanded(true);
                } else {
                  setGoal("");
                  setGoalExpanded(false);
                }
                setCategoryID(tpl.category_id ?? undefined);
                setInterceptRules(tpl.intercept_rules ?? []);
                setAttachments([]);
              }}
              portalContainer={sheetContentRef}
            />
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="grid gap-2">
                <Label htmlFor="name">{t("Name (optional)")}</Label>
                <Input id="name" placeholder={t("A recognizable name for the task, e.g. Acme website penetration test")} value={name} onChange={(e) => setName(e.target.value)} />
              </div>
              <Field>
                <FieldLabel htmlFor="task-category">{t("Task category")}</FieldLabel>
                <CategoryPicker categories={categories} value={categoryID} onValueChange={setCategoryID} onCategoryCreated={onCategoriesChanged} portalContainer={sheetContentRef} />
              </Field>
            </div>
            <div
              className={cn(
                "grid gap-2.5 rounded-lg border p-3 transition-colors",
                isDragOver ? "border-primary bg-primary/5" : "border-border/80 bg-card/40",
              )}
              onDragOver={(e) => {
                if (e.dataTransfer?.types?.includes("Files")) {
                  e.preventDefault();
                  setIsDragOver(true);
                }
              }}
              onDragLeave={() => setIsDragOver(false)}
              onDrop={(e) => {
                if (e.dataTransfer?.files && e.dataTransfer.files.length > 0) {
                  e.preventDefault();
                  setIsDragOver(false);
                  void pickFiles(e.dataTransfer.files);
                }
              }}
            >
              <div className="flex items-center justify-between gap-2">
                <Label htmlFor="description">{t("Scope & goal")}</Label>
                <span className="text-muted-foreground text-xs">{t("Type @ to mention records or @folder to link a local directory")}</span>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="flex items-center gap-1 text-muted-foreground text-xs">
                  <SparklesIcon className="size-3" />
                  {t("Quick presets")}
                </span>
                {quickPresets.map((preset) => (
                  <Button
                    key={preset.id}
                    type="button"
                    size="xs"
                    variant={activePresetId === preset.id ? "secondary" : "outline"}
                    onClick={() => handleApplyPreset(preset)}
                  >
                    {preset.label}
                  </Button>
                ))}
              </div>
              <MentionTextarea
                id="description"
                className="min-h-32"
                popoverSide="bottom"
                enableFolderMentions
                onSelectFolder={(dirPath) => setReferenceDirs((prev) => mergeReferenceDirs(prev, [dirPath]))}
                placeholder={t("Describe the target, scope, or goal — paste URLs, IPs, @mentions, or type @folder to attach a local directory")}
                value={brief}
                onValueChange={(next) => {
                  setBrief(next);
                  if (lastAppliedPresetBriefRef.current !== null && next !== lastAppliedPresetBriefRef.current) {
                    setActivePresetId(null);
                  }
                }}
              />
              <div className="flex flex-wrap items-center gap-2">
                <input ref={fileInputRef} type="file" multiple className="hidden" onChange={(e) => void pickFiles(e.target.files)} />
                <Button type="button" variant="outline" size="sm" onClick={() => fileInputRef.current?.click()} disabled={uploading}>
                  {uploading ? <Loader2Icon className="animate-spin" /> : <PaperclipIcon />}
                  {t("Attach files")}
                </Button>
                <Button type="button" variant="outline" size="sm" onClick={() => void pickReferenceFolders()}>
                  <FolderPlusIcon />
                  {t("Reference folder")}
                </Button>
                <span className="text-muted-foreground text-xs">
                  {t("Drop files or folders here; reference folders stay read-only.")}
                </span>
              </div>

              {(referenceDirs.length > 0 || attachments.length > 0 || detectedTargets.length > 0) && (
                <div className="flex flex-col gap-2 border-t pt-2.5">
                  {referenceDirs.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-muted-foreground text-xs">{t("Reference folders:")}</span>
                      {referenceDirs.map((dirPath) => (
                        <Badge key={dirPath} variant="secondary" className="max-w-full gap-1.5 font-normal" title={dirPath}>
                          <FolderIcon className="size-3 shrink-0 text-amber-500" />
                          <span className="max-w-48 truncate font-medium">{folderAliasFromPath(dirPath)}</span>
                          <span className="bg-background/70 text-muted-foreground rounded px-1 text-[10px] font-medium uppercase">RO</span>
                          <button
                            type="button"
                            aria-label={t("Remove folder {path}", { path: dirPath })}
                            onClick={() => setReferenceDirs((prev) => prev.filter((item) => item !== dirPath))}
                          >
                            <XIcon className="size-3" />
                          </button>
                        </Badge>
                      ))}
                    </div>
                  )}

                  {attachments.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-muted-foreground text-xs">{t("Attached files:")}</span>
                      {attachments.map((att) => {
                        const attKey = att.abs ?? att.path;
                        return (
                          <Badge key={attKey} variant="secondary" className="max-w-full gap-1.5 font-normal" title={attKey}>
                            <PaperclipIcon className="size-3 shrink-0 text-muted-foreground" />
                            <span className="max-w-48 truncate">{att.name}</span>
                            <span className="text-muted-foreground text-[10px] tabular-nums">{fmtBytes(att.size)}</span>
                            <button
                              type="button"
                              aria-label={t("Remove file {name}", { name: att.name })}
                              onClick={() => setAttachments((prev) => prev.filter((item) => (item.abs ?? item.path) !== attKey))}
                            >
                              <XIcon className="size-3" />
                            </button>
                          </Badge>
                        );
                      })}
                    </div>
                  )}

                  {detectedTargets.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-muted-foreground text-xs">{t("Detected targets:")}</span>
                      {detectedTargets.map((target) => (
                        <Badge
                          key={`${target.kind}:${target.value}`}
                          variant="outline"
                          className="max-w-full gap-1.5 font-normal"
                          title={target.value}
                        >
                          {targetKindIcon(target.kind)}
                          <span className="max-w-56 truncate">{target.label}</span>
                        </Badge>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>

            <Collapsible open={goalExpanded} onOpenChange={setGoalExpanded} className="rounded-lg border px-3 py-2.5">
              <CollapsibleTrigger className="group flex w-full items-center gap-2 text-sm font-medium">
                <ChevronRightIcon className="text-muted-foreground size-4 transition-transform group-data-[state=open]:rotate-90" />
                {t("Completion criteria (optional)")}
                <span className="text-muted-foreground ml-auto text-xs font-normal">
                  {goal.trim() ? t("Custom") : t("Same as brief")}
                </span>
              </CollapsibleTrigger>
              <CollapsibleContent className="grid gap-2 pt-3">
                <Label htmlFor="goal" className="sr-only">{t("Completion criteria (optional)")}</Label>
                <Textarea
                  id="goal"
                  className="min-h-24"
                  placeholder={t("Optional: specify distinct verification criteria if different from the brief above — e.g. prove unauthorized access to /admin")}
                  value={goal}
                  onChange={(e) => setGoal(e.target.value)}
                />
                <p className="text-muted-foreground text-xs">{t("When left empty, the brief above drives goal decomposition and completion checks.")}</p>
              </CollapsibleContent>
            </Collapsible>

            <FolderPickerDialog
              open={folderDialogOpen}
              onOpenChange={setFolderDialogOpen}
              selectedPaths={referenceDirs}
              onAddPaths={(paths) => setReferenceDirs((prev) => mergeReferenceDirs(prev, paths))}
            />

            <AccordionSection title={t("Models & parallelism")} badgeCount={modelsBadge} subtitle={<>{t("Workers")} · {t("LLM chain")} · {t("By role")}</>}>
              <div className="grid gap-2">
                <Label htmlFor="task-max-workers-create">{t("Parallel workers")}</Label>
                <Input id="task-max-workers-create" type="text" inputMode="numeric" className="w-56" placeholder={t("Default ({count} global)", { count: globalDefaultWorkers })} value={maxWorkersInput} onChange={(e) => setMaxWorkersInput(e.target.value)} />
                <p className="text-muted-foreground text-xs">{t("Leave empty to inherit the global default ({count}). No hard upper limit — adjustable live while the task runs.", { count: globalDefaultWorkers })}</p>
              </div>
              <Field>
                <FieldLabel htmlFor="llm-profiles">{t("Task LLM config chain")}</FieldLabel>
                <TaskLLMProfileChain profiles={profiles} value={llmProfileIDs} rotate={llmRotate} onRotateChange={setLLMRotate} hasWorkerRoleOverride={(roleLLMProfiles.worker ?? 0) > 0} onValueChange={setLLMProfileIDs} inputId="llm-profiles" portalContainer={sheetContentRef} />
                <FieldDescription>{t("Task choices outrank global defaults. Reorder profiles for worker rotation or ordered failover.")}</FieldDescription>
              </Field>
              <Field>
                <FieldLabel>{t("Override models by role (optional)")}</FieldLabel>
                <RoleLLMSelectors profiles={profiles} value={roleLLMProfiles} onChange={handleRoleOverrideChange} inheritLabel={llmProfileIDs.length > 0 ? t("Follow task chain") : t("Follow global role / active model")} />
                <FieldDescription>{t("Pin specific models for Planner, Workers, or Main agent on this task. Overrides both the task chain and global defaults.")}</FieldDescription>
              </Field>
            </AccordionSection>

            <AccordionSection title={t("Scope, access & inheritance")} badgeCount={scopeBadge} subtitle={<>{t("Companies")} · {t("Rules")} · {t("Credentials")} · {t("Linked tasks")}</>}>
              <Field>
                <FieldLabel htmlFor="task-companies">{t("Linked company asset scope")}</FieldLabel>
                <CompanyPicker companies={companies} value={companyIDs} onValueChange={setCompanyIDs} portalContainer={sheetContentRef} />
                <FieldDescription>{t('On task creation, the selected companies\' current assets are added to "Test assets", and their domains, IPs, CIDRs, ICPs, and company keywords are provided to the agent as scope context; no intents are generated automatically and execution goals are not forced to change.')}</FieldDescription>
              </Field>
              <Field>
                <FieldLabel htmlFor="task-intercept-rules">{t("Task-level asset intercept / allow rules (optional)")}</FieldLabel>
                <AssetInterceptRulesEditor value={interceptRules} onChange={setInterceptRules} />
                <FieldDescription>{t('Applies to this task only and is not written to global rules. Evaluation order: "Block" rules (including global ones) match first, and a hit forbids testing; with no hit and "Allow" rules configured for this task, an asset must match an allow rule to be permitted, otherwise testing is likewise forbidden; with no allow rules configured, no whitelist is active.')}</FieldDescription>
              </Field>
              <Field>
                <FieldLabel htmlFor="task-credentials">{t("Test accounts (optional)")}</FieldLabel>
                <div className="grid gap-2">
                  {credentials.map((c, i) => (
                    <div key={i} className="grid gap-2 sm:grid-cols-[1fr_1fr_1fr_auto]">
                      <Input placeholder={t("domain (e.g. target.example.com)")} value={c.domain} onChange={(e) => updateCred(i, { domain: e.target.value })} />
                      <Input placeholder={t("email or username")} value={c.username} onChange={(e) => updateCred(i, { username: e.target.value })} />
                      <Input placeholder={t("password (empty = agent generates)")} value={c.password} onChange={(e) => updateCred(i, { password: e.target.value })} />
                      <Button type="button" variant="ghost" size="icon" aria-label={t("Remove account")} onClick={() => setCredentials((prev) => prev.filter((_, j) => j !== i))}><TrashIcon /></Button>
                      <Input className="sm:col-span-4" placeholder={t("note (optional, e.g. program alias account)")} value={c.note ?? ""} onChange={(e) => updateCred(i, { note: e.target.value })} />
                    </div>
                  ))}
                  <Button type="button" size="sm" variant="outline" className="w-fit" onClick={() => setCredentials((prev) => [...prev, { domain: "", username: "", password: "", note: "" }])}>
                    <PlusIcon className="size-4" /> {t("Add account")}
                  </Button>
                </div>
                <FieldDescription>{t("Test accounts reused by the agent for authenticated testing. Leave the password empty to have the agent register that account itself and record the password it chose. Use dedicated test accounts only — anything declared here is sent to the configured LLM provider during the task.")}</FieldDescription>
              </Field>
              <Field>
                <FieldLabel htmlFor="source-tasks">{t("Linked tasks")}</FieldLabel>
                <SourceTaskPicker tasks={tasks} value={sourceTaskIDs} onValueChange={setSourceTaskIDs} portalContainer={sheetContentRef} />
                <FieldDescription>{t("Link up to {count} tasks. Live, read-only inheritance of the selected tasks' persistent blackboards, asset scope, and related traffic; the new task writes to its own blackboard.", { count: MAX_SOURCE_TASKS })}</FieldDescription>
              </Field>
            </AccordionSection>

            <AccordionSection title={t("Advanced settings")} subtitle={t("Timeout · Check-in · Auto-stop")}>
              <div className="grid gap-2">
                <Label htmlFor="timeout-min">{t("Task timeout (minutes, optional)")}</Label>
                <Input id="timeout-min" type="number" min={0} className="w-40" placeholder={t("Empty = no limit")} value={timeoutMin} onChange={(e) => setTimeoutMin(e.target.value)} />
                <p className="text-muted-foreground text-xs">{t("When the time is up, a graceful wind-down is triggered (each agent writes back + the planner makes the final verdict) and the task enters the timeout terminal state.")}</p>
              </div>
              <div className="grid gap-2">
                <Label htmlFor="heartbeat-min">{t("Planner check-in interval (minutes)")}</Label>
                <Input id="heartbeat-min" type="number" min={10} className="w-40" placeholder={t("Default 10")} value={heartbeatMin} onChange={(e) => setHeartbeatMin(e.target.value)} />
                <p className="text-muted-foreground text-xs">{t("When this much time has passed since the last planning round ended or the task started, with no triggers in between, a planning round fires automatically (deadlock backstop + wakes supervision of running workers). Minimum 10 minutes.")}</p>
              </div>
              <div className="grid gap-2">
                <label htmlFor="seed-first-intent" className="flex items-center gap-2 text-sm">
                  <Checkbox id="seed-first-intent" checked={seedFirstIntent} onCheckedChange={(v) => setSeedFirstIntent(!!v)} />
                  {t("Start working immediately (skip initial planning)")}
                </label>
                <p className="text-muted-foreground text-xs">{t("Sends your description and goal straight to a worker at creation without waiting for the Planner's first round; the Planner takes over afterward. Great for focused tasks like CTFs; leave off for normal plan-first workflows.")}</p>
              </div>
              <div className="grid gap-2">
                <label htmlFor="coverage-enabled" className="flex items-center gap-2 text-sm">
                  <Checkbox id="coverage-enabled" checked={coverageEnabled} onCheckedChange={(v) => setCoverageEnabled(!!v)} />
                  {t("Track asset coverage")}
                </label>
                <p className="text-muted-foreground text-xs">{t("On by default: tracks testing progress on the graph and automatically expands the task's asset scope. Turn off to disable coverage tracking and scope-tracking tools (linked company scope is unaffected).")}</p>
              </div>
              <div className="grid gap-3 border-t pt-4">
                <div className="flex items-center justify-between gap-3">
                  <Label htmlFor="sl-mode" className="text-sm font-medium">{t("Auto-stop without findings (stop-loss)")}</Label>
                  <Select value={slMode} onValueChange={(v) => setSlMode(v as "inherit" | "custom" | "disabled")}>
                    <SelectTrigger id="sl-mode" className="w-44"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="inherit">{t("Inherit global default")}</SelectItem>
                      <SelectItem value="custom">{t("Custom for this task")}</SelectItem>
                      <SelectItem value="disabled">{t("Disabled")}</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                {slMode === "inherit" && (
                  <p className="text-muted-foreground text-xs">
                    {globalStopLoss.seconds > 0 || globalStopLoss.tokens > 0
                      ? t("Global default: {minutes} min / {tokens}k tokens, min {findings} findings ({action}).", {
                          minutes: Math.round(globalStopLoss.seconds / 60),
                          tokens: Math.round(globalStopLoss.tokens / 1000),
                          findings: globalStopLoss.minFindings,
                          action: globalStopLoss.action === "pause" ? t("pause") : t("stop"),
                        })
                      : t("Global default is currently disabled (no stop-loss limit).")}
                  </p>
                )}
                {slMode === "custom" && (
                  <div className="grid grid-cols-2 gap-3 rounded-md border p-3">
                    <div className="grid gap-1">
                      <Label htmlFor="create-sl-min" className="text-xs">{t("Active minutes (0 = off)")}</Label>
                      <Input id="create-sl-min" type="number" min={0} value={slMinutes} onChange={(e) => setSlMinutes(e.target.value)} />
                    </div>
                    <div className="grid gap-1">
                      <Label htmlFor="create-sl-tok" className="text-xs">{t("Token limit (k tokens)")}</Label>
                      <Input id="create-sl-tok" type="number" min={0} step={50} value={slTokensK} onChange={(e) => setSlTokensK(e.target.value)} />
                    </div>
                    <div className="grid gap-1">
                      <Label htmlFor="create-sl-findings" className="text-xs">{t("Minimum findings")}</Label>
                      <Input id="create-sl-findings" type="number" min={1} value={slMinFindings} onChange={(e) => setSlMinFindings(e.target.value)} />
                    </div>
                    <div className="grid gap-1">
                      <Label htmlFor="create-sl-sev" className="text-xs">{t("Minimum severity")}</Label>
                      <Select value={slMinSeverity} onValueChange={setSlMinSeverity}>
                        <SelectTrigger id="create-sl-sev"><SelectValue /></SelectTrigger>
                        <SelectContent>
                          <SelectItem value="any">{t("Any severity")}</SelectItem>
                          <SelectItem value="low">{t("Low+")}</SelectItem>
                          <SelectItem value="medium">{t("Medium+")}</SelectItem>
                          <SelectItem value="high">{t("High+")}</SelectItem>
                          <SelectItem value="critical">{t("Critical only")}</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="grid gap-1">
                      <Label htmlFor="create-sl-action" className="text-xs">{t("Action on trigger")}</Label>
                      <Select value={slAction} onValueChange={(v) => setSlAction(v === "pause" ? "pause" : "stop")}>
                        <SelectTrigger id="create-sl-action"><SelectValue /></SelectTrigger>
                        <SelectContent>
                          <SelectItem value="stop">{t("Stop task")}</SelectItem>
                          <SelectItem value="pause">{t("Pause task")}</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                    <label htmlFor="create-sl-verified" className="flex items-end gap-2 pb-1 text-xs">
                      <Switch id="create-sl-verified" checked={slRequireVerified} onCheckedChange={setSlRequireVerified} />
                      {t("Verified/confirmed only")}
                    </label>
                  </div>
                )}
              </div>
            </AccordionSection>
          </div>
        </div>
        <SheetFooter className="flex-row justify-end gap-2 border-t p-4">
          <SheetClose asChild><Button variant="outline">{t("Cancel")}</Button></SheetClose>
          <Button onClick={createTask} disabled={creating || uploading}>
            {creating && <Spinner data-icon="inline-start" />}
            {creating ? t("Creating") : t("Create")}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
