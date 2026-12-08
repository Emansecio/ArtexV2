"use client";

import * as React from "react";
import { toast } from "sonner";
import {
  AlertTriangleIcon, ChevronRightIcon, FilePlusIcon, FileTextIcon,
  FolderIcon, FolderOpenIcon, FolderPlusIcon, PlusIcon, Trash2Icon, UploadIcon,
} from "lucide-react";

import { ConfirmDialog } from "@/components/confirm-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { errorMessage } from "@/hooks/use-async-action";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { fmtShortTime } from "@/lib/format";
import type { Agent, MCPServer, MissingSkill, SkillCall, SkillItem } from "@/lib/types";
import { cn } from "@/lib/utils";

const fmtTime = (ts?: string) => (ts ? fmtShortTime(ts, t("Never called")) : t("Never called"));

interface TreeNode {
  name: string; path: string; type: "file" | "dir"; children: TreeNode[];
}

function sortNodes(nodes: TreeNode[]): void {
  nodes.sort((a, b) =>
    a.type !== b.type ? (a.type === "dir" ? -1 : 1) : a.name.localeCompare(b.name, undefined, { sensitivity: "base" }),
  );
  for (const n of nodes) if (n.children.length > 0) sortNodes(n.children);
}

function buildTree(entries: string[]): TreeNode[] {
  const root: TreeNode[] = [];
  const dirMap = new Map<string, TreeNode>();
  const ensureDir = (dirPath: string): TreeNode[] => {
    if (!dirPath) return root;
    if (dirMap.has(dirPath)) return dirMap.get(dirPath)!.children;
    let nodes = root, cur = "";
    for (const part of dirPath.split("/")) {
      cur = cur ? `${cur}/${part}` : part;
      if (!dirMap.has(cur)) {
        const d: TreeNode = { name: part, path: cur, type: "dir", children: [] };
        nodes.push(d); dirMap.set(cur, d);
      }
      nodes = dirMap.get(cur)!.children;
    }
    return nodes;
  };
  for (const entry of [...entries].sort()) {
    if (entry.endsWith("/")) ensureDir(entry.slice(0, -1));
    else {
      const idx = entry.lastIndexOf("/");
      const parent = idx >= 0 ? ensureDir(entry.slice(0, idx)) : root;
      const fname = idx >= 0 ? entry.slice(idx + 1) : entry;
      if (fname) parent.push({ name: fname, path: entry, type: "file", children: [] });
    }
  }
  sortNodes(root);
  return root;
}

type Selected = { skill: string; path: string | null };
type Creating = { skill: string; inDir: string; kind: "file" | "dir" } | null;
type PendingDelete = { kind: "skill"; skill: string } | { kind: "file" | "dir"; skill: string; path: string } | null;

const EMPTY_FORM = {
  name: "", desc: "", license: "", compat: "", inst: "", mcps: [] as string[], visibility: [] as string[],
};

function SkillsOverview({ skills, missing, onSelect }: { skills: SkillItem[]; missing: MissingSkill[]; onSelect: (name: string) => void }) {
  const agg = React.useMemo(() => {
    const used = skills.filter((s) => s.calls > 0);
    const ranked = [...used].sort((a, b) => b.calls - a.calls);
    return {
      totalCalls: skills.reduce((n, s) => n + s.calls, 0),
      usedCount: used.length,
      ranked,
      topCalls: ranked[0]?.calls ?? 0,
      neverUsed: skills.filter((s) => s.calls === 0),
      recent: skills.filter((s) => s.last_used).sort((a, b) => (a.last_used! < b.last_used! ? 1 : -1)).slice(0, 6),
      missingCalls: missing.reduce((n, m) => n + m.calls, 0),
    };
  }, [skills, missing]);

  if (skills.length === 0) {
    return (
      <div className="flex h-full items-center justify-center">
        <p className="text-sm text-muted-foreground">{t('No skills yet — click "Create" or "Upload archive" on the left to get started')}</p>
      </div>
    );
  }

  const stats = [
    { label: t("Total skills"), value: skills.length, hint: t("{count} have been called", { count: agg.usedCount }) },
    { label: t("Total calls"), value: agg.totalCalls },
    { label: t("Unused"), value: agg.neverUsed.length, hint: agg.neverUsed.length > 0 ? t("never loaded by any agent") : t("all used") },
    { label: t("Missed calls"), value: agg.missingCalls, hint: missing.length > 0 ? t("{count} missing skills", { count: missing.length }) : t("none") },
  ];

  return (
    <div className="mx-auto w-full max-w-3xl space-y-6">
      <div>
        <h2 className="text-base font-semibold">{t("Skill library overview")}</h2>
        <p className="text-muted-foreground text-sm">{t("Select a skill on the left to view details and call history, or get a quick picture of overall usage here.")}</p>
      </div>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {stats.map((s) => (
          <div key={s.label} className="rounded-lg border p-3">
            <p className="text-2xl font-semibold tabular-nums">{s.value}</p>
            <p className="text-xs font-medium">{s.label}</p>
            {s.hint && <p className="text-muted-foreground mt-0.5 text-[11px]">{s.hint}</p>}
          </div>
        ))}
      </div>
      <div className="space-y-2">
        <Label className="text-xs text-muted-foreground">{t("Call ranking")}</Label>
        {agg.ranked.length === 0 ? (
          <p className="text-muted-foreground rounded-lg border border-dashed p-4 text-center text-xs">{t("No skill call records yet.")}</p>
        ) : (
          <div className="space-y-1.5">
            {agg.ranked.slice(0, 8).map((s) => (
              <button key={s.name} type="button" onClick={() => onSelect(s.name)}
                className="group flex w-full items-center gap-3 rounded-md px-2 py-1.5 text-left hover:bg-muted">
                <span className="w-40 shrink-0 truncate font-mono text-xs" title={s.name}>{s.name}</span>
                <span className="relative h-2 flex-1 overflow-hidden rounded-full bg-muted">
                  <span className="absolute inset-y-0 left-0 rounded-full bg-primary/70"
                    style={{ width: `${agg.topCalls > 0 ? (s.calls / agg.topCalls) * 100 : 0}%` }} />
                </span>
                <span className="w-16 shrink-0 text-right text-xs tabular-nums text-muted-foreground">{t("{count} calls", { count: s.calls })}</span>
              </button>
            ))}
          </div>
        )}
      </div>
      <div className="grid gap-6 sm:grid-cols-2">
        <div className="space-y-2">
          <Label className="text-xs text-muted-foreground">{t("Recent calls")}</Label>
          {agg.recent.length === 0 ? (
            <p className="text-muted-foreground text-xs">{t("No records yet.")}</p>
          ) : (
            <div className="space-y-1">
              {agg.recent.map((s) => (
                <button key={s.name} type="button" onClick={() => onSelect(s.name)}
                  className="flex w-full items-center gap-2 rounded px-1.5 py-1 text-left hover:bg-muted">
                  <span className="min-w-0 flex-1 truncate font-mono text-xs" title={s.name}>{s.name}</span>
                  <span className="shrink-0 text-[11px] tabular-nums text-muted-foreground">{fmtTime(s.last_used)}</span>
                </button>
              ))}
            </div>
          )}
        </div>
        <div className="space-y-2">
          <Label className="text-xs text-muted-foreground">
            {t("Unused skills")}{agg.neverUsed.length > 0 && <span className="ml-1 font-normal"> ({agg.neverUsed.length})</span>}
          </Label>
          {agg.neverUsed.length === 0 ? (
            <p className="text-muted-foreground text-xs">{t("All skills have been called.")}</p>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {agg.neverUsed.map((s) => (
                <button key={s.name} type="button" onClick={() => onSelect(s.name)} title={s.name}>
                  <Badge variant="outline" className="max-w-[12rem] cursor-pointer truncate font-mono text-xs font-normal hover:bg-muted">{s.name}</Badge>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function TreeActions({ bg, onNewFile, onNewDir, onDelete, deleteTitle }: {
  bg?: string; onNewFile?: () => void; onNewDir?: () => void; onDelete: () => void; deleteTitle: string;
}) {
  return (
    <span className={cn("absolute inset-y-0 right-1 hidden items-center gap-0.5 rounded pl-1 group-hover:flex", bg ?? "bg-muted")}>
      {onNewFile && (
        <Button size="icon" variant="ghost" className="size-5" title={t("New file")} onClick={(e) => { e.stopPropagation(); onNewFile(); }}>
          <FilePlusIcon className="size-3 text-muted-foreground" />
        </Button>
      )}
      {onNewDir && (
        <Button size="icon" variant="ghost" className="size-5" title={t("New folder")} onClick={(e) => { e.stopPropagation(); onNewDir(); }}>
          <FolderPlusIcon className="size-3 text-muted-foreground" />
        </Button>
      )}
      <Button size="icon" variant="ghost" className="size-5" title={deleteTitle} onClick={(e) => { e.stopPropagation(); onDelete(); }}>
        <Trash2Icon className="size-3 text-destructive" />
      </Button>
    </span>
  );
}

export default function SkillsPage() {
  const [skills, setSkills] = React.useState<SkillItem[]>([]);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [mcpOptions, setMcpOptions] = React.useState<MCPServer[]>([]);
  const [selected, setSelected] = React.useState<Selected | null>(null);
  const [visibility, setVisibility] = React.useState<Record<string, string[]>>({});
  const [expanded, setExpanded] = React.useState<Set<string>>(new Set());
  const [fileContent, setFileContent] = React.useState("");
  const [fileLoading, setFileLoading] = React.useState(false);
  const [fileError, setFileError] = React.useState("");
  const [fileReloadNonce, setFileReloadNonce] = React.useState(0);
  const [dirty, setDirty] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [creating, setCreating] = React.useState<Creating>(null);
  const [newEntryName, setNewEntryName] = React.useState("");
  const [newOpen, setNewOpen] = React.useState(false);
  const [newForm, setNewForm] = React.useState(EMPTY_FORM);
  const [creatingSkill, setCreatingSkill] = React.useState(false);
  const [uploading, setUploading] = React.useState(false);
  const [detailMcps, setDetailMcps] = React.useState<string[]>([]);
  const [pendingDelete, setPendingDelete] = React.useState<PendingDelete>(null);
  const [deleting, setDeleting] = React.useState(false);
  const [usageCalls, setUsageCalls] = React.useState<SkillCall[]>([]);
  const [usageLoading, setUsageLoading] = React.useState(false);
  const [missing, setMissing] = React.useState<MissingSkill[]>([]);

  const selectedRef = React.useRef<Selected | null>(selected);
  const fileContentRef = React.useRef(fileContent);
  React.useLayoutEffect(() => { selectedRef.current = selected; fileContentRef.current = fileContent; }, [selected, fileContent]);
  const inlineRef = React.useRef<HTMLInputElement>(null);
  const cancelRef = React.useRef(false);
  const uploadRef = React.useRef<HTMLInputElement>(null);
  const creatingRef = React.useRef<Creating>(null);
  const newEntryRef = React.useRef("");
  React.useEffect(() => { creatingRef.current = creating; }, [creating]);
  React.useEffect(() => { newEntryRef.current = newEntryName; }, [newEntryName]);

  const loadSeqRef = React.useRef(0);
  const mountedRef = React.useRef(true);
  const visToggleSeqRef = React.useRef<Record<string, number>>({});

  const load = React.useCallback(() => {
    const seq = ++loadSeqRef.current;
    api.agents().then((items) => { if (seq === loadSeqRef.current) setAgents(items); }).catch(() => {});
    api.mcpServers().then((items) => { if (seq === loadSeqRef.current) setMcpOptions(items); }).catch(() => {});
    api.missingSkills().then((items) => { if (seq === loadSeqRef.current) setMissing(items); }).catch(() => {});
    api.skills().then(async (ss) => {
      if (seq !== loadSeqRef.current) return;
      setSkills(ss);
      const results = await Promise.allSettled(ss.map((s) => api.skillVisibility(s.name).then((ids) => [s.name, ids] as const)));
      if (seq !== loadSeqRef.current) return;
      setVisibility((prev) => {
        const next: Record<string, string[]> = {};
        for (let i = 0; i < ss.length; i++) {
          const r = results[i], name = ss[i].name;
          if (r.status === "fulfilled") next[name] = r.value[1];
          else if (prev[name] !== undefined) next[name] = prev[name];
        }
        return next;
      });
    }).catch(() => {});
  }, []);

  React.useEffect(() => {
    mountedRef.current = true;
    load();
    return () => { mountedRef.current = false; loadSeqRef.current += 1; };
  }, [load]);

  async function uploadZip(file: File, overwrite = false) {
    setUploading(true);
    try {
      const r = await api.uploadSkill(file, overwrite);
      toast.success(t("Skill installed: {name} ({count} files)", { name: r.name, count: r.files }));
      load();
    } catch (e) {
      const msg = errorMessage(e);
      if (!overwrite && msg.includes("already exists")) {
        if (window.confirm(`${msg}\n\n${t("Overwrite the skill with the same name?")}`)) {
          await uploadZip(file, true);
          return;
        }
      } else toast.error(t("Upload failed: {error}", { error: msg }));
    } finally { setUploading(false); }
  }
  function onUploadPick(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    e.target.value = "";
    if (f) void uploadZip(f);
  }

  React.useEffect(() => { if (creating) setTimeout(() => inlineRef.current?.focus(), 20); }, [creating]);
  React.useEffect(() => {
    if (!selected || selected.path !== null) return;
    setDetailMcps(skills.find((s) => s.name === selected.skill)?.mcps ?? []);
  }, [selected, skills]);

  React.useEffect(() => {
    if (!selected || selected.path !== null) { setUsageCalls([]); return; }
    let active = true;
    setUsageLoading(true);
    api.skillUsage(selected.skill, 20)
      .then((calls) => { if (active) setUsageCalls(calls); })
      .catch(() => { if (active) setUsageCalls([]); })
      .finally(() => { if (active) setUsageLoading(false); });
    return () => { active = false; };
  }, [selected]);

  React.useEffect(() => {
    if (!selected || selected.path === null) {
      setFileContent(""); setFileError(""); setDirty(false); setFileLoading(false);
      return;
    }
    let active = true;
    setFileContent(""); setFileError(""); setDirty(false); setFileLoading(true);
    api.readSkillFile(selected.skill, selected.path)
      .then((c) => { if (active) { setFileContent(c); setFileError(""); setDirty(false); } })
      .catch((e) => {
        if (!active) return;
        const msg = (e as Error)?.message?.trim();
        setFileError(msg ? t("Failed to load: {error}", { error: msg }) : t("Failed to read the file"));
        toast.error(t("Failed to read the file"));
      })
      .finally(() => { if (active) setFileLoading(false); });
    return () => { active = false; };
  }, [selected, fileReloadNonce]);

  const toggleExpanded = (key: string) =>
    setExpanded((prev) => { const n = new Set(prev); if (n.has(key)) n.delete(key); else n.add(key); return n; });

  function ensureExpanded(skill: string, dirPath: string) {
    setExpanded((prev) => {
      const next = new Set(prev);
      next.add(skill);
      if (dirPath) {
        let cur = "";
        for (const part of dirPath.split("/")) { cur = cur ? `${cur}/${part}` : part; next.add(`${skill}:${cur}`); }
      }
      return next;
    });
  }

  function startCreate(skill: string, inDir: string, kind: "file" | "dir") {
    cancelRef.current = false;
    ensureExpanded(skill, inDir);
    setCreating({ skill, inDir, kind });
    setNewEntryName("");
  }

  async function commitCreate() {
    if (cancelRef.current) { cancelRef.current = false; return; }
    const c = creatingRef.current, name = newEntryRef.current.trim();
    setCreating(null); setNewEntryName("");
    if (!c || !name) return;
    const fullPath = c.inDir ? `${c.inDir}/${name}` : name;
    try {
      if (c.kind === "dir") {
        await api.createSkillDir(c.skill, fullPath);
        toast.success(t("Folder created: {path}", { path: fullPath }));
        ensureExpanded(c.skill, fullPath);
      } else {
        await api.writeSkillFile(c.skill, fullPath, "");
        toast.success(t("File created: {path}", { path: fullPath }));
        setSelected({ skill: c.skill, path: fullPath });
        ensureExpanded(c.skill, c.inDir);
      }
      load();
    } catch (e) { toast.error(t("Create failed: {error}", { error: errorMessage(e) })); }
  }

  function cancelCreate() { cancelRef.current = true; setCreating(null); setNewEntryName(""); }

  async function runPendingDelete() {
    const p = pendingDelete;
    if (!p) return;
    setDeleting(true);
    try {
      if (p.kind === "skill") {
        await api.deleteSkill(p.skill);
        toast.success(t("Skill deleted: {name}", { name: p.skill }));
        if (selected?.skill === p.skill) setSelected(null);
      } else {
        await api.deleteSkillPath(p.skill, p.path);
        toast.success(t("Deleted: {path}", { path: p.path }));
        if (selected?.skill === p.skill && selected.path === p.path) setSelected(null);
      }
      load();
    } catch (e) {
      toast.error(t("Delete failed: {error}", { error: errorMessage(e) }));
    } finally { setDeleting(false); setPendingDelete(null); }
  }

  async function saveFile() {
    if (!selected || selected.path === null || fileLoading || fileError) return;
    const { skill: targetSkill, path: targetPath } = selected;
    const contentToSave = fileContent;
    setSaving(true);
    try {
      await api.writeSkillFile(targetSkill, targetPath, contentToSave);
      toast.success(t("Saved"));
      if (selectedRef.current?.skill === targetSkill && selectedRef.current?.path === targetPath && fileContentRef.current === contentToSave) {
        setDirty(false);
      }
    } catch (e) { toast.error(t("Save failed: {error}", { error: errorMessage(e) })); }
    finally { setSaving(false); }
  }

  async function toggleSkillMcp(skillName: string, mcpName: string, mcpOn: boolean) {
    const prev = detailMcps;
    const next = mcpOn ? [...prev, mcpName] : prev.filter((n) => n !== mcpName);
    setDetailMcps(next);
    try {
      await api.updateSkillMeta(skillName, { mcps: next });
      toast.success(mcpOn ? t('Linked "{name}"', { name: mcpName }) : t('Unlinked "{name}"', { name: mcpName }));
      load();
    } catch (e) {
      setDetailMcps(prev);
      toast.error(t("Operation failed: {error}", { error: errorMessage(e) }));
    }
  }

  async function toggleVisibility(skillName: string, agentId: string, agentName: string) {
    const on = (visibility[skillName] ?? []).includes(agentId);
    const toggleSeq = (visToggleSeqRef.current[skillName] ?? 0) + 1;
    visToggleSeqRef.current[skillName] = toggleSeq;
    try {
      await api.toggleSkillVisibility(agentId, skillName, !on);
      loadSeqRef.current += 1;
      toast.success(on ? t('Revoked visibility to "{name}"', { name: agentName }) : t('Granted visibility to "{name}"', { name: agentName }));
      const ids = await api.skillVisibility(skillName);
      if (mountedRef.current && visToggleSeqRef.current[skillName] === toggleSeq) {
        setVisibility((v) => ({ ...v, [skillName]: ids }));
      }
    } catch (e) { toast.error(t("Operation failed: {error}", { error: errorMessage(e) })); }
  }

  async function createNewSkill() {
    if (!newForm.name.trim()) { toast.error(t("Please fill in the name")); return; }
    if (!newForm.desc.trim()) { toast.error(t("description is required")); return; }
    setCreatingSkill(true);
    try {
      const name = newForm.name.trim();
      await api.createSkill({
        name, description: newForm.desc.trim(),
        license: newForm.license.trim() || undefined,
        compatibility: newForm.compat.trim() || undefined,
        mcps: newForm.mcps.length ? newForm.mcps : undefined,
        instructions: newForm.inst.trim() || undefined,
      });
      await Promise.all(newForm.visibility.map((id) => api.toggleSkillVisibility(id, name, true)));
      toast.success(t("Skill created"));
      setNewOpen(false); setNewForm(EMPTY_FORM); load();
    } catch (e) { toast.error(t("Create failed: {error}", { error: errorMessage(e) })); }
    finally { setCreatingSkill(false); }
  }

  function inlineInputJSX(indent: number) {
    return (
      <div key="__inline_create__" className="flex items-center gap-1 py-0.5 pr-2" style={{ paddingLeft: indent }}>
        {creating?.kind === "dir"
          ? <FolderIcon className="size-3.5 shrink-0 text-amber-500" />
          : <FileTextIcon className="size-3.5 shrink-0 text-muted-foreground" />}
        <Input ref={inlineRef} className="h-6 flex-1 px-1 py-0 font-mono text-xs"
          placeholder={creating?.kind === "dir" ? "folder-name" : "filename.py"}
          value={newEntryName} onChange={(e) => setNewEntryName(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") { cancelRef.current = false; void commitCreate(); }
            if (e.key === "Escape") cancelCreate();
          }}
          onBlur={() => { void commitCreate(); }} />
      </div>
    );
  }

  function renderTree(nodes: TreeNode[], skill: string, depth: number): React.ReactNode {
    const baseIndent = 8 + (depth + 1) * 14;
    return nodes.map((node) => {
      if (node.type === "dir") {
        const key = `${skill}:${node.path}`, open = expanded.has(key);
        return (
          <div key={node.path}>
            <div className="group relative flex cursor-pointer select-none items-center gap-1 rounded py-0.5 pr-1 text-sm hover:bg-muted"
              style={{ paddingLeft: baseIndent }} onClick={() => toggleExpanded(key)}>
              <ChevronRightIcon className={cn("size-3.5 shrink-0 transition-transform", open && "rotate-90")} />
              {open ? <FolderOpenIcon className="size-3.5 shrink-0 text-amber-500" /> : <FolderIcon className="size-3.5 shrink-0 text-amber-500" />}
              <span className="min-w-0 flex-1 truncate" title={node.path}>{node.name}</span>
              <TreeActions
                onNewFile={() => startCreate(skill, node.path, "file")}
                onNewDir={() => startCreate(skill, node.path, "dir")}
                onDelete={() => setPendingDelete({ kind: "dir", skill, path: node.path })}
                deleteTitle={t("Delete folder")}
              />
            </div>
            {open && (
              <>
                {renderTree(node.children, skill, depth + 1)}
                {creating?.skill === skill && creating.inDir === node.path && inlineInputJSX(baseIndent + 14)}
              </>
            )}
          </div>
        );
      }
      const isSelected = selected?.skill === skill && selected.path === node.path;
      return (
        <div key={node.path}
          className={cn("group relative flex cursor-pointer select-none items-center gap-1 rounded py-0.5 pr-1 text-sm", isSelected ? "bg-accent text-accent-foreground" : "hover:bg-muted")}
          style={{ paddingLeft: baseIndent + 16 }} onClick={() => setSelected({ skill, path: node.path })}>
          <FileTextIcon className="size-3.5 shrink-0 text-muted-foreground" />
          <span className="min-w-0 flex-1 truncate font-mono text-xs" title={node.path}>{node.name}</span>
          <TreeActions bg={isSelected ? "bg-accent" : "bg-muted"} onDelete={() => setPendingDelete({ kind: "file", skill, path: node.path })} deleteTitle={t("Delete file")} />
        </div>
      );
    });
  }

  const selectedSkill = selected ? skills.find((s) => s.name === selected.skill) ?? null : null;
  const patchForm = (p: Partial<typeof EMPTY_FORM>) => setNewForm((f) => ({ ...f, ...p }));

  return (
    <div data-content-padding="false" className="flex flex-1 flex-col overflow-hidden">
      <div className="flex items-center gap-3 border-b px-4 py-2.5 lg:px-6">
        <div className="flex flex-col gap-0.5">
          <h1 className="text-sm font-semibold leading-tight">{t("Skill")}</h1>
          <p className="text-muted-foreground text-xs">{t("Skill library · agentskills.io spec · visibility granted per agent")}</p>
        </div>
        {missing.length > 0 && (
          <Popover>
            <PopoverTrigger asChild>
              <Button size="sm" variant="outline" className="ml-auto">
                <AlertTriangleIcon className="size-3.5 text-amber-500" />
                {t("{count} missed calls", { count: missing.length })}
              </Button>
            </PopoverTrigger>
            <PopoverContent align="end" className="w-80">
              <p className="mb-2 text-xs text-muted-foreground">
                {t("Skills agents invoke by name that do not exist in the library. Sorted by invocation count.")}
              </p>
              <div className="space-y-1">
                {missing.map((m) => (
                  <div key={m.skill} className="flex items-center gap-2 text-sm">
                    <code className="min-w-0 flex-1 truncate font-mono text-xs" title={m.skill}>{m.skill}</code>
                    <span className="shrink-0 text-xs tabular-nums text-muted-foreground">{t("{count} calls", { count: m.calls })}</span>
                    <span className="shrink-0 text-xs text-muted-foreground">{fmtTime(m.last_used)}</span>
                  </div>
                ))}
              </div>
            </PopoverContent>
          </Popover>
        )}
      </div>

      <div className="flex flex-1 overflow-hidden">
        <div className="flex w-64 shrink-0 flex-col border-r">
          <div className="flex flex-col gap-2 border-b p-2">
            <Button size="sm" variant="outline" className="w-full" onClick={() => setNewOpen(true)}>
              <PlusIcon className="size-3.5" />{t("Create skill")}
            </Button>
            <input ref={uploadRef} type="file" accept=".zip,application/zip" className="hidden" onChange={onUploadPick} />
            <Button size="sm" variant="outline" className="w-full" disabled={uploading}
              onClick={() => uploadRef.current?.click()} title={t("Upload a .zip archive containing SKILL.md")}>
              <UploadIcon className="size-3.5" />{uploading ? t("Uploading…") : t("Upload archive")}
            </Button>
          </div>
          <ScrollArea className="flex-1 [&>[data-slot=scroll-area-viewport]>div]:!block">
            <div className="p-1">
              {skills.map((s) => {
                const isOpen = expanded.has(s.name);
                const isSkillSelected = selected?.skill === s.name && selected.path === null;
                return (
                  <div key={s.name}>
                    <div
                      className={cn("group relative flex cursor-pointer select-none items-center gap-1 rounded px-2 py-1 text-sm", isSkillSelected ? "bg-accent text-accent-foreground" : "hover:bg-muted")}
                      onClick={() => { toggleExpanded(s.name); setSelected({ skill: s.name, path: null }); }}
                    >
                      <ChevronRightIcon className={cn("size-3.5 shrink-0 transition-transform", isOpen && "rotate-90")} />
                      {isOpen ? <FolderOpenIcon className="size-3.5 shrink-0 text-blue-500" /> : <FolderIcon className="size-3.5 shrink-0 text-blue-500" />}
                      <span className="min-w-0 flex-1 truncate font-semibold" title={s.name}>{s.name}</span>
                      {s.calls > 0 && (
                        <span className="shrink-0 rounded bg-muted px-1 text-[10px] tabular-nums text-muted-foreground"
                          title={t("Called {count} times · last {time}", { count: s.calls, time: fmtTime(s.last_used) })}>
                          {s.calls}
                        </span>
                      )}
                      <TreeActions
                        bg={isSkillSelected ? "bg-accent" : "bg-muted"}
                        onNewFile={() => startCreate(s.name, "", "file")}
                        onNewDir={() => startCreate(s.name, "", "dir")}
                        onDelete={() => setPendingDelete({ kind: "skill", skill: s.name })}
                        deleteTitle={t("Delete skill")}
                      />
                    </div>
                    {isOpen && (
                      <>
                        {renderTree(buildTree(s.files), s.name, 0)}
                        {creating?.skill === s.name && creating.inDir === "" && inlineInputJSX(22)}
                      </>
                    )}
                  </div>
                );
              })}
              {skills.length === 0 && <p className="p-3 text-xs text-muted-foreground">{t('No skills yet — click "Create" to get started')}</p>}
            </div>
          </ScrollArea>
        </div>

        <div className="flex flex-1 flex-col overflow-auto p-4">
          {!selected && <SkillsOverview skills={skills} missing={missing} onSelect={(name) => setSelected({ skill: name, path: null })} />}

          {selected && selected.path === null && selectedSkill && (
            <div className="max-w-5xl space-y-5">
              <div>
                <h2 className="font-mono text-base font-semibold">{selectedSkill.name}</h2>
                {selectedSkill.description && <p className="mt-1 text-sm text-muted-foreground">{selectedSkill.description}</p>}
                <div className="mt-2 flex flex-wrap gap-2">
                  {selectedSkill.license && <Badge variant="outline" className="text-xs font-normal">{t("License: {license}", { license: selectedSkill.license })}</Badge>}
                  {selectedSkill.compatibility && <Badge variant="secondary" className="text-xs font-normal">{selectedSkill.compatibility}</Badge>}
                </div>
              </div>
              <div className="flex flex-col gap-6 lg:flex-row-reverse lg:items-start">
                <div className="space-y-2 lg:w-80 lg:shrink-0">
                  <Label className="text-xs text-muted-foreground">{t("Call stats")}</Label>
                  <div className="grid grid-cols-3 gap-2">
                    {[
                      [selectedSkill.calls, t("Total calls"), "text-lg font-semibold tabular-nums"],
                      [selectedSkill.tasks, t("Tasks covered"), "text-lg font-semibold tabular-nums"],
                      [fmtTime(selectedSkill.last_used), t("Last called"), "truncate text-sm font-medium"],
                    ].map(([val, lbl, cls]) => (
                      <div key={String(lbl)} className="rounded-md border p-2">
                        <p className={String(cls)} title={String(val)}>{val}</p>
                        <p className="text-xs text-muted-foreground">{lbl}</p>
                      </div>
                    ))}
                  </div>
                  {selectedSkill.usage_agents.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1">
                      <span className="text-xs text-muted-foreground">{t("Called by:")}</span>
                      {selectedSkill.usage_agents.map((k) => <Badge key={k} variant="secondary" className="text-xs font-normal">{k}</Badge>)}
                    </div>
                  )}
                  {usageLoading ? (
                    <p className="text-xs text-muted-foreground">{t("Loading call details…")}</p>
                  ) : usageCalls.length > 0 ? (
                    <div className="rounded-md border">
                      <div className="border-b px-2 py-1 text-xs text-muted-foreground">{t("Last {count} calls", { count: usageCalls.length })}</div>
                      <div className="max-h-56 overflow-y-auto">
                        {usageCalls.map((c, i) => (
                          <div key={`${c.ts}-${i}`} className="flex items-center gap-2 border-b px-2 py-1 text-xs last:border-b-0">
                            <span className="tabular-nums text-muted-foreground">{fmtTime(c.ts)}</span>
                            <Badge variant="outline" className="font-normal">{c.agent_key || "—"}</Badge>
                            <span className="ml-auto text-muted-foreground">
                              {c.task_id > 0 ? t("Task #{id}", { id: c.task_id }) : c.session_id ? t("Chat session") : "—"}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  ) : (
                    <p className="text-xs text-muted-foreground">{t("No call records yet.")}</p>
                  )}
                </div>

                <div className="space-y-5 lg:min-w-0 lg:flex-1">
                  <div className="space-y-2">
                    <Label className="text-xs text-muted-foreground">
                      {t("Linked MCP")}<span className="ml-1 font-normal"> {t("(tools are disclosed/unlocked only when the skill loads)")}</span>
                    </Label>
                    {mcpOptions.length === 0 ? (
                      <p className="text-xs text-muted-foreground">{t('No MCP servers yet; add one on the "MCP" page.')}</p>
                    ) : (
                      <div className="flex flex-wrap gap-x-4 gap-y-2">
                        {mcpOptions.map((m) => (
                          <label key={m.id} className="flex cursor-pointer items-center gap-2 text-sm">
                            <Checkbox checked={detailMcps.includes(m.name)} onCheckedChange={(on) => void toggleSkillMcp(selectedSkill.name, m.name, !!on)} />
                            {m.name}
                          </label>
                        ))}
                      </div>
                    )}
                  </div>
                  <div className="space-y-2">
                    <Label className="text-xs text-muted-foreground">{t("Visibility (granted per agent)")}</Label>
                    <div className="space-y-2">
                      {agents.map((a) => (
                        <label key={a.key} className="flex cursor-pointer items-center gap-2 text-sm">
                          <Checkbox checked={(visibility[selectedSkill.name] ?? []).includes(a.id)} onCheckedChange={() => void toggleVisibility(selectedSkill.name, a.id, a.name)} />
                          {a.name}
                        </label>
                      ))}
                      {agents.length === 0 && <span className="text-xs text-muted-foreground">{t("(no agents)")}</span>}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {selected && selected.path !== null && (
            <div className="flex h-full flex-col gap-2">
              <div className="flex items-center gap-2 text-xs text-muted-foreground">
                <span className="font-medium text-foreground">{selected.skill}</span>
                <span>/</span>
                <span className="font-mono">{selected.path}</span>
                <Button size="sm" className="ml-auto" onClick={saveFile} disabled={!dirty || saving || fileLoading || !!fileError}>
                  {saving ? t("Saving…") : t("Save")}
                </Button>
              </div>
              {fileLoading ? (
                <p className="text-xs text-muted-foreground">{t("Loading…")}</p>
              ) : fileError ? (
                <div className="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-xs text-destructive">
                  <AlertTriangleIcon className="size-3.5 shrink-0" />
                  <span className="min-w-0 flex-1 break-words">{fileError}</span>
                  <Button size="sm" variant="outline" className="h-6 px-2 text-xs" onClick={() => setFileReloadNonce((n) => n + 1)}>
                    {t("Retry")}
                  </Button>
                </div>
              ) : (
                <Textarea className="flex-1 resize-none font-mono text-xs" value={fileContent}
                  onChange={(e) => { setFileContent(e.target.value); setDirty(true); }} />
              )}
            </div>
          )}
        </div>
      </div>

      <ConfirmDialog
        open={!!pendingDelete}
        onOpenChange={(o) => { if (!o) setPendingDelete(null); }}
        title={
          pendingDelete?.kind === "skill" ? t('Delete skill "{name}"?', { name: pendingDelete.skill })
            : pendingDelete?.kind === "dir" ? t('Delete folder "{path}"?', { path: pendingDelete.path })
              : pendingDelete?.kind === "file" ? t('Delete file "{path}"?', { path: pendingDelete.path }) : ""
        }
        description={
          pendingDelete?.kind === "skill"
            ? t("This deletes all of the skill's files, MCP links and visibility config. This action cannot be undone.")
            : pendingDelete?.kind === "dir"
              ? t("This also deletes all files under the folder. This action cannot be undone.")
              : t("This action cannot be undone.")
        }
        confirmLabel={deleting ? t("Deleting…") : t("Delete")}
        busy={deleting}
        onConfirm={runPendingDelete}
      />

      <Sheet open={newOpen} onOpenChange={setNewOpen}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 data-[side=right]:sm:max-w-xl">
          <SheetHeader className="px-4 pt-4"><SheetTitle>{t("Create skill")}</SheetTitle></SheetHeader>
          <Tabs defaultValue="basic" className="flex min-h-0 flex-1 flex-col">
            <TabsList className="mx-4 mt-3 shrink-0 justify-start">
              <TabsTrigger value="basic">{t("Basics")}</TabsTrigger>
              <TabsTrigger value="mcp">
                {t("Linked MCP")}
                {newForm.mcps.length > 0 && <span className="ml-1.5 rounded-full bg-primary px-1.5 py-0.5 text-[10px] leading-none text-primary-foreground">{newForm.mcps.length}</span>}
              </TabsTrigger>
              <TabsTrigger value="visibility">
                {t("Visibility")}
                {newForm.visibility.length > 0 && <span className="ml-1.5 rounded-full bg-primary px-1.5 py-0.5 text-[10px] leading-none text-primary-foreground">{newForm.visibility.length}</span>}
              </TabsTrigger>
            </TabsList>

            <TabsContent value="basic" className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4 pb-4 pt-4 data-[state=inactive]:hidden">
              <div className="grid gap-1.5">
                <Label htmlFor="sk-name">{t("Name")} <span className="text-destructive">*</span></Label>
                <Input id="sk-name" placeholder="sqli-deepdive" value={newForm.name} onChange={(e) => patchForm({ name: e.target.value })} />
                <p className="text-muted-foreground text-xs">{t("Lowercase letters / digits / hyphens, 1–64 characters")}</p>
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="sk-desc">{t("Description")} <span className="text-destructive">*</span></Label>
                <Textarea id="sk-desc" rows={2} className="resize-none" placeholder={t("What this skill does and when to use it.")}
                  value={newForm.desc} onChange={(e) => patchForm({ desc: e.target.value })} />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div className="grid gap-1.5">
                  <Label className="text-muted-foreground text-xs">license</Label>
                  <Input placeholder={t("MIT / Proprietary")} value={newForm.license} onChange={(e) => patchForm({ license: e.target.value })} />
                </div>
                <div className="grid gap-1.5">
                  <Label className="text-muted-foreground text-xs">compatibility</Label>
                  <Input placeholder={t("Requires sqlmap, python3")} value={newForm.compat} onChange={(e) => patchForm({ compat: e.target.value })} />
                </div>
              </div>
              <div className="flex min-h-0 flex-1 flex-col gap-1.5">
                <Label htmlFor="sk-inst">
                  {t("Body")} <span className="text-muted-foreground text-xs font-normal">{t("(skeleton generated automatically when empty)")}</span>
                </Label>
                <Textarea id="sk-inst" className="min-h-40 flex-1 resize-none font-mono text-sm leading-relaxed"
                  placeholder={t("## How to run\n\n1. Probe for errors first\n2. Distinguish blind injection types\n\nScripts go in the scripts/ directory.")}
                  value={newForm.inst} onChange={(e) => patchForm({ inst: e.target.value })} />
              </div>
            </TabsContent>

            <TabsContent value="mcp" className="overflow-y-auto px-4 pb-4 pt-4 data-[state=inactive]:hidden">
              <p className="mb-3 text-xs text-muted-foreground">{t("The selected MCP's tools are disclosed and unlocked only when the skill loads.")}</p>
              {mcpOptions.length === 0 ? (
                <p className="text-xs text-muted-foreground">{t('No MCP servers yet; add one on the "MCP" page.')}</p>
              ) : (
                <div className="flex flex-col gap-2">
                  {mcpOptions.map((m) => (
                    <label key={m.id} className="flex cursor-pointer items-center gap-2 text-sm">
                      <Checkbox checked={newForm.mcps.includes(m.name)}
                        onCheckedChange={(on) => patchForm({ mcps: on ? [...newForm.mcps, m.name] : newForm.mcps.filter((n) => n !== m.name) })} />
                      {m.name}
                    </label>
                  ))}
                </div>
              )}
            </TabsContent>

            <TabsContent value="visibility" className="overflow-y-auto px-4 pb-4 pt-4 data-[state=inactive]:hidden">
              <p className="mb-3 text-xs text-muted-foreground">{t("The selected agents will see this skill once it is created.")}</p>
              {agents.length === 0 ? (
                <p className="text-xs text-muted-foreground">{t("(no agents)")}</p>
              ) : (
                <div className="flex flex-col gap-2">
                  {agents.map((a) => (
                    <label key={a.key} className="flex cursor-pointer items-center gap-2 text-sm">
                      <Checkbox checked={newForm.visibility.includes(a.id)}
                        onCheckedChange={(on) => patchForm({ visibility: on ? [...newForm.visibility, a.id] : newForm.visibility.filter((id) => id !== a.id) })} />
                      {a.name}
                    </label>
                  ))}
                </div>
              )}
            </TabsContent>
          </Tabs>
          <SheetFooter className="flex-row justify-end gap-2 border-t px-4 py-3">
            <Button variant="outline" onClick={() => setNewOpen(false)}>{t("Cancel")}</Button>
            <Button onClick={createNewSkill} disabled={creatingSkill}>{creatingSkill ? t("Creating…") : t("Create")}</Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>
    </div>
  );
}
