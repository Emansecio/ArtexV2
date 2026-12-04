"use client";

import * as React from "react";

import {
  CheckIcon,
  ChevronRightIcon,
  FolderIcon,
  FolderOpenIcon,
  FolderPlusIcon,
  PencilIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Spinner } from "@/components/ui/spinner";
import { TableCell, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import type { TaskGroupSection } from "@/lib/task-groups";
import type { Task } from "@/lib/types";
import { cn } from "@/lib/utils";

export function NewGroupButton({ onCreate }: { onCreate: (name: string) => Promise<boolean> }) {
  const [open, setOpen] = React.useState(false);
  const [name, setName] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    if (!open) return;
    const frame = requestAnimationFrame(() => inputRef.current?.focus());
    return () => cancelAnimationFrame(frame);
  }, [open]);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    const trimmed = name.trim();
    if (!trimmed || saving) return;
    setSaving(true);
    try {
      const ok = await onCreate(trimmed);
      if (ok) {
        setName("");
        setOpen(false);
      }
    } finally {
      setSaving(false);
    }
  }

  return (
    <Popover
      open={open}
      onOpenChange={(next) => {
        setOpen(next);
        if (!next) setName("");
      }}
    >
      <PopoverTrigger asChild>
        <Button type="button" variant="outline" size="sm">
          <FolderPlusIcon data-icon="inline-start" />
          {t("New group")}
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-72 p-3">
        <form onSubmit={(e) => void submit(e)} className="flex flex-col gap-2">
          <div className="text-xs font-medium text-foreground">{t("New group")}</div>
          <Input
            ref={inputRef}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t("Group name")}
            maxLength={80}
            disabled={saving}
            className="h-8 text-xs"
          />
          <div className="flex justify-end gap-1.5 pt-0.5">
            <Button type="button" size="sm" variant="ghost" onClick={() => setOpen(false)} disabled={saving}>
              {t("Cancel")}
            </Button>
            <Button type="submit" size="sm" disabled={saving || !name.trim()}>
              {saving && <Spinner data-icon="inline-start" />}
              {t("Create")}
            </Button>
          </div>
        </form>
      </PopoverContent>
    </Popover>
  );
}

export function TaskGroupHeaderRow({
  group,
  collapsed,
  selectedIds,
  onToggleCollapse,
  onToggleSelectGroup,
  onRenameGroup,
  onDeleteGroup,
}: {
  group: TaskGroupSection<Task>;
  collapsed: boolean;
  selectedIds: ReadonlySet<string>;
  onToggleCollapse: (key: string) => void;
  onToggleSelectGroup: (taskIds: string[], checked: boolean) => void;
  onRenameGroup: (categoryId: number, name: string) => Promise<boolean>;
  onDeleteGroup: (categoryId: number) => Promise<boolean>;
}) {
  const [editing, setEditing] = React.useState(false);
  const [draft, setDraft] = React.useState(group.name ?? "");
  const [saving, setSaving] = React.useState(false);
  const [deleteOpen, setDeleteOpen] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement>(null);

  const displayName = group.name ?? t("Uncategorized");
  const isNamedGroup = group.categoryId !== null;
  const taskIds = React.useMemo(() => group.tasks.map((item) => item.id), [group.tasks]);
  const selectedCount = React.useMemo(() => taskIds.filter((id) => selectedIds.has(id)).length, [selectedIds, taskIds]);

  let groupChecked: boolean | "indeterminate" = false;
  if (taskIds.length > 0 && selectedCount === taskIds.length) groupChecked = true;
  else if (selectedCount > 0) groupChecked = "indeterminate";

  React.useEffect(() => {
    if (!editing) return;
    setDraft(group.name ?? "");
    const frame = requestAnimationFrame(() => {
      inputRef.current?.focus();
      inputRef.current?.select();
    });
    return () => cancelAnimationFrame(frame);
  }, [editing, group.name]);

  async function saveRename() {
    if (group.categoryId === null || saving) return;
    const trimmed = draft.trim();
    if (!trimmed) return;
    if (trimmed === group.name) {
      setEditing(false);
      return;
    }
    setSaving(true);
    try {
      const ok = await onRenameGroup(group.categoryId, trimmed);
      if (ok) setEditing(false);
    } finally {
      setSaving(false);
    }
  }

  async function confirmDelete() {
    if (group.categoryId === null || deleting) return;
    setDeleting(true);
    try {
      const ok = await onDeleteGroup(group.categoryId);
      if (ok) setDeleteOpen(false);
    } finally {
      setDeleting(false);
    }
  }

  const findingPills = [
    { n: group.findings.critical, code: "C", cls: "bg-rose-500/15 text-rose-600 dark:text-rose-400" },
    { n: group.findings.high, code: "H", cls: "bg-red-500/15 text-red-600 dark:text-red-400" },
    { n: group.findings.medium, code: "M", cls: "bg-amber-500/15 text-amber-600 dark:text-amber-400" },
    { n: group.findings.low, code: "L", cls: "bg-slate-500/15 text-slate-600 dark:text-slate-400" },
  ].filter((pill) => pill.n > 0);

  return (
    <>
      <TableRow className="group/group-row border-y border-border/70 bg-muted/35 hover:bg-muted/50">
        <TableCell colSpan={7} className="py-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex min-w-0 flex-1 items-center gap-2">
              <Checkbox
                checked={groupChecked}
                disabled={taskIds.length === 0}
                onCheckedChange={(checked) => onToggleSelectGroup(taskIds, checked === true)}
                onClick={(e) => e.stopPropagation()}
                aria-label={t('Select all tasks in "{name}"', { name: displayName })}
              />
              <button
                type="button"
                onClick={() => onToggleCollapse(group.key)}
                aria-expanded={!collapsed}
                aria-label={t('Toggle group "{name}"', { name: displayName })}
                className="flex min-w-0 items-center gap-1.5 rounded px-1 py-0.5 text-left transition-colors hover:bg-accent/60"
              >
                <ChevronRightIcon
                  className={cn(
                    "size-4 shrink-0 text-muted-foreground transition-transform duration-150",
                    !collapsed && "rotate-90",
                  )}
                />
                {collapsed ? (
                  <FolderIcon className="size-4 shrink-0 text-muted-foreground" />
                ) : (
                  <FolderOpenIcon className="size-4 shrink-0 text-primary/80" />
                )}
              </button>

              {editing ? (
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    void saveRename();
                  }}
                  className="flex items-center gap-1"
                >
                  <Input
                    ref={inputRef}
                    value={draft}
                    onChange={(e) => setDraft(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Escape") {
                        e.preventDefault();
                        setEditing(false);
                      }
                    }}
                    disabled={saving}
                    maxLength={80}
                    className="h-7 w-56 text-xs"
                  />
                  <Button
                    type="submit"
                    size="icon-xs"
                    variant="ghost"
                    disabled={saving || !draft.trim()}
                    aria-label={t("Save")}
                  >
                    {saving ? <Spinner className="size-3" /> : <CheckIcon className="size-3.5 text-emerald-500" />}
                  </Button>
                  <Button
                    type="button"
                    size="icon-xs"
                    variant="ghost"
                    disabled={saving}
                    onClick={() => setEditing(false)}
                    aria-label={t("Cancel")}
                  >
                    <XIcon className="size-3.5" />
                  </Button>
                </form>
              ) : (
                <button
                  type="button"
                  onClick={() => onToggleCollapse(group.key)}
                  className="flex min-w-0 items-center gap-2 text-left"
                >
                  <span className="truncate text-sm font-medium text-foreground">{displayName}</span>
                  <span className="shrink-0 rounded-full bg-background/80 px-2 py-0.5 text-[11px] font-medium tabular-nums text-muted-foreground ring-1 ring-border/60">
                    {group.tasks.length}
                  </span>
                </button>
              )}

              {group.runningCount > 0 && (
                <span className="inline-flex shrink-0 items-center gap-1 rounded-md bg-blue-500/10 px-1.5 py-0.5 text-[11px] font-medium tabular-nums text-blue-600 dark:text-blue-400">
                  <span className="size-1.5 motion-safe:animate-pulse rounded-full bg-blue-500" />
                  {group.runningCount} {t("Running")}
                </span>
              )}

              {findingPills.length > 0 && (
                <div className="hidden items-center gap-1 sm:flex" title={t("Critical / High / Medium / Low")}>
                  {findingPills.map((pill) => (
                    <span
                      key={pill.code}
                      className={cn(
                        "inline-flex items-center rounded px-1.5 py-0.5 text-[10px] font-medium tabular-nums",
                        pill.cls,
                      )}
                    >
                      {pill.n}
                      {pill.code}
                    </span>
                  ))}
                </div>
              )}
            </div>

            {isNamedGroup && !editing && (
              <div className="flex shrink-0 items-center gap-0.5 opacity-100 sm:opacity-0 sm:transition-opacity sm:group-hover/group-row:opacity-100 sm:group-focus-within/group-row:opacity-100">
                <Button
                  type="button"
                  size="icon-xs"
                  variant="ghost"
                  onClick={() => setEditing(true)}
                  aria-label={t("Rename")}
                  title={t("Rename")}
                  className="text-muted-foreground hover:text-foreground"
                >
                  <PencilIcon className="size-3.5" />
                </Button>
                <Button
                  type="button"
                  size="icon-xs"
                  variant="ghost"
                  onClick={() => setDeleteOpen(true)}
                  aria-label={t("Delete")}
                  title={t("Delete")}
                  className="text-muted-foreground hover:text-destructive"
                >
                  <Trash2Icon className="size-3.5" />
                </Button>
              </div>
            )}
          </div>
        </TableCell>
      </TableRow>

      {isNamedGroup && (
        <AlertDialog open={deleteOpen} onOpenChange={setDeleteOpen}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>{t('Delete group "{name}"?', { name: displayName })}</AlertDialogTitle>
              <AlertDialogDescription>
                {t("Tasks in this group will not be deleted; they will move to Uncategorized.")}
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel disabled={deleting}>{t("Cancel")}</AlertDialogCancel>
              <AlertDialogAction
                variant="destructive"
                disabled={deleting}
                onClick={(e) => {
                  e.preventDefault();
                  void confirmDelete();
                }}
              >
                {deleting && <Spinner data-icon="inline-start" />}
                {t("Delete")}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      )}
    </>
  );
}
