"use client";

import * as React from "react";
import { ArrowUpIcon, CheckIcon, ChevronRightIcon, FolderIcon, FolderPlusIcon, Loader2Icon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import { normalizeDirPath } from "@/lib/brief-extract";
import type { FsCompleteItem } from "@/lib/types";
import { cn } from "@/lib/utils";

interface FolderPickerDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  selectedPaths: string[];
  onAddPaths: (paths: string[]) => void;
}

function parentDirPrefix(raw: string): string {
  const clean = normalizeDirPath(raw);
  if (!clean || clean === "/" || clean === "~" || clean === "~/") return "";
  const idx = clean.lastIndexOf("/");
  if (idx <= 0) return clean.startsWith("/") ? "/" : "";
  return `${clean.slice(0, idx)}/`;
}

export function FolderPickerDialog({
  open,
  onOpenChange,
  selectedPaths,
  onAddPaths,
}: FolderPickerDialogProps) {
  const [query, setQuery] = React.useState("");
  const [items, setItems] = React.useState<FsCompleteItem[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [fsEnabled, setFsEnabled] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const [pending, setPending] = React.useState<string[]>([]);

  const alreadyAdded = React.useMemo(
    () => new Set(selectedPaths.map((p) => normalizeDirPath(p))),
    [selectedPaths],
  );
  const pendingSet = React.useMemo(() => new Set(pending), [pending]);

  React.useEffect(() => {
    if (!open) {
      setPending([]);
      setError(null);
      return;
    }
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    const timer = setTimeout(() => {
      api.fsComplete(query, 60, controller.signal).then(
        (resp) => {
          if (controller.signal.aborted) return;
          setFsEnabled(resp.enabled);
          setItems(resp.items.filter((item) => item.is_dir));
          setLoading(false);
        },
        (err: Error) => {
          if (controller.signal.aborted) return;
          setLoading(false);
          if (err instanceof ApiError && err.status === 403) {
            setFsEnabled(false);
            setItems([]);
          } else {
            setError(err.message);
            setItems([]);
          }
        },
      );
    }, 150);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [open, query]);

  function togglePath(dirPath: string) {
    const clean = normalizeDirPath(dirPath);
    if (!clean || alreadyAdded.has(clean)) return;
    setPending((prev) => (prev.includes(clean) ? prev.filter((p) => p !== clean) : [...prev, clean]));
  }

  function addManualPath() {
    const clean = normalizeDirPath(query);
    if (!clean) return;
    if (!alreadyAdded.has(clean) && !pendingSet.has(clean)) {
      setPending((prev) => [...prev, clean]);
    }
  }

  function confirmSelection() {
    const cleanQuery = normalizeDirPath(query);
    let toAdd: string[] = [];
    if (pending.length > 0) toAdd = pending;
    else if (cleanQuery && !alreadyAdded.has(cleanQuery)) toAdd = [cleanQuery];
    if (toAdd.length > 0) {
      onAddPaths(toAdd);
    }
    onOpenChange(false);
  }

  const canAddTyped = !!normalizeDirPath(query) && !alreadyAdded.has(normalizeDirPath(query));

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <FolderPlusIcon className="size-4 text-primary" />
            {t("Reference folder")}
          </DialogTitle>
          <DialogDescription>
            {t("Select local directories on the server host to mount read-only during this task.")}
          </DialogDescription>
        </DialogHeader>

        <div className="grid gap-3">
          <div className="flex items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="icon"
              disabled={!query.trim()}
              aria-label={t("Parent directory")}
              title={t("Parent directory")}
              onClick={() => setQuery(parentDirPrefix(query))}
            >
              <ArrowUpIcon className="size-4" />
            </Button>
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={t("Type a path or prefix, e.g. ~/Projects or /opt/app")}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  addManualPath();
                }
              }}
            />
            <Button type="button" variant="secondary" size="sm" disabled={!canAddTyped} onClick={addManualPath}>
              {t("Add path")}
            </Button>
          </div>

          {!fsEnabled && (
            <div className="rounded-md border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
              {t("Directory browsing is disabled on remote connections unless ARTEX_REFERENCE_DIR_ROOTS is configured. You can still type an exact path above.")}
            </div>
          )}

          {error && (
            <div role="alert" className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
              {t("Failed to browse directories: {error}", { error })}
            </div>
          )}

          <div className="max-h-64 overflow-y-auto rounded-md border">
            {loading && (
              <div className="flex items-center gap-2 p-4 text-sm text-muted-foreground">
                <Loader2Icon className="size-4 animate-spin" />
                {t("Loading directories…")}
              </div>
            )}
            {!loading && items.length === 0 && (
              <div className="p-4 text-sm text-muted-foreground">
                {fsEnabled
                  ? t("No matching folders found. Type a prefix or enter a full path above.")
                  : t("No browsable folders available.")}
              </div>
            )}
            {!loading && items.length > 0 && (
              <div className="divide-y">
                {items.map((item) => {
                  const clean = normalizeDirPath(item.path);
                  const isAdded = alreadyAdded.has(clean);
                  const isSelected = pendingSet.has(clean);
                  return (
                    <div
                      key={item.path}
                      className={cn(
                        "flex items-center gap-2 px-3 py-2 text-sm transition-colors",
                        isSelected && "bg-accent/70",
                      )}
                    >
                      <button
                        type="button"
                        disabled={isAdded}
                        onClick={() => togglePath(item.path)}
                        className="flex min-w-0 flex-1 items-center gap-2 text-left disabled:opacity-60"
                      >
                        <span
                          className={cn(
                            "flex size-4 shrink-0 items-center justify-center rounded border",
                            isAdded || isSelected
                              ? "border-primary bg-primary text-primary-foreground"
                              : "border-muted-foreground/40",
                          )}
                        >
                          {(isAdded || isSelected) && <CheckIcon className="size-3" />}
                        </span>
                        <FolderIcon className="size-4 shrink-0 text-amber-500" />
                        <span className="min-w-0 flex-1">
                          <span className="block truncate font-medium">{item.name}</span>
                          <span className="block truncate text-xs text-muted-foreground">{item.path}</span>
                        </span>
                        {isAdded && (
                          <Badge variant="outline" className="shrink-0 text-[10px]">
                            {t("Added")}
                          </Badge>
                        )}
                      </button>
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-sm"
                        aria-label={t("Open folder {name}", { name: item.name })}
                        title={t("Open folder")}
                        onClick={() => setQuery(item.path.endsWith("/") ? item.path : `${item.path}/`)}
                      >
                        <ChevronRightIcon className="size-4" />
                      </Button>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {pending.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
              <span>{t("Selected ({count}):", { count: pending.length })}</span>
              {pending.map((p) => (
                <Badge key={p} variant="secondary" className="max-w-full truncate font-normal" title={p}>
                  {p}
                </Badge>
              ))}
            </div>
          )}
        </div>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            {t("Cancel")}
          </Button>
          <Button type="button" disabled={pending.length === 0 && !canAddTyped} onClick={confirmSelection}>
            {pending.length > 0
              ? t("Add {count} folder(s)", { count: pending.length })
              : t("Add folder")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
