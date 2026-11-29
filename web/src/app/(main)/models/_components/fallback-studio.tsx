"use client";

import * as React from "react";

import Link from "next/link";

import {
  closestCenter,
  DndContext,
  type DragEndEvent,
  KeyboardSensor,
  PointerSensor,
  useDraggable,
  useDroppable,
  useSensor,
  useSensors,
} from "@dnd-kit/core";
import {
  ArrowDownIcon,
  ArrowUpIcon,
  EyeIcon,
  EyeOffIcon,
  GripVerticalIcon,
  PlusIcon,
  RotateCcwIcon,
  ShieldCheckIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { LLMErrorDiagnostic } from "@/components/llm-error-diagnostic";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { LLMPoolMember, LLMPoolStatus, LLMProfile } from "@/lib/types";
import { cn } from "@/lib/utils";

import { chainRoleLabel, computeReorderedPriorities, cooldownText, profileSavePayload } from "./llm-helpers";

function DraggableFallbackItem({
  member,
  index,
  total,
  prof,
  isServing,
  remainingCooldown,
  disabled,
  onEdit,
  onRecover,
  onMove,
  onExclude,
}: {
  member: LLMPoolMember;
  index: number;
  total: number;
  prof?: LLMProfile;
  isServing: boolean;
  remainingCooldown: number;
  disabled: boolean;
  onEdit: () => void;
  onRecover: () => void;
  onMove: (delta: -1 | 1) => void;
  onExclude: () => void;
}) {
  const canDrag = !member.active && Boolean(prof) && !disabled;
  const {
    attributes,
    listeners,
    setNodeRef: setDragRef,
    transform,
    isDragging,
  } = useDraggable({
    id: member.profile_id,
    disabled: !canDrag,
  });
  const { setNodeRef: setDropRef, isOver } = useDroppable({
    id: member.profile_id,
    disabled: member.active,
  });

  const setRef = React.useCallback(
    (node: HTMLDivElement | null) => {
      setDragRef(node);
      setDropRef(node);
    },
    [setDragRef, setDropRef],
  );

  const style: React.CSSProperties | undefined = transform
    ? { transform: `translate3d(${Math.round(transform.x)}px, ${Math.round(transform.y)}px, 0)` }
    : undefined;

  return (
    <div
      ref={setRef}
      style={style}
      className={cn(
        "group flex flex-wrap items-center gap-3 rounded-xl border bg-card p-3.5 transition-all duration-150 hover:border-foreground/25",
        member.active && "border-amber-400/50 bg-amber-400/[0.04]",
        member.state === "tripped" && "border-destructive/45 bg-destructive/[0.03]",
        isServing && !member.active && "border-emerald-500/45 bg-emerald-500/[0.04]",
        isDragging && "z-20 opacity-90 shadow-lg ring-2 ring-primary/40",
        isOver && !isDragging && "ring-2 ring-primary/50",
      )}
    >
      {canDrag ? (
        <button
          type="button"
          {...listeners}
          {...attributes}
          aria-label={t("Drag to reorder {name}", { name: member.name })}
          title={t("Drag to reorder")}
          className="flex size-7 shrink-0 cursor-grab items-center justify-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground active:cursor-grabbing"
        >
          <GripVerticalIcon className="size-4" />
        </button>
      ) : (
        <div
          className={cn(
            "flex size-7 shrink-0 items-center justify-center rounded-full font-mono font-semibold text-xs",
            member.active ? "bg-amber-500/15 text-amber-600 dark:text-amber-400" : "bg-muted text-muted-foreground",
          )}
        >
          {index + 1}
        </div>
      )}

      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" className="truncate font-medium text-sm hover:underline" onClick={onEdit}>
            {member.name}
          </button>
          <Badge
            variant="outline"
            className={cn(
              "text-[11px]",
              member.active ? "border-amber-400/50 text-amber-600 dark:text-amber-400" : "text-muted-foreground",
            )}
          >
            {chainRoleLabel(index)}
          </Badge>
          {isServing && (
            <Badge
              variant="outline"
              className="border-emerald-500/50 bg-emerald-500/10 text-[11px] text-emerald-600 dark:text-emerald-400"
            >
              {t("Serving now")}
            </Badge>
          )}
          {member.state === "ok" && !isServing && (
            <Badge variant="outline" className="border-emerald-500/50 text-emerald-600 dark:text-emerald-400">
              {t("Healthy")}
            </Badge>
          )}
          {member.state === "degraded" && (
            <Badge variant="outline" className="border-amber-500/50 text-amber-600 dark:text-amber-400">
              {t("{count} consecutive failures", { count: member.fails })}
            </Badge>
          )}
          {member.state === "tripped" && (
            <Badge variant="outline" className="border-destructive/50 text-destructive">
              {remainingCooldown > 0
                ? t("Tripped · {cooldown}", { cooldown: cooldownText(remainingCooldown) })
                : t("Tripped")}
            </Badge>
          )}
          {(member.safeguard_refusals ?? 0) > 0 && (
            <Badge
              variant="outline"
              className="border-rose-500/45 bg-rose-500/5 text-[11px] text-rose-600 dark:text-rose-400"
              title={member.last_safeguard_error}
            >
              {t("Cyber filter · {count}", { count: member.safeguard_refusals ?? 0 })}
            </Badge>
          )}
        </div>
        <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-muted-foreground text-xs">
          <code className="truncate font-mono">{member.model}</code>
        </div>
        {(member.last_error || member.last_safeguard_error) && (
          <LLMErrorDiagnostic
            raw={member.last_error || member.last_safeguard_error || ""}
            provider={prof?.format}
            compact
            className="mt-2"
          />
        )}
      </div>

      <div className="flex items-center gap-1">
        {(member.state !== "ok" || (member.safeguard_refusals ?? 0) > 0) && (
          <Button
            size="icon"
            variant="ghost"
            className="size-8"
            aria-label={t("Recover now")}
            title={t("Recover now: clears the breaker so the next call retries this profile")}
            onClick={onRecover}
          >
            <RotateCcwIcon className="size-3.5" />
          </Button>
        )}
        {!member.active && prof && (
          <>
            <Button
              size="icon"
              variant="ghost"
              className="size-8"
              disabled={disabled || index <= 1}
              aria-label={t("Increase priority")}
              title={t("Increase priority")}
              onClick={() => onMove(-1)}
            >
              <ArrowUpIcon className="size-3.5" />
            </Button>
            <Button
              size="icon"
              variant="ghost"
              className="size-8"
              disabled={disabled || index >= total - 1}
              aria-label={t("Decrease priority")}
              title={t("Decrease priority")}
              onClick={() => onMove(1)}
            >
              <ArrowDownIcon className="size-3.5" />
            </Button>
            <Button
              size="icon"
              variant="ghost"
              className="size-8 text-muted-foreground hover:text-foreground"
              disabled={disabled}
              aria-label={t("Exclude from pool")}
              title={t("Exclude from pool")}
              onClick={onExclude}
            >
              <EyeOffIcon className="size-3.5" />
            </Button>
          </>
        )}
      </div>
    </div>
  );
}

export function FallbackStudio({
  profiles,
  pool,
  onReload,
  onEditProfile,
  onAddProfile,
}: {
  profiles: LLMProfile[];
  pool: LLMPoolStatus | null;
  onReload: () => Promise<void>;
  onEditProfile: (p: LLMProfile) => void;
  onAddProfile?: () => void;
}) {
  const [busy, setBusy] = React.useState(false);
  const [updatingId, setUpdatingId] = React.useState<string | null>(null);
  const [optimisticOrder, setOptimisticOrder] = React.useState<string[] | null>(null);
  const [elapsedSecs, setElapsedSecs] = React.useState(0);

  const sensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 6 } }),
    useSensor(KeyboardSensor),
  );

  // Refresh pool periodically while any breaker is non-ok.
  React.useEffect(() => {
    if (!pool?.enabled || !pool.chain.some((m) => m.state !== "ok")) return;
    return setVisibleInterval(() => onReload(), 10_000);
  }, [pool, onReload]);

  // Clear optimistic reorder once fresh pool data arrives, and reset live countdown.
  const prevPoolRef = React.useRef(pool);
  React.useEffect(() => {
    if (prevPoolRef.current === pool) return;
    prevPoolRef.current = pool;
    setOptimisticOrder(null);
    setElapsedSecs(0);
  }, [pool]);

  const hasLiveCooldown = Boolean(pool?.chain.some((m) => m.state === "tripped" && m.cooldown_secs > 0));
  React.useEffect(() => {
    if (!hasLiveCooldown) return;
    const timer = window.setInterval(() => setElapsedSecs((s) => s + 1), 1000);
    return () => window.clearInterval(timer);
  }, [hasLiveCooldown]);

  const profileMap = React.useMemo(() => {
    const map = new Map<string, LLMProfile>();
    for (const p of profiles) map.set(p.id, p);
    return map;
  }, [profiles]);

  async function toggleSetting(patch: { llm_pool_enabled?: boolean; llm_pool_bind_fallback?: boolean }) {
    if (busy) return;
    setBusy(true);
    try {
      await api.setSettings(patch);
      await onReload();
      if (patch.llm_pool_enabled !== undefined) {
        toast.success(patch.llm_pool_enabled ? t("LLM pool enabled") : t("LLM pool disabled"));
      } else {
        toast.success(t("Fallback settings updated"));
      }
    } catch (e) {
      toast.error(t("Failed to apply settings: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  }

  async function recover(id?: string) {
    try {
      await api.resetLLMPool(id);
      await onReload();
      toast.success(id ? t("Profile recovered") : t("All profiles recovered"));
    } catch (e) {
      toast.error(t("Recovery failed: {error}", { error: (e as Error).message }));
    }
  }

  async function updateProfilePool(profileId: string, patch: { priority?: number; pool_exclude?: boolean }) {
    const p = profileMap.get(profileId);
    if (!p || updatingId) return;
    setUpdatingId(profileId);
    try {
      await api.saveLLMProfile(profileSavePayload(p, patch));
      await onReload();
      toast.success(t("Fallback settings updated"));
    } catch (e) {
      toast.error(t("Save failed: {error}", { error: (e as Error).message }));
    } finally {
      setUpdatingId(null);
    }
  }

  const enabled = pool?.enabled ?? false;
  const chain = pool?.chain ?? [];
  const rawInChain = chain.filter((m) => m.active || !m.excluded);
  const inChain = React.useMemo(() => {
    if (!optimisticOrder) return rawInChain;
    const byId = new Map(rawInChain.map((m) => [m.profile_id, m]));
    const active = rawInChain.filter((m) => m.active);
    const orderedNonActive = optimisticOrder
      .map((id) => byId.get(id))
      .filter((m): m is LLMPoolMember => m !== undefined && !m.active);
    const seen = new Set([...active.map((m) => m.profile_id), ...orderedNonActive.map((m) => m.profile_id)]);
    const remaining = rawInChain.filter((m) => !seen.has(m.profile_id));
    return [...active, ...orderedNonActive, ...remaining];
  }, [rawInChain, optimisticOrder]);

  const excludedList = chain.filter((m) => m.excluded && !m.active);
  const hasRecoverable = chain.some((m) => m.state === "tripped" || (m.safeguard_refusals ?? 0) > 0);
  const headTripped = inChain.length > 0 && inChain[0].state === "tripped";
  const servingId = enabled ? (inChain.find((m) => m.state !== "tripped")?.profile_id ?? null) : null;

  async function reorderNonActive(fromIdx: number, toIdx: number) {
    if (updatingId || fromIdx === toIdx) return;
    const nonActive = inChain.filter((m) => !m.active);
    if (fromIdx < 0 || toIdx < 0 || fromIdx >= nonActive.length || toIdx >= nonActive.length) return;

    const updates = computeReorderedPriorities(
      nonActive.map((m) => ({ id: m.profile_id, priority: profileMap.get(m.profile_id)?.priority ?? m.priority ?? 0 })),
      fromIdx,
      toIdx,
    );
    if (updates.length === 0) return;

    const nextIds = nonActive.map((m) => m.profile_id);
    const [movedId] = nextIds.splice(fromIdx, 1);
    nextIds.splice(toIdx, 0, movedId);
    setOptimisticOrder(nextIds);
    setUpdatingId(movedId);
    try {
      await Promise.all(
        updates.map(({ id, priority }) => {
          const prof = profileMap.get(id);
          if (!prof) return Promise.resolve();
          return api.saveLLMProfile(profileSavePayload(prof, { priority }));
        }),
      );
      await onReload();
      toast.success(t("Fallback settings updated"));
    } catch (e) {
      setOptimisticOrder(null);
      toast.error(t("Save failed: {error}", { error: (e as Error).message }));
    } finally {
      setUpdatingId(null);
    }
  }

  function handleDragEnd(event: DragEndEvent) {
    const { active, over } = event;
    if (!over || active.id === over.id) return;
    const nonActive = inChain.filter((m) => !m.active);
    const fromIdx = nonActive.findIndex((m) => m.profile_id === String(active.id));
    const toIdx = nonActive.findIndex((m) => m.profile_id === String(over.id));
    if (fromIdx >= 0 && toIdx >= 0 && fromIdx !== toIdx) {
      void reorderNonActive(fromIdx, toIdx);
    }
  }

  function moveByDelta(chainIdx: number, delta: -1 | 1) {
    const cur = inChain[chainIdx];
    const neighbor = inChain[chainIdx + delta];
    if (!cur || !neighbor || cur.active || neighbor.active) return;
    const nonActive = inChain.filter((m) => !m.active);
    const fromIdx = nonActive.findIndex((m) => m.profile_id === cur.profile_id);
    const toIdx = nonActive.findIndex((m) => m.profile_id === neighbor.profile_id);
    if (fromIdx >= 0 && toIdx >= 0) {
      void reorderNonActive(fromIdx, toIdx);
    }
  }

  return (
    <div className="grid gap-5 animate-in fade-in-0 slide-in-from-bottom-1 duration-200">
      {/* Control switches */}
      <div className="grid gap-3 md:grid-cols-2">
        <div
          className={cn(
            "flex items-start justify-between gap-4 rounded-xl border p-4 transition-colors",
            enabled ? "border-emerald-500/35 bg-emerald-500/[0.03]" : "bg-card",
          )}
        >
          <div className="grid gap-1">
            <div className="flex items-center gap-2">
              <ZapIcon className={cn("size-4", enabled ? "text-emerald-500" : "text-muted-foreground")} />
              <Label className="text-sm font-medium">{t("Automatic failover")}</Label>
            </div>
            <p className="text-muted-foreground text-xs leading-relaxed">
              {t(
                "Automatically switches to the next model in the chain when the active one fails (rate limit, empty balance, invalid key, or outage).",
              )}
            </p>
          </div>
          <Switch
            checked={enabled}
            disabled={busy}
            onCheckedChange={(v) => void toggleSetting({ llm_pool_enabled: v })}
            aria-label={t("Automatic failover")}
          />
        </div>

        <div
          className={cn(
            "flex items-start justify-between gap-4 rounded-xl border bg-card p-4 transition-opacity",
            !enabled && "opacity-60",
          )}
        >
          <div className="grid gap-1">
            <div className="flex items-center gap-2">
              <ShieldCheckIcon className="size-4 text-muted-foreground" />
              <Label className="text-sm font-medium">{t("Allow fallback for pinned models")}</Label>
            </div>
            <p className="text-muted-foreground text-xs leading-relaxed">
              {t(
                "On by default: if a model pinned to a role or task fails, ARTEX falls back to the chain below. Turn off to keep pinned models strict and fail instead of switching.",
              )}
            </p>
          </div>
          <Switch
            checked={pool?.bind_fallback ?? true}
            disabled={busy || !enabled}
            onCheckedChange={(v) => void toggleSetting({ llm_pool_bind_fallback: v })}
            aria-label={t("Allow fallback for pinned models")}
          />
        </div>
      </div>

      {/* Failover pipeline */}
      <div className="grid gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="font-medium text-sm">{t("Pool order")}</h2>
            <p className="text-muted-foreground text-xs">
              {t("Drag backup cards (or use the arrows) to control the exact failover sequence.")}
            </p>
          </div>
          <div className="flex items-center gap-2">
            {onAddProfile && (
              <Button size="sm" variant="outline" onClick={onAddProfile}>
                <PlusIcon className="size-3.5" /> {t("New provider")}
              </Button>
            )}
            {hasRecoverable && (
              <Button size="sm" variant="outline" onClick={() => void recover()}>
                <RotateCcwIcon className="size-3.5" /> {t("Recover all")}
              </Button>
            )}
          </div>
        </div>

        {inChain.length < 2 && (
          <div className="rounded-xl border border-amber-500/30 bg-amber-500/5 px-4 py-3 text-amber-700 text-xs dark:text-amber-300">
            {t(
              "Only {count} usable profile(s) right now, so the pool has no effect — at least 2 usable profiles (API Key set, or Ollama) with pool participation are required.",
              { count: inChain.length },
            )}
          </div>
        )}

        <DndContext sensors={sensors} collisionDetection={closestCenter} onDragEnd={handleDragEnd}>
          <div className="grid gap-0">
            {inChain.map((m, idx) => {
              const prof = profileMap.get(m.profile_id);
              const remainingCooldown =
                m.state === "tripped" && m.cooldown_secs > 0 ? Math.max(0, m.cooldown_secs - elapsedSecs) : 0;
              const isServing = Boolean(servingId === m.profile_id && (headTripped || m.active));
              return (
                <React.Fragment key={m.profile_id}>
                  <DraggableFallbackItem
                    member={m}
                    index={idx}
                    total={inChain.length}
                    prof={prof}
                    isServing={isServing}
                    remainingCooldown={remainingCooldown}
                    disabled={Boolean(updatingId)}
                    onEdit={() => prof && onEditProfile(prof)}
                    onRecover={() => void recover(m.profile_id)}
                    onMove={(delta) => moveByDelta(idx, delta)}
                    onExclude={() => void updateProfilePool(m.profile_id, { pool_exclude: true })}
                  />
                  {idx < inChain.length - 1 && (
                    <div className="flex items-center gap-2 py-1 pl-6">
                      <div className="flex flex-col items-center text-muted-foreground/70">
                        <div className="h-2 w-px bg-border" />
                        <ArrowDownIcon className="size-3" />
                      </div>
                      <span className="text-[11px] text-muted-foreground">
                        {t("If unavailable, rate-limited, or filtered, tries next")}
                      </span>
                    </div>
                  )}
                </React.Fragment>
              );
            })}
            {inChain.length === 0 && (
              <div className="rounded-xl border border-dashed p-8 text-center text-muted-foreground text-sm">
                {t("No profiles yet")}
              </div>
            )}
          </div>
        </DndContext>
      </div>

      {/* Excluded profiles */}
      {excludedList.length > 0 && (
        <div className="grid gap-2">
          <h3 className="font-medium text-muted-foreground text-xs uppercase tracking-wider">
            {t("Excluded from pool")}
          </h3>
          <div className="grid gap-2 sm:grid-cols-2">
            {excludedList.map((m) => (
              <div
                key={m.profile_id}
                className="flex items-center justify-between gap-3 rounded-lg border border-dashed px-3.5 py-2.5 text-sm opacity-80 transition-opacity hover:opacity-100"
              >
                <div className="min-w-0">
                  <div className="truncate font-medium">{m.name}</div>
                  <code className="block truncate font-mono text-muted-foreground text-xs">{m.model}</code>
                </div>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={updatingId === m.profile_id}
                  onClick={() => void updateProfilePool(m.profile_id, { pool_exclude: false })}
                >
                  <EyeIcon className="size-3.5" /> {t("Include")}
                </Button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Footer note */}
      <div className="rounded-xl border border-dashed bg-muted/20 p-3.5 text-muted-foreground text-xs leading-relaxed">
        <p>
          {t(
            "The active profile is always first; the rest follow priority from high to low (set per profile). After a failure a profile enters a cooldown (60s → 5min → 30min), is skipped while cooling down, and switches back automatically once recovered. Profiles whose context window cannot fit the current request are skipped. Agents and tasks with a pinned model also fall back to the pool by default (toggle above to keep them strict).",
          )}
        </p>
        <p className="mt-1.5">
          {t("Task-specific model chains and multi-LLM worker rotation are configured per task in")}{" "}
          <Link href="/function/tasks" className="font-medium text-foreground underline underline-offset-2">
            {t("Tasks")}
          </Link>
          .
        </p>
      </div>
    </div>
  );
}
