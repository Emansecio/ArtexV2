"use client";

import * as React from "react";

import {
  AlertCircleIcon,
  BrainIcon,
  CheckCircle2Icon,
  CopyIcon,
  Loader2Icon,
  PencilIcon,
  PlugZapIcon,
  PlusIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  StarIcon,
  Trash2Icon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { LLMErrorDiagnostic } from "@/components/llm-error-diagnostic";
import { RoleLLMSelectors, type TaskAgentRole } from "@/components/role-llm-selectors";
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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Agent, LLMPoolMember, LLMPoolStatus, LLMProfile, OAuthProviderStatus, OllamaStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

import { FallbackStudio } from "./_components/fallback-studio";
import {
  chainRoleLabel,
  formatContextK,
  formatTokensShort,
  getProviders,
  healthOf,
  normalizeFormat,
  type ProfileFormat,
  providerConnectionState,
  providerMeta,
  reasoningSummary,
} from "./_components/llm-helpers";
import { ProfileEditorSheet } from "./_components/profile-editor";
import { ProviderIcon } from "./_components/provider-icons";
import { RetryPolicyPanel } from "./_components/retry-panel";

type CardTestResult = {
  status: "testing" | "ok" | "error";
  latencyMs?: number;
  reply?: string;
  error?: string;
};

export default function ModelsPage() {
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [savingRoles, setSavingRoles] = React.useState<Set<TaskAgentRole>>(() => new Set());
  const savingRolesRef = React.useRef<Set<TaskAgentRole>>(new Set());
  const agentsReqSeqRef = React.useRef(0);
  const [pool, setPool] = React.useState<LLMPoolStatus | null>(null);
  const [oauthList, setOauthList] = React.useState<OAuthProviderStatus[]>([]);
  const [ollamaStatus, setOllamaStatus] = React.useState<OllamaStatus | null>(null);
  const [verifying, setVerifying] = React.useState(false);
  const [enablingPool, setEnablingPool] = React.useState(false);
  const [tab, setTab] = React.useState("profiles");
  const [providerFilter, setProviderFilter] = React.useState<"all" | ProfileFormat>("all");
  const [editOpen, setEditOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<LLMProfile | null>(null);
  const [duplicateFrom, setDuplicateFrom] = React.useState<LLMProfile | null>(null);
  const [deleteTarget, setDeleteTarget] = React.useState<LLMProfile | null>(null);
  const [deleting, setDeleting] = React.useState(false);
  const [testResults, setTestResults] = React.useState<Record<string, CardTestResult>>({});
  const [testingAll, setTestingAll] = React.useState<{ running: boolean; done: number; total: number }>({
    running: false,
    done: 0,
    total: 0,
  });

  const openEditor = React.useCallback((p: LLMProfile | null) => {
    setDuplicateFrom(null);
    setEditing(p);
    setEditOpen(true);
  }, []);

  const openDuplicate = React.useCallback((p: LLMProfile) => {
    setEditing(null);
    setDuplicateFrom(p);
    setEditOpen(true);
  }, []);

  const loadPool = React.useCallback(async () => {
    try {
      setPool(await api.llmPool());
    } catch {
      /* ignore */
    }
  }, []);

  const loadOAuth = React.useCallback(async (opts?: { verify?: boolean; force?: boolean }) => {
    try {
      const res = await api.llmOAuthStatus(opts);
      setOauthList(res.providers);
      if (res.ollama) setOllamaStatus(res.ollama);
    } catch {
      /* ignore */
    }
  }, []);

  const reloadOAuthForced = React.useCallback(() => loadOAuth({ verify: true, force: true }), [loadOAuth]);
  const pollOAuth = React.useCallback(() => loadOAuth(), [loadOAuth]);

  const loadAgents = React.useCallback(async () => {
    const seq = ++agentsReqSeqRef.current;
    try {
      const next = await api.agents();
      if (seq === agentsReqSeqRef.current) {
        setAgents(next);
      }
    } catch {
      /* ignore */
    }
  }, []);

  const load = React.useCallback(async () => {
    try {
      setProfiles(await api.llmProfiles());
    } catch (e) {
      toast.error(t("Failed to refresh model profiles: {error}", { error: (e as Error).message }));
    }
    await Promise.all([loadPool(), loadAgents(), loadOAuth({ verify: true })]);
  }, [loadPool, loadAgents, loadOAuth]);

  const verifyConnections = React.useCallback(async () => {
    if (verifying) return;
    setVerifying(true);
    try {
      await Promise.all([loadPool(), loadOAuth({ verify: true, force: true })]);
    } finally {
      setVerifying(false);
    }
  }, [verifying, loadPool, loadOAuth]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const oauthMap = React.useMemo(() => {
    const m = new Map<string, OAuthProviderStatus>();
    for (const s of oauthList) m.set(s.provider, s);
    return m;
  }, [oauthList]);

  const healthMap = React.useMemo(() => {
    const m = new Map<string, LLMPoolMember>();
    for (const c of pool?.chain ?? []) m.set(c.profile_id, c);
    return m;
  }, [pool]);

  const chainRankMap = React.useMemo(() => {
    const m = new Map<string, number>();
    const inChain = (pool?.chain ?? []).filter((c) => c.active || !c.excluded);
    for (let idx = 0; idx < inChain.length; idx++) {
      m.set(inChain[idx].profile_id, idx);
    }
    return m;
  }, [pool]);

  const activeProfile = React.useMemo(() => profiles.find((p) => p.is_default) ?? null, [profiles]);
  const poolOn = pool?.enabled ?? false;
  const activeChainCount = (pool?.chain ?? []).filter((m) => m.active || !m.excluded).length;
  const readyUnexcludedCount = React.useMemo(
    () =>
      profiles.filter((p) => {
        if (!p.is_default && p.pool_exclude) return false;
        const h = healthOf(p, healthMap.get(p.id), oauthMap, ollamaStatus);
        return h.state !== "nokey";
      }).length,
    [profiles, healthMap, oauthMap, ollamaStatus],
  );

  const filteredProfiles = React.useMemo(() => {
    if (providerFilter === "all") return profiles;
    return profiles.filter((p) => normalizeFormat(p.format) === providerFilter);
  }, [profiles, providerFilter]);

  React.useEffect(() => {
    if (providerFilter !== "all" && !profiles.some((p) => normalizeFormat(p.format) === providerFilter)) {
      setProviderFilter("all");
    }
  }, [profiles, providerFilter]);

  const roleDefaults = React.useMemo<Partial<Record<TaskAgentRole, number | null>>>(() => {
    const out: Partial<Record<TaskAgentRole, number | null>> = {};
    for (const a of agents) {
      if (a.key === "planner" || a.key === "worker" || a.key === "mainagent") {
        out[a.key] = a.llm_profile_id ?? null;
      }
    }
    return out;
  }, [agents]);

  const rolesByProfile = React.useMemo(() => {
    const map = new Map<string, string[]>();
    const add = (id: number | null | undefined, label: string) => {
      if (!id) return;
      const key = String(id);
      const list = map.get(key) ?? [];
      list.push(label);
      map.set(key, list);
    };
    add(roleDefaults.planner, t("Planner"));
    add(roleDefaults.worker, t("Workers"));
    add(roleDefaults.mainagent, t("Main agent"));
    return map;
  }, [roleDefaults]);

  async function enablePoolNow() {
    if (enablingPool) return;
    setEnablingPool(true);
    try {
      await api.setSettings({ llm_pool_enabled: true });
      await load();
      toast.success(t("LLM pool enabled"));
    } catch (e) {
      toast.error(t("Failed to apply settings: {error}", { error: (e as Error).message }));
    } finally {
      setEnablingPool(false);
    }
  }

  async function activate(id: string, name: string) {
    try {
      await api.activateLLMProfile(id);
      toast.success(t("Activated: {name}", { name }));
      await load();
    } catch (e) {
      toast.error(t("Activation failed: {error}", { error: (e as Error).message }));
    }
  }

  async function confirmRemove() {
    if (!deleteTarget || deleting) return;
    if (deleteTarget.is_default) {
      toast.error(t("Cannot delete the active profile"));
      setDeleteTarget(null);
      return;
    }
    setDeleting(true);
    try {
      await api.deleteLLMProfile(deleteTarget.id);
      toast.success(t("Deleted: {name}", { name: deleteTarget.name }));
      setDeleteTarget(null);
      await load();
    } catch (e) {
      toast.error(t("Delete failed: {error}", { error: (e as Error).message }));
    } finally {
      setDeleting(false);
    }
  }

  async function runOneTest(p: LLMProfile, opts?: { silentToast?: boolean }): Promise<boolean> {
    setTestResults((prev) => ({ ...prev, [p.id]: { status: "testing" } }));
    try {
      const fmt = normalizeFormat(p.format);
      const r = await api.testLLM(
        fmt,
        p.model,
        p.base_url ?? "",
        "",
        p.proxy ?? "",
        p.thinking_type ?? "",
        p.reasoning_effort ?? "",
        Number(p.id),
        p.streaming ?? true,
        p.session_header_key ?? "",
        p.user_agent ?? "",
        fmt === "openai" ? (p.max_tokens_field ?? "") : "",
        p.thinking_budget ?? 0,
        p.thinking_display ?? "",
      );
      if (r.ok) {
        setTestResults((prev) => ({
          ...prev,
          [p.id]: { status: "ok", latencyMs: r.latency_ms, reply: r.reply },
        }));
        if (!opts?.silentToast) {
          toast.success(
            t("Connected · {latency}ms · {model}", { latency: r.latency_ms ?? "?", model: r.model ?? p.model }),
            {
              description: r.reply ? t("Reply: {reply}", { reply: r.reply }) : undefined,
            },
          );
        }
        return true;
      }
      const errMsg = r.error ?? t("unknown");
      setTestResults((prev) => ({
        ...prev,
        [p.id]: { status: "error", error: errMsg },
      }));
      if (!opts?.silentToast) {
        toast.error(t("Connection failed: {error}", { error: errMsg }));
      }
      return false;
    } catch (e) {
      const errMsg = (e as Error).message;
      setTestResults((prev) => ({
        ...prev,
        [p.id]: { status: "error", error: errMsg },
      }));
      if (!opts?.silentToast) {
        toast.error(t("Test error: {error}", { error: errMsg }));
      }
      return false;
    }
  }

  async function quickTest(p: LLMProfile) {
    if (testResults[p.id]?.status === "testing") return;
    await runOneTest(p);
  }

  async function testAllProfiles() {
    if (testingAll.running || profiles.length === 0) return;
    const queue = [...profiles];
    const total = queue.length;
    setTestingAll({ running: true, done: 0, total });
    let okCount = 0;
    let doneCount = 0;

    const workerCount = Math.min(3, total);
    let cursor = 0;
    await Promise.all(
      Array.from({ length: workerCount }, async () => {
        while (cursor < queue.length) {
          const item = queue[cursor++];
          const ok = await runOneTest(item, { silentToast: true });
          if (ok) okCount++;
          doneCount++;
          setTestingAll({ running: true, done: doneCount, total });
        }
      }),
    );

    setTestingAll({ running: false, done: total, total });
    await loadPool();
    if (okCount === total) {
      toast.success(t("All {count} model(s) responded cleanly", { count: total }));
    } else {
      toast.warning(
        t("{ok}/{total} model(s) responded · {failed} failed", {
          ok: okCount,
          total,
          failed: total - okCount,
        }),
      );
    }
  }

  const testSummary = React.useMemo(() => {
    let ok = 0;
    let err = 0;
    for (const p of profiles) {
      const r = testResults[p.id];
      if (r?.status === "ok") ok++;
      else if (r?.status === "error") err++;
    }
    return { ok, err, total: ok + err };
  }, [profiles, testResults]);

  const activeHealth = activeProfile
    ? healthOf(activeProfile, healthMap.get(activeProfile.id), oauthMap, ollamaStatus)
    : null;
  const activeReasoning = activeProfile ? reasoningSummary(activeProfile) : null;

  const updateGlobalRoleModel = async (role: TaskAgentRole, profileId: number | null) => {
    if (savingRolesRef.current.has(role)) return;
    savingRolesRef.current.add(role);
    setSavingRoles(new Set(savingRolesRef.current));
    try {
      await api.saveAgentConfig(role, { llm_profile_id: profileId });
      setAgents((prev) => prev.map((a) => (a.key === role ? { ...a, llm_profile_id: profileId } : a)));
      await loadAgents();
      toast.success(t("Default role model updated"));
    } catch (e) {
      toast.error(t("Update failed: {error}", { error: (e as Error).message }));
    } finally {
      savingRolesRef.current.delete(role);
      setSavingRoles(new Set(savingRolesRef.current));
    }
  };

  const deleteTargetRoles = deleteTarget ? (rolesByProfile.get(deleteTarget.id) ?? []) : [];

  return (
    <div className="flex flex-1 flex-col gap-5 animate-in fade-in-0 duration-200">
      {/* Header & Hero Summary */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="font-semibold text-xl tracking-tight">{t("Models & Fallbacks")}</h1>
          <p className="text-muted-foreground text-sm">
            {t("Configure AI providers, models, reasoning levels, and automatic failover chains.")}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {profiles.length > 0 && (
            <Button size="sm" variant="outline" onClick={() => void testAllProfiles()} disabled={testingAll.running}>
              {testingAll.running ? (
                <Loader2Icon className="size-3.5 animate-spin" />
              ) : (
                <PlugZapIcon className="size-3.5" />
              )}
              {testingAll.running
                ? t("Testing ({done}/{total})…", { done: testingAll.done, total: testingAll.total })
                : t("Test all")}
            </Button>
          )}
          <Button size="sm" variant="outline" onClick={() => void verifyConnections()} disabled={verifying}>
            <RefreshCwIcon className={cn("size-3.5", verifying && "animate-spin")} />
            {verifying ? t("Checking…") : t("Check connections")}
          </Button>
          <Button size="sm" onClick={() => openEditor(null)}>
            <PlusIcon /> {t("New provider")}
          </Button>
        </div>
      </div>

      <div className="grid gap-3 md:grid-cols-3">
        <div className="flex items-center gap-3 rounded-xl border bg-card px-4 py-3 md:col-span-2">
          <div className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-amber-500/10 text-amber-500">
            <StarIcon className="size-4 fill-amber-400 text-amber-400" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-muted-foreground text-xs">{t("Active model")}</span>
              {activeProfile && (
                <Badge variant="outline" className="gap-1 text-[10px] uppercase" lang="en">
                  <ProviderIcon format={activeProfile.format} className="size-3" />
                  {providerMeta(activeProfile.format).shortLabel}
                </Badge>
              )}
              {activeReasoning && (
                <Badge variant="secondary" className="gap-1 text-[10px]">
                  <BrainIcon className="size-2.5" /> {activeReasoning}
                </Badge>
              )}
              {activeHealth && (
                <Badge
                  variant="outline"
                  className={cn("ml-auto text-[10px]", activeHealth.cls)}
                  title={activeHealth.hint}
                >
                  <span className={cn("mr-1 inline-block size-1.5 rounded-full", activeHealth.dotCls)} />
                  {activeHealth.label}
                </Badge>
              )}
            </div>
            {activeProfile ? (
              <div className="mt-0.5 flex flex-wrap items-baseline gap-x-2">
                <span className="truncate font-medium text-sm">{activeProfile.name}</span>
                <code className="truncate font-mono text-muted-foreground text-xs">{activeProfile.model}</code>
              </div>
            ) : (
              <p className="mt-0.5 text-muted-foreground text-sm">{t("No active profile configured")}</p>
            )}
          </div>
        </div>

        <button
          type="button"
          onClick={() => setTab("fallbacks")}
          className={cn(
            "flex items-center gap-3 rounded-xl border px-4 py-3 text-left transition-all duration-200 hover:border-foreground/25",
            poolOn ? "border-emerald-500/35 bg-emerald-500/[0.04]" : "bg-card",
          )}
        >
          <div
            className={cn(
              "flex size-9 shrink-0 items-center justify-center rounded-lg",
              poolOn ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400" : "bg-muted text-muted-foreground",
            )}
          >
            <ZapIcon className="size-4" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <span className="font-medium text-sm">{t("Fallbacks & Pool")}</span>
              <Badge
                variant="outline"
                className={cn(
                  "ml-auto text-[10px]",
                  poolOn ? "border-emerald-500/50 text-emerald-600 dark:text-emerald-400" : "text-muted-foreground",
                )}
              >
                {poolOn ? t("On") : t("Off")}
              </Badge>
            </div>
            <p className="mt-0.5 truncate text-muted-foreground text-xs">
              {t("{count} profile(s) in chain", { count: activeChainCount })}
            </p>
          </div>
        </button>
      </div>

      {/* Guided 1-click failover banner when 2+ models are ready but pool is off */}
      {!poolOn && readyUnexcludedCount >= 2 && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/35 bg-amber-500/[0.06] px-4 py-3">
          <div className="flex items-start gap-2.5">
            <ShieldCheckIcon className="mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400" />
            <div className="grid gap-0.5">
              <p className="font-medium text-sm">
                {t("Automatic failover is off ({count} models ready)", { count: readyUnexcludedCount })}
              </p>
              <p className="text-muted-foreground text-xs">
                {t(
                  "Turn on the failover pool so Artex switches to your backup models automatically if one fails or hits a rate limit.",
                )}
              </p>
            </div>
          </div>
          <Button size="sm" onClick={() => void enablePoolNow()} disabled={enablingPool}>
            {enablingPool ? <Loader2Icon className="size-3.5 animate-spin" /> : <ZapIcon className="size-3.5" />}
            {t("Enable failover")}
          </Button>
        </div>
      )}

      {/* Global default models per role */}
      <div className="rounded-xl border bg-card px-4 py-3.5">
        <div className="mb-2.5 flex flex-wrap items-baseline justify-between gap-2">
          <div>
            <h2 className="text-sm font-medium">{t("Default models by role")}</h2>
            <p className="text-muted-foreground text-xs">
              {t("Used whenever a task does not specify its own model chain or per-role override.")}
            </p>
          </div>
        </div>
        <RoleLLMSelectors
          profiles={profiles}
          value={roleDefaults}
          onChange={(role, profileId) => void updateGlobalRoleModel(role, profileId)}
          inheritLabel={t("Follow global active model")}
          savingRoles={savingRoles}
        />
      </div>

      {/* Main Tabs with native sliding underline */}
      <Tabs value={tab} onValueChange={setTab} className="flex-1">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <TabsList variant="line">
            <TabsTrigger value="profiles">{t("Providers & Models")}</TabsTrigger>
            <TabsTrigger value="fallbacks" className="gap-1.5">
              {t("Fallbacks & Pool")}
              {poolOn && <span className="inline-block size-1.5 rounded-full bg-emerald-500" />}
            </TabsTrigger>
            <TabsTrigger value="retry">{t("Retry & backoff")}</TabsTrigger>
          </TabsList>

          {testSummary.total > 0 && (
            <div role="status" aria-live="polite" className="flex items-center gap-1.5 text-xs">
              <Badge
                variant="outline"
                className={cn(
                  "gap-1 font-normal",
                  testSummary.err === 0
                    ? "border-emerald-500/40 text-emerald-600 dark:text-emerald-400"
                    : "border-amber-500/40 text-amber-600 dark:text-amber-400",
                )}
              >
                {testSummary.err === 0 ? (
                  <CheckCircle2Icon className="size-3" />
                ) : (
                  <AlertCircleIcon className="size-3" />
                )}
                {testSummary.err === 0
                  ? t("{ok}/{total} responding", { ok: testSummary.ok, total: testSummary.total })
                  : t("{ok}/{total} ok · {failed} failed", {
                      ok: testSummary.ok,
                      total: testSummary.total,
                      failed: testSummary.err,
                    })}
              </Badge>
            </div>
          )}
        </div>

        <TabsContent
          value="profiles"
          className="mt-4 grid gap-4 animate-in fade-in-0 slide-in-from-bottom-1 duration-200"
        >
          {/* Provider filter pills */}
          {profiles.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => setProviderFilter("all")}
                className={cn(
                  "rounded-full border px-3 py-1 text-xs font-medium transition-colors",
                  providerFilter === "all"
                    ? "border-primary bg-primary text-primary-foreground"
                    : "border-border bg-card text-muted-foreground hover:text-foreground",
                )}
              >
                {t("All")} ({profiles.length})
              </button>
              {getProviders().map((prov) => {
                const count = profiles.filter((p) => normalizeFormat(p.format) === prov.id).length;
                if (count === 0) return null;
                const active = providerFilter === prov.id;
                const conn = providerConnectionState(prov, profiles, healthMap, oauthMap, ollamaStatus);
                return (
                  <button
                    key={prov.id}
                    type="button"
                    title={`${prov.shortLabel} — ${conn.label}: ${conn.hint}`}
                    onClick={() => setProviderFilter(prov.id)}
                    className={cn(
                      "inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition-colors",
                      active
                        ? "border-primary bg-primary text-primary-foreground"
                        : "border-border bg-card text-muted-foreground hover:text-foreground",
                    )}
                  >
                    <span className={cn("inline-block size-1.5 rounded-full", conn.dotCls)} />
                    <ProviderIcon format={prov.id} className="size-3.5" />
                    {prov.shortLabel} ({count})
                  </button>
                );
              })}
            </div>
          )}

          {/* Profile cards grid */}
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
            {filteredProfiles.map((p) => {
              const pm = healthMap.get(p.id);
              const h = healthOf(p, pm, oauthMap, ollamaStatus);
              const reasoning = reasoningSummary(p);
              const tRes = testResults[p.id];
              const isTesting = tRes?.status === "testing";
              const assignedRoles = rolesByProfile.get(p.id) ?? [];
              const chainRank = chainRankMap.get(p.id);
              const hasRateLimit = (p.rate_per_second ?? 0) > 0 || (p.rate_per_minute ?? 0) > 0;
              return (
                // biome-ignore lint/a11y/useSemanticElements: card contains action buttons; native <button> would nest buttons
                <Card
                  key={p.id}
                  role="button"
                  tabIndex={0}
                  onClick={() => openEditor(p)}
                  onKeyDown={(e) => {
                    if (e.target !== e.currentTarget) return;
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      openEditor(p);
                    }
                  }}
                  className={cn(
                    "cursor-pointer gap-0 py-4 outline-none transition-all duration-200 hover:-translate-y-0.5 hover:border-foreground/30 hover:shadow-sm",
                    p.is_default && "border-amber-400/50 bg-amber-400/[0.04]",
                  )}
                >
                  <CardContent className="grid gap-3 px-4">
                    <div className="flex items-start gap-2.5">
                      <StarIcon
                        className={cn(
                          "mt-0.5 size-4 shrink-0 transition-transform",
                          p.is_default ? "fill-amber-400 text-amber-400" : "text-muted-foreground",
                        )}
                      />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="truncate font-medium text-sm">{p.name}</span>
                          <Badge variant="outline" className="gap-1 text-[10px] uppercase" lang="en">
                            <ProviderIcon format={p.format} className="size-3" />
                            {providerMeta(p.format).shortLabel}
                          </Badge>
                          <Badge variant="outline" className={cn("ml-auto text-[10px]", h.cls)} title={h.hint}>
                            <span className={cn("mr-1 inline-block size-1.5 rounded-full", h.dotCls)} />
                            {h.label}
                          </Badge>
                        </div>
                        <code className="mt-1 block truncate font-mono text-muted-foreground text-xs">{p.model}</code>
                      </div>
                    </div>

                    {/* Role assignments + Chain position + Model specs */}
                    <div className="flex flex-wrap items-center gap-1.5 pl-6.5 text-muted-foreground text-xs">
                      {assignedRoles.map((roleLabel) => (
                        <Badge
                          key={roleLabel}
                          variant="secondary"
                          className="border border-primary/20 bg-primary/10 font-medium text-[11px] text-primary"
                        >
                          {roleLabel}
                        </Badge>
                      ))}
                      {poolOn &&
                        (p.pool_exclude && !p.is_default ? (
                          <Badge variant="outline" className="font-normal text-[11px] opacity-75">
                            {t("Excluded from pool")}
                          </Badge>
                        ) : chainRank !== undefined ? (
                          <Badge variant="outline" className="font-normal text-[11px]">
                            {chainRoleLabel(chainRank)}
                          </Badge>
                        ) : null)}
                      {(pm?.safeguard_refusals ?? 0) > 0 && (
                        <Badge
                          variant="outline"
                          className="border-rose-500/45 bg-rose-500/5 font-normal text-[11px] text-rose-600 dark:text-rose-400"
                          title={pm?.last_safeguard_error}
                        >
                          {t("Cyber filter · {count}", { count: pm?.safeguard_refusals ?? 0 })}
                        </Badge>
                      )}
                      {reasoning && (
                        <Badge variant="secondary" className="gap-1 font-normal text-[11px]">
                          <BrainIcon className="size-3" /> {reasoning}
                        </Badge>
                      )}
                      {(p.context_window_k ?? 0) > 0 && (
                        <Badge variant="outline" className="font-mono font-normal text-[11px]">
                          {formatContextK(p.context_window_k)}
                        </Badge>
                      )}
                      {(p.max_tokens ?? 0) > 0 && (
                        <Badge variant="outline" className="font-mono font-normal text-[11px]">
                          {t("{n} out", { n: formatTokensShort(p.max_tokens ?? 0) })}
                        </Badge>
                      )}
                    </div>

                    {/* Live test result OR active pool/OAuth diagnostic */}
                    {tRes && tRes.status !== "testing" ? (
                      <div className="pl-6.5">
                        {tRes.status === "ok" ? (
                          <div className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500/10 px-2 py-0.5 text-emerald-700 text-xs dark:text-emerald-300">
                            <CheckCircle2Icon className="size-3 shrink-0" />
                            <span>{t("OK · {latency}ms", { latency: tRes.latencyMs ?? "?" })}</span>
                          </div>
                        ) : (
                          <LLMErrorDiagnostic raw={tRes.error} provider={p.format} compact />
                        )}
                      </div>
                    ) : (h.state === "tripped" || h.state === "degraded") && h.hint ? (
                      <div className="pl-6.5">
                        <LLMErrorDiagnostic raw={h.hint} provider={p.format} compact />
                      </div>
                    ) : (pm?.safeguard_refusals ?? 0) > 0 && pm?.last_safeguard_error ? (
                      <div className="pl-6.5">
                        <LLMErrorDiagnostic raw={pm.last_safeguard_error} provider={p.format} compact />
                      </div>
                    ) : null}

                    {/* Optional metadata line (only shown when non-empty / configured) */}
                    {(p.api_key_hint || hasRateLimit || p.proxy) && (
                      <div className="flex flex-wrap gap-x-3 gap-y-0.5 pl-6.5 text-muted-foreground text-xs">
                        {p.api_key_hint && <span className="font-mono">{p.api_key_hint}</span>}
                        {hasRateLimit && (
                          <span>{t("{rps}/s · {rpm}/min", { rps: p.rate_per_second, rpm: p.rate_per_minute })}</span>
                        )}
                        {p.proxy && <span className="truncate">{t("Proxy {proxy}", { proxy: p.proxy })}</span>}
                      </div>
                    )}

                    <div className="mt-0.5 flex gap-1.5 border-t pt-3">
                      <Button
                        size="sm"
                        variant={p.is_default ? "secondary" : "outline"}
                        className="flex-1"
                        disabled={p.is_default}
                        onClick={(e) => {
                          e.stopPropagation();
                          void activate(p.id, p.name);
                        }}
                      >
                        {p.is_default ? t("Active") : t("Set as active")}
                      </Button>
                      <Button
                        size="icon"
                        variant="outline"
                        aria-label={t("Test connection")}
                        title={t("Test connection")}
                        disabled={isTesting}
                        onClick={(e) => {
                          e.stopPropagation();
                          void quickTest(p);
                        }}
                      >
                        {isTesting ? (
                          <Loader2Icon className="size-3.5 animate-spin" />
                        ) : (
                          <PlugZapIcon className="size-3.5" />
                        )}
                      </Button>
                      <Button
                        size="icon"
                        variant="outline"
                        aria-label={t("Duplicate with another model")}
                        title={t("Duplicate with another model")}
                        onClick={(e) => {
                          e.stopPropagation();
                          openDuplicate(p);
                        }}
                      >
                        <CopyIcon className="size-3.5" />
                      </Button>
                      <Button
                        size="icon"
                        variant="outline"
                        aria-label={t("Edit")}
                        title={t("Edit")}
                        onClick={(e) => {
                          e.stopPropagation();
                          openEditor(p);
                        }}
                      >
                        <PencilIcon className="size-3.5" />
                      </Button>
                      <Button
                        size="icon"
                        variant="outline"
                        aria-label={t("Delete profile")}
                        title={t("Delete profile")}
                        disabled={p.is_default}
                        onClick={(e) => {
                          e.stopPropagation();
                          setDeleteTarget(p);
                        }}
                      >
                        <Trash2Icon className="size-3.5 text-destructive" />
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              );
            })}

            {filteredProfiles.length === 0 && (
              <div className="col-span-full rounded-xl border border-dashed p-10 text-center text-muted-foreground text-sm">
                {profiles.length === 0
                  ? t('No model profiles yet — click "New provider" in the top right to add the first one.')
                  : t("No profiles match this provider filter.")}
              </div>
            )}
          </div>
        </TabsContent>

        <TabsContent value="fallbacks" className="mt-4">
          <FallbackStudio
            profiles={profiles}
            pool={pool}
            onReload={load}
            onEditProfile={openEditor}
            onAddProfile={() => openEditor(null)}
          />
        </TabsContent>

        <TabsContent value="retry" className="mt-4">
          <RetryPolicyPanel />
        </TabsContent>
      </Tabs>

      <ProfileEditorSheet
        profile={editing}
        duplicateFrom={duplicateFrom}
        open={editOpen}
        onOpenChange={(nextOpen) => {
          setEditOpen(nextOpen);
          if (!nextOpen) {
            setEditing(null);
            setDuplicateFrom(null);
          }
        }}
        onSaved={() => load()}
        oauthMap={oauthMap}
        onReloadOAuth={reloadOAuthForced}
        onPollOAuth={pollOAuth}
        profiles={profiles}
        healthMap={healthMap}
        ollamaStatus={ollamaStatus}
      />

      {/* Safe Delete Confirmation Dialog (initial focus on Cancel) */}
      <AlertDialog open={Boolean(deleteTarget)} onOpenChange={(o) => !o && !deleting && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("Delete model profile “{name}”?", { name: deleteTarget?.name ?? "" })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {deleteTargetRoles.length > 0
                ? t(
                    "This profile is currently assigned to {roles}. Deleting it will fall those roles back to the global active model.",
                    { roles: deleteTargetRoles.join(", ") },
                  )
                : t("This permanently removes the profile and its saved credentials from Artex.")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel autoFocus disabled={deleting}>
              {t("Cancel")}
            </AlertDialogCancel>
            <AlertDialogAction variant="destructive" disabled={deleting} onClick={() => void confirmRemove()}>
              {deleting && <Loader2Icon className="size-3.5 animate-spin" />}
              {t("Delete profile")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
