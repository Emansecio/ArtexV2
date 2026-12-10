"use client";
import * as React from "react";
import Link from "next/link";
import {
  ActivityIcon, ArrowUpRightIcon, BugIcon, CheckCircle2Icon, CircleIcon, ClockIcon, MessageSquareIcon, NetworkIcon,
  PlusIcon, ShieldAlertIcon, ShieldCheckIcon, TargetIcon, XIcon, ZapIcon,
} from "lucide-react";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Progress } from "@/components/ui/progress";
import { Skeleton } from "@/components/ui/skeleton";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { fmtRelTime, fmtTokens } from "@/lib/format";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { setVisibleInterval } from "@/lib/polling";
import type { Activity, ConvTokenSummary, Finding, InterceptPending, LLMProfile, Settings, Stats, Task, TrafficExchange, UsageStats } from "@/lib/types";
import { setCachedUnattendedMode } from "@/lib/unattended-mode";
import { cn } from "@/lib/utils";
import { evaluateReadiness } from "@/lib/ux-helpers";
import { DailyTrendChart } from "./_components/daily-trend-chart";

const ASSET_COLORS: Record<string, string> = {
  root_domain: "bg-blue-500", ip: "bg-indigo-400", subdomain: "bg-violet-500",
  app: "bg-orange-400", service: "bg-cyan-500", endpoint: "bg-emerald-500",
};
const statusColor = (c: number) => (c < 300 ? "text-emerald-500" : c < 400 ? "text-blue-400" : c < 500 ? "text-amber-400" : "text-red-400");
const statusBg = (c: number) => (c < 300 ? "bg-emerald-500" : c < 400 ? "bg-blue-400" : c < 500 ? "bg-amber-400" : "bg-red-400");
const workerBg = (w: string) =>
  w === "planner" ? "bg-violet-500/10 text-violet-400 border-violet-500/20" :
  w === "mainagent" ? "bg-cyan-500/10 text-cyan-400 border-cyan-500/20" :
  "bg-blue-500/10 text-blue-400 border-blue-500/20";

function LiveDot({ className }: { className?: string }) {
  return <span className={cn("inline-block size-1.5 shrink-0 motion-safe:animate-pulse rounded-full bg-blue-400", className)} />;
}

function SectionTitle({ icon: Icon, children, sub }: { icon: React.ElementType; children: React.ReactNode; sub?: React.ReactNode }) {
  return (
    <div className="mb-3 flex items-center justify-between">
      <div className="flex items-center gap-1.5 text-xs font-semibold"><Icon className="size-3.5 text-muted-foreground" />{children}</div>
      {sub && <span className="text-[10px] text-muted-foreground">{sub}</span>}
    </div>
  );
}

function StatCard({ href, icon: Icon, title, ready, skeletonW = "w-16", value, footer }: {
  href: string; icon: React.ElementType; title: string; ready: boolean; skeletonW?: string; value: React.ReactNode; footer: React.ReactNode;
}) {
  return (
    <Link href={href} className="group block">
      <Card className="h-full gap-1 transition-colors group-hover:border-primary/40">
        <CardHeader className="pb-0">
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span className="flex items-center gap-1.5"><Icon className="size-3.5" /> {title}</span>
            <ArrowUpRightIcon className="size-3 opacity-0 transition-opacity group-hover:opacity-100" />
          </div>
          {!ready ? <Skeleton className={cn("mt-1 h-7", skeletonW)} /> : value}
        </CardHeader>
        <CardContent className="text-[11px]">{footer}</CardContent>
      </Card>
    </Link>
  );
}

type Bucket = { input: number; output: number; cacheRead: number; cacheWrite: number; taskCount: number };
const ONBOARDING_DISMISSED_KEY = "artex.onboarding.dismissed";

export default function DashboardPage() {
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [findingTotal, setFindingTotal] = React.useState<number | null>(null);
  const [findingSev, setFindingSev] = React.useState<Record<string, number>>({});
  const [stats, setStats] = React.useState<Stats | null>(null);
  const [settings, setSettings] = React.useState<Settings | null>(null);
  const [pending, setPending] = React.useState<InterceptPending[]>([]);
  const [activity, setActivity] = React.useState<Activity[]>([]);
  const [usageStats, setUsageStats] = React.useState<UsageStats | null>(null);
  const [assetCounts, setAssetCounts] = React.useState<Record<string, number>>({});
  const [traffic, setTraffic] = React.useState<TrafficExchange[]>([]);
  const [trafficTotal, setTrafficTotal] = React.useState<number | null>(null);
  const [llmProfiles, setLLMProfiles] = React.useState<LLMProfile[]>([]);
  const [setupLoaded, setSetupLoaded] = React.useState(false);
  const [onboardingDismissed, setOnboardingDismissed] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [tasksLoaded, setTasksLoaded] = React.useState(false);
  const [tokenTab, setTokenTab] = React.useState<number | null | "all">("all");
  const [tokenDays, setTokenDays] = React.useState<7 | 30 | 90 | 180 | 365>(30);

  const dailyTrendConfig = React.useMemo(() => ({
    input: { label: t("Input"), color: "hsl(217 91% 60%)" },
    output: { label: t("Output"), color: "hsl(263 70% 60%)" },
    cacheRead: { label: t("Cache read"), color: "hsl(160 60% 45%)" },
  }), []);
  const assetLabels: Record<string, string> = {
    root_domain: t("Root domain"), ip: "IP", subdomain: t("Subdomain"),
    app: t("App"), service: t("Service"), endpoint: t("Endpoint"),
  };

  React.useEffect(() => {
    let alive = true, loading = false;
    const load = async () => {
      if (loading) return;
      loading = true;
      try { const tr = await api.tasks(); if (alive) setTasks(tr.tasks); }
      catch {}
      finally { loading = false; if (alive) setTasksLoaded(true); }
    };
    void load();
    const stop = setVisibleInterval(load, 5000, { topics: ["tasks"] });
    return () => { alive = false; stop(); };
  }, []);

  React.useEffect(() => {
    let alive = true, loading = false;
    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const [fPageRes, fStatsRes, statsRes, pendingRes, activityRes] = await Promise.allSettled([
          api.findingsPage({ page: 1, pageSize: 8 }), api.findingStats(), api.stats(),
          api.interceptPending(), api.activity(undefined, { limit: 30 }),
        ]);
        if (!alive) return;
        const fPage = fPageRes.status === "fulfilled" ? fPageRes.value : null;
        const fStats = fStatsRes.status === "fulfilled" ? fStatsRes.value : null;
        if (fPage) setFindings(fPage.items ?? []);
        if (fStats || fPage) setFindingTotal(fStats?.total ?? fPage?.total ?? (fPage?.items?.length ?? 0));
        if (fStats) setFindingSev({ critical: fStats.critical ?? 0, high: fStats.high ?? 0, medium: fStats.medium ?? 0, low: fStats.low ?? 0 });
        if (statsRes.status === "fulfilled") { setStats(statsRes.value); if (statsRes.value?.asset_counts) setAssetCounts(statsRes.value.asset_counts); }
        if (pendingRes.status === "fulfilled") setPending(pendingRes.value);
        if (activityRes.status === "fulfilled") setActivity(activityRes.value.items);
      } finally { loading = false; if (alive) setLoaded(true); }
    };
    void load();
    const stop = setVisibleInterval(load, 5000, { topics: ["findings", "stats", "intercept"] });
    return () => { alive = false; stop(); };
  }, []);

  React.useEffect(() => {
    setOnboardingDismissed(getLocalStorageValue(ONBOARDING_DISMISSED_KEY) === "1");
    let alive = true;
    void Promise.allSettled([api.settings(), api.llmProfiles()])
      .then(([s, p]) => {
        if (!alive) return;
        if (s.status === "fulfilled") {
          setSettings(s.value);
          setCachedUnattendedMode(Boolean(s.value.unattended_mode));
        }
        if (p.status === "fulfilled") {
          setLLMProfiles(p.value);
          setSetupLoaded(true);
        }
      });
    return () => { alive = false; };
  }, []);

  React.useEffect(() => {
    let alive = true;
    const load = async () => {
      const [tr, us] = await Promise.allSettled([api.traffic(0, 50), api.usageStats(365)]);
      if (!alive) return;
      if (tr.status === "fulfilled") {
        setTraffic(tr.value.exchanges ?? []);
        setTrafficTotal(tr.value.total ?? tr.value.count ?? (tr.value.exchanges?.length ?? 0));
      }
      if (us.status === "fulfilled") setUsageStats(us.value);
    };
    void load();
    const stop = setVisibleInterval(load, 15000, { topics: ["traffic", "stats"] });
    return () => { alive = false; stop(); };
  }, []);

  const tasksByStatus = React.useMemo(() => tasks.reduce<Record<string, number>>((m, tk) => ((m[tk.status] = (m[tk.status] ?? 0) + 1), m), {}), [tasks]);
  const findingsBySev = React.useMemo(() => {
    const m = { critical: findingSev.critical ?? 0, high: findingSev.high ?? 0, medium: findingSev.medium ?? 0, low: findingSev.low ?? 0 };
    if (m.critical + m.high + m.medium + m.low === 0 && findings.length > 0) for (const f of findings) if (f.severity in m) m[f.severity as keyof typeof m]++;
    return m;
  }, [findingSev, findings]);
  const sortedTasks = React.useMemo(() => [...tasks].sort((a, b) => (b.last_activity_unix ?? b.created_unix ?? 0) - (a.last_activity_unix ?? a.created_unix ?? 0)).slice(0, 5), [tasks]);
  const recentFindings = React.useMemo(() => [...findings].sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts)).slice(0, 8), [findings]);
  const recentActivity = React.useMemo(() => activity.filter((a) => a.kind !== "usage").sort((a, b) => b.seq - a.seq).slice(0, 6), [activity]);
  const totalAssets = React.useMemo(() => Object.values(assetCounts).reduce((a, b) => a + b, 0), [assetCounts]);
  const assetByType = React.useMemo(() => Object.entries(assetCounts).filter(([, n]) => n > 0).sort(([, a], [, b]) => b - a).slice(0, 8), [assetCounts]);
  const assetMax = assetByType[0]?.[1] ?? 1;
  const trafficByCodes = React.useMemo(() => {
    const m: Record<number, number> = {};
    for (const e of traffic) { const b = Math.floor(e.status / 100) * 100; m[b] = (m[b] ?? 0) + 1; }
    return Object.entries(m).sort(([a], [b]) => Number(a) - Number(b)).map(([code, n]) => ({ code: Number(code), n }));
  }, [traffic]);
  const trafficMax = Math.max(...trafficByCodes.map((x) => x.n), 1);
  const recentTraffic = [...traffic].sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts)).slice(0, 5);
  const activeProfile = llmProfiles.find((p) => p.is_default);
  const defaultProfileId = activeProfile ? Number(activeProfile.id) : null;
  const profileIdByName = React.useMemo(() => new Map(llmProfiles.map((p) => [p.name, Number(p.id)])), [llmProfiles]);

  const tokenByProfile = React.useMemo(() => {
    const m = new Map<number | null, Bucket>();
    const fold = (key: number | null, i: number, o: number, cr: number, cw: number, tc: number) => {
      const p = m.get(key) ?? { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, taskCount: 0 };
      m.set(key, { input: p.input + i, output: p.output + o, cacheRead: p.cacheRead + cr, cacheWrite: p.cacheWrite + cw, taskCount: p.taskCount + tc });
    };
    for (const p of usageStats?.by_profile ?? []) fold(profileIdByName.get(p.profile_name) ?? defaultProfileId, p.input_tokens, p.output_tokens, p.cache_read_tokens, p.cache_write_tokens, p.tasks);
    return m;
  }, [usageStats, profileIdByName, defaultProfileId]);

  const displayedTokens = React.useMemo<Bucket>(() => {
    if (tokenTab !== "all") return tokenByProfile.get(tokenTab) ?? { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, taskCount: 0 };
    const acc: Bucket = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, taskCount: 0 };
    for (const v of tokenByProfile.values()) { acc.input += v.input; acc.output += v.output; acc.cacheRead += v.cacheRead; acc.cacheWrite += v.cacheWrite; acc.taskCount += v.taskCount; }
    return acc;
  }, [tokenTab, tokenByProfile]);

  const dailyTokenData = React.useMemo(() => {
    const d = new Date(); d.setDate(d.getDate() - tokenDays);
    const cutoff = d.toISOString().slice(0, 10);
    const m = new Map<string, { input: number; output: number; cacheRead: number }>();
    const fold = (date: string, i: number, o: number, cr: number) => {
      if (date < cutoff) return;
      const p = m.get(date) ?? { input: 0, output: 0, cacheRead: 0 };
      m.set(date, { input: p.input + i, output: p.output + o, cacheRead: p.cacheRead + cr });
    };
    for (const x of usageStats?.daily ?? []) if (tokenTab === "all" || (profileIdByName.get(x.profile_name) ?? defaultProfileId) === tokenTab) fold(x.date, x.input_tokens, x.output_tokens, x.cache_read_tokens);
    return [...m.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([date, v]) => ({ date: date.slice(5), ...v }));
  }, [usageStats, tokenDays, tokenTab, profileIdByName, defaultProfileId]);

  const tokenSum = displayedTokens.input + displayedTokens.output;
  const hitPct = displayedTokens.input > 0 ? Math.round((displayedTokens.cacheRead / displayedTokens.input) * 100) : 0;
  const kindLabel = (a: Activity) => (a.kind === "tool_use" ? a.tool ?? t("tool_use") : a.kind === "tool_result" ? t("tool_result") : t(a.kind));
  const readiness = React.useMemo(
    () => evaluateReadiness({ profiles: llmProfiles, tasksCount: tasks.length, unattendedMode: settings?.unattended_mode }),
    [llmProfiles, tasks.length, settings?.unattended_mode],
  );
  const showOnboarding = setupLoaded && tasksLoaded && readiness.needsOnboarding && (!onboardingDismissed || !readiness.hasLLM);
  const dismissOnboarding = () => {
    setOnboardingDismissed(true);
    setLocalStorageValue(ONBOARDING_DISMISSED_KEY, "1");
  };

  return (
    <div className="flex flex-1 flex-col gap-4 pb-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{t("Overview")}</h1>
          <p className="text-xs text-muted-foreground">{t("System-wide status · live refresh")}</p>
        </div>
        <div className="flex items-center gap-2">
          <Button asChild size="sm" variant="outline"><Link href="/chat"><MessageSquareIcon />{t("Chat")}</Link></Button>
          <Button asChild size="sm"><Link href="/function/tasks?new=1"><PlusIcon />{t("New task")}</Link></Button>
        </div>
      </div>

      {pending.length > 0 && (
        <Link href="/system/intercept/approvals" className="flex items-center justify-between gap-3 rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-2.5 text-xs transition-colors hover:bg-amber-500/15">
          <span className="flex items-center gap-2 font-medium text-amber-600 dark:text-amber-400">
            <ShieldAlertIcon className="size-4 shrink-0" />{t("Pending approvals ({count})", { count: pending.length })}
          </span>
          <ArrowUpRightIcon className="size-4 shrink-0 text-amber-600 dark:text-amber-400" />
        </Link>
      )}

      {showOnboarding && (
        <Card className="border-primary/25 bg-primary/[0.03] p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold">{t("Get started with ARTEX")}</h2>
              <p className="text-xs text-muted-foreground">
                {t("{done} of {total} completed", { done: readiness.completedSteps, total: readiness.totalSteps })}
              </p>
            </div>
            {readiness.hasLLM && (
              <Button type="button" variant="ghost" size="icon-xs" aria-label={t("Dismiss setup checklist")} onClick={dismissOnboarding}>
                <XIcon />
              </Button>
            )}
          </div>
          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-3">
            {[
              {
                key: "llm",
                done: readiness.hasLLM,
                title: t("1. Connect an LLM model"),
                desc: readiness.defaultProfileName
                  ? t("Active model: {name}", { name: readiness.defaultProfileName })
                  : t("Add an API key, OAuth provider, or local model."),
                href: "/models",
                cta: readiness.hasLLM ? t("Manage models") : t("Configure models"),
              },
              {
                key: "autonomy",
                done: readiness.unattendedMode,
                title: t("2. Check autonomous mode & KB"),
                desc: readiness.unattendedMode
                  ? t("Autonomous mode is on for unattended runs.")
                  : t("Enable zero-intervention mode or the local knowledge base."),
                href: readiness.unattendedMode ? "/system/mcp" : "/system/settings#autonomous-mode",
                cta: t("Open settings"),
              },
              {
                key: "task",
                done: readiness.hasTasks,
                title: t("3. Launch your first task"),
                desc: t("Pick a preset or paste a URL, IP, or local folder to begin."),
                href: "/function/tasks?new=1",
                cta: t("New task"),
              },
            ].map((step) => (
              <Link
                key={step.key}
                href={step.href}
                className={cn(
                  "group flex flex-col justify-between gap-2 rounded-lg border bg-background/80 p-3 text-xs transition-colors hover:border-primary/40",
                  step.done && "border-emerald-500/30 bg-emerald-500/[0.04]",
                )}
              >
                <div className="flex items-start gap-2">
                  {step.done ? (
                    <CheckCircle2Icon className="mt-0.5 size-4 shrink-0 text-emerald-500" />
                  ) : (
                    <CircleIcon className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
                  )}
                  <div className="min-w-0">
                    <div className="font-medium text-foreground">{step.title}</div>
                    <p className="mt-0.5 text-[11px] leading-relaxed text-muted-foreground">{step.desc}</p>
                  </div>
                </div>
                <div className="flex items-center gap-1 pl-6 font-medium text-primary">
                  <span>{step.cta}</span>
                  <ArrowUpRightIcon className="size-3 transition-transform group-hover:translate-x-0.5" />
                </div>
              </Link>
            ))}
          </div>
        </Card>
      )}

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
        <StatCard
          href="/function/tasks" icon={TargetIcon} title={t("Active tasks")} ready={tasksLoaded}
          value={<div className="flex items-baseline gap-1.5"><span className="text-2xl font-semibold tabular-nums">{tasksByStatus.running ?? 0}</span><span className="text-xs text-muted-foreground">/ {tasks.length}</span></div>}
          footer={<div className="flex flex-wrap gap-x-2.5 gap-y-0.5">
            {(tasksByStatus.running ?? 0) > 0 && <span className="text-blue-400">{t("Exploring {count}", { count: tasksByStatus.running })}</span>}
            {(tasksByStatus.paused ?? 0) > 0 && <span className="text-amber-400">{t("Paused {count}", { count: tasksByStatus.paused })}</span>}
            {(tasksByStatus.done ?? 0) > 0 && <span className="text-emerald-400">{t("Completed {count}", { count: tasksByStatus.done })}</span>}
            {tasksLoaded && tasks.length === 0 && <span className="text-muted-foreground">{t("No tasks")}</span>}
          </div>}
        />
        <StatCard
          href="/function/findings" icon={BugIcon} title={t("Confirmed findings")} ready={loaded} skeletonW="w-14"
          value={<div className="text-2xl font-semibold tabular-nums">{findingTotal ?? findings.length}</div>}
          footer={<div className="flex flex-wrap gap-2.5">
            <span className="text-rose-500">{t("Critical {count}", { count: findingsBySev.critical })}</span>
            <span className="text-red-400">{t("High {count}", { count: findingsBySev.high })}</span>
            <span className="text-amber-400">{t("Medium {count}", { count: findingsBySev.medium })}</span>
            <span className="text-slate-400">{t("Low {count}", { count: findingsBySev.low })}</span>
          </div>}
        />
        <StatCard
          href="/function/assets" icon={NetworkIcon} title={t("Asset nodes")} ready={loaded}
          value={<div className="text-2xl font-semibold tabular-nums">{totalAssets}</div>}
          footer={<span className="text-muted-foreground">{t("Shared across tasks")}</span>}
        />
        <StatCard
          href="/function/traffic" icon={ActivityIcon} title={t("Traffic exchanges")} ready={loaded}
          value={<div className="text-2xl font-semibold tabular-nums">{trafficTotal ?? traffic.length}</div>}
          footer={<div className="flex items-center gap-1.5 text-muted-foreground">{settings?.traffic_capture ? <><LiveDot /><span>{t("Recording")}</span></> : <span>{t("Capture is off")}</span>}</div>}
        />
        <StatCard
          href="/function/llm-records" icon={ZapIcon} title={t("Token usage")} ready={loaded} skeletonW="w-20"
          value={<div className="text-2xl font-semibold tabular-nums">{fmtTokens(tokenSum) || "—"}</div>}
          footer={<span className="text-muted-foreground">{t("In {input} (incl. cache {cache}) · Out {output}", { input: fmtTokens(displayedTokens.input), cache: fmtTokens(displayedTokens.cacheRead), output: fmtTokens(displayedTokens.output) })}</span>}
        />
      </div>

      <Card className="overflow-hidden p-0">
        <div className="flex items-center justify-between border-b px-4 py-3">
          <div className="flex items-center gap-1.5 text-xs font-semibold"><ClockIcon className="size-3.5 text-muted-foreground" />{t("Tasks")}</div>
          <div className="flex items-center gap-2">
            <span className="text-xs text-muted-foreground">{t("{count} tasks", { count: tasks.length })}</span>
            <Link href="/function/tasks" className="flex items-center gap-0.5 text-xs text-muted-foreground hover:text-foreground">{t("All")} <ArrowUpRightIcon className="size-3" /></Link>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-xs">
            <thead>
              <tr className="border-b">
                {["Task", "Status", "Engine", "Goal progress", "In flight", "Last activity"].map((h) => (
                  <th key={h} className="px-4 py-2 text-left text-[11px] font-medium text-muted-foreground first:pl-4">{t(h)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {sortedTasks.length === 0 ? (
                <tr>
                  <td colSpan={6} className="p-0">
                    <Empty className="border-0 py-8">
                      <EmptyHeader>
                        <EmptyMedia variant="icon"><TargetIcon /></EmptyMedia>
                        <EmptyTitle>{t("No tasks yet")}</EmptyTitle>
                        <EmptyDescription>{t("Create your first security test to see live progress and findings here.")}</EmptyDescription>
                      </EmptyHeader>
                      <EmptyContent>
                        <Button asChild size="sm">
                          <Link href="/function/tasks?new=1"><PlusIcon />{t("New task")}</Link>
                        </Button>
                      </EmptyContent>
                    </Empty>
                  </td>
                </tr>
              ) : sortedTasks.map((tk) => {
                const goalsPct = tk.goals_total ? Math.round(((tk.goals_met ?? 0) / tk.goals_total) * 100) : null;
                return (
                  <tr key={tk.id} className="border-b last:border-0 transition-colors hover:bg-muted/30">
                    <td className="max-w-xs px-4 py-3">
                      <Link href={`/function/tasks/detail?id=${tk.id}`} className="group flex flex-col">
                        <span className="truncate font-medium group-hover:underline">{tk.name || tk.description}</span>
                        <span className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">#{tk.id}</span>
                      </Link>
                    </td>
                    <td className="px-4 py-3"><StatusBadge domain="task" value={tk.status} dot className="px-1.5 py-0 text-[11px]" /></td>
                    <td className="px-4 py-3"><StatusBadge domain="engine" value={tk.engine_mode ?? "idle"} className="px-1.5 py-0 text-[11px]" /></td>
                    <td className="px-4 py-3">
                      {goalsPct !== null ? <div className="flex items-center gap-2"><Progress value={goalsPct} className="h-1.5 w-14" /><span className="tabular-nums text-muted-foreground">{tk.goals_met ?? 0}/{tk.goals_total}</span></div> : <span className="text-muted-foreground">—</span>}
                    </td>
                    <td className="px-4 py-3 tabular-nums">{(tk.in_flight ?? 0) > 0 ? <span className="font-semibold">{tk.in_flight}</span> : <span className="text-muted-foreground">—</span>}</td>
                    <td className="px-4 py-3 tabular-nums text-muted-foreground">{fmtRelTime(tk.last_activity_unix ?? tk.created_unix)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Card>

      <Card className="p-4">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 text-xs font-semibold">
            <ZapIcon className="size-3.5 text-muted-foreground" />{t("Token usage")}
          </div>
          <div className="flex flex-wrap items-center gap-1">
            <button type="button" onClick={() => setTokenTab("all")} className={cn("rounded-md px-2.5 py-1 text-[10px] font-medium transition-colors", tokenTab === "all" ? "bg-foreground text-background" : "bg-muted/30 text-muted-foreground hover:text-foreground")}>{t("All")}</button>
            {llmProfiles.map((p) => {
              const key = Number(p.id);
              const hasData = tokenByProfile.has(key) || (p.is_default && tokenByProfile.has(defaultProfileId));
              const resolved = tokenByProfile.has(key) ? key : p.is_default ? defaultProfileId : key;
              return (
                <button type="button" key={p.id} onClick={() => setTokenTab(resolved)} className={cn("flex items-center gap-1 rounded-md px-2.5 py-1 text-[10px] font-medium transition-colors", tokenTab === resolved ? "bg-foreground text-background" : "bg-muted/30 text-muted-foreground hover:text-foreground", !hasData && "opacity-40")}>
                  {p.name}
                  {p.is_default && <span className={cn("rounded px-1 py-0 text-[8px]", tokenTab === resolved ? "bg-background/20 text-background" : "bg-emerald-500/20 text-emerald-400")}>{t("Default")}</span>}
                </button>
              );
            })}
          </div>
        </div>
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-[220px_1fr]">
          <div className="flex flex-col gap-4">
            <div>
              <div className="text-[10px] text-muted-foreground">{t("Total (input+output)")}</div>
              <div className="mt-0.5 text-3xl font-bold tabular-nums tracking-tight">{fmtTokens(tokenSum) || "—"}</div>
              <div className="mt-0.5 text-[10px] text-muted-foreground">{t("{count} tasks", { count: displayedTokens.taskCount })}</div>
            </div>
            <div className="space-y-3">
              {[
                { label: t("Input (uncached)"), value: displayedTokens.input - displayedTokens.cacheRead, barColor: dailyTrendConfig.input.color, text: "text-blue-400" },
                { label: t("Cache hits"), value: displayedTokens.cacheRead, barColor: dailyTrendConfig.cacheRead.color, text: "text-emerald-400" },
                { label: t("Output"), value: displayedTokens.output, barColor: dailyTrendConfig.output.color, text: "text-violet-400" },
              ].map(({ label, value, barColor, text }) => (
                <div key={label}>
                  <div className="mb-1 flex items-center justify-between text-[10px]">
                    <span className="text-muted-foreground">{label}</span>
                    <span className={cn("font-mono font-semibold tabular-nums", text)}>{fmtTokens(value)}</span>
                  </div>
                  <div className="h-1.5 overflow-hidden rounded-full bg-muted">
                    <div className="h-full rounded-full transition-all duration-500" style={{ width: `${tokenSum > 0 ? (value / tokenSum) * 100 : 0}%`, background: barColor }} />
                  </div>
                </div>
              ))}
            </div>
            <div className="flex items-center justify-between rounded-lg border bg-muted/20 px-3 py-2 text-[10px]">
              <span className="text-muted-foreground">{t("Cache hit rate")}</span>
              <span className={cn("font-semibold tabular-nums", hitPct > 50 ? "text-emerald-400" : "text-amber-400")}>{hitPct}%</span>
            </div>
          </div>
          <div className="flex min-h-0 flex-col">
            <div className="mb-2 flex items-center justify-between">
              <div className="flex gap-3 text-[9px] text-muted-foreground">
                {(["input", "output", "cacheRead"] as const).map((k) => (
                  <span key={k} className="flex items-center gap-1"><span className="inline-block size-2 rounded-sm" style={{ background: dailyTrendConfig[k].color }} />{dailyTrendConfig[k].label}</span>
                ))}
              </div>
              <div className="flex gap-0.5 rounded-md border bg-muted/30 p-0.5">
                {([{ days: 7, label: t("7d") }, { days: 30, label: t("30d") }, { days: 90, label: t("3mo") }, { days: 180, label: t("6mo") }, { days: 365, label: t("1y") }] as const).map(({ days, label }) => (
                  <button type="button" key={days} onClick={() => setTokenDays(days)} className={cn("rounded px-2.5 py-0.5 text-[9px] font-medium transition-colors", tokenDays === days ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground")}>{label}</button>
                ))}
              </div>
            </div>
            {dailyTokenData.length === 0 ? (
              <div className="flex flex-1 items-center justify-center rounded-lg border bg-muted/10 text-xs text-muted-foreground" style={{ minHeight: 180 }}>{t("No data")}</div>
            ) : <DailyTrendChart data={dailyTokenData} config={dailyTrendConfig} />}
          </div>
        </div>
      </Card>

      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <Card className="p-4">
          <SectionTitle icon={ActivityIcon} sub={<span className="flex items-center gap-2"><span>{t("{count} events", { count: activity.filter((a) => a.kind !== "usage").length })}</span><Link href="/function/tasks" className="flex items-center gap-0.5 hover:text-foreground">{t("View tasks")} <ArrowUpRightIcon className="size-3" /></Link></span>}>
            {t("Activity feed")}
          </SectionTitle>
          <div className="mb-2.5 flex flex-wrap gap-1.5">
            {(["tool_use", "tool_result", "text", "thinking", "result"] as const).map((kind) => {
              const count = activity.filter((a) => a.kind === kind).length;
              return count > 0 ? <span key={kind} className="rounded border bg-muted/20 px-1.5 py-0.5 text-[9px] text-muted-foreground">{t(kind)} <strong className="text-foreground/70">{count}</strong></span> : null;
            })}
          </div>
          <div className="divide-y">
            {recentActivity.length === 0 ? <div className="py-4 text-center text-xs text-muted-foreground">{t("No activity records")}</div> : recentActivity.map((a) => (
              <div key={a.seq} className="flex gap-2.5 py-2">
                <span className={cn("shrink-0 self-start rounded border px-1.5 py-0.5 font-mono text-[9px]", workerBg(a.worker))}>{a.worker}</span>
                <div className="min-w-0 flex-1">
                  <div className="text-[11px] font-medium">{kindLabel(a)}</div>
                  <div className="mt-0.5 truncate text-[10px] text-muted-foreground">{a.summary}</div>
                </div>
                <div className="shrink-0 text-right">
                  <Badge variant="outline" className="px-1.5 py-0 text-[9px] text-muted-foreground">{t(a.kind)}</Badge>
                  <div className="mt-0.5 text-[9px] tabular-nums text-muted-foreground">{fmtRelTime(a.ts)}</div>
                </div>
              </div>
            ))}
          </div>
        </Card>

        <Card className="p-4">
          <SectionTitle icon={BugIcon} sub={<Link href="/function/findings" className="flex items-center gap-0.5 hover:text-foreground">{t("All")} <ArrowUpRightIcon className="size-3" /></Link>}>
            {t("Findings")}
          </SectionTitle>
          <div className="divide-y">
            {recentFindings.length === 0 ? <div className="py-4 text-center text-xs text-muted-foreground">{t("No findings")}</div> : recentFindings.map((f) => (
              <div key={f.id} className="flex items-start gap-2 py-2">
                <StatusBadge domain="severity" value={f.severity} className="mt-0.5 shrink-0 px-1.5 py-0 text-[10px]" />
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] font-semibold">{f.vulnclass}</span>
                    {f.task_description && <span className="truncate text-[10px] text-muted-foreground">{f.task_description}</span>}
                  </div>
                  <div className="mt-0.5 line-clamp-2 text-[10px] leading-snug text-muted-foreground">{f.summary}</div>
                </div>
                <span className="shrink-0 text-[9px] tabular-nums text-muted-foreground">{fmtRelTime(f.ts)}</span>
              </div>
            ))}
          </div>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
        <Card className="p-4">
          <SectionTitle icon={NetworkIcon} sub={t("By type")}>{t("Asset distribution")}</SectionTitle>
          {assetByType.length === 0 ? <div className="py-6 text-center text-xs text-muted-foreground">{t("No asset data")}</div> : (
            <div className="flex flex-col gap-2">
              {assetByType.map(([type, count]) => (
                <div key={type} className="flex items-center gap-2 text-xs">
                  <span className="w-8 shrink-0 text-right text-[10px] text-muted-foreground">{assetLabels[type] ?? type}</span>
                  <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted">
                    <div className={cn("h-full rounded-full", ASSET_COLORS[type] ?? "bg-slate-400")} style={{ width: `${(count / assetMax) * 100}%` }} />
                  </div>
                  <span className="w-4 text-right tabular-nums">{count}</span>
                </div>
              ))}
            </div>
          )}
          <div className="mt-3 border-t pt-3 text-[10px] text-muted-foreground">{t("{count} nodes in total", { count: totalAssets })}</div>
        </Card>

        <Card className="p-4">
          <SectionTitle icon={ActivityIcon} sub={t("{count} requests", { count: traffic.length })}>{t("Traffic status codes")}</SectionTitle>
          {trafficByCodes.length === 0 ? <div className="py-6 text-center text-xs text-muted-foreground">{t("No traffic data")}</div> : (
            <>
              <div className="mb-3 flex items-end gap-2" style={{ height: 52 }}>
                {trafficByCodes.map(({ code, n }) => (
                  <div key={code} className="flex flex-1 flex-col items-center gap-1">
                    <span className="text-[9px] tabular-nums text-muted-foreground">{n}</span>
                    <div className={cn("w-full min-h-1 rounded-sm opacity-80", statusBg(code))} style={{ height: Math.max(4, (n / trafficMax) * 36) }} />
                    <span className={cn("text-[9px] font-mono", statusColor(code))}>{code}</span>
                  </div>
                ))}
              </div>
              <div className="border-t pt-2.5">
                <div className="mb-1.5 text-[10px] text-muted-foreground">{t("Recent requests")}</div>
                <div className="flex flex-col gap-1.5">
                  {recentTraffic.map((e) => (
                    <div key={e.id} className="flex items-center gap-1.5 text-[10px]">
                      <span className={cn("shrink-0 rounded border px-1 py-0 font-mono text-[9px]", e.method === "GET" ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400" : "border-blue-500/30 bg-blue-500/10 text-blue-400")}>{e.method}</span>
                      <span className="min-w-0 flex-1 truncate text-muted-foreground">{e.host}{e.url.replace(/^https?:\/\/[^/]+/, "").substring(0, 30)}</span>
                      <span className={cn("shrink-0 font-mono text-[9px]", statusColor(e.status))}>{e.status}</span>
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}
        </Card>

        <Card className="p-4">
          <SectionTitle icon={ShieldCheckIcon}>{t("System status")}</SectionTitle>
          <div className="flex flex-col gap-2">
            <div className="flex items-center justify-between rounded-lg border bg-muted/20 px-3 py-2">
              <div className="text-[10px] text-muted-foreground">{t("LLM config")}</div>
              <Badge variant="outline" className={cn("text-[10px]", stats?.llm_configured ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400" : "border-red-500/30 bg-red-500/10 text-red-400")}>
                {stats?.llm_configured ? t("Configured") : t("Not configured")}
              </Badge>
            </div>
            <div className="flex items-center justify-between rounded-lg border bg-muted/20 px-3 py-2">
              <div className="text-[10px] text-muted-foreground">{t("Traffic capture")}</div>
              <Badge variant="outline" className={cn("text-[10px]", settings?.traffic_capture ? "border-violet-500/30 bg-violet-500/10 text-violet-400" : "text-muted-foreground")}>
                {settings?.traffic_capture ? t("On") : t("Off")}
              </Badge>
            </div>
            {activeProfile && (
              <div className="flex items-center justify-between rounded-lg border bg-muted/20 px-3 py-2">
                <div className="text-[10px] text-muted-foreground">{t("Active model")}</div>
                <span className="font-mono text-[10px]">{activeProfile.model}</span>
              </div>
            )}
          </div>
          {pending.length > 0 ? (
            <div className="mt-3">
              <div className="mb-1.5 text-[10px] font-medium text-amber-400">{t("Pending approvals ({count})", { count: pending.length })}</div>
              <div className="flex flex-col gap-1.5">
                {pending.slice(0, 3).map((p) => (
                  <Link key={p.id} href="/system/intercept/approvals" className="flex items-center justify-between rounded-lg border border-amber-500/20 bg-amber-500/5 px-2.5 py-2 hover:bg-amber-500/10">
                    <div className="min-w-0"><div className="text-[10px] font-medium">{p.tool_name}</div><div className="text-[9px] text-muted-foreground">{p.agent_name}</div></div>
                    <ArrowUpRightIcon className="size-3 shrink-0 text-amber-400" />
                  </Link>
                ))}
                {pending.length > 3 && <Link href="/system/intercept/approvals" className="text-center text-[10px] text-muted-foreground hover:text-foreground">{t("{count} more…", { count: pending.length - 3 })}</Link>}
              </div>
            </div>
          ) : (
            <div className="mt-3 rounded-lg border bg-muted/10 px-3 py-3 text-center text-[10px] text-muted-foreground">
              <ShieldCheckIcon className="mx-auto mb-1 size-4 text-emerald-500/50" />{t("No pending interception approvals")}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
