"use client";
import * as React from "react";
import {
  ActivityIcon, AlertTriangleIcon, BookOpenIcon, BugIcon, CheckIcon, ClockIcon, CoinsIcon,
  FolderIcon, ListChecksIcon, PencilIcon, PlusIcon, RefreshCwIcon, ShieldAlertIcon, ShieldCheckIcon,
  TargetIcon, Trash2Icon, XIcon,
} from "lucide-react";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Progress } from "@/components/ui/progress";
import { Switch } from "@/components/ui/switch";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { fmtTokens } from "@/lib/format";
import { setVisibleInterval } from "@/lib/polling";
import { taskAssetTypeLabel } from "@/lib/task-assets";
import type {
  AssetInterceptKind, AssetInterceptRule, Finding, ModelTokenStat, NewAssetType,
  Stats, Task, TaskConstraint, TaskEgressResponse, TaskGoal, TaskKBTelemetry,
  TaskLessonsResponse, TaskNode, TaskOutcome, TaskScopeRow,
} from "@/lib/types";

const cacheHitRate = (cr: number, inp: number) => (inp <= 0 ? "—" : `${Math.round((cr / inp) * 100)}%`);
const scopeValue = (r: TaskScopeRow) => r.value || r.domain || r.net || (r.company_id ? r.company_name?.trim() || t("Company #{id}", { id: r.company_id }) : "—");

function RowEditBtns({ busy, canSave, onSave, onCancel }: { busy: boolean; canSave: boolean; onSave: () => void; onCancel: () => void }) {
  return (
    <>
      <Button size="sm" variant="ghost" className="h-6 shrink-0 px-1.5" disabled={busy || !canSave} onClick={onSave}><CheckIcon className="size-3.5 text-emerald-500" /></Button>
      <Button size="sm" variant="ghost" className="h-6 shrink-0 px-1.5" disabled={busy} onClick={onCancel}><XIcon className="size-3.5" /></Button>
    </>
  );
}

function RowActBtns({ busy, onEdit, onDelete }: { busy: boolean; onEdit: () => void; onDelete: () => void }) {
  return (
    <>
      <Button size="sm" variant="ghost" className="h-6 shrink-0 px-1.5" disabled={busy} onClick={onEdit}><PencilIcon className="size-3.5" /></Button>
      <Button size="sm" variant="ghost" className="h-6 shrink-0 px-1.5" disabled={busy} onClick={onDelete}><Trash2Icon className="size-3.5 text-red-500" /></Button>
    </>
  );
}

export function TaskScopeRulesSection({ taskId }: { taskId: string }) {
  const [scope, setScope] = React.useState<TaskScopeRow[]>([]);
  const [scopeKind, setScopeKind] = React.useState<TaskScopeRow["kind"]>("root_domain");
  const [scopeValueInput, setScopeValueInput] = React.useState("");
  const [scopeBusy, setScopeBusy] = React.useState(false);
  const [scopeErr, setScopeErr] = React.useState("");
  const [constraints, setConstraints] = React.useState<TaskConstraint[]>([]);
  const [conText, setConText] = React.useState("");
  const [conKind, setConKind] = React.useState<TaskConstraint["kind"]>("deny");
  const [conBusy, setConBusy] = React.useState(false);
  const [conErr, setConErr] = React.useState("");
  const [editingConId, setEditingConId] = React.useState<string | null>(null);
  const [editConText, setEditConText] = React.useState("");
  const [editConKind, setEditConKind] = React.useState<TaskConstraint["kind"]>("deny");
  const scopeReqSeqRef = React.useRef(0);
  const constraintsReqSeqRef = React.useRef(0);

  const scopeKindLabels: Record<TaskScopeRow["kind"], string> = {
    company: t("Company"), root_domain: t("Root domain"), subdomain: t("Subdomain"),
    ip: "IP", cidr: "CIDR", icp: "ICP", keyword: t("Keyword"),
  };
  const scopeSourceLabels: Record<TaskScopeRow["source"], string> = { auto: t("Auto"), agent: t("Agent"), manual: t("Manual") };

  const loadScope = React.useCallback(async () => {
    const seq = ++scopeReqSeqRef.current;
    try { const r = await api.taskScope(taskId); if (seq === scopeReqSeqRef.current) setScope(r.scope); } catch {}
  }, [taskId]);

  const loadConstraints = React.useCallback(async () => {
    const seq = ++constraintsReqSeqRef.current;
    try { const r = await api.taskConstraints(taskId); if (seq === constraintsReqSeqRef.current) setConstraints(r.constraints); } catch {}
  }, [taskId]);

  React.useEffect(() => {
    void loadScope();
    void loadConstraints();
    const stop = setVisibleInterval(() => loadConstraints(), 5000);
    return () => { stop(); scopeReqSeqRef.current += 1; constraintsReqSeqRef.current += 1; };
  }, [loadScope, loadConstraints]);

  const runCon = async (fn: () => Promise<void>, fallback: string) => {
    setConBusy(true); setConErr("");
    try { await fn(); await loadConstraints(); }
    catch (e) { setConErr(e instanceof Error ? e.message : fallback); }
    finally { setConBusy(false); }
  };

  const addConstraint = () => { const text = conText.trim(); if (text) void runCon(async () => { await api.addConstraint(taskId, text, conKind); setConText(""); }, t("Failed to add")); };
  const startEditCon = (c: TaskConstraint) => { setEditingConId(c.id); setEditConText(c.text); setEditConKind(c.kind); };
  const cancelEditCon = () => { setEditingConId(null); setEditConText(""); setEditConKind("deny"); };
  const saveEditCon = (c: TaskConstraint) => { const text = editConText.trim(); if (text) void runCon(async () => { await api.updateConstraint(taskId, c.id, text, editConKind); cancelEditCon(); }, t("Failed to save")); };
  const removeCon = async (c: TaskConstraint) => { setConstraints((p) => p.filter((x) => x.id !== c.id)); try { await api.deleteConstraint(taskId, c.id); } catch { await loadConstraints(); } };

  const addScope = async () => {
    const val = scopeValueInput.trim(); if (!val) return;
    setScopeBusy(true); setScopeErr("");
    try { await api.addTaskScope(taskId, scopeKind, val); setScopeValueInput(""); await loadScope(); }
    catch (e) { setScopeErr(e instanceof Error ? e.message : t("Failed to add")); }
    finally { setScopeBusy(false); }
  };
  const removeScope = async (r: TaskScopeRow) => { setScope((p) => p.filter((s) => s.id !== r.id)); try { await api.deleteTaskScope(taskId, r.id); } catch { await loadScope(); } };

  const scopePlaceholder =
    scopeKind === "company" ? t("Company name or id") :
    scopeKind === "ip" || scopeKind === "cidr" ? t("e.g. 10.0.0.1 or 10.0.0.0/24") :
    scopeKind === "icp" ? t("e.g. Beijing ICP No.12345678-1") :
    scopeKind === "keyword" ? t("e.g. a company-name keyword") : t("e.g. example.com");

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldAlertIcon className="size-4 text-amber-500" /> {t("Operation constraints")}
            <span className="text-muted-foreground text-xs font-normal">{t("(bounds planner/worker exploration, {count} in total; changes take effect at the next planning round)", { count: constraints.length })}</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <NativeSelect size="sm" value={conKind} onChange={(e) => setConKind(e.target.value as TaskConstraint["kind"])}>
              <NativeSelectOption value="deny">{t("Deny")}</NativeSelectOption>
              <NativeSelectOption value="allow">{t("Allow")}</NativeSelectOption>
            </NativeSelect>
            <Input className="h-7 min-w-56 flex-1 text-sm" placeholder={t("One operation constraint, e.g. 'test only the current port, do not scan other ports'")} value={conText} onChange={(e) => setConText(e.target.value)} onKeyDown={(e) => e.key === "Enter" && addConstraint()} disabled={conBusy} />
            <Button size="sm" variant="outline" disabled={conBusy || !conText.trim()} onClick={addConstraint}><PlusIcon className="size-3.5" /> {t("Add")}</Button>
            {conErr && <span className="text-xs text-red-500">{conErr}</span>}
          </div>
          {constraints.length > 0 ? (
            <div className="flex flex-col gap-1.5">
              {constraints.map((c) => editingConId === c.id ? (
                <div key={c.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5">
                  <NativeSelect size="sm" value={editConKind} onChange={(e) => setEditConKind(e.target.value as TaskConstraint["kind"])}>
                    <NativeSelectOption value="deny">{t("Deny")}</NativeSelectOption>
                    <NativeSelectOption value="allow">{t("Allow")}</NativeSelectOption>
                  </NativeSelect>
                  <Input className="h-7 min-w-56 flex-1 text-sm" value={editConText} onChange={(e) => setEditConText(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") saveEditCon(c); if (e.key === "Escape") cancelEditCon(); }} disabled={conBusy} autoFocus />
                  <RowEditBtns busy={conBusy} canSave={!!editConText.trim()} onSave={() => saveEditCon(c)} onCancel={cancelEditCon} />
                </div>
              ) : (
                <div key={c.id} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                  <span className={`shrink-0 rounded px-1.5 py-0.5 text-xs ${c.kind === "allow" ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400" : "bg-red-500/15 text-red-600 dark:text-red-400"}`}>{c.kind === "allow" ? t("Allow") : t("Deny")}</span>
                  <span className="min-w-0 flex-1 break-words">{c.text}</span>
                  <RowActBtns busy={conBusy} onEdit={() => startEditCon(c)} onDelete={() => void removeCon(c)} />
                </div>
              ))}
            </div>
          ) : (
            <p className="text-muted-foreground text-sm">{t("No operation constraints yet. They are extracted automatically from the description/goal at task creation; you can also add, edit, or delete them here to bound which operations are allowed/denied.")}</p>
          )}
        </CardContent>
      </Card>
      <TaskInterceptRulesCard taskId={taskId} />
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheckIcon className="size-4 text-emerald-500" /> {t("Test scope")}
            <span className="text-muted-foreground text-xs font-normal">{t("(coverage scope, not enforced, {count} in total)", { count: scope.length })}</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <NativeSelect size="sm" value={scopeKind} onChange={(e) => setScopeKind(e.target.value as TaskScopeRow["kind"])}>
              {(["root_domain", "subdomain", "ip", "cidr", "icp", "keyword", "company"] as const).map((k) => (
                <NativeSelectOption key={k} value={k}>{scopeKindLabels[k]}</NativeSelectOption>
              ))}
            </NativeSelect>
            <Input className="h-7 w-56 text-sm" placeholder={scopePlaceholder} value={scopeValueInput} onChange={(e) => setScopeValueInput(e.target.value)} onKeyDown={(e) => e.key === "Enter" && void addScope()} disabled={scopeBusy} />
            <Button size="sm" variant="outline" disabled={scopeBusy || !scopeValueInput.trim()} onClick={() => void addScope()}><PlusIcon className="size-3.5" /> {t("Add")}</Button>
            {scopeErr && <span className="text-xs text-red-500">{scopeErr}</span>}
          </div>
          {scope.length > 0 ? (
            <div className="flex flex-col gap-1.5">
              {scope.map((row) => (
                <div key={row.id} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                  <span className="bg-muted text-muted-foreground shrink-0 rounded px-1.5 py-0.5 text-xs">{scopeKindLabels[row.kind]}</span>
                  <span className="min-w-0 flex-1 truncate font-mono text-xs">{scopeValue(row)}</span>
                  <span className="text-muted-foreground shrink-0 text-xs">{scopeSourceLabels[row.source]}</span>
                  {row.task_id.toString() === taskId ? (
                    <Button size="sm" variant="ghost" className="h-6 shrink-0 px-1.5" onClick={() => void removeScope(row)}><Trash2Icon className="size-3.5 text-red-500" /></Button>
                  ) : <span className="text-muted-foreground shrink-0 text-xs">{t("Inherited")}</span>}
                </div>
              ))}
            </div>
          ) : <p className="text-muted-foreground text-sm">{t("No test scope yet; once added it serves as the asset coverage denominator.")}</p>}
        </CardContent>
      </Card>
    </div>
  );
}

export function OverviewTab({ taskId }: { taskId: string }) {
  const [task, setTask] = React.useState<Task | null>(null);
  const [stats, setStats] = React.useState<Stats | null>(null);
  const [intents, setIntents] = React.useState<TaskNode[]>([]);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [coverage, setCoverage] = React.useState<Awaited<ReturnType<typeof api.taskCoverage>> | null>(null);
  const [rerunning, setRerunning] = React.useState<Set<string>>(new Set());
  const [modelTokens, setModelTokens] = React.useState<ModelTokenStat[]>([]);
  const [kbTelemetry, setKBTelemetry] = React.useState<TaskKBTelemetry | null>(null);
  const [outcome, setOutcome] = React.useState<TaskOutcome | null>(null);
  const [egressState, setEgressState] = React.useState<TaskEgressResponse | null>(null);
  const [lessonsResp, setLessonsResp] = React.useState<TaskLessonsResponse | null>(null);
  const [extractingLessons, setExtractingLessons] = React.useState(false);
  const [goals, setGoals] = React.useState<TaskGoal[]>([]);
  const [goalText, setGoalText] = React.useState("");
  const [goalVuln, setGoalVuln] = React.useState("");
  const [goalBusy, setGoalBusy] = React.useState(false);
  const [goalErr, setGoalErr] = React.useState("");
  const [editingGoalId, setEditingGoalId] = React.useState<string | null>(null);
  const [editText, setEditText] = React.useState("");
  const [editVuln, setEditVuln] = React.useState("");
  const tokensReqSeqRef = React.useRef(0);
  const kbReqSeqRef = React.useRef(0);
  const goalsReqSeqRef = React.useRef(0);
  const telemetryReqSeqRef = React.useRef(0);

  const loadTokens = React.useCallback(async () => {
    const seq = ++tokensReqSeqRef.current;
    try { const r = await api.tokensByModel(taskId); if (seq === tokensReqSeqRef.current) setModelTokens(r.models); } catch {}
  }, [taskId]);
  const loadKBTelemetry = React.useCallback(async () => {
    const seq = ++kbReqSeqRef.current;
    try { const r = await api.taskKBTelemetry(taskId); if (seq === kbReqSeqRef.current) setKBTelemetry(r); } catch {}
  }, [taskId]);
  const loadTaskTelemetryPanels = React.useCallback(async () => {
    const seq = ++telemetryReqSeqRef.current;
    const [outRes, egRes, lesRes] = await Promise.allSettled([
      api.taskOutcome(taskId),
      api.taskEgress(taskId),
      api.taskLessons(taskId),
    ]);
    if (seq !== telemetryReqSeqRef.current) return;
    if (outRes.status === "fulfilled") setOutcome(outRes.value);
    if (egRes.status === "fulfilled") setEgressState(egRes.value);
    if (lesRes.status === "fulfilled") setLessonsResp(lesRes.value);
  }, [taskId]);
  const loadGoals = React.useCallback(async () => {
    const seq = ++goalsReqSeqRef.current;
    try { const r = await api.taskGoals(taskId); if (seq === goalsReqSeqRef.current) setGoals(r.goals); } catch {}
  }, [taskId]);

  const runGoal = async (fn: () => Promise<void>, fallback: string) => {
    setGoalBusy(true); setGoalErr("");
    try { await fn(); await loadGoals(); }
    catch (e) { setGoalErr(e instanceof Error ? e.message : fallback); }
    finally { setGoalBusy(false); }
  };
  const addGoal = () => { const text = goalText.trim(); if (text) void runGoal(async () => { await api.addGoal(taskId, text, goalVuln.trim() || undefined); setGoalText(""); setGoalVuln(""); }, t("Failed to add")); };
  const startEditGoal = (g: TaskGoal) => { setEditingGoalId(g.id); setEditText(g.text); setEditVuln(g.vulnclass ?? ""); };
  const cancelEditGoal = () => { setEditingGoalId(null); setEditText(""); setEditVuln(""); };
  const saveEditGoal = (g: TaskGoal) => { const text = editText.trim(); if (text) void runGoal(async () => { await api.updateGoal(taskId, g.id, text, editVuln.trim() || undefined); cancelEditGoal(); }, t("Failed to save")); };
  const removeGoal = async (g: TaskGoal) => { setGoals((p) => p.filter((x) => x.id !== g.id)); try { await api.deleteGoal(taskId, g.id); } catch { await loadGoals(); } };

  const markRerun = (k: string, on: boolean) => setRerunning((p) => { const n = new Set(p); if (on) n.add(k); else n.delete(k); return n; });
  const rerunOne = async (id: string) => { markRerun(id, true); try { await api.rerunIntent(taskId, id); setIntents((p) => p.map((i) => (i.id === id ? { ...i, state: "open" } : i))); } catch {} finally { markRerun(id, false); } };
  const rerunAll = async () => { markRerun("__all__", true); try { await api.rerunBlocked(taskId); setIntents((p) => p.map((i) => (i.state === "blocked" ? { ...i, state: "open" } : i))); } catch {} finally { markRerun("__all__", false); } };

  React.useEffect(() => {
    let cancelled = false, loading = false;
    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const [taskResp, statsResp, intentsResp, findingsResp] = await Promise.all([api.task(taskId), api.stats(taskId), api.intents(taskId), api.findings(taskId)]);
        if (cancelled) return;
        const at = statsResp.active_task;
        setTask(at ? { ...taskResp, in_flight: at.in_flight, goals_total: at.goals_total, goals_met: at.goals_met, engine_mode: statsResp.engine_mode ?? at.engine_mode, paused: at.paused } : taskResp);
        setStats(statsResp); setIntents(intentsResp); setFindings(findingsResp);
        api.taskCoverage(taskId).then((c) => { if (!cancelled) setCoverage(c); }).catch(() => {});
        void loadKBTelemetry();
      } catch {} finally { loading = false; }
    };
    setKBTelemetry(null); setOutcome(null); setEgressState(null); setLessonsResp(null);
    void load(); void loadTokens(); void loadGoals(); void loadTaskTelemetryPanels();
    const stopPolling = setVisibleInterval(() => Promise.allSettled([load(), loadTokens(), loadGoals()]), 3000);
    const stopTelemetryPolling = setVisibleInterval(() => loadTaskTelemetryPanels(), 5000);
    return () => { cancelled = true; tokensReqSeqRef.current += 1; kbReqSeqRef.current += 1; goalsReqSeqRef.current += 1; telemetryReqSeqRef.current += 1; stopPolling(); stopTelemetryPolling(); };
  }, [taskId, loadTokens, loadKBTelemetry, loadGoals, loadTaskTelemetryPanels]);

  const running = intents.filter((i) => i.state === "running");
  const open = intents.filter((i) => i.state === "open");
  const blocked = intents.filter((i) => i.state === "blocked");
  const taskFindings = findings.filter((f) => f.task_id === taskId);
  const goalsPct = task?.goals_total ? Math.round(((task.goals_met ?? 0) / task.goals_total) * 100) : 0;
  const tokenTotals = modelTokens.reduce((a, m) => ({ input: a.input + m.input_tokens, output: a.output + m.output_tokens, cacheRead: a.cacheRead + m.cache_read_tokens, cacheWrite: a.cacheWrite + m.cache_write_tokens, calls: a.calls + m.calls }), { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, calls: 0 });
  const ec = task?.engagement_charter;
  const hasCharter = !!(ec && (ec.program || ec.authorization_basis || ec.in_scope?.length || ec.out_of_scope?.length || ec.testing_bounds?.length || ec.objectives?.length));

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader><CardTitle className="flex items-center gap-2 text-base"><ActivityIcon className="size-4 text-blue-500" /> {t("Heartbeat")}</CardTitle></CardHeader>
        <CardContent className="grid grid-cols-2 gap-4 sm:grid-cols-4">
          <div><div className="text-xs text-muted-foreground">{t("Engine state")}</div><StatusBadge domain="engine" value={stats?.engine_mode ?? task?.engine_mode ?? "idle"} dot className="mt-1" /></div>
          <div><div className="text-xs text-muted-foreground">{t("Running workers")}</div><div className="mt-1 text-lg font-semibold tabular-nums">{running.length}</div></div>
          <div><div className="text-xs text-muted-foreground">{t("Last activity")}</div><div className="mt-1 inline-flex items-center gap-1 text-sm"><ClockIcon className="size-3.5" />{task?.last_activity_unix ? new Date(task.last_activity_unix * 1000).toLocaleTimeString(intlLocale) : (task?.last_activity ? new Date(task.last_activity).toLocaleTimeString(intlLocale) : "—")}</div></div>
          <div><div className="text-xs text-muted-foreground">{t("Goals {met}/{total}", { met: task?.goals_met ?? 0, total: task?.goals_total ?? 0 })}</div><Progress value={goalsPct} className="mt-2" /></div>
          {task?.completed_unix && task.completed_unix > 0 ? (
            <div><div className="text-xs text-muted-foreground">{t("Completed at")}</div><div className="mt-1 inline-flex items-center gap-1 text-sm"><ClockIcon className="size-3.5" />{new Date(task.completed_unix * 1000).toLocaleString(intlLocale)}</div></div>
          ) : null}
        </CardContent>
      </Card>

      {hasCharter && ec && (
        <Card>
          <CardHeader><CardTitle className="flex items-center gap-2 text-base"><ShieldCheckIcon className="size-4 text-emerald-500" /> {t("Engagement charter")}</CardTitle></CardHeader>
          <CardContent className="grid gap-3 text-sm sm:grid-cols-2">
            {ec.program && <div><div className="text-xs text-muted-foreground">{t("Program")}</div><div className="mt-0.5 font-medium">{ec.program}</div></div>}
            {ec.authorization_basis && <div><div className="text-xs text-muted-foreground">{t("Authorization")}</div><div className="mt-0.5">{ec.authorization_basis}</div></div>}
            {ec.in_scope?.length ? <div><div className="text-xs text-muted-foreground">{t("In scope")}</div><div className="mt-1 flex flex-wrap gap-1">{ec.in_scope.map((x) => <span key={x} className="rounded bg-muted px-2 py-0.5 font-mono text-xs">{x}</span>)}</div></div> : null}
            {ec.out_of_scope?.length ? <div><div className="text-xs text-muted-foreground">{t("Out of scope")}</div><div className="mt-1 flex flex-wrap gap-1">{ec.out_of_scope.map((x) => <span key={x} className="rounded bg-destructive/10 px-2 py-0.5 font-mono text-xs text-destructive">{x}</span>)}</div></div> : null}
            {ec.testing_bounds?.length ? <div className="sm:col-span-2"><div className="text-xs text-muted-foreground">{t("Testing bounds")}</div><ul className="mt-1 list-disc space-y-0.5 pl-4 text-xs">{ec.testing_bounds.map((x) => <li key={x}>{x}</li>)}</ul></div> : null}
            {ec.objectives?.length ? <div className="sm:col-span-2"><div className="text-xs text-muted-foreground">{t("Objectives")}</div><ul className="mt-1 list-disc space-y-0.5 pl-4 text-xs">{ec.objectives.map((x) => <li key={x}>{x}</li>)}</ul></div> : null}
          </CardContent>
        </Card>
      )}

      {blocked.length > 0 && (
        <Card className="border-red-500/30">
          <CardHeader className="flex-row items-center justify-between gap-2 space-y-0">
            <CardTitle className="flex items-center gap-2 text-sm">
              <AlertTriangleIcon className="size-4 text-red-500" /> {t("Blocked/errored intents")}
              <span className="text-xs font-normal text-muted-foreground">{t("({count} in total, re-runnable)", { count: blocked.length })}</span>
            </CardTitle>
            <Button size="sm" variant="outline" disabled={rerunning.has("__all__")} onClick={() => void rerunAll()}>
              <RefreshCwIcon className={`size-3.5 ${rerunning.has("__all__") ? "animate-spin" : ""}`} />{t("Re-run all")}
            </Button>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            {blocked.slice(0, 20).map((i) => (
              <div key={i.id} className="flex items-center gap-2 text-sm">
                <StatusBadge domain="intent" value={i.state} />
                <span className="min-w-0 flex-1 truncate">{i.payload}</span>
                <Button size="sm" variant="ghost" className="h-7 shrink-0 px-2 text-xs" disabled={rerunning.has(i.id)} onClick={() => void rerunOne(i.id)}>
                  <RefreshCwIcon className={`size-3 ${rerunning.has(i.id) ? "animate-spin" : ""}`} />{t("Re-run")}
                </Button>
              </div>
            ))}
            {blocked.length > 20 && <p className="text-xs text-muted-foreground">{t('Only the first 20 are shown; click "Re-run all" to handle the remaining {count}.', { count: blocked.length - 20 })}</p>}
          </CardContent>
        </Card>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader><CardTitle className="flex items-center gap-2 text-sm"><TargetIcon className="size-4" /> {t("Running intents")}</CardTitle></CardHeader>
          <CardContent className="flex flex-col gap-2">
            {running.slice(0, 6).map((i) => <div key={i.id} className="flex items-center gap-2 text-sm"><StatusBadge domain="intent" value={i.state} /><span className="min-w-0 flex-1 truncate">{i.payload}</span></div>)}
            {running.length === 0 && <p className="text-sm text-muted-foreground">{t("No running intents")}</p>}
          </CardContent>
        </Card>
        <Card>
          <CardHeader><CardTitle className="flex items-center gap-2 text-sm"><AlertTriangleIcon className="size-4 text-amber-500" /> {t("Needs attention")}</CardTitle></CardHeader>
          <CardContent className="grid grid-cols-2 gap-3 text-sm">
            {[
              [taskFindings.length, t("Confirmed vulnerabilities"), "text-red-600"],
              [running.length, t("Running"), "text-blue-600"],
              [open.length, t("frontier open"), ""],
              [blocked.length, t("Blocked intents"), "text-red-600"],
            ].map(([n, label, cls]) => (
              <div key={String(label)}><div className={`text-2xl font-semibold tabular-nums ${cls}`}>{n}</div><div className="text-xs text-muted-foreground">{label}</div></div>
            ))}
          </CardContent>
        </Card>
        <Card>
          <CardHeader><CardTitle className="flex items-center gap-2 text-sm"><BugIcon className="size-4 text-red-500" /> {t("Recent findings")}</CardTitle></CardHeader>
          <CardContent className="flex flex-col gap-2">
            {taskFindings.slice(0, 6).map((f) => <div key={f.id} className="flex items-center gap-2 text-sm"><StatusBadge domain="severity" value={f.severity} dot /><span className="min-w-0 flex-1 truncate">{f.summary}</span></div>)}
            {taskFindings.length === 0 && <p className="text-sm text-muted-foreground">{t("No findings yet")}</p>}
          </CardContent>
        </Card>
      </div>

      {(() => {
        const descText = task?.description?.trim() || "";
        const goalText = task?.goal?.trim() || "";
        const isUnified = descText === goalText || !goalText || !descText;
        const refDirs = task?.reference_dirs ?? [];
        return (
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <TargetIcon className="size-4 text-primary" />
                {isUnified ? t("Task brief") : t("Task description & goal")}
              </CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-4">
              {isUnified ? (
                <p className="text-sm whitespace-pre-wrap break-words">{descText || goalText || "—"}</p>
              ) : (
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div className="flex flex-col gap-1.5">
                    <div className="text-xs font-medium text-muted-foreground">{t("Description")}</div>
                    <p className="text-sm whitespace-pre-wrap break-words">{descText}</p>
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <div className="text-xs font-medium text-muted-foreground">{t("Goal")}</div>
                    <p className="text-sm whitespace-pre-wrap break-words">{goalText}</p>
                  </div>
                </div>
              )}
              {refDirs.length > 0 && (
                <div className="flex flex-col gap-1.5 border-t pt-3">
                  <div className="text-xs font-medium text-muted-foreground">{t("Reference folders (read-only)")}</div>
                  <div className="flex flex-wrap gap-1.5">
                    {refDirs.map((dir) => (
                      <Badge
                        key={dir.real_path || dir.host_path}
                        variant="secondary"
                        className="max-w-full gap-1.5 font-normal"
                        title={dir.real_path || dir.host_path}
                      >
                        <FolderIcon className="size-3.5 shrink-0 text-amber-500" />
                        <span className="truncate font-medium">{dir.alias}</span>
                        <span className="text-muted-foreground hidden truncate text-xs sm:inline">{dir.host_path}</span>
                        <span className="bg-background/70 text-muted-foreground rounded px-1 text-[10px] font-medium uppercase">RO</span>
                      </Badge>
                    ))}
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        );
      })()}

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ListChecksIcon className="size-4 text-primary" /> {t("Goal management")}
            <span className="text-muted-foreground text-xs font-normal">{t("(final verifiable goals, {count} in total; adds/edits notify the planner and revive the task)", { count: goals.length })}</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <Input className="h-7 min-w-56 flex-1 text-sm" placeholder={t("Add a goal, e.g. 'gain unauthorized access with an admin account'")} value={goalText} onChange={(e) => setGoalText(e.target.value)} onKeyDown={(e) => e.key === "Enter" && addGoal()} disabled={goalBusy} />
            <Input className="h-7 w-32 text-sm" placeholder={t("Vulnerability class (optional)")} value={goalVuln} onChange={(e) => setGoalVuln(e.target.value)} onKeyDown={(e) => e.key === "Enter" && addGoal()} disabled={goalBusy} />
            <Button size="sm" variant="outline" disabled={goalBusy || !goalText.trim()} onClick={addGoal}><PlusIcon className="size-3.5" /> {t("Add")}</Button>
            {goalErr && <span className="text-xs text-red-500">{goalErr}</span>}
          </div>
          {goals.length > 0 ? (
            <div className="flex flex-col gap-1.5">
              {goals.map((g) => editingGoalId === g.id ? (
                <div key={g.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5">
                  <Input className="h-7 min-w-56 flex-1 text-sm" value={editText} onChange={(e) => setEditText(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") saveEditGoal(g); if (e.key === "Escape") cancelEditGoal(); }} disabled={goalBusy} autoFocus />
                  <Input className="h-7 w-32 text-sm" placeholder={t("Vulnerability class (optional)")} value={editVuln} onChange={(e) => setEditVuln(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") saveEditGoal(g); if (e.key === "Escape") cancelEditGoal(); }} disabled={goalBusy} />
                  <RowEditBtns busy={goalBusy} canSave={!!editText.trim()} onSave={() => saveEditGoal(g)} onCancel={cancelEditGoal} />
                </div>
              ) : (
                <div key={g.id} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                  <StatusBadge domain="goal" value={g.state} />
                  <span className="min-w-0 flex-1 break-words">{g.text}</span>
                  {g.vulnclass && <span className="bg-muted text-muted-foreground shrink-0 rounded px-1.5 py-0.5 text-xs">{g.vulnclass}</span>}
                  <RowActBtns busy={goalBusy} onEdit={() => startEditGoal(g)} onDelete={() => void removeGoal(g)} />
                </div>
              ))}
            </div>
          ) : <p className="text-muted-foreground text-sm">{t("No goals yet. Once added, the planner dispatches exploration intents from them and judges completion.")}</p>}
        </CardContent>
      </Card>

      {coverage && coverage.enabled && (coverage.scope_rows > 0 || (coverage.gaps?.length ?? 0) > 0) && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <TargetIcon className="size-4 text-emerald-500" /> {t("Asset test coverage")}
              <span className="text-muted-foreground text-xs font-normal">{t("(rough estimate, for reference only)")}</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-baseline gap-3">
              <span className="text-2xl font-semibold tabular-nums">{coverage.pct != null ? `${Math.round(coverage.pct * 100)}%` : "—"}</span>
              <span className="text-muted-foreground text-sm">{t("Tested {tested} / in scope {total}", { tested: coverage.tested, total: coverage.denominator })}</span>
            </div>
            {coverage.pct != null && <Progress value={Math.round(coverage.pct * 100)} />}
            {coverage.by_type.length > 0 && (
              <div className="flex flex-wrap gap-1.5 text-xs">
                {coverage.by_type.map((b) => (
                  <span key={b.type} className="bg-muted rounded px-1.5 py-0.5">
                    <span className="text-muted-foreground">{(taskAssetTypeLabel as (x: NewAssetType) => string | undefined)(b.type as NewAssetType) || b.type}</span>{" "}
                    <span className="tabular-nums font-medium">{b.tested}/{b.total}</span>
                  </span>
                ))}
              </div>
            )}
            {coverage.completeness && !coverage.completeness.complete && <p className="text-muted-foreground text-xs">{coverage.completeness.caveat}</p>}
            {coverage.gaps && (
              <div className="text-xs">
                <span className="font-medium">{t("Coverage gaps: {count}", { count: coverage.gaps.length })}</span>
                <ul className="text-muted-foreground mt-1 list-disc pl-4">{coverage.gaps.map((g, i) => <li key={i}>{t(g.kind)} {g.surface ? `${g.surface} ` : ""}{g.risk_area}</li>)}</ul>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <CoinsIcon className="size-4 text-amber-500" /> {t("LLM token usage")}
            <span className="text-muted-foreground text-xs font-normal">{tokenTotals.calls > 0 ? t("(per model, {count} calls in total)", { count: tokenTotals.calls }) : t("(per model)")}</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {modelTokens.length > 0 ? (
            <>
              <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1 text-sm">
                {[
                  [t("Input"), fmtTokens(tokenTotals.input), ""],
                  [t("Output"), fmtTokens(tokenTotals.output), ""],
                  [t("Cache read"), fmtTokens(tokenTotals.cacheRead), ""],
                  [t("Cache hit rate"), cacheHitRate(tokenTotals.cacheRead, tokenTotals.input), "text-emerald-500"],
                ].map(([label, val, cls]) => (
                  <span key={label} className="tabular-nums"><span className="text-muted-foreground">{label} </span><span className={`font-semibold ${cls}`}>{val}</span></span>
                ))}
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="text-muted-foreground border-b text-left text-xs">
                      <th className="py-1.5 pr-3 font-medium">{t("Model")}</th>
                      {[t("Calls"), t("Input"), t("Output"), t("Cache read"), t("Hit rate")].map((h, i) => (
                        <th key={h} className={`py-1.5 ${i < 4 ? "pr-3 " : ""}text-right font-medium`}>{h}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {modelTokens.map((m) => (
                      <tr key={m.model} className="border-b last:border-0">
                        <td className="max-w-[16rem] truncate py-1.5 pr-3 font-mono text-xs" title={m.model}>{m.model}</td>
                        <td className="py-1.5 pr-3 text-right tabular-nums">{m.calls}</td>
                        <td className="py-1.5 pr-3 text-right tabular-nums">{fmtTokens(m.input_tokens)}</td>
                        <td className="py-1.5 pr-3 text-right tabular-nums">{fmtTokens(m.output_tokens)}</td>
                        <td className="py-1.5 pr-3 text-right tabular-nums">{fmtTokens(m.cache_read_tokens)}</td>
                        <td className="py-1.5 text-right tabular-nums text-emerald-500">{cacheHitRate(m.cache_read_tokens, m.input_tokens)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          ) : <p className="text-muted-foreground text-sm">{t("No LLM usage yet (the task has made no calls, or records are still being written).")}</p>}
        </CardContent>
      </Card>

      {kbTelemetry && kbTelemetry.total_calls > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <BookOpenIcon className="size-4 text-sky-500" /> {t("Knowledge Base usage")}
              <span className="text-muted-foreground text-xs font-normal tabular-nums">{t("({count} calls in total)", { count: kbTelemetry.total_calls })}</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {kbTelemetry.total_findings > 0 && (
              <div className="text-sm tabular-nums"><span className="font-medium text-sky-600 dark:text-sky-400">{t("{withKB}/{total} findings backed by KB", { withKB: kbTelemetry.findings_with_kb, total: kbTelemetry.total_findings })}</span></div>
            )}
            {[
              { title: t("By tool"), items: kbTelemetry.by_tool.map((x) => [x.tool, x.calls] as const), cls: "bg-muted/60" },
              { title: t("By worker"), items: kbTelemetry.by_worker.map((x) => [x.worker, x.calls] as const), cls: "bg-muted/40" },
              { title: t("Top sources"), items: kbTelemetry.top_sources.map((x) => [x.source, x.hits] as const), cls: "bg-sky-500/10 text-sky-700 dark:text-sky-300 border-sky-500/20" },
            ].map(({ title, items, cls }) => items.length > 0 ? (
              <div key={title} className="flex flex-col gap-1.5">
                <span className="text-muted-foreground text-xs font-medium">{title}</span>
                <div className="flex flex-wrap gap-1.5">
                  {items.map(([k, v]) => (
                    <span key={k} className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-xs tabular-nums ${cls}`}>
                      <span>{k}</span><span className="opacity-75">{v}</span>
                    </span>
                  ))}
                </div>
              </div>
            ) : null)}
          </CardContent>
        </Card>
      )}

      {outcome && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <CheckIcon className="size-4 text-emerald-500" /> {t("Task outcome & verification")}
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 text-sm">
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div>
                <div className="text-xs text-muted-foreground">{t("Findings (total / confirmed / open)")}</div>
                <div className="mt-0.5 font-semibold tabular-nums">{outcome.findings.total} / {outcome.findings.confirmed} / {outcome.findings.open}</div>
              </div>
              <div>
                <div className="text-xs text-muted-foreground">{t("Auto-verify runs")}</div>
                <div className="mt-0.5 font-semibold tabular-nums">{outcome.verification.auto_verify_runs}</div>
              </div>
              <div>
                <div className="text-xs text-muted-foreground">{t("S1 downgrades")}</div>
                <div className="mt-0.5 font-semibold tabular-nums">{outcome.verification.s1_downgrades}</div>
              </div>
              <div>
                <div className="text-xs text-muted-foreground">{t("Consensus rounds")}</div>
                <div className="mt-0.5 font-semibold tabular-nums">{outcome.verification.consensus_rounds}</div>
              </div>
            </div>
            {outcome.verification.oracle_verdicts?.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {outcome.verification.oracle_verdicts.map((ov) => (
                  <Badge key={`${ov.oracle}-${ov.vuln_class}`} variant="outline" className="font-mono text-xs tabular-nums">
                    {ov.oracle} ({ov.vuln_class || "*"}): {ov.proven}/{ov.total}
                  </Badge>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {egressState && (
        <Card>
          <CardHeader>
            <CardTitle className="flex flex-wrap items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4 text-amber-500" /> {t("Task egress")}
              <Badge variant="secondary">{t("Profile")}: {egressState.profile}</Badge>
              {(egressState.quarantined_count ?? 0) > 0 && (
                <Badge variant="destructive">{t("Quarantined")}: {egressState.quarantined_count}</Badge>
              )}
            </CardTitle>
          </CardHeader>
          <CardContent>
            {egressState.hosts.length > 0 ? (
              <div className="flex flex-col gap-1.5">
                {egressState.hosts.map((h) => (
                  <div key={h.host} className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-2.5 py-1.5 text-xs">
                    <span className="font-mono font-medium">{h.host}</span>
                    <div className="flex flex-wrap items-center gap-2 tabular-nums text-muted-foreground">
                      <span>RPM {h.rpm}</span>
                      {h.cur_limit != null && h.max_limit != null && <span>{h.cur_limit}/{h.max_limit}</span>}
                      {h.quarantined && <Badge variant="destructive">{t("Quarantined")}</Badge>}
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-muted-foreground text-sm">{t("No task-scoped egress activity recorded yet.")}</p>
            )}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader className="flex-row items-center justify-between gap-2 space-y-0">
          <CardTitle className="flex items-center gap-2 text-base">
            <BookOpenIcon className="size-4 text-violet-500" /> {t("RSI Lessons")}
            {lessonsResp && <Badge variant="secondary">{lessonsResp.mode}</Badge>}
          </CardTitle>
          <Button
            size="sm"
            variant="outline"
            disabled={extractingLessons}
            onClick={() => {
              setExtractingLessons(true);
              void api.extractTaskLessons(taskId)
                .then(() => loadTaskTelemetryPanels())
                .finally(() => setExtractingLessons(false));
            }}
          >
            <RefreshCwIcon className={`size-3.5 ${extractingLessons ? "animate-spin" : ""}`} /> {t("Extract lessons")}
          </Button>
        </CardHeader>
        <CardContent>
          {lessonsResp && lessonsResp.lessons && lessonsResp.lessons.length > 0 ? (
            <div className="flex flex-col gap-2">
              {lessonsResp.lessons.map((l) => (
                <div key={l.id} className="flex flex-col gap-1 rounded-md border p-2.5 text-xs">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge variant={l.kind === "negative" ? "destructive" : l.kind === "positive" ? "default" : "secondary"}>{l.kind}</Badge>
                    <span className="font-medium">{l.cue}</span>
                    <span className="text-muted-foreground tabular-nums">{t("Support {count}", { count: l.support })}</span>
                  </div>
                  <p className="text-muted-foreground">{l.action}</p>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-muted-foreground text-sm">{t("No lessons extracted for this task yet.")}</p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function TaskInterceptRulesCard({ taskId }: { taskId: string }) {
  const [rules, setRules] = React.useState<AssetInterceptRule[]>([]);
  const [busy, setBusy] = React.useState(false);
  const [err, setErr] = React.useState("");
  const [draft, setDraft] = React.useState({ action: "block" as "block" | "allow", kind: "fuzzy_domain" as AssetInterceptKind, pattern: "", note: "" });
  const [editId, setEditId] = React.useState<number | null>(null);
  const [edit, setEdit] = React.useState({ action: "block" as "block" | "allow", kind: "fuzzy_domain" as AssetInterceptKind, pattern: "", note: "" });
  const rulesReqSeqRef = React.useRef(0);

  const kindOptions: { value: AssetInterceptKind; label: string; placeholder: string }[] = [
    { value: "exact_domain", label: t("Domain (exact)"), placeholder: "example.gov.cn" },
    { value: "exact_ip", label: t("IP (exact)"), placeholder: "203.0.113.10" },
    { value: "exact_url", label: t("URL (exact)"), placeholder: "https://example.com/login" },
    { value: "fuzzy_domain", label: t("Domain (fuzzy)"), placeholder: ".gov.cn" },
    { value: "fuzzy_ip", label: t("IP (fuzzy)"), placeholder: "203.0.113." },
    { value: "fuzzy_url", label: t("URL (fuzzy)"), placeholder: "/admin" },
    { value: "cidr", label: "CIDR", placeholder: "192.168.0.0/16" },
  ];
  const kindLabel = Object.fromEntries(kindOptions.map((o) => [o.value, o.label])) as Record<AssetInterceptKind, string>;

  const load = React.useCallback(async () => {
    const seq = ++rulesReqSeqRef.current;
    try { const rows = await api.taskInterceptRules(taskId); if (seq === rulesReqSeqRef.current) setRules(rows); } catch {}
  }, [taskId]);

  React.useEffect(() => { void load(); return () => { rulesReqSeqRef.current += 1; }; }, [load]);

  const runRule = async (fn: () => Promise<void>) => {
    setBusy(true); setErr("");
    try { await fn(); await load(); } catch (e) { setErr((e as Error).message); } finally { setBusy(false); }
  };
  const add = () => { if (draft.pattern.trim()) void runRule(async () => { await api.createTaskInterceptRule(taskId, { ...draft, pattern: draft.pattern.trim(), note: draft.note.trim(), enabled: true }); setDraft((d) => ({ ...d, pattern: "", note: "" })); }); };
  const startEdit = (r: AssetInterceptRule) => { setEditId(r.id); setEdit({ action: r.action ?? "block", kind: r.kind, pattern: r.pattern, note: r.note }); setErr(""); };
  const saveEdit = (r: AssetInterceptRule) => { if (edit.pattern.trim()) void runRule(async () => { await api.updateTaskInterceptRule(taskId, r.id, { ...edit, pattern: edit.pattern.trim(), note: edit.note.trim(), enabled: r.enabled }); setEditId(null); }); };
  const remove = async (r: AssetInterceptRule) => { setRules((p) => p.filter((x) => x.id !== r.id)); try { await api.deleteTaskInterceptRule(taskId, r.id); } catch { await load(); } };
  const toggle = async (r: AssetInterceptRule) => { setRules((p) => p.map((x) => (x.id === r.id ? { ...x, enabled: !x.enabled } : x))); try { await api.toggleTaskInterceptRule(taskId, r.id, !r.enabled); } catch { await load(); } };

  const renderFields = (val: typeof draft, setVal: (next: typeof draft) => void, onEnter: () => void, onEsc?: () => void, autoFocus?: boolean) => (
    <>
      <NativeSelect size="sm" value={val.action} onChange={(e) => setVal({ ...val, action: e.target.value as "block" | "allow" })}>
        <NativeSelectOption value="block">{t("Block")}</NativeSelectOption>
        <NativeSelectOption value="allow">{t("Allow")}</NativeSelectOption>
      </NativeSelect>
      <NativeSelect size="sm" value={val.kind} onChange={(e) => setVal({ ...val, kind: e.target.value as AssetInterceptKind })}>
        {kindOptions.map((o) => <NativeSelectOption key={o.value} value={o.value}>{o.label}</NativeSelectOption>)}
      </NativeSelect>
      <Input className="h-7 min-w-56 flex-1 text-sm" placeholder={kindOptions.find((o) => o.value === val.kind)?.placeholder ?? ""} value={val.pattern} onChange={(e) => setVal({ ...val, pattern: e.target.value })} onKeyDown={(e) => { if (e.key === "Enter") onEnter(); if (e.key === "Escape") onEsc?.(); }} disabled={busy} autoFocus={autoFocus} />
      <Input className="h-7 w-36 text-sm" placeholder={t("Note (optional)")} value={val.note} onChange={(e) => setVal({ ...val, note: e.target.value })} disabled={busy} />
    </>
  );

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldCheckIcon className="size-4 text-sky-500" /> {t("Task-level asset intercept / allow")}
          <span className="text-muted-foreground text-xs font-normal">{t("(this task only, never global; block rules evaluate before allow rules, {count} in total)", { count: rules.length })}</span>
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-2">
          {renderFields(draft, setDraft, add)}
          <Button size="sm" variant="outline" disabled={busy || !draft.pattern.trim()} onClick={add}><PlusIcon className="size-3.5" /> {t("Add")}</Button>
          {err && <span className="text-xs text-red-500">{err}</span>}
        </div>
        {rules.length > 0 ? (
          <div className="flex flex-col gap-1.5">
            {rules.map((r) => editId === r.id ? (
              <div key={r.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5">
                {renderFields(edit, setEdit, () => saveEdit(r), () => setEditId(null), true)}
                <RowEditBtns busy={busy} canSave={!!edit.pattern.trim()} onSave={() => saveEdit(r)} onCancel={() => setEditId(null)} />
              </div>
            ) : (
              <div key={r.id} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                <span className={`shrink-0 rounded px-1.5 py-0.5 text-xs ${r.action === "allow" ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400" : "bg-red-500/15 text-red-600 dark:text-red-400"}`}>{r.action === "allow" ? t("Allow") : t("Block")}</span>
                <span className="text-muted-foreground shrink-0 text-xs">{kindLabel[r.kind]}</span>
                <code className="bg-muted min-w-0 flex-1 truncate rounded px-1.5 py-0.5 text-xs">{r.pattern}</code>
                {r.note && <span className="text-muted-foreground max-w-[120px] shrink-0 truncate text-xs">{r.note}</span>}
                <Switch checked={r.enabled} onCheckedChange={() => void toggle(r)} />
                <RowActBtns busy={busy} onEdit={() => startEdit(r)} onDelete={() => void remove(r)} />
              </div>
            ))}
          </div>
        ) : <p className="text-muted-foreground text-sm">{t('No task-level rules. A "Block" hit forbids testing; "Allow" is a whitelist — once configured, this task only permits assets that match an allow rule (no whitelist when unconfigured).')}</p>}
      </CardContent>
    </Card>
  );
}
