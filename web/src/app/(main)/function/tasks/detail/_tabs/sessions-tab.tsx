"use client";

import * as React from "react";
import { ArrowDownIcon, ArrowUpIcon, CircleXIcon, ClockIcon, Loader2Icon, PaperclipIcon, SquareIcon, Trash2Icon, XIcon } from "lucide-react";
import { toast } from "sonner";
import { ApprovalExecutionFocus, useApprovalFocus, useApprovalHistory } from "@/components/approval-execution-focus";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { MentionTextarea } from "@/components/mention-textarea";
import { SideQuestionWorkspace } from "@/components/side-question-workspace";
import { TodoPopover } from "@/components/todo-popover";
import { Transcript } from "@/components/transcript";
import { Button } from "@/components/ui/button";
import { InputGroup, InputGroupAddon, InputGroupButton } from "@/components/ui/input-group";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Textarea } from "@/components/ui/textarea";
import { errorMessage } from "@/hooks/use-async-action";
import { useSideQuestions } from "@/hooks/use-side-questions";
import { t } from "@/i18n";
import { mergeActivities } from "@/lib/activity-merge";
import { api } from "@/lib/api";
import { shouldSubmitOnKey, useChatSendMode } from "@/lib/chat-send-mode";
import { activityClearsDeltaKind, appendStreamDeltas, clearAllStreamDeltas, clearKindForActivity, planZeroCatchUp, type StreamDeltaClear, type TaskDeltaFrame, taskDeltaSessionKey } from "@/lib/delta-store";
import { fmtBytes, fmtDurationSec } from "@/lib/format";
import { MOCK } from "@/lib/mock/enabled";
import { buildRoleOverrideMap, type TaskAgentRole, taskChainProfileIDs } from "@/lib/model-display";
import { setVisibleInterval } from "@/lib/polling";
import { isBtwCommand } from "@/lib/side-questions";
import type { Activity, ChatAttachment, IntentAsset, InterceptApprovalRow, LLMProfile, Session, SessionStatus, SessionTokenUsage, Task, TaskLLMResolution, TaskLLMResolutions, TaskNode, TokenTotal } from "@/lib/types";
import { cn } from "@/lib/utils";
import { subscribeWS } from "@/lib/ws";
import { AgentSidebar } from "../_components/agent-sidebar";
import { AgentTranscriptHeader } from "../_components/agent-transcript-header";

const PAGE = 200, MAX_KEEP = 4000, STREAM_WINDOW_MS = 5000, MAX_WORKER_MESSAGE_CHARS = 4000;
const PLANNER_ID = "s-planner", SYSTEM_ID = "s-system";
const mainSessionId = (seg: number) => `s-main-${seg}`;
const mainSessionKey = (seg: number) => `main:${seg}`;
const mainSessionTitle = (seg: number) => t("Main Agent · Session #{n}", { n: seg + 1 });
const MAIN_ID = mainSessionId(0);
const mainSessionOf = (seg: number, live = false, last_activity = ""): Session => ({ id: mainSessionId(seg), role: "mainagent", title: mainSessionTitle(seg), status: "running", live, last_activity, seg });
const plannerSessionOf = (live: boolean): Session => ({ id: PLANNER_ID, role: "planner", title: t("Planner · situational analysis"), status: "running", live, last_activity: "" });
const systemSessionOf = (): Session => ({ id: SYSTEM_ID, role: "system", title: t("System events · LLM failover"), status: "done", live: false, last_activity: "" });
const INTENT_STATUS_MAP: Record<string, SessionStatus> = { done: "done", blocked: "blocked", exhausted: "exhausted", stopped: "stopped", paused: "paused", open: "pending", deleted: "deleted" };
const newWorkerMessageRequestID = () => globalThis.crypto?.randomUUID?.() ?? `worker-message-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`;
const workerMessageCharCount = (v: string) => Array.from(v).length;

function boldMarkup(text: string): React.ReactNode {
  return text.split(/\*\*(.+?)\*\*/g).map((part, i) =>
    // biome-ignore lint/suspicious/noArrayIndexKey: static split of a fixed string
    i % 2 === 1 ? <strong key={i}>{part}</strong> : <React.Fragment key={i}>{part}</React.Fragment>,
  );
}

type SessionState = { items: Activity[]; loaded: boolean; loading: boolean; loadingMore: boolean; hasMore: boolean; earliestSeq: number; unread: number; lastTs: string; error?: string };
type SessionStore = Record<string, SessionState>;
const emptyState = (): SessionState => ({ items: [], loaded: false, loading: false, loadingMore: false, hasMore: false, earliestSeq: 0, unread: 0, lastTs: "" });
type IntentPageState = { items: TaskNode[]; older: TaskNode[]; firstMore: boolean; olderMore: boolean; loadedOlder: boolean; loadingOlder: boolean };
const EMPTY_INTENT_PAGE: IntentPageState = { items: [], older: [], firstMore: false, olderMore: false, loadedOlder: false, loadingOlder: false };

const sessionKeyOf = (a: Activity) =>
  a.worker === "system" || a.kind === "llm_switch" || a.kind === "llm_failover" ? "system"
    : a.worker === "mainagent" ? `main:${a.main_seg ?? 0}`
    : a.worker === "planner" ? "plan"
    : a.intent_id ? `intent:${a.intent_id}` : "unknown";

const keyForSession = (s: Session) =>
  s.role === "mainagent" ? `main:${s.seg ?? 0}` : s.role === "planner" ? "plan" : s.role === "system" ? "system" : `intent:${s.intent_id}`;

function intentToSession(n: TaskNode): Session {
  const status = INTENT_STATUS_MAP[n.state] ?? "running";
  return { id: n.id, role: "worker", title: (n.payload ?? "").trim() || t("Intent {id}", { id: n.id }), status, live: !n.inherited && status === "running", last_activity: n.ts, intent_id: n.id, source_task_id: n.source_task_id, inherited: n.inherited };
}

function useTaskPoll(taskId: string, ms: number, fn: (alive: () => boolean) => Promise<unknown>) {
  const fnRef = React.useRef(fn);
  fnRef.current = fn;
  React.useEffect(() => {
    let alive = true;
    const run = () => fnRef.current(() => alive).catch(() => {});
    void run();
    const stop = setVisibleInterval(run, ms);
    return () => { alive = false; stop(); };
  }, [taskId, ms]);
}

const LiveRunDuration = React.memo(function LiveRunDuration({ firstTs, lastTs, live, taskPaused }: { firstTs: string; lastTs: string; live: boolean; taskPaused: boolean }) {
  const [now, setNow] = React.useState(() => Date.now());
  React.useEffect(() => {
    if (!live || taskPaused) return;
    setNow(Date.now());
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, [live, taskPaused]);
  const min = firstTs ? Date.parse(firstTs) : NaN, max = lastTs ? Date.parse(lastTs) : NaN;
  if (!Number.isFinite(min) || !Number.isFinite(max)) return null;
  return (
    <span className="inline-flex items-center gap-1" title={t("Run duration (first step → last step)")}>
      <ClockIcon className="size-3" />{fmtDurationSec(Math.max(0, (live && !taskPaused ? now : max) - min) / 1000)}
    </span>
  );
});

export function SessionsTab({ taskId, taskPaused = false, task = null, profiles = [], onTaskUpdated }: {
  taskId: string; taskPaused?: boolean; task?: Task | null; profiles?: LLMProfile[]; onTaskUpdated?: () => void;
}) {
  const approvalFocus = useApprovalFocus({ taskId });
  const [selectedSessionId, setActiveId] = React.useState(MAIN_ID);
  const focusSession = React.useMemo<Session | undefined>(() => {
    const source = approvalFocus.state?.source;
    if (!source) return undefined;
    if (source.session.startsWith("main:")) return mainSessionOf(Number(source.session.slice(5)));
    if (source.session === "plan") return plannerSessionOf(false);
    if (source.session.startsWith("intent:")) {
      const id = source.session.slice(7);
      return { id, role: "worker", intent_id: id, title: t("Worker #{id}", { id }), status: "done", live: false, last_activity: source.items[0]?.ts ?? "" };
    }
    return undefined;
  }, [approvalFocus.state?.source]);

  const [locatedSession, setLocatedSession] = React.useState<{ taskId: string; session: Session }>();
  React.useEffect(() => { if (focusSession) setLocatedSession({ taskId, session: focusSession }); }, [taskId, focusSession]);
  const retainedSession = locatedSession?.taskId === taskId ? locatedSession.session : undefined;
  const activeId = focusSession?.id ?? selectedSessionId;

  const [mainSegs, setMainSegs] = React.useState<{ seq: number; created_at: string }[]>([{ seq: 0, created_at: "" }]);
  const [currentSeg, setCurrentSeg] = React.useState(0);
  const [creatingMain, setCreatingMain] = React.useState(false);
  const [ui, setUi] = React.useState({ listOpen: false, railCollapsed: false, confirmNewMain: false });
  const [rerunningIntentId, setRerunningIntentId] = React.useState<string | null>(null);
  const [store, setStore] = React.useState<SessionStore>({});
  const storeRef = React.useRef<SessionStore>(store);
  React.useLayoutEffect(() => { storeRef.current = store; }, [store]);

  const [ip, setIp] = React.useState<IntentPageState>(EMPTY_INTENT_PAGE);
  const [intentAssets, setIntentAssets] = React.useState<IntentAsset[]>([]);
  const [input, setInput] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const [sendingMainSeg, setSendingMainSeg] = React.useState<number | null>(null);
  const [stopping, setStopping] = React.useState(false);
  const [mainChatRunning, setMainChatRunning] = React.useState<boolean | null>(null);
  const [controllingIntent, setControllingIntent] = React.useState<string | null>(null);
  const [cancelDlg, setCancelDlg] = React.useState<{ session: Session | null; reason: string; mode: "soft" | "hard" }>({ session: null, reason: "", mode: "soft" });
  const [workerDraft, setWorkerDraft] = React.useState({ text: "", reqId: "", sending: false });
  const [attachments, setAttachments] = React.useState<ChatAttachment[]>([]);
  const [uploading, setUploading] = React.useState(false);
  const fileInputRef = React.useRef<HTMLInputElement>(null);

  const [sseLive, setSseLive] = React.useState(false);
  const [taskTokens, setTaskTokens] = React.useState<TokenTotal | null>(null);
  const [sessionTokens, setSessionTokens] = React.useState<Record<string, SessionTokenUsage>>({});
  const [llmResolutions, setLLMResolutions] = React.useState<TaskLLMResolutions | null>(null);
  const [switchingModel, setSwitchingModel] = React.useState(false);
  const [pendingIntercepts, setPendingIntercepts] = React.useState<InterceptApprovalRow[]>([]);

  const activeMainSegRef = React.useRef(0);
  const snapshotRef = React.useRef(0);
  const wsUnsubRef = React.useRef<(() => void) | null>(null);
  const bootedTaskIdRef = React.useRef<string | null>(null);
  const [bootRetryNonce, setBootRetryNonce] = React.useState(0);
  const activeKeyRef = React.useRef(mainSessionKey(0));
  const atBottomRef = React.useRef(true);
  const llmToastSeqRef = React.useRef<Set<number>>(new Set());
  const chatStatusRequestRef = React.useRef(0);
  const firstIntentsRef = React.useRef<TaskNode[]>([]);
  const reqTokenRef = React.useRef<Record<string, number>>({});
  const taskGenRef = React.useRef(0);
  const historyAbortRef = React.useRef<AbortController | null>(null);
  const loadingKeysRef = React.useRef<Set<string>>(new Set());
  const loadingMoreKeysRef = React.useRef<Set<string>>(new Set());

  async function pickFiles(files: FileList | null) {
    if (!files?.length) return;
    setUploading(true);
    try {
      const r = await api.chatUpload("task", taskId, Array.from(files));
      setAttachments((p) => [...p, ...r.attachments]);
    } catch (e) { toast.error(t("Upload failed: {error}", { error: errorMessage(e) })); }
    finally { setUploading(false); if (fileInputRef.current) fileInputRef.current.value = ""; }
  }

  async function createMainSession() {
    if (creatingMain) return;
    setCreatingMain(true);
    try {
      const r = await api.newMainSession(taskId);
      const nextSeg = r.current ?? r.seq;
      setMainSegs((p) => [{ seq: r.seq, created_at: r.created_at }, ...p.filter((m) => m.seq !== r.seq)]);
      setCurrentSeg(nextSeg);
      activeMainSegRef.current = nextSeg;
      setStore((p) => ({ ...p, [mainSessionKey(r.seq)]: { ...emptyState(), loaded: true } }));
      setActiveId(mainSessionId(r.seq));
      setUi((u) => ({ ...u, listOpen: false }));
      setInput("");
    } catch (e) { toast.error(t("Failed to create session: {error}", { error: errorMessage(e) })); }
    finally { setCreatingMain(false); setUi((u) => ({ ...u, confirmNewMain: false })); }
  }

  const patchIntentState = React.useCallback((intentId: string, state?: string) => {
    const patch = (rows: TaskNode[]) => state ? rows.map((r) => (r.id === intentId ? { ...r, state } : r)) : rows.filter((r) => r.id !== intentId);
    setIp((p) => ({ ...p, items: patch(p.items), older: patch(p.older) }));
  }, []);

  const controlWorker = React.useCallback(async (session: Session, action: "pause" | "resume" | "cancel", reason?: string, mode?: "soft" | "hard") => {
    if (!session.intent_id || session.inherited || controllingIntent) return;
    if (action === "cancel" && !reason?.trim()) { toast.error(t("Please provide a deletion reason")); return; }
    setControllingIntent(session.intent_id);
    try {
      const res = await api.controlIntent(taskId, session.intent_id, action, reason, mode);
      if (action === "pause") { patchIntentState(session.intent_id, "paused"); toast.success(t("Worker #{id} paused", { id: session.intent_id })); }
      else if (action === "resume") { patchIntentState(session.intent_id, "open"); toast.success(t("Worker #{id} resumed, waiting to be re-claimed", { id: session.intent_id })); }
      else if (mode === "hard") {
        patchIntentState(session.intent_id);
        const d = res.deleted;
        toast.success(d
          ? t("Worker #{id} and its exclusive downstream were permanently deleted (including {intents} intents / {facts} facts / {findings} findings)", { id: session.intent_id, intents: d.intents, facts: d.facts, findings: d.findings })
          : t("Worker #{id} and its exclusive downstream were permanently deleted", { id: session.intent_id }));
        setCancelDlg((c) => ({ ...c, reason: "" }));
      } else {
        patchIntentState(session.intent_id, "deleted");
        toast.success(t("Worker #{id} deleted (reason recorded; the planner will re-plan accordingly)", { id: session.intent_id }));
        setCancelDlg((c) => ({ ...c, reason: "" }));
      }
    } catch (error) { toast.error(t("Worker operation failed: {error}", { error: errorMessage(error) })); }
    finally { setControllingIntent(null); setCancelDlg((c) => ({ ...c, session: null })); }
  }, [controllingIntent, patchIntentState, taskId]);

  const rerunWorker = React.useCallback(async (session: Session) => {
    if (!session.intent_id || session.inherited || rerunningIntentId) return;
    setRerunningIntentId(session.intent_id);
    try {
      await api.rerunIntent(taskId, session.intent_id);
      patchIntentState(session.intent_id, "open");
      toast.success(t("Worker #{id} resumed, waiting to be re-claimed", { id: session.intent_id }));
    } catch (error) { toast.error(t("Worker operation failed: {error}", { error: errorMessage(error) })); }
    finally { setRerunningIntentId(null); }
  }, [patchIntentState, rerunningIntentId, taskId]);

  const patchStore = React.useCallback((key: string, fn: (s: SessionState) => SessionState) => {
    setStore((prev) => ({ ...prev, [key]: fn(prev[key] ?? emptyState()) }));
  }, []);

  const loadSession = React.useCallback((key: string) => {
    if (MOCK || loadingKeysRef.current.has(key)) return;
    const loadingKeys = loadingKeysRef.current;
    loadingKeys.add(key);
    const token = (reqTokenRef.current[key] ?? 0) + 1;
    reqTokenRef.current[key] = token;
    patchStore(key, (s) => ({ ...s, loading: true, error: undefined }));
    api.activityHistory(taskId, key, 0, PAGE, historyAbortRef.current?.signal)
      .then((r) => {
        if (reqTokenRef.current[key] !== token) return;
        patchStore(key, (s) => {
          const items = mergeActivities(r.items, s.items);
          return { ...s, items, loaded: true, loading: false, hasMore: r.hasMore, earliestSeq: items[0]?.seq ?? 0, unread: 0, lastTs: items[items.length - 1]?.ts ?? s.lastTs, error: undefined };
        });
      })
      .catch((e) => { if (reqTokenRef.current[key] === token) patchStore(key, (s) => ({ ...s, loading: false, error: (e as Error).message || t("Failed to load") })); })
      .finally(() => loadingKeys.delete(key));
  }, [taskId, patchStore]);

  const loadEarlier = React.useCallback((key: string, viewport: () => HTMLElement | null) => {
    const loadingMoreKeys = loadingMoreKeysRef.current;
    const st = storeRef.current[key];
    if (loadingMoreKeys.has(key) || !st || st.loadingMore || !st.hasMore || !st.earliestSeq) return;
    loadingMoreKeys.add(key);
    const gen = taskGenRef.current, vp = viewport(), prevH = vp?.scrollHeight ?? 0, prevTop = vp?.scrollTop ?? 0;
    patchStore(key, (s) => ({ ...s, loadingMore: true }));
    api.activityHistory(taskId, key, st.earliestSeq, PAGE, historyAbortRef.current?.signal)
      .then((r) => {
        if (taskGenRef.current !== gen) return;
        patchStore(key, (s) => {
          const items = mergeActivities(r.items, s.items);
          return { ...s, items, loadingMore: false, hasMore: r.hasMore, earliestSeq: items[0]?.seq ?? s.earliestSeq };
        });
        requestAnimationFrame(() => {
          if (taskGenRef.current !== gen || activeKeyRef.current !== key) return;
          const v = viewport();
          if (v) v.scrollTop = prevTop + (v.scrollHeight - prevH);
        });
      })
      .catch(() => { if (taskGenRef.current === gen) patchStore(key, (s) => ({ ...s, loadingMore: false })); })
      .finally(() => loadingMoreKeys.delete(key));
  }, [taskId, patchStore]);

  // ── task token total (whole task, all agents) ───────────────────────────────────
  useTaskPoll(taskId, 5000, async (alive) => {
    const r = await api.tokenStats(taskId);
    if (!alive()) return;
    setTaskTokens(r.total);
    setSessionTokens(Object.fromEntries(r.sessions.map((item) => [item.session, item])));
  });
  React.useEffect(() => { setMainChatRunning(null); }, [taskId]);
  useTaskPoll(taskId, 2000, async (alive) => {
    const req = ++chatStatusRequestRef.current;
    const { running } = await api.chatStatus(taskId);
    if (alive() && chatStatusRequestRef.current === req) setMainChatRunning(running);
  });
  useTaskPoll(taskId, 10_000, async (alive) => { const v = await api.taskLLMResolution(taskId); if (alive()) setLLMResolutions(v); });
  useTaskPoll(taskId, 5000, async (alive) => { const rows = await api.interceptTask(taskId); if (alive()) setPendingIntercepts(rows.filter((r) => r.status === "pending")); });
  useTaskPoll(taskId, 5000, async (alive) => { const a = await api.taskIntentAssets(taskId); if (alive()) setIntentAssets(a); });

  const [, setTick] = React.useState(0);
  React.useEffect(() => {
    const id = setInterval(() => { if (typeof document === "undefined" || document.visibilityState !== "hidden") setTick((n) => n + 1); }, 5000);
    return () => clearInterval(id);
  }, []);

  React.useEffect(() => {
    void bootRetryNonce;
    const isTaskChange = bootedTaskIdRef.current !== taskId;
    bootedTaskIdRef.current = taskId;
    setStore({}); storeRef.current = {}; clearAllStreamDeltas();
    if (isTaskChange) {
      setIp(EMPTY_INTENT_PAGE); setIntentAssets([]);
      setTaskTokens(null); setSessionTokens({}); setLLMResolutions(null);
      setActiveId(MAIN_ID); setSendingMainSeg(null);
      llmToastSeqRef.current = new Set();
      taskGenRef.current += 1;
    }
    setSseLive(false); setMainSegs([{ seq: 0, created_at: "" }]); setCurrentSeg(0);
    activeMainSegRef.current = 0; snapshotRef.current = 0; reqTokenRef.current = {};
    const historyAbort = new AbortController();
    historyAbortRef.current?.abort(); historyAbortRef.current = historyAbort;
    const loadingKeys = new Set([mainSessionKey(0)]);
    loadingKeysRef.current = loadingKeys; loadingMoreKeysRef.current = new Set();
    let alive = true, cancelFlush = () => {};

    const cleanup = () => {
      alive = false; reqTokenRef.current = {}; taskGenRef.current += 1; historyAbort.abort();
      if (historyAbortRef.current === historyAbort) historyAbortRef.current = null;
      cancelFlush(); wsUnsubRef.current?.(); wsUnsubRef.current = null;
    };

    if (MOCK) {
      api.activity(taskId).then((r) => {
        if (!alive) return;
        const buckets: SessionStore = {};
        for (const a of r.items) (buckets[sessionKeyOf(a)] ??= emptyState()).items.push(a);
        for (const st of Object.values(buckets)) {
          st.items.sort((p, q) => p.seq - q.seq); st.loaded = true;
          st.earliestSeq = st.items[0]?.seq ?? 0; st.lastTs = st.items[st.items.length - 1]?.ts ?? "";
        }
        buckets[mainSessionKey(0)] ??= { ...emptyState(), loaded: true };
        buckets.system ??= { ...emptyState(), loaded: true };
        setStore(buckets);
      }).catch(() => setStore({ [mainSessionKey(0)]: { ...emptyState(), loaded: true }, system: { ...emptyState(), loaded: true } }));
      return cleanup;
    }

    const token = (reqTokenRef.current.mainboot ?? 0) + 1;
    reqTokenRef.current.mainboot = token;
    let bootKey = mainSessionKey(0);
    api.mainSessions(taskId)
      .then((ms) => {
        if (!alive || reqTokenRef.current.mainboot !== token) throw new Error("superseded");
        setMainSegs(ms.sessions.length ? ms.sessions : [{ seq: 0, created_at: "" }]);
        setCurrentSeg(ms.current); activeMainSegRef.current = ms.current;
        bootKey = mainSessionKey(ms.current);
        if (bootKey !== mainSessionKey(0)) loadingKeys.delete(mainSessionKey(0));
        loadingKeys.add(bootKey); setActiveId(mainSessionId(ms.current));
        patchStore(bootKey, (s) => ({ ...s, loading: true }));
        return api.activityHistory(taskId, bootKey, 0, PAGE, historyAbort.signal);
      })
      .then((r) => {
        if (!alive || reqTokenRef.current.mainboot !== token) return;
        snapshotRef.current = r.snapshotCursor;
        patchStore(bootKey, (s) => {
          const items = mergeActivities(r.items, s.items);
          return { ...s, items, loaded: true, loading: false, hasMore: r.hasMore, earliestSeq: items[0]?.seq ?? 0, unread: 0 };
        });

        const pendingActs: Array<{ act: Activity; fresh: boolean }> = [];
        const pendingDeltas: Array<{ key: string; kind: "text" | "thinking"; text: string }> = [];
        let flushRaf = 0;

        const flushFrame = () => {
          flushRaf = 0;
          if (!alive) return;
          const acts = pendingActs.splice(0, pendingActs.length);
          const ds = pendingDeltas.splice(0, pendingDeltas.length);
          if (acts.length > 0) {
            const grouped = new Map<string, Array<{ act: Activity; fresh: boolean }>>();
            const clears: StreamDeltaClear[] = [];
            for (const entry of acts) {
              const a = entry.act, k = sessionKeyOf(a);
              const arr = grouped.get(k);
              if (arr) arr.push(entry); else grouped.set(k, [entry]);
              if (entry.fresh) {
                const ck = clearKindForActivity(a.kind);
                if (ck) {
                  clears.push({ key: k, kind: ck });
                  if (a.worker === "mainagent" && a.kind === "result") {
                    const fk = mainSessionKey(activeMainSegRef.current);
                    if (fk !== k) clears.push({ key: fk, kind: ck });
                  }
                }
              }
            }
            setStore((prev) => {
              const next = { ...prev }, activeK = activeKeyRef.current;
              for (const [k, entries] of grouped) {
                const cur = next[k] ?? emptyState(), incoming = entries.map((x) => x.act);
                const lastTs = incoming.reduce((b, x) => (x.ts && (!b || x.ts > b) ? x.ts : b), cur.lastTs);
                const prevMax = cur.items[cur.items.length - 1]?.seq ?? 0;
                const newCount = entries.reduce((acc, x) => acc + (x.fresh && x.act.seq > prevMax ? 1 : 0), 0);
                if (!cur.loaded && !cur.loading && k !== activeK) {
                  const rel = incoming.filter((x) => x.kind === "usage" || x.kind === "result");
                  next[k] = { ...cur, lastTs, unread: cur.unread + newCount, items: rel.length ? mergeActivities(cur.items, rel).slice(-4) : cur.items };
                  continue;
                }
                let items = mergeActivities(cur.items, incoming), { hasMore, earliestSeq } = cur;
                if ((k !== activeK || atBottomRef.current) && items.length > MAX_KEEP) {
                  items = items.slice(items.length - MAX_KEEP); hasMore = true; earliestSeq = items[0].seq;
                }
                next[k] = { ...cur, items, lastTs, unread: k === activeK ? 0 : cur.unread + newCount, hasMore, earliestSeq };
              }
              return next;
            });
            if (clears.length > 0 || ds.length > 0) appendStreamDeltas(clears, ds);
          } else if (ds.length > 0) appendStreamDeltas([], ds);
        };

        const scheduleFlush = () => { if (!flushRaf) flushRaf = window.requestAnimationFrame(flushFrame); };
        cancelFlush = () => { if (flushRaf) { window.cancelAnimationFrame(flushRaf); flushRaf = 0; } };

        const catchUpFromZero = async () => {
          if (snapshotRef.current > 0) return;
          try {
            const res = await api.activity(taskId, { since: snapshotRef.current });
            if (!alive) return;
            const plan = planZeroCatchUp(snapshotRef.current, res.cursor, res.items);
            snapshotRef.current = plan.nextCursor;
            if (plan.entries.length > 0) { pendingActs.push(...plan.entries); scheduleFlush(); }
          } catch { /* transient */ }
        };

        wsUnsubRef.current?.();
        wsUnsubRef.current = subscribeWS(`task:${taskId}`, {
          since: snapshotRef.current, getSince: () => snapshotRef.current,
          onState: (open) => { if (!alive) return; setSseLive(open); if (open && snapshotRef.current === 0) void catchUpFromZero(); },
          onEvent: (event, data) => {
            if (!alive) return;
            if (event === "resync") { if (snapshotRef.current === 0) void catchUpFromZero(); return; }
            if (!data || typeof data !== "object") return;
            if (event === "activity") {
              const a = data as Activity;
              if (a.seq > snapshotRef.current) snapshotRef.current = a.seq;
              if ((a.kind === "llm_switch" || a.kind === "llm_failover") && !llmToastSeqRef.current.has(a.seq)) {
                llmToastSeqRef.current.add(a.seq);
                const mode = a.metadata?.llm_transition?.mode;
                (mode === "exhausted" || a.is_error ? toast.error : mode === "automatic" ? toast.success : toast.info)(a.summary, { id: `task-${taskId}-llm-${a.seq}` });
                void api.taskLLMResolution(taskId).then((v) => { if (alive) setLLMResolutions(v); }).catch(() => {});
              }
              if (clearKindForActivity(a.kind)) {
                const k = sessionKeyOf(a);
                const prevMainKey = a.worker === "mainagent" && a.kind === "result" ? mainSessionKey(activeMainSegRef.current) : null;
                for (let i = pendingDeltas.length - 1; i >= 0; i--) {
                  const pk = pendingDeltas[i].key;
                  if ((pk === k || (prevMainKey !== null && pk === prevMainKey)) && activityClearsDeltaKind(a.kind, pendingDeltas[i].kind)) pendingDeltas.splice(i, 1);
                }
              }
              if (a.worker === "mainagent" && a.main_seg != null && a.kind !== "result") activeMainSegRef.current = a.main_seg;
              pendingActs.push({ act: a, fresh: true }); scheduleFlush();
            } else if (event === "delta") {
              const df = data as TaskDeltaFrame;
              if (!df.text || (df.kind !== "text" && df.kind !== "thinking")) return;
              if (df.intent_id == null && df.worker !== "planner" && df.main_seg != null) activeMainSegRef.current = df.main_seg;
              const k = taskDeltaSessionKey(df, activeMainSegRef.current);
              pendingDeltas.push({ key: k, kind: df.kind, text: df.text }); scheduleFlush();
            }
          },
        });
      })
      .catch((err) => {
        if (!alive || reqTokenRef.current.mainboot !== token || (err as Error).message === "superseded") return;
        patchStore(bootKey, (s) => ({ ...s, loading: false, error: (err as Error).message || t("Failed to load") }));
      })
      .finally(() => loadingKeys.delete(bootKey));

    return cleanup;
  }, [taskId, patchStore, bootRetryNonce]);

  const intentsTaskGenRef = React.useRef(0);
  React.useEffect(() => {
    let active = true;
    intentsTaskGenRef.current += 1; firstIntentsRef.current = []; setIp(EMPTY_INTENT_PAGE);
    const load = () => api.intentsPage(taskId, 0, 300).then((r) => {
      if (!active) return;
      const freshIds = new Set(r.items.map((i) => i.id));
      const oldestFreshId = r.items.reduce((m, i) => Math.min(m, Number(i.id)), Infinity);
      const displaced = r.hasMore ? firstIntentsRef.current.filter((i) => !freshIds.has(i.id) && Number(i.id) < oldestFreshId) : [];
      firstIntentsRef.current = r.items;
      setIp((p) => {
        if (!displaced.length) return { ...p, items: r.items, firstMore: r.hasMore };
        const byId = new Map(p.older.map((i) => [i.id, i]));
        for (const i of displaced) byId.set(i.id, i);
        return { ...p, items: r.items, older: [...byId.values()], firstMore: r.hasMore };
      });
    }).catch(() => {});
    void load();
    const stopPolling = setVisibleInterval(load, 5000);
    return () => { active = false; stopPolling(); };
  }, [taskId]);

  const loadOlderIntents = React.useCallback(() => {
    if (ip.loadingOlder) return;
    const minId = [...ip.items, ...ip.older].reduce((m, n) => Math.min(m, Number(n.id)), Infinity);
    if (!Number.isFinite(minId)) return;
    const gen = intentsTaskGenRef.current;
    setIp((p) => ({ ...p, loadingOlder: true }));
    api.intentsPage(taskId, minId, 300)
      .then((r) => {
        if (intentsTaskGenRef.current !== gen) return;
        setIp((p) => {
          const seen = new Set([...p.items, ...p.older].map((n) => n.id));
          return { ...p, older: [...p.older, ...r.items.filter((n) => !seen.has(n.id))], olderMore: r.hasMore, loadedOlder: true };
        });
      })
      .catch(() => {})
      .finally(() => { if (intentsTaskGenRef.current === gen) setIp((p) => ({ ...p, loadingOlder: false })); });
  }, [taskId, ip.items, ip.older, ip.loadingOlder]);

  const allIntents = React.useMemo(() => {
    const byId = new Map<string, TaskNode>();
    for (const n of ip.older) byId.set(n.id, n);
    for (const n of ip.items) byId.set(n.id, n);
    return [...byId.values()].sort((a, b) => Number(b.id) - Number(a.id));
  }, [ip.items, ip.older]);

  const intentAssetsByID = React.useMemo(() => {
    const grouped = new Map<string, IntentAsset[]>();
    for (const a of intentAssets) {
      const k = String(a.intent_id), cur = grouped.get(k);
      if (cur) cur.push(a); else grouped.set(k, [a]);
    }
    return grouped;
  }, [intentAssets]);

  const workerSessions = React.useMemo(() => allIntents.map(intentToSession), [allIntents]);
  const intentsHasMore = ip.loadedOlder ? ip.olderMore : ip.firstMore;

  const sessionMeta = React.useMemo(() => {
    const map = new Map<string, { title: string; json: unknown; deleted: boolean; deleteReason: string }>();
    for (const node of allIntents) {
      let title = t("Intent {id}", { id: node.id }), parsedPayload: unknown = node.payload;
      if (node.payload) {
        try { const p = JSON.parse(node.payload); parsedPayload = p; if (p?.summary) title = String(p.summary); }
        catch { title = node.payload.trim() || title; }
      }
      map.set(node.id, { title, json: { ...node, payload: parsedPayload }, deleted: node.state === "deleted", deleteReason: node.delete_reason ?? "" });
    }
    return map;
  }, [allIntents]);

  const hasPendingForSession = React.useCallback((s: Session): boolean => {
    if (s.inherited || !pendingIntercepts.length) return false;
    if (s.role === "mainagent" || s.role === "planner") return pendingIntercepts.some((r) => r.agent_name === s.role);
    return pendingIntercepts.some((r) => r.agent_name.match(/·\s*#(\d+)$/)?.[1] === s.intent_id);
  }, [pendingIntercepts]);

  const recentLive = React.useCallback((key: string) => {
    const ms = store[key]?.lastTs ? Date.parse(store[key].lastTs) : 0;
    return ms > 0 && Date.now() - ms < STREAM_WINDOW_MS;
  }, [store]);

  const plannerLive = recentLive("plan");
  const liveMainSeg = React.useMemo<number | null>(() => {
    if (!(sending || mainChatRunning)) return null;
    if (sending && sendingMainSeg !== null) return sendingMainSeg;
    let seg = currentSeg, bestTs = -1;
    for (const m of mainSegs) {
      const ts = store[mainSessionKey(m.seq)]?.lastTs ? Date.parse(store[mainSessionKey(m.seq)].lastTs) : -1;
      if (ts > bestTs) { bestTs = ts; seg = m.seq; }
    }
    const items = store[mainSessionKey(seg)]?.items ?? [], last = items[items.length - 1];
    return last && (last.kind === "result" || (last.kind === "text" && last.is_error)) ? null : seg;
  }, [sending, sendingMainSeg, mainChatRunning, mainSegs, store, currentSeg]);

  React.useEffect(() => {
    if (liveMainSeg !== null) activeMainSegRef.current = liveMainSeg;
    else if (!sending && !mainChatRunning) activeMainSegRef.current = currentSeg;
  }, [liveMainSeg, currentSeg, sending, mainChatRunning]);

  const mainSessions = React.useMemo<Session[]>(() => mainSegs.map((m) => mainSessionOf(m.seq, m.seq === liveMainSeg, m.created_at)), [mainSegs, liveMainSeg]);
  const sessions = React.useMemo(() => {
    const items = [...mainSessions, plannerSessionOf(plannerLive), ...workerSessions, systemSessionOf()];
    const located = focusSession ?? retainedSession;
    if (located && !items.some((s) => s.id === located.id)) items.push(located);
    return items;
  }, [mainSessions, workerSessions, plannerLive, focusSession, retainedSession]);

  const active = sessions.find((s) => s.id === activeId) ?? mainSessionOf(0, true);
  const side = useSideQuestions(active.role === "mainagent" ? `/api/tasks/${taskId}/chat` : active.role === "worker" && !active.inherited && active.intent_id ? `/api/tasks/${taskId}/intents/${active.intent_id}` : null);
  const isMain = active.role === "mainagent", isPlanner = active.role === "planner", isSystem = active.role === "system";
  const activeKey = keyForSession(active), activeState = store[activeKey];
  const activeItems = activeState?.items ?? [], activeLast = activeItems[activeItems.length - 1];
  const activeSettled = !!activeLast && (activeLast.kind === "result" || (activeLast.kind === "text" && activeLast.is_error));
  const mainBusy = isMain && (sending || (!activeSettled && (mainChatRunning ?? recentLive(activeKey))));
  const activeWorkerMeta = active.role === "worker" ? sessionMeta.get(active.id) : undefined;
  const activeDisplayTitle = activeWorkerMeta?.title || active.title;
  const hiddenUnread = React.useMemo(() => Object.entries(store).reduce((sum, [k, s]) => (k === activeKey ? sum : sum + s.unread), 0), [store, activeKey]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: cache updates must not reactivate the current session.
  React.useEffect(() => {
    activeKeyRef.current = activeKey;
    const st = store[activeKey];
    if (!st || (!st.loaded && !st.loading)) loadSession(activeKey);
    else if (st.unread) patchStore(activeKey, (s) => ({ ...s, unread: 0 }));
  }, [activeKey]);

  const focusKey = approvalFocus.state?.source?.session;
  const loadFocusPage = React.useCallback((before: number) => api.activityHistory(taskId, focusKey ?? "main", before, PAGE), [taskId, focusKey]);
  const mergeFocusPage = React.useCallback((page: { items: Activity[]; hasMore: boolean }) => {
    if (!focusKey) return;
    patchStore(focusKey, (s) => { const items = mergeActivities(page.items, s.items); return { ...s, items, hasMore: page.hasMore, earliestSeq: items[0]?.seq ?? s.earliestSeq }; });
  }, [focusKey, patchStore]);
  const focusHistory = useApprovalHistory(approvalFocus.state?.source, !!focusKey && !!store[focusKey]?.loaded, focusKey ? (store[focusKey]?.items ?? []) : [], loadFocusPage, mergeFocusPage);
  React.useEffect(() => { if (approvalFocus.state) atBottomRef.current = false; }, [approvalFocus.state]);

  const activeMetaTitle = activeWorkerMeta?.title;
  const activity = React.useMemo(() => {
    const items = activeState?.items ?? [];
    if (isMain || isPlanner || isSystem) return items;
    const intentTitle = activeMetaTitle ?? active.title;
    return [{ seq: -1, worker: items[0]?.worker ?? active.id, ts: active.last_activity || "", kind: "intent", summary: intentTitle, detail: intentTitle, source_task_id: active.source_task_id, inherited: active.inherited } as Activity, ...items];
  }, [isMain, isPlanner, isSystem, activeState, active.id, active.title, active.last_activity, active.source_task_id, active.inherited, activeMetaTitle]);

  const latestTodoSeq = React.useMemo(() => {
    for (let i = activity.length - 1; i >= 0; i--) if (activity[i].kind === "tool_use" && activity[i].tool === "TodoWrite") return activity[i].seq;
    return null;
  }, [activity]);

  const fetchTodoDetail = React.useCallback(
    (seq: number) => api.activityDetail(seq, taskId).then((r) => r.detail ?? ""),
    [taskId],
  );

  const tokenForSession = React.useCallback((key: string): TokenTotal => {
    const saved = sessionTokens[key];
    const total: TokenTotal = { input_tokens: saved?.input_tokens ?? 0, output_tokens: saved?.output_tokens ?? 0, cache_read_tokens: saved?.cache_read_tokens ?? 0, cache_write_tokens: saved?.cache_write_tokens ?? 0 };
    const items = store[key]?.items ?? [];
    for (let i = items.length - 1; i >= 0; i--) {
      const item = items[i];
      if (item.kind === "result") break;
      if (item.kind !== "usage") continue;
      total.input_tokens += item.input_tokens ?? 0; total.output_tokens += item.output_tokens ?? 0;
      total.cache_read_tokens += item.cache_read_tokens ?? 0; total.cache_write_tokens += item.cache_write_tokens ?? 0;
      break;
    }
    return total;
  }, [sessionTokens, store]);

  const selectSession = React.useCallback((s: Session) => {
    approvalFocus.close(); setActiveId(s.id); setUi((u) => ({ ...u, listOpen: false }));
    setWorkerDraft((d) => ({ ...d, text: "", reqId: "" }));
  }, [approvalFocus]);
  const unreadFor = React.useCallback((s: Session) => store[keyForSession(s)]?.unread ?? 0, [store]);

  const [showJumpBottom, setShowJumpBottom] = React.useState(false);
  const contentRef = React.useRef<HTMLDivElement | null>(null);
  const viewport = React.useCallback(() => (contentRef.current?.closest('[data-slot="scroll-area-viewport"]') as HTMLElement | null) ?? null, []);
  const pinBottom = React.useCallback(() => { const vp = viewport(); if (vp) vp.scrollTop = vp.scrollHeight; }, [viewport]);
  const scrollToBottom = React.useCallback(() => {
    const vp = viewport();
    if (!vp) return;
    atBottomRef.current = true; setShowJumpBottom(false);
    vp.scrollTo({ top: vp.scrollHeight, behavior: "smooth" });
  }, [viewport]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: activeId intentionally rebinds the scroll listener.
  React.useEffect(() => {
    const vp = viewport();
    if (!vp) return;
    const onScroll = () => {
      if (approvalFocus.state && !focusHistory.ready) return;
      const atBottom = vp.scrollTop + vp.clientHeight >= vp.scrollHeight - 60;
      atBottomRef.current = atBottom;
      setShowJumpBottom(!atBottom && vp.scrollHeight - vp.clientHeight > 120);
      if (vp.scrollTop <= 80) loadEarlier(activeKeyRef.current, viewport);
    };
    vp.addEventListener("scroll", onScroll, { passive: true });
    return () => vp.removeEventListener("scroll", onScroll);
  }, [viewport, activeId, loadEarlier, approvalFocus.state, focusHistory.ready]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: activeId intentionally scrolls a newly selected session.
  React.useLayoutEffect(() => {
    if (!approvalFocus.state) { pinBottom(); atBottomRef.current = true; setShowJumpBottom(false); }
  }, [activeId, pinBottom, approvalFocus.state]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: activity growth intentionally drives live-edge scrolling.
  React.useLayoutEffect(() => { if (!approvalFocus.state && atBottomRef.current) pinBottom(); }, [activity, pinBottom, approvalFocus.state]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: activeId intentionally rebinds the observer to the new session's content.
  React.useEffect(() => {
    const el = contentRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => { if (!approvalFocus.state && atBottomRef.current) pinBottom(); });
    ro.observe(el);
    return () => ro.disconnect();
  }, [activeId, pinBottom, approvalFocus.state]);

  function stop() {
    if (stopping) return;
    setStopping(true);
    void api.stopChat(taskId).finally(() => setStopping(false));
  }

  function send() {
    const text = input.trim(), atts = attachments;
    if (side.handleCommand(text, () => setInput(""))) return;
    if ((!text && atts.length === 0) || sending || mainBusy) return;
    const targetSeg = active.seg ?? 0;
    activeMainSegRef.current = targetSeg;
    setSendingMainSeg(targetSeg); setInput(""); setAttachments([]); setSending(true);
    chatStatusRequestRef.current++;
    api.chat(text, taskId, atts.length > 0 ? atts : undefined, targetSeg)
      .then(({ mode }) => { chatStatusRequestRef.current++; setMainChatRunning(mode === "llm"); })
      .catch((e) => { setInput(text); setAttachments(atts); toast.error(t("Send failed: {error}", { error: (e as Error).message || t("please retry later") })); })
      .finally(() => { setSending(false); setSendingMainSeg(null); });
  }

  function sendWorkerChat() {
    const intentId = active.intent_id, message = workerDraft.text.trim();
    if (side.handleCommand(message, () => setWorkerDraft((d) => ({ ...d, text: "" })))) return;
    if (!intentId || active.inherited || active.status !== "paused" || workerDraft.sending || !message) return;
    if (workerMessageCharCount(message) > MAX_WORKER_MESSAGE_CHARS) { toast.error(t("Messages cannot exceed {count} characters", { count: MAX_WORKER_MESSAGE_CHARS })); return; }
    const requestId = workerDraft.reqId || newWorkerMessageRequestID();
    setWorkerDraft((d) => ({ ...d, reqId: requestId, sending: true }));
    api.sendWorkerMessage(taskId, intentId, message, requestId)
      .then((res) => { patchIntentState(intentId, res.state); setWorkerDraft({ text: "", reqId: "", sending: false }); toast.success(t("Message sent to Worker #{id}; execution resumed immediately", { id: intentId })); })
      .catch((e) => { setWorkerDraft((d) => ({ ...d, sending: false })); toast.error(t("Send failed: {error}", { error: (e as Error).message || t("please retry later") })); });
  }

  const handleSelectRoleModel = React.useCallback(async (role: TaskAgentRole, profileId: number | null) => {
    if (!task || switchingModel) return;
    const chainIDs = taskChainProfileIDs(task);
    setSwitchingModel(true);
    try {
      const result = await api.updateTaskLLMProfiles(taskId, chainIDs, task.active_llm_profile_id ?? chainIDs[0], task.llm_rotate ?? false, buildRoleOverrideMap(task.role_llm_profiles, role, profileId));
      if (result.switch_event) toast.info(result.switch_event.summary, { id: `task-${taskId}-llm-${result.switch_event.seq}` });
      else toast.success(result.reopened_intents > 0 ? t("LLM configs updated and {count} quota-blocked intents reopened", { count: result.reopened_intents }) : t("LLM configs updated"));
      await api.taskLLMResolution(taskId).then(setLLMResolutions).catch(() => {});
      onTaskUpdated?.();
    } catch (error) { toast.error(t("Update failed: {error}", { error: errorMessage(error) }), { id: `task-${taskId}-llm-error` }); }
    finally { setSwitchingModel(false); }
  }, [task, taskId, switchingModel, onTaskUpdated]);

  const sendMode = useChatSendMode();
  const showLoader = !activeState || (activeState.loading && !activeState.loaded);
  const activeResolution: TaskLLMResolution | undefined = !llmResolutions || active.inherited || isSystem ? undefined : isMain ? llmResolutions.mainagent : isPlanner ? llmResolutions.planner : llmResolutions.worker;
  const activeAssets = active.role === "worker" && active.intent_id ? intentAssetsByID.get(active.intent_id) : undefined;
  const workerCharCount = workerMessageCharCount(workerDraft.text), workerOverLimit = workerCharCount > MAX_WORKER_MESSAGE_CHARS;
  const deleteModes: Array<{ id: "soft" | "hard"; label: string; desc: string; activeCls: string }> = [
    { id: "soft", label: t("Soft delete"), desc: t("Data kept, traceable"), activeCls: "border-primary bg-primary/5" },
    { id: "hard", label: t("Hard delete"), desc: t("Cascade removal, irreversible"), activeCls: "border-destructive bg-destructive/5" },
  ];

  return (
    <div className={cn("grid h-[calc(100svh-10rem)] min-h-0 grid-cols-1 gap-4", ui.listOpen ? "grid-rows-[minmax(0,44svh)_minmax(0,1fr)]" : "grid-rows-[auto_minmax(0,1fr)]", ui.railCollapsed ? "lg:h-[calc(100svh-13rem)] lg:grid-cols-1 lg:grid-rows-[minmax(0,1fr)]" : "lg:h-[calc(100svh-13rem)] lg:grid-cols-[20rem_1fr] lg:grid-rows-[minmax(0,1fr)]")}>
      <AgentSidebar
        activeId={activeId} activeDisplayTitle={activeDisplayTitle}
        mainSessions={sessions.filter((s) => s.role === "mainagent")} plannerSession={sessions.find((s) => s.role === "planner") ?? plannerSessionOf(plannerLive)}
        systemSession={sessions.find((s) => s.role === "system") ?? systemSessionOf()} workerSessions={sessions.filter((s) => s.role === "worker")}
        sessionMeta={sessionMeta} intentAssetsByID={intentAssetsByID} unreadFor={unreadFor} hasPendingFor={hasPendingForSession}
        sseLive={sseLive} taskTokens={taskTokens} listOpen={ui.listOpen} onToggleListOpen={() => setUi((u) => ({ ...u, listOpen: !u.listOpen }))}
        railCollapsed={ui.railCollapsed} onCollapseRail={() => setUi((u) => ({ ...u, railCollapsed: true }))}
        hiddenUnread={hiddenUnread} creatingMain={creatingMain} onRequestNewMain={() => setUi((u) => ({ ...u, confirmNewMain: true }))}
        onSelectSession={selectSession} onRequestCancelWorker={(s) => setCancelDlg((c) => ({ ...c, session: s }))}
        controllingIntent={controllingIntent} intentsHasMore={intentsHasMore} loadingOlderIntents={ip.loadingOlder}
        onLoadOlderIntents={loadOlderIntents} mainLoaded={!!store[mainSessionKey(currentSeg)]?.loaded}
      />

      <SideQuestionWorkspace side={side} label={active.role === "worker" ? `${t("Worker #{id}", { id: active.intent_id ?? "" })} · ${activeDisplayTitle}` : activeDisplayTitle}>
        <div className="flex min-h-0 flex-1 min-w-0 flex-col overflow-hidden rounded-lg border bg-card">
          <AgentTranscriptHeader
            active={active} displayTitle={activeDisplayTitle} intentJson={activeWorkerMeta?.json} deleted={activeWorkerMeta?.deleted}
            railCollapsed={ui.railCollapsed} onExpandRail={() => setUi((u) => ({ ...u, railCollapsed: false }))}
            side={side} activeResolution={activeResolution} profiles={profiles} hasTaskChain={taskChainProfileIDs(task).length > 0}
            taskRotating={Boolean(task?.llm_rotate && taskChainProfileIDs(task).length > 0)} switchingModel={switchingModel}
            onSelectModel={task ? handleSelectRoleModel : undefined} activeAssets={activeAssets} hasMoreHistory={activeState?.hasMore}
            tokens={tokenForSession(activeKey)} controllingIntent={controllingIntent} rerunningIntent={rerunningIntentId === active.intent_id}
            durationNode={<LiveRunDuration firstTs={activity[0]?.ts ?? ""} lastTs={activity[activity.length - 1]?.ts ?? ""} live={active.live} taskPaused={taskPaused} />}
            onControlWorker={(session, action) => controlWorker(session, action)} onRerunWorker={rerunWorker}
            onRequestCancelWorker={(s) => setCancelDlg((c) => ({ ...c, session: s }))}
          />
          {activeWorkerMeta?.deleted && (
            <div className="flex items-start gap-2 border-b border-destructive/30 bg-destructive/5 px-4 py-2.5 text-xs">
              <Trash2Icon className="mt-0.5 size-3.5 shrink-0 text-destructive" />
              <div className="min-w-0">
                <span className="font-medium text-destructive">{t("This intent was deleted by the user")}</span>
                <span className="text-muted-foreground">{t("(execution stopped and the planner notified; the intent and its output are kept — view the history below)")}</span>
                {activeWorkerMeta.deleteReason && <p className="mt-1 break-words text-foreground"><span className="text-muted-foreground">{t("Deletion reason:")} </span>{activeWorkerMeta.deleteReason}</p>}
              </div>
            </div>
          )}
          <ApprovalExecutionFocus focus={{ ...approvalFocus, close: () => { setActiveId(activeId); approvalFocus.close(); } }} history={focusHistory} />
          <div className="relative flex min-h-0 min-w-0 flex-1 flex-col">
            <ScrollArea type="auto" className="min-h-0 min-w-0 flex-1 [&_[data-slot=scroll-area-viewport]>div]:block!">
              <div className="min-w-0 max-w-full p-4" ref={contentRef}>
                {activeState?.loadingMore && <div className="flex items-center justify-center gap-2 pb-2 text-xs text-muted-foreground"><Loader2Icon className="size-3.5 animate-spin" />{t("Loading earlier history…")}</div>}
                {showLoader ? (
                  <div className="flex items-center gap-2 pl-9 text-xs text-muted-foreground"><Loader2Icon className="size-3.5 animate-spin" />{t("Loading activity stream…")}</div>
                ) : activeState?.error ? (
                  <div className="flex items-center gap-2 pl-9 text-xs text-red-500">
                    <CircleXIcon className="size-3.5" />{t("Failed to load: {error}", { error: activeState.error })}
                    <Button size="sm" variant="ghost" className="h-6 px-2 text-xs" onClick={() => { if (!MOCK && !wsUnsubRef.current) { setBootRetryNonce((n) => n + 1); return; } loadSession(activeKey); }}>{t("Retry")}</Button>
                  </div>
                ) : activity.length || active.live ? (
                  <Transcript key={activeKey} activity={activity} live={active.live} taskId={taskId} chat={isMain} focusedSeq={focusHistory.ready ? approvalFocus.state?.source?.seq : undefined} streamSessionKey={isPlanner || active.live ? activeKey : null} />
                ) : (
                  <div className="pl-9 text-xs text-muted-foreground">{isMain ? t("No conversation yet. Message the main agent below to steer exploration or step into the flow.") : t("No activity records.")}</div>
                )}
              </div>
            </ScrollArea>
            {showJumpBottom && (
              <Button type="button" size="sm" variant="secondary" onClick={scrollToBottom} className="absolute right-4 bottom-3 z-10 h-7 gap-1 rounded-full border bg-background/95 px-2.5 text-xs shadow-md backdrop-blur hover:bg-accent">
                <ArrowDownIcon className="size-3.5" />{t("Jump to latest")}
              </Button>
            )}
          </div>
          {isMain ? (
            <div className="border-t p-3">
              {attachments.length > 0 && (
                <div className="mb-2 flex flex-wrap gap-1.5">
                  {attachments.map((a) => (
                    <div key={a.path} className="flex items-center gap-1.5 rounded-md border bg-muted/50 px-2 py-1 text-xs" title={a.path}>
                      <PaperclipIcon className="size-3 shrink-0 text-primary" /><span className="max-w-[160px] truncate">{a.name}</span>
                      <span className="text-muted-foreground">{fmtBytes(a.size)}</span>
                      <button type="button" className="ml-0.5 text-muted-foreground hover:text-foreground" onClick={() => setAttachments((p) => p.filter((x) => x.path !== a.path))} title={t("Remove")}><XIcon className="size-3" /></button>
                    </div>
                  ))}
                </div>
              )}
              <input ref={fileInputRef} type="file" multiple className="hidden" onChange={(e) => void pickFiles(e.target.files)} />
              <InputGroup className="min-h-9 has-disabled:opacity-100">
                <MentionTextarea inputGroup rows={1} aria-label={t("Message the main agent")} placeholder={mainBusy ? t("The main agent is running; type /btw to ask a side question…") : t("Message the main agent; @ to reference findings, assets, and more…")} value={input} disabled={sending} onValueChange={setInput} onKeyDown={(e) => { if (shouldSubmitOnKey(e, sendMode)) { e.preventDefault(); send(); } }} className="max-h-36 min-h-9 overflow-y-auto" />
                <InputGroupAddon align="block-end">
                  <InputGroupButton size="icon-xs" variant="ghost" onClick={() => fileInputRef.current?.click()} disabled={mainBusy || uploading} title={t("Upload file")} aria-label={t("Upload file")}>{uploading ? <Loader2Icon className="animate-spin" /> : <PaperclipIcon />}</InputGroupButton>
                  {mainBusy && isBtwCommand(input) && <InputGroupButton size="icon-xs" onClick={send} aria-label={t("Send side question")}><ArrowUpIcon /></InputGroupButton>}
                  {mainBusy
                    ? <InputGroupButton className="ml-auto" size="icon-xs" variant="destructive" onClick={stop} disabled={stopping} title={t("Stop current execution")} aria-label={t("Stop current execution")}>{stopping ? <Loader2Icon className="animate-spin" /> : <SquareIcon />}</InputGroupButton>
                    : <InputGroupButton className="ml-auto" size="icon-xs" variant="default" onClick={send} disabled={(!input.trim() && attachments.length === 0) || sending} title={t("Send message")} aria-label={t("Send message")}>{sending ? <Loader2Icon className="animate-spin" /> : <ArrowUpIcon />}</InputGroupButton>}
                </InputGroupAddon>
              </InputGroup>
            </div>
          ) : active.role === "worker" && !active.inherited && (active.status === "running" || active.status === "paused") ? (
            <div className="border-t p-3">
              <InputGroup className="min-h-9 has-disabled:opacity-100">
                <MentionTextarea inputGroup rows={1} aria-label={t("Message Worker #{id}", { id: active.intent_id ?? "" })} placeholder={t("Message Worker #{id}; @ to reference records and adjust execution direction…", { id: active.intent_id ?? "" })} value={workerDraft.text} onValueChange={(v) => setWorkerDraft((d) => ({ ...d, text: v, reqId: "" }))} onKeyDown={(e) => { if (shouldSubmitOnKey(e, sendMode)) { e.preventDefault(); sendWorkerChat(); } }} disabled={workerDraft.sending} aria-invalid={workerOverLimit} className="max-h-36 min-h-9 overflow-y-auto" />
                <InputGroupAddon align="block-end">
                  <span className={cn("px-1 text-[10px] tabular-nums text-muted-foreground", workerOverLimit && "text-destructive")}>{workerCharCount}/{MAX_WORKER_MESSAGE_CHARS}</span>
                  {active.status === "running" && isBtwCommand(workerDraft.text) && <InputGroupButton size="icon-xs" onClick={sendWorkerChat} aria-label={t("Send side question")}><ArrowUpIcon /></InputGroupButton>}
                  {active.status === "running" ? (
                    <InputGroupButton className="ml-auto" size="icon-xs" variant="destructive" onClick={() => void controlWorker(active, "pause")} disabled={controllingIntent === active.intent_id} title={t("Pause current worker")} aria-label={t("Pause current worker")}>{controllingIntent === active.intent_id ? <Loader2Icon className="animate-spin" /> : <SquareIcon />}</InputGroupButton>
                  ) : (
                    <>
                      <InputGroupButton className="ml-auto" size="xs" variant="ghost" onClick={() => void controlWorker(active, "resume")} disabled={controllingIntent === active.intent_id || workerDraft.sending} title={t("Continue execution directly without sending a message")} aria-label={t("Continue execution directly")}>{controllingIntent === active.intent_id ? <Loader2Icon className="animate-spin" /> : t("Continue directly")}</InputGroupButton>
                      <InputGroupButton size="icon-xs" variant="default" onClick={sendWorkerChat} disabled={workerDraft.sending || !workerDraft.text.trim() || workerOverLimit} title={t("Send message")} aria-label={t("Send message")}>{workerDraft.sending ? <Loader2Icon className="animate-spin" /> : <ArrowUpIcon />}</InputGroupButton>
                    </>
                  )}
                </InputGroupAddon>
              </InputGroup>
            </div>
          ) : (
            <div className="flex items-center border-t px-4 py-2"><TodoPopover seq={latestTodoSeq} fetchDetail={fetchTodoDetail} /></div>
          )}
        </div>
      </SideQuestionWorkspace>

      <ConfirmDialog
        open={cancelDlg.session !== null}
        onOpenChange={(open) => { if (!open) setCancelDlg({ session: null, reason: "", mode: "soft" }); }}
        title={t("Delete Worker #{id}?", { id: cancelDlg.session?.intent_id ?? "" })}
        description={boldMarkup(cancelDlg.mode === "hard"
          ? t("**Hard delete** physically removes this intent and the downstream nodes **supported solely by it** (cascading to the leaves to avoid orphaned data); shared nodes, goals, and the task's root facts are kept. **This action is irreversible.** The planner is notified of the deletion and re-plans accordingly.")
          : t('**Soft delete** marks the intent as "deleted" and records the reason; the intent node, execution records, registered facts, and findings **are all kept**. The planner receives "intent deleted by user + reason" and re-plans accordingly.'))}
        cancelLabel={t("Back")} destructive busy={controllingIntent !== null} disabled={!cancelDlg.session || !cancelDlg.reason.trim()}
        confirmLabel={<>{controllingIntent ? <Loader2Icon className="animate-spin" /> : <Trash2Icon />}{cancelDlg.mode === "hard" ? t("Delete permanently") : t("Confirm delete")}</>}
        onConfirm={() => { if (cancelDlg.session) return controlWorker(cancelDlg.session, "cancel", cancelDlg.reason, cancelDlg.mode); }}
      >
        <div className="grid gap-3 py-1">
          <div className="grid grid-cols-2 gap-2">
            {deleteModes.map((m) => (
              <button key={m.id} type="button" onClick={() => setCancelDlg((c) => ({ ...c, mode: m.id }))} className={cn("rounded-md border px-3 py-2 text-left text-sm transition-colors", cancelDlg.mode === m.id ? m.activeCls : "hover:bg-accent")}>
                <div className="font-medium">{m.label}</div><div className="text-xs text-muted-foreground">{m.desc}</div>
              </button>
            ))}
          </div>
          <div className="grid gap-2">
            <label htmlFor="cancel-reason" className="text-sm font-medium">{t("Deletion reason (required)")}</label>
            <Textarea id="cancel-reason" value={cancelDlg.reason} onChange={(e) => setCancelDlg((c) => ({ ...c, reason: e.target.value }))} placeholder={t("Explain why this intent is being deleted, e.g. wrong direction / goal obsolete / duplicate of another intent…")} rows={3} autoFocus />
          </div>
        </div>
      </ConfirmDialog>

      <ConfirmDialog
        open={ui.confirmNewMain} onOpenChange={(open) => { if (!open) setUi((u) => ({ ...u, confirmNewMain: false })); }}
        title={t("Start a new session?")}
        description={t("The current session will be archived (you can switch back anytime) and the main agent continues with a clean context. The task's graph, assets, and goals are unaffected.")}
        cancelLabel={t("Cancel")} busy={creatingMain} confirmLabel={creatingMain ? t("Starting…") : t("Start new session")} onConfirm={createMainSession}
      />
    </div>
  );
}
