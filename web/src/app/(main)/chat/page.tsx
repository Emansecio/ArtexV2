"use client";

import * as React from "react";
import Link from "next/link";
import {
  AlertTriangleIcon, ArrowUpIcon, Bot, ChevronDownIcon, ChevronRightIcon, ListChecksIcon, Loader2Icon,
  MoreHorizontalIcon, PanelLeftCloseIcon, PanelLeftOpenIcon, PaperclipIcon, PencilIcon,
  PinIcon, PinOffIcon, PlusIcon, SparklesIcon, Square, Trash2Icon, XIcon, ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { ApprovalExecutionFocus, useApprovalFocus, useApprovalHistory } from "@/components/approval-execution-focus";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { MentionTextarea } from "@/components/mention-textarea";
import { SideQuestionButton, SideQuestionWorkspace } from "@/components/side-question-workspace";
import { TodoPopover } from "@/components/todo-popover";
import { Transcript } from "@/components/transcript";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { DropdownMenu, DropdownMenuContent, DropdownMenuGroup, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { errorMessage } from "@/hooks/use-async-action";
import { useSideQuestions } from "@/hooks/use-side-questions";
import { intlLocale, t } from "@/i18n";
import { mergeActivities } from "@/lib/activity-merge";
import { api } from "@/lib/api";
import { shouldSubmitOnKey, useChatSendMode } from "@/lib/chat-send-mode";
import {
  activityClearsDeltaKind, appendStreamDeltas, clearKindForActivity,
  clearsForFreshActivities, clearStreamDelta, type StreamDeltaClear,
} from "@/lib/delta-store";
import { fmtBytes, fmtTokens } from "@/lib/format";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { setVisibleInterval } from "@/lib/polling";
import { isBtwCommand } from "@/lib/side-questions";
import type { Activity, Agent, ChatAttachment, Conversation, LLMProfile } from "@/lib/types";
import { cn } from "@/lib/utils";
import { hasConfiguredLLM } from "@/lib/ux-helpers";
import { subscribeWS } from "@/lib/ws";

const HISTORY_PAGE = 200;
const CONVERSATION_LIST_PAGE = 100;
const COLLAPSED_AGENTS_KEY = "artex.chat.collapsed-agents";

const conversationIsPinned = (c: Conversation) => c.pinned ?? Boolean(c.pinned_at);

function sameConversationList(a: Conversation[], b: Conversation[]): boolean {
  if (a.length !== b.length) return false;
  return a.every((x, i) => {
    const y = b[i];
    return x.id === y.id && x.title === y.title && x.agent_key === y.agent_key &&
      x.updated_at === y.updated_at && x.running === y.running &&
      x.pinned === y.pinned && x.llm_profile_id === y.llm_profile_id;
  });
}

interface AgentGroup {
  key: string;
  name: string;
  conversations: Conversation[];
  runningCount: number;
}

function groupByAgent(conversations: Conversation[], agentByKey: Map<string, Agent>): AgentGroup[] {
  const groups = new Map<string, AgentGroup>();
  for (const c of conversations) {
    let g = groups.get(c.agent_key);
    if (!g) {
      g = { key: c.agent_key, name: agentByKey.get(c.agent_key)?.name || c.agent_key, conversations: [], runningCount: 0 };
      groups.set(c.agent_key, g);
    }
    g.conversations.push(c);
    if (c.running) g.runningCount++;
  }
  return [...groups.values()];
}

function LiveBadge() {
  return (
    <span className="inline-flex items-center gap-1 rounded bg-blue-500/15 px-1.5 py-0.5 text-[10px] font-medium text-blue-600 dark:text-blue-400">
      <span className="size-1 motion-safe:animate-pulse rounded-full bg-blue-500" />
      {t("Live")}
    </span>
  );
}

function Composer({
  value, onChange, onSend, disabled, placeholder, leftSlot, running, sending,
  onStop, stopDisabled, attachments, onPickFiles, onRemoveAttachment, uploading, allowBtw,
}: {
  value: string; onChange: (v: string) => void; onSend: () => void; disabled: boolean; placeholder: string;
  leftSlot?: React.ReactNode; running?: boolean; sending?: boolean; onStop?: () => void; stopDisabled?: boolean;
  attachments?: ChatAttachment[]; onPickFiles?: (files: File[]) => void; onRemoveAttachment?: (path: string) => void;
  uploading?: boolean; allowBtw?: boolean;
}) {
  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const atts = attachments ?? [];
  const sendMode = useChatSendMode();
  const onKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (!shouldSubmitOnKey(e, sendMode)) return;
    e.preventDefault();
    onSend();
  };
  return (
    <div className="border-t p-3">
      {atts.length > 0 && (
        <div className="mb-2 flex flex-wrap gap-1.5">
          {atts.map((a) => (
            <div key={a.path} className="flex items-center gap-1.5 rounded-md border bg-muted/50 px-2 py-1 text-xs" title={a.path}>
              <PaperclipIcon className="size-3 shrink-0 text-primary" />
              <span className="max-w-[160px] truncate">{a.name}</span>
              <span className="text-muted-foreground">{fmtBytes(a.size)}</span>
              {onRemoveAttachment && (
                <button type="button" className="ml-0.5 text-muted-foreground hover:text-foreground" onClick={() => onRemoveAttachment(a.path)} title={t("Remove")}>
                  <XIcon className="size-3" />
                </button>
              )}
            </div>
          ))}
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2">
        {leftSlot ? <div className="w-full sm:w-auto">{leftSlot}</div> : null}
        {onPickFiles && (
          <>
            <input
              ref={fileInputRef} type="file" multiple className="hidden"
              onChange={(e) => {
                const picked = Array.from(e.target.files ?? []);
                e.target.value = "";
                if (picked.length > 0) onPickFiles(picked);
              }}
            />
            <Button size="icon" variant="ghost" onClick={() => fileInputRef.current?.click()} disabled={disabled || uploading} title={t("Upload files")}>
              {uploading ? <Loader2Icon className="size-4 animate-spin" /> : <PaperclipIcon className="size-4" />}
            </Button>
          </>
        )}
        <MentionTextarea
          className="max-h-40 min-h-10 min-w-0 flex-1 resize-none" rows={1} placeholder={placeholder}
          value={value} disabled={disabled && !(running && allowBtw)} onValueChange={onChange} onKeyDown={onKeyDown}
        />
        {running && allowBtw && isBtwCommand(value) && (
          <Button size="icon" onClick={onSend} aria-label={t("Send side question")} title={t("Send side question")}><ArrowUpIcon /></Button>
        )}
        {running ? (
          <Button size="icon" variant="destructive" onClick={onStop} disabled={stopDisabled} title={t("Stop this run")}>
            <Square className="size-3.5 fill-current" />
          </Button>
        ) : (
          <Button size="icon" onClick={onSend} disabled={disabled || sending || (!value.trim() && atts.length === 0)} title={t("Send message")} aria-label={t("Send message")}>
            {sending ? <Loader2Icon className="size-4 animate-spin" /> : <ArrowUpIcon />}
          </Button>
        )}
      </div>
    </div>
  );
}

function LLMProfileRow({
  profiles, selected, onChange, disabled, rightSlot,
}: {
  profiles: LLMProfile[]; selected: number | null; onChange: (id: number | null) => void;
  disabled?: boolean; rightSlot?: React.ReactNode;
}) {
  const [open, setOpen] = React.useState(false);
  const activeDefault = profiles.find((p) => p.is_default);
  const defaultLabel = activeDefault ? t("Default ({name})", { name: activeDefault.name }) : t("Default");
  const current = selected != null ? profiles.find((p) => Number(p.id) === selected) : null;
  const label = current ? current.name : defaultLabel;
  const options: Array<{ id: number | null; name: string; sub?: string }> = [
    { id: null, name: defaultLabel, sub: activeDefault ? `${activeDefault.format} · ${activeDefault.model}` : undefined },
    ...profiles.map((p) => ({ id: Number(p.id), name: p.name, sub: `${p.format} · ${p.model}` })),
  ];

  return (
    <div className="flex min-w-0 shrink-0 items-center gap-1 px-1 pt-0.5 pb-1">
      <ZapIcon className="text-muted-foreground/50 size-3 shrink-0" />
      <span className="truncate text-muted-foreground/70 text-xs" title={label}>{label}</span>
      <Popover open={open} onOpenChange={disabled ? undefined : setOpen}>
        <PopoverTrigger asChild>
          <button
            type="button" disabled={disabled}
            className="flex shrink-0 items-center gap-0.5 text-primary text-xs hover:underline disabled:pointer-events-none disabled:opacity-40"
          >
            {t("Change")}<ChevronDownIcon className="size-3" />
          </button>
        </PopoverTrigger>
        <PopoverContent align="start" className="w-64 p-1">
          <p className="text-muted-foreground px-2 py-1 text-[11px] font-medium">{t("Select an LLM profile")}</p>
          {options.map((o) => (
            <button
              key={o.id ?? "default"} type="button"
              onClick={() => { onChange(o.id); setOpen(false); }}
              className={cn("flex w-full flex-col rounded px-2 py-1.5 text-left hover:bg-accent", selected === o.id && "bg-accent")}
            >
              <span className="text-sm">{o.name}</span>
              {o.sub && <span className="text-muted-foreground text-[11px]">{o.sub}</span>}
            </button>
          ))}
        </PopoverContent>
      </Popover>
      {rightSlot}
    </div>
  );
}

function DraftChat({
  agents, profiles, profilesLoaded, onStarted,
}: {
  agents: Agent[]; profiles: LLMProfile[]; profilesLoaded: boolean;
  onStarted: (c: Conversation, pending?: { input?: string; attachments?: ChatAttachment[] }) => void;
}) {
  const [agentKey, setAgentKey] = React.useState("");
  const [llmProfileId, setLlmProfileId] = React.useState<number | null>(null);
  const [input, setInput] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const [uploading, setUploading] = React.useState(false);

  React.useEffect(() => {
    if (!agentKey && agents.some((a) => a.key === "auto")) setAgentKey("auto");
  }, [agentKey, agents]);

  const agent = agents.find((a) => a.key === agentKey);

  async function send() {
    const msg = input.trim();
    if (!msg || !agentKey || sending) return;
    setSending(true);
    try {
      const c = await api.createConversation(agentKey, "", llmProfileId);
      await api.sendConversationMessage(c.id, msg);
      onStarted(c);
    } catch (e) {
      toast.error(t("Send failed: {error}", { error: errorMessage(e) }));
      setSending(false);
    }
  }

  async function pickFiles(files: File[]) {
    if (!files.length || !agentKey || uploading || sending) return;
    setUploading(true);
    try {
      const c = await api.createConversation(agentKey, "", llmProfileId);
      const r = await api.chatUpload("session", `conv-${c.id}`, files);
      onStarted(c, { input, attachments: r.attachments });
    } catch (e) {
      toast.error(t("Upload failed: {error}", { error: errorMessage(e) }));
      setUploading(false);
    }
  }

  const starterPrompts = React.useMemo(
    () => [
      {
        id: "explore-target",
        title: t("Explore a web target"),
        subtitle: t("Map attack surface and prioritize safe checks"),
        prompt: t("Analyze the attack surface and likely high-impact risks of https://example.com and suggest a safe testing plan."),
      },
      {
        id: "lookup-cve",
        title: t("Look up a CVE or exploit"),
        subtitle: t("Query the local security knowledge base"),
        prompt: t("Look up CVE-2024-3094 in the security knowledge base: summarize impact, affected versions, and safe verification steps."),
      },
      {
        id: "plan-scope",
        title: t("Plan a pentest scope"),
        subtitle: t("Define scope, exclusions, and goals"),
        prompt: t("Help me define scope, out-of-scope rules, and verification criteria for an authorized test on my application."),
      },
      {
        id: "review-findings",
        title: t("Review recent findings"),
        subtitle: t("Prioritize fixes and retest steps"),
        prompt: t("Summarize the most critical recent findings and recommend remediation priorities and retest checks."),
      },
    ],
    [],
  );

  const agentPicker = (
    <Select value={agentKey} onValueChange={setAgentKey}>
      <SelectTrigger className="w-full sm:w-44" title={agent?.description || agent?.name}>
        <SelectValue placeholder={t("Select an agent…")}>
          {agent && (
            <span className="flex min-w-0 items-center gap-2">
              <Bot className="size-3.5 shrink-0" />
              <span className="truncate">{agent.name}</span>
            </span>
          )}
        </SelectValue>
      </SelectTrigger>
      <SelectContent className="max-w-xs">
        <SelectGroup>
          {agents.map((a) => (
            <SelectItem key={a.key} value={a.key}>
              <span className="flex min-w-0 flex-col items-start gap-0.5 text-left">
                <span className="flex items-center gap-2 font-medium">
                  <Bot className="size-3.5 shrink-0" />{a.name}
                  {!a.builtin && <Badge variant="outline" className="px-1 py-0 text-[9px]">{t("Custom")}</Badge>}
                </span>
                {a.description && (
                  <span className="line-clamp-1 pl-5.5 text-[11px] font-normal text-muted-foreground">{a.description}</span>
                )}
              </span>
            </SelectItem>
          ))}
        </SelectGroup>
      </SelectContent>
    </Select>
  );

  return (
    <>
      <div className="flex min-h-0 flex-1 flex-col items-center justify-center gap-2 overflow-y-auto px-4 py-6 text-center">
        <div className="bg-primary/10 flex size-12 items-center justify-center rounded-full">
          {sending ? <Loader2Icon className="text-primary size-6 animate-spin" /> : <Bot className="text-primary size-6" />}
        </div>
        <div className="text-sm font-medium">{sending ? t("Sending") : t('Start a conversation with "{name}"', { name: agent?.name ?? t("Agent") })}</div>
        {!sending && agent?.description && <p className="text-muted-foreground max-w-md text-xs">{agent.description}</p>}
        {!sending && (
          <div className="mt-3 grid w-full max-w-xl grid-cols-1 gap-2 text-left sm:grid-cols-2">
            {starterPrompts.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setInput(item.prompt)}
                className="group flex flex-col gap-1 rounded-lg border bg-card/50 p-3 text-left transition-colors hover:border-primary/40 hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <span className="flex items-center gap-1.5 text-xs font-medium text-foreground">
                  <SparklesIcon className="size-3.5 shrink-0 text-primary/80" />
                  {item.title}
                </span>
                <span className="text-[11px] text-muted-foreground">{item.subtitle}</span>
              </button>
            ))}
          </div>
        )}
      </div>
      {profilesLoaded && !hasConfiguredLLM(profiles) && (
        <div className="mx-3 mb-2 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs">
          <span className="flex items-center gap-2 font-medium text-amber-700 dark:text-amber-300">
            <AlertTriangleIcon className="size-4 shrink-0" />
            {t("No LLM model is configured yet. Connect a provider to start chatting.")}
          </span>
          <Button asChild size="xs" variant="outline">
            <Link href="/models">{t("Configure models")}</Link>
          </Button>
        </div>
      )}
      <Composer
        value={input} onChange={setInput} onSend={send} disabled={sending || uploading || !agentKey} sending={sending}
        placeholder={t("Type a message, @ to reference records, Enter to send")}
        leftSlot={agentPicker} onPickFiles={pickFiles} uploading={uploading}
      />
      <LLMProfileRow profiles={profiles} selected={llmProfileId} onChange={setLlmProfileId} disabled={sending || uploading} />
    </>
  );
}

function ChatView({
  conv, agents, profiles, initial, onInitialConsumed, onTitleMaybeChanged, onConvUpdated, leadingControl,
}: {
  conv: Conversation; agents: Agent[]; profiles: LLMProfile[];
  initial?: { input?: string; attachments?: ChatAttachment[] };
  onInitialConsumed?: () => void; onTitleMaybeChanged: () => void; onConvUpdated: () => void;
  leadingControl?: React.ReactNode;
}) {
  const approvalFocus = useApprovalFocus({ conversationId: conv.id });
  const convStreamKey = `conv:${conv.id}`;
  const [messages, setMessages] = React.useState<Activity[]>([]);
  const [running, setRunning] = React.useState(false);
  const [input, setInput] = React.useState(initial?.input ?? "");
  const [sending, setSending] = React.useState(false);
  const [stopping, setStopping] = React.useState(false);
  const stoppingRef = React.useRef(false);
  const [attachments, setAttachments] = React.useState<ChatAttachment[]>(initial?.attachments ?? []);
  // biome-ignore lint/correctness/useExhaustiveDependencies: consume initial draft handoff once on mount.
  React.useEffect(() => { if (initial) onInitialConsumed?.(); }, []);
  const [uploading, setUploading] = React.useState(false);
  const cursorRef = React.useRef(0);
  const earliestRef = React.useRef(0);
  const hasMoreRef = React.useRef(false);
  const loadingMoreRef = React.useRef(false);
  const [historyLoaded, setHistoryLoaded] = React.useState(false);
  const [hasMore, setHasMore] = React.useState(false);
  const agent = agents.find((a) => a.key === conv.agent_key);
  const side = useSideQuestions(`/api/conversations/${conv.id}`);

  async function changeProfile(id: number | null) {
    try {
      await api.updateConversationProfile(conv.id, id);
      onConvUpdated();
    } catch (e) {
      toast.error(t("Failed to switch LLM: {error}", { error: errorMessage(e) }));
    }
  }

  const fetchDetail = React.useCallback((seq: number) => api.conversationMsgDetail(conv.id, seq), [conv.id]);

  const latestTodoSeq = React.useMemo(() => {
    for (let i = messages.length - 1; i >= 0; i--) {
      if (messages[i].kind === "tool_use" && messages[i].tool === "TodoWrite") return messages[i].seq;
    }
    return null;
  }, [messages]);

  React.useEffect(() => {
    cursorRef.current = 0; earliestRef.current = 0; hasMoreRef.current = false;
    setHasMore(false); setMessages([]); clearStreamDelta(convStreamKey);
    stoppingRef.current = false; setStopping(false); setHistoryLoaded(false); setRunning(false);
    let live = true;
    api.conversationHistory(conv.id, 0, HISTORY_PAGE)
      .then((r) => {
        if (!live) return;
        setMessages((cur) => mergeActivities(r.items, cur));
        cursorRef.current = Math.max(cursorRef.current, r.cursor);
        earliestRef.current = r.items[0]?.seq ?? 0;
        hasMoreRef.current = r.hasMore;
        setHasMore(r.hasMore);
        setRunning((cur) => cur || r.running);
        setHistoryLoaded(true);
      })
      .catch(() => { if (live) setHistoryLoaded(true); });
    return () => { live = false; };
  }, [conv.id, convStreamKey]);

  React.useEffect(() => { if (conv.running) setRunning(true); }, [conv.running]);

  React.useEffect(() => {
    if (!running || !historyLoaded) { clearStreamDelta(convStreamKey); return; }
    let live = true, wsOpen = false, polling = false, pollGen = 0, rafId = 0;
    let pollTimer: ReturnType<typeof setTimeout> | undefined;
    const pendingActs: Activity[] = [];
    const pendingDeltas: Array<{ kind: "text" | "thinking"; text: string }> = [];

    const flush = () => {
      rafId = 0;
      if (!live) return;
      const acts = pendingActs.splice(0, pendingActs.length);
      const ds = stoppingRef.current ? [] : pendingDeltas.splice(0, pendingDeltas.length);
      if (stoppingRef.current) pendingDeltas.length = 0;
      const clears: StreamDeltaClear[] = [];
      if (acts.length > 0) {
        cursorRef.current = Math.max(cursorRef.current, acts[acts.length - 1].seq);
        setMessages((prev) => mergeActivities(prev, acts));
        for (const a of acts) {
          const ck = clearKindForActivity(a.kind);
          if (ck) clears.push({ key: convStreamKey, kind: ck });
        }
      }
      if (clears.length > 0 || ds.length > 0) {
        appendStreamDeltas(clears, ds.map((d) => ({ key: convStreamKey, kind: d.kind, text: d.text })));
      }
    };
    const schedule = () => { if (!rafId) rafId = window.requestAnimationFrame(flush); };

    const finishRun = () => {
      if (rafId) { window.cancelAnimationFrame(rafId); rafId = 0; }
      pendingDeltas.length = 0;
      if (pendingActs.length > 0) {
        const acts = pendingActs.splice(0, pendingActs.length);
        cursorRef.current = Math.max(cursorRef.current, acts[acts.length - 1].seq);
        setMessages((prev) => mergeActivities(prev, acts));
      }
      stoppingRef.current = false; setStopping(false); setRunning(false);
      clearStreamDelta(convStreamKey);
      onTitleMaybeChanged();
    };

    const pullMessages = async (): Promise<boolean | null> => {
      try {
        const r = await api.conversationMessages(conv.id, cursorRef.current);
        if (!live) return null;
        if (r.items.length) {
          setMessages((prev) => mergeActivities(prev, r.items));
          const clears = clearsForFreshActivities(convStreamKey, r.items, cursorRef.current);
          if (clears.length > 0) appendStreamDeltas(clears, []);
        }
        cursorRef.current = Math.max(cursorRef.current, r.cursor);
        return r.running;
      } catch {
        return null;
      }
    };

    const startFallbackPoll = () => {
      if (!live || wsOpen || polling) return;
      polling = true;
      const gen = ++pollGen;
      const tick = async () => {
        pollTimer = undefined;
        const stillRunning = await pullMessages();
        const keepPolling = stillRunning ?? true;
        if (stillRunning !== null) {
          setRunning(stillRunning);
          if (!stillRunning) {
            stoppingRef.current = false; setStopping(false);
            clearStreamDelta(convStreamKey);
            onTitleMaybeChanged();
          }
        }
        if (live && polling && !wsOpen && keepPolling && gen === pollGen) {
          pollTimer = setTimeout(() => void tick(), 2000);
        } else if (gen === pollGen) {
          polling = false;
        }
      };
      void tick();
    };

    const catchUp = async () => {
      const stillRunning = await pullMessages();
      if (stillRunning === false) finishRun();
    };

    const unsubWS = subscribeWS(`conv:${conv.id}`, {
      since: cursorRef.current,
      getSince: () => cursorRef.current,
      onState: (open) => {
        if (!live) return;
        wsOpen = open;
        if (open) {
          polling = false; pollGen++;
          if (pollTimer !== undefined) { clearTimeout(pollTimer); pollTimer = undefined; }
          void catchUp();
        } else {
          startFallbackPoll();
        }
      },
      onEvent: (event, data) => {
        if (!live) return;
        if (event === "resync") { void catchUp(); return; }
        if (!data || typeof data !== "object") return;
        if (event === "activity") {
          const a = data as Activity;
          if (a.seq > cursorRef.current) cursorRef.current = a.seq;
          if (clearKindForActivity(a.kind)) {
            for (let i = pendingDeltas.length - 1; i >= 0; i--) {
              if (activityClearsDeltaKind(a.kind, pendingDeltas[i].kind)) pendingDeltas.splice(i, 1);
            }
          }
          pendingActs.push(a);
          schedule();
        } else if (event === "delta") {
          if (stoppingRef.current) return;
          const df = data as { kind?: string; text?: string };
          if (!df.text || (df.kind !== "text" && df.kind !== "thinking")) return;
          pendingDeltas.push({ kind: df.kind, text: df.text });
          schedule();
        } else if (event === "status" && (data as { running?: boolean }).running === false) {
          finishRun();
        }
      },
    });

    return () => {
      live = false; polling = false; pollGen++;
      if (rafId) window.cancelAnimationFrame(rafId);
      if (pollTimer !== undefined) clearTimeout(pollTimer);
      unsubWS?.();
      clearStreamDelta(convStreamKey);
    };
  }, [running, historyLoaded, conv.id, convStreamKey, onTitleMaybeChanged]);

  const loadFocusPage = React.useCallback((before: number) => api.conversationHistory(conv.id, before, HISTORY_PAGE), [conv.id]);
  const mergeFocusPage = React.useCallback((page: { items: Activity[]; hasMore: boolean }) => {
    setMessages((prev) => mergeActivities(page.items, prev));
    earliestRef.current = page.items[0]?.seq ?? earliestRef.current;
    hasMoreRef.current = page.hasMore;
    setHasMore(page.hasMore);
  }, []);
  const focusHistory = useApprovalHistory(approvalFocus.state?.source, historyLoaded, messages, loadFocusPage, mergeFocusPage);

  const contentRef = React.useRef<HTMLDivElement | null>(null);
  const atBottomRef = React.useRef(true);
  const viewport = React.useCallback(() => (contentRef.current?.closest('[data-slot="scroll-area-viewport"]') as HTMLElement | null) ?? null, []);

  const loadEarlier = React.useCallback(async () => {
    const vp = viewport();
    if (loadingMoreRef.current || !hasMoreRef.current || !vp) return;
    loadingMoreRef.current = true;
    const prevH = vp.scrollHeight, prevTop = vp.scrollTop;
    try {
      const r = await api.conversationHistory(conv.id, earliestRef.current, HISTORY_PAGE);
      if (r.items.length) { setMessages((prev) => mergeActivities(r.items, prev)); earliestRef.current = r.items[0].seq; }
      hasMoreRef.current = r.hasMore;
      setHasMore(r.hasMore);
      requestAnimationFrame(() => { const v = viewport(); if (v) v.scrollTop = prevTop + (v.scrollHeight - prevH); });
    } catch { /* transient */ } finally { loadingMoreRef.current = false; }
  }, [conv.id, viewport]);

  React.useEffect(() => {
    const vp = viewport();
    if (!vp) return;
    const onScroll = () => {
      if (approvalFocus.state && !focusHistory.ready) return;
      atBottomRef.current = vp.scrollTop + vp.clientHeight >= vp.scrollHeight - 60;
      if (vp.scrollTop <= 80) void loadEarlier();
    };
    vp.addEventListener("scroll", onScroll, { passive: true });
    return () => vp.removeEventListener("scroll", onScroll);
  }, [viewport, loadEarlier, approvalFocus.state, focusHistory.ready]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: changing conversations intentionally retriggers the scroll reset.
  React.useLayoutEffect(() => {
    const vp = viewport();
    if (vp) { vp.scrollTop = vp.scrollHeight; atBottomRef.current = true; }
  }, [conv.id, viewport]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: message and running changes intentionally retrigger bottom anchoring.
  React.useLayoutEffect(() => {
    if (approvalFocus.state || !atBottomRef.current) return;
    const vp = viewport();
    if (vp) vp.scrollTop = vp.scrollHeight;
  }, [messages, running, viewport, approvalFocus.state]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: conv.id intentionally rebinds the observer on thread switch.
  React.useEffect(() => {
    const el = contentRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => {
      if (approvalFocus.state || !atBottomRef.current) return;
      const vp = viewport();
      if (vp) vp.scrollTop = vp.scrollHeight;
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [conv.id, viewport, approvalFocus.state]);

  const tokenTotal = React.useMemo(() => {
    let i = 0, o = 0, cr = 0, li = 0, lo = 0, lcr = 0, turns = 0;
    for (const a of messages) {
      if (a.kind === "result") { i += a.input_tokens ?? 0; o += a.output_tokens ?? 0; cr += a.cache_read_tokens ?? 0; li = lo = lcr = 0; }
      else if (a.kind === "usage") { turns++; li = a.input_tokens ?? 0; lo = a.output_tokens ?? 0; lcr = a.cache_read_tokens ?? 0; }
    }
    const I = i + li, O = o + lo, CR = cr + lcr;
    return { i: I, o: O, cr: CR, turns, any: I + O + CR > 0 };
  }, [messages]);

  async function pickFiles(files: File[]) {
    if (!files.length) return;
    setUploading(true);
    try {
      const r = await api.chatUpload("session", `conv-${conv.id}`, files);
      setAttachments((prev) => [...prev, ...r.attachments]);
    } catch (e) {
      toast.error(t("Upload failed: {error}", { error: errorMessage(e) }));
    } finally { setUploading(false); }
  }

  async function send() {
    const msg = input.trim();
    const atts = attachments;
    if (side.handleCommand(msg, () => setInput(""))) return;
    if ((!msg && !atts.length) || sending || running) return;
    setSending(true); setRunning(true); setInput(""); setAttachments([]);
    try {
      await api.sendConversationMessage(conv.id, msg, atts.length ? atts : undefined);
    } catch (e) {
      setRunning(false);
      toast.error(t("Send failed: {error}", { error: errorMessage(e) }));
      setInput(msg); setAttachments(atts);
    } finally { setSending(false); }
  }

  async function stop() {
    if (stoppingRef.current) return;
    stoppingRef.current = true; setStopping(true); clearStreamDelta(convStreamKey);
    try { await api.stopConversation(conv.id); }
    catch (e) { stoppingRef.current = false; setStopping(false); toast.error(t("Stop failed: {error}", { error: errorMessage(e) })); }
  }

  return (
    <SideQuestionWorkspace side={side} label={agent?.name ?? conv.agent_key} composerLayout="inline">
      <div className="flex min-w-0 flex-wrap items-center gap-2 border-b px-4 py-2.5">
        {leadingControl}
        <Bot className="text-muted-foreground size-4 shrink-0" />
        <span className="min-w-0 max-w-48 truncate text-sm font-medium">{agent?.name ?? conv.agent_key}</span>
        <span className="text-muted-foreground hidden shrink-0 font-mono text-xs sm:inline">{conv.agent_key}</span>
        {agent && !agent.builtin && <Badge variant="outline" className="shrink-0 px-1.5 py-0 text-[10px]">{t("Custom")}</Badge>}
        {agent?.description && <span className="text-muted-foreground min-w-0 truncate text-xs">{agent.description}</span>}
        {running && <LiveBadge />}
        <SideQuestionButton side={side} />
        <div className="text-muted-foreground ml-auto flex min-w-0 max-w-full items-center justify-end gap-x-3 gap-y-1 text-xs max-sm:w-full max-sm:flex-wrap">
          {tokenTotal.turns > 0 && <span title={t("Agent loop turns (model calls)")} className="tabular-nums">{t("{count} turns", { count: tokenTotal.turns })}</span>}
          {tokenTotal.any && (
            <span title={t("input / cache(read) / output tokens")} className="min-w-0 truncate tabular-nums">
              {t("input {input} · cache {cache} · output {output}", { input: fmtTokens(tokenTotal.i), cache: fmtTokens(tokenTotal.cr), output: fmtTokens(tokenTotal.o) })}
            </span>
          )}
        </div>
      </div>

      <ApprovalExecutionFocus focus={approvalFocus} history={focusHistory} />

      <ScrollArea type="auto" className="min-h-0 min-w-0 flex-1 [&_[data-slot=scroll-area-viewport]>div]:block!">
        <div className="min-w-0 max-w-full px-4 py-3" ref={contentRef}>
          {messages.length === 0 && !running ? (
            <div className="text-muted-foreground py-10 text-center text-sm">
              {t('Start a conversation with "{name}"', { name: agent?.name ?? conv.agent_key })}
            </div>
          ) : (
            <>
              {hasMore && <div className="text-muted-foreground/70 pb-2 text-center text-[11px]">{t("Scroll up to load earlier messages…")}</div>}
              <Transcript activity={messages} live={running} chat fetchDetail={fetchDetail} focusedSeq={focusHistory.ready ? approvalFocus.state?.source?.seq : undefined} streamSessionKey={running ? convStreamKey : null} />
            </>
          )}
        </div>
      </ScrollArea>

      <Composer
        value={input} onChange={setInput} onSend={send} disabled={running || sending} allowBtw sending={sending}
        placeholder={running ? t("Agent is replying; type /btw to ask a side question…") : t("Type a message, @ to reference records, Enter to send")}
        running={running} onStop={stop} stopDisabled={stopping} attachments={attachments}
        onPickFiles={pickFiles} onRemoveAttachment={(path) => setAttachments((p) => p.filter((x) => x.path !== path))} uploading={uploading}
      />
      <LLMProfileRow
        profiles={profiles} selected={conv.llm_profile_id ?? null} onChange={changeProfile}
        disabled={running || sending} rightSlot={<TodoPopover seq={latestTodoSeq} fetchDetail={fetchDetail} />}
      />
    </SideQuestionWorkspace>
  );
}

const ConversationItem = React.memo(function ConversationItem({
  conv, agent, showAgent = true, active, renaming, renameText, onSelect, onStartRename,
  onRenameText, onCommitRename, onCancelRename, onTogglePinned, onDelete,
  selectionMode, selectedForDelete, onSelectedForDeleteChange,
}: {
  conv: Conversation; agent?: Agent; showAgent?: boolean; active: boolean;
  renaming: boolean; renameText: string; onSelect: (id: number) => void;
  onStartRename: (c: Conversation) => void; onRenameText: (v: string) => void;
  onCommitRename: (id: number, title: string) => void; onCancelRename: () => void;
  onTogglePinned: (c: Conversation) => void; onDelete: (id: number) => void;
  selectionMode: boolean; selectedForDelete: boolean; onSelectedForDeleteChange: (id: number, checked: boolean) => void;
}) {
  const [deleteOpen, setDeleteOpen] = React.useState(false);
  const renameInputRef = React.useRef<HTMLInputElement>(null);
  const cancelRenameRef = React.useRef(false);
  const pinned = conversationIsPinned(conv);
  const displayTitle = conv.title || t("New conversation");

  React.useEffect(() => {
    if (!renaming) return;
    cancelRenameRef.current = false;
    renameInputRef.current?.focus();
    renameInputRef.current?.select();
  }, [renaming]);

  return (
    <div className={cn("group flex min-w-0 items-center gap-1 rounded-md pr-1 transition-colors", active ? "bg-accent text-accent-foreground" : "hover:bg-accent/50")}>
      {selectionMode && (
        <Checkbox
          checked={selectedForDelete} onCheckedChange={(c) => onSelectedForDeleteChange(conv.id, c === true)}
          aria-label={t('Select conversation "{title}"', { title: displayTitle })} className="ml-1 shrink-0"
        />
      )}
      {renaming ? (
        <input
          ref={renameInputRef} value={renameText} onChange={(e) => onRenameText(e.target.value)}
          onBlur={() => { if (!cancelRenameRef.current) onCommitRename(conv.id, renameText); }}
          onKeyDown={(e) => {
            if (e.key === "Enter") onCommitRename(conv.id, renameText);
            if (e.key === "Escape") { e.preventDefault(); cancelRenameRef.current = true; onCancelRename(); }
          }}
          className="border-input bg-background min-w-0 flex-1 rounded-md border px-2 py-1 text-sm"
        />
      ) : (
        <button
          type="button" onClick={() => onSelect(conv.id)} onDoubleClick={() => onStartRename(conv)}
          title={t("Double-click to rename")} className="min-w-0 flex-1 rounded-md px-2 py-1.5 text-left"
        >
          <div className="flex min-w-0 items-center gap-1.5">
            {pinned && <PinIcon className="text-primary size-3 shrink-0" aria-label={t("Pinned")} />}
            <div className="truncate text-sm">{displayTitle}</div>
            {conv.running && (
              <Badge variant="secondary" className="shrink-0 gap-1" title={t("Agent is running")}>
                <Spinner className="size-3" aria-hidden="true" />{t("Running")}
              </Badge>
            )}
          </div>
          <div className="text-muted-foreground flex min-w-0 items-center gap-1 text-[11px]">
            {showAgent && (
              <>
                <Bot className="size-3 shrink-0" />
                <span className="min-w-0 truncate">{agent?.name ?? conv.agent_key}</span>
                <span className="shrink-0">·</span>
              </>
            )}
            <span className="shrink-0">
              {new Date(conv.created_at).toLocaleDateString(intlLocale, { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" })}
            </span>
            <span className="shrink-0 opacity-60">#{conv.id}</span>
          </div>
        </button>
      )}
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button variant="ghost" size="icon-sm" className="text-muted-foreground shrink-0" aria-label={t('Manage conversation "{title}"', { title: displayTitle })}>
            <MoreHorizontalIcon />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          <DropdownMenuGroup>
            <DropdownMenuItem onSelect={() => onStartRename(conv)}><PencilIcon />{t("Rename")}</DropdownMenuItem>
            <DropdownMenuItem onSelect={() => onTogglePinned(conv)}>{pinned ? <PinOffIcon /> : <PinIcon />}{pinned ? t("Unpin") : t("Pin")}</DropdownMenuItem>
          </DropdownMenuGroup>
          <DropdownMenuSeparator />
          <DropdownMenuGroup>
            <DropdownMenuItem variant="destructive" onSelect={() => setDeleteOpen(true)}><Trash2Icon />{t("Delete")}</DropdownMenuItem>
          </DropdownMenuGroup>
        </DropdownMenuContent>
      </DropdownMenu>
      <ConfirmDialog
        open={deleteOpen} onOpenChange={setDeleteOpen}
        title={t('Delete conversation "{title}"?', { title: displayTitle })}
        description={t("This action cannot be undone.")}
        cancelLabel={t("Cancel")} confirmLabel={t("Delete")}
        onConfirm={() => { setDeleteOpen(false); onDelete(conv.id); }}
      />
    </div>
  );
});

function AgentGroupHeader({
  group, collapsed, hasActive, onToggle,
}: { group: AgentGroup; collapsed: boolean; hasActive: boolean; onToggle: (key: string) => void }) {
  return (
    <button
      type="button" onClick={() => onToggle(group.key)} aria-expanded={!collapsed}
      title={collapsed ? t('Expand "{name}"', { name: group.name }) : t('Collapse "{name}"', { name: group.name })}
      className={cn(
        "sticky top-0 z-10 flex min-w-0 items-center gap-1.5 rounded-md bg-card px-1.5 py-1 text-left font-medium text-[11px] transition-colors hover:bg-accent/50",
        collapsed && hasActive ? "text-foreground" : "text-muted-foreground",
      )}
    >
      <ChevronRightIcon className={cn("size-3 shrink-0 transition-transform", !collapsed && "rotate-90")} />
      <Bot className="size-3 shrink-0" />
      <span className="min-w-0 flex-1 truncate">{group.name}</span>
      {collapsed && hasActive && <span className="size-1.5 shrink-0 rounded-full bg-primary" title={t("The current conversation is in this group")} />}
      {group.runningCount > 0 && <Spinner className="size-3 shrink-0" aria-label={t("{count} conversations running", { count: group.runningCount })} />}
      <span className="shrink-0 tabular-nums opacity-60">{group.conversations.length}</span>
    </button>
  );
}

export default function ChatPage() {
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [profilesLoaded, setProfilesLoaded] = React.useState(false);
  const [convs, setConvs] = React.useState<Conversation[]>([]);
  const [agentFilter, setAgentFilter] = React.useState<string | null>(null);
  const [selectedId, setSelectedId] = React.useState<number | null>(null);
  const [sourceRequested, setSourceRequested] = React.useState(false);
  const [convsLoaded, setConvsLoaded] = React.useState(false);
  const [railCollapsed, setRailCollapsed] = React.useState(false);
  const [renamingId, setRenamingId] = React.useState<number | null>(null);
  const [renameText, setRenameText] = React.useState("");
  const [selectedConversationIds, setSelectedConversationIds] = React.useState<Set<number>>(() => new Set());
  const [selectionMode, setSelectionMode] = React.useState(false);
  const [bulkDeleteOpen, setBulkDeleteOpen] = React.useState(false);
  const [bulkDeleting, setBulkDeleting] = React.useState(false);
  const [visibleConversationCount, setVisibleConversationCount] = React.useState(CONVERSATION_LIST_PAGE);
  const [collapsedAgents, setCollapsedAgents] = React.useState<Set<string>>(() => new Set());
  const [pendingByConv, setPendingByConv] = React.useState<Record<number, { input?: string; attachments?: ChatAttachment[] }>>({});

  const selectConversation = React.useCallback((id: number | null) => {
    if (id !== selectedId) {
      const url = new URL(window.location.href);
      url.searchParams.delete("approval");
      setSourceRequested(false);
      window.history.replaceState(null, "", url);
    }
    setSelectedId(id);
  }, [selectedId]);

  const conversationListSeq = React.useRef(0);
  const reloadConvs = React.useCallback(async () => {
    const seq = ++conversationListSeq.current;
    try {
      const items = await api.conversations();
      if (seq === conversationListSeq.current) {
        setConvs((prev) => (sameConversationList(prev, items) ? prev : items));
        setConvsLoaded(true);
      }
    } catch { /* transient */ }
  }, []);

  React.useEffect(() => {
    let alive = true;
    api.agents().then((list) => { if (alive) setAgents(list); }).catch(() => {});
    api.llmProfiles()
      .then((list) => {
        if (!alive) return;
        setProfiles(list);
        setProfilesLoaded(true);
      })
      .catch(() => {});
    return () => { alive = false; };
  }, []);

  React.useEffect(() => {
    void reloadConvs();
    const stopPolling = setVisibleInterval(() => reloadConvs(), 2000);
    return () => { conversationListSeq.current++; stopPolling(); };
  }, [reloadConvs]);

  React.useEffect(() => {
    setSelectedConversationIds((cur) => {
      if (!cur.size) return cur;
      const live = new Set(convs.map((c) => c.id));
      const next = new Set([...cur].filter((id) => live.has(id)));
      return next.size === cur.size ? cur : next;
    });
  }, [convs]);

  React.useEffect(() => {
    const raw = getLocalStorageValue(COLLAPSED_AGENTS_KEY);
    if (!raw) return;
    try {
      const keys = JSON.parse(raw);
      if (Array.isArray(keys)) setCollapsedAgents(new Set(keys.filter((k): k is string => typeof k === "string")));
    } catch { /* ignore */ }
  }, []);

  const toggleAgentCollapsed = React.useCallback((key: string) => {
    setCollapsedAgents((cur) => {
      const next = new Set(cur);
      if (!next.delete(key)) next.add(key);
      setLocalStorageValue(COLLAPSED_AGENTS_KEY, JSON.stringify([...next]));
      return next;
    });
  }, []);

  React.useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    setSourceRequested(params.has("approval"));
    const id = Number(params.get("c") ?? NaN);
    if (Number.isFinite(id)) setSelectedId(id);
  }, []);

  React.useEffect(() => {
    const url = new URL(window.location.href);
    if (selectedId != null) url.searchParams.set("c", String(selectedId));
    else url.searchParams.delete("c");
    window.history.replaceState(null, "", url);
  }, [selectedId]);

  const selected = React.useMemo(() => convs.find((c) => c.id === selectedId) ?? null, [convs, selectedId]);
  const agentByKey = React.useMemo(() => new Map(agents.map((a) => [a.key, a])), [agents]);
  const filteredConversations = React.useMemo(
    () => (agentFilter === null ? convs : convs.filter((c) => c.agent_key === agentFilter)),
    [convs, agentFilter],
  );
  const visibleConversations = React.useMemo(
    () => filteredConversations.slice(0, visibleConversationCount),
    [filteredConversations, visibleConversationCount],
  );
  const pinnedConversations = React.useMemo(() => visibleConversations.filter(conversationIsPinned), [visibleConversations]);
  const agentGroups = React.useMemo(
    () => groupByAgent(visibleConversations.filter((c) => !conversationIsPinned(c)), agentByKey),
    [visibleConversations, agentByKey],
  );
  const chatAgents = React.useMemo(() => agents.filter((a) => !a.builtin || a.role === "assistant"), [agents]);
  const agentFilterOptions = React.useMemo(() => {
    const counts = new Map<string, number>();
    for (const c of convs) counts.set(c.agent_key, (counts.get(c.agent_key) ?? 0) + 1);
    const keys = new Set([...chatAgents.map((a) => a.key), ...counts.keys()]);
    if (agentFilter !== null) keys.add(agentFilter);
    return [...keys].map((key) => ({ key, name: agentByKey.get(key)?.name || key, count: counts.get(key) ?? 0 }))
      .sort((a, b) => a.name.localeCompare(b.name, intlLocale));
  }, [convs, chatAgents, agentByKey, agentFilter]);

  const conversationCountLabel = agentFilter === null ? t("{count} total", { count: convs.length }) : `${filteredConversations.length} / ${convs.length}`;

  function changeAgentFilter(key: string | null) {
    setAgentFilter(key);
    setVisibleConversationCount(CONVERSATION_LIST_PAGE);
    setSelectedConversationIds(new Set());
    setBulkDeleteOpen(false);
    setRenamingId(null);
  }

  const selectedCount = selectedConversationIds.size;
  const allSelected = filteredConversations.length > 0 && selectedCount === filteredConversations.length;
  const headerChecked: boolean | "indeterminate" = allSelected ? true : selectedCount > 0 ? "indeterminate" : false;

  const toggleConversationSelected = React.useCallback((id: number, checked: boolean) => {
    setSelectedConversationIds((cur) => {
      const next = new Set(cur);
      if (checked) next.add(id); else next.delete(id);
      return next;
    });
  }, []);

  const del = React.useCallback(async (id: number) => {
    try {
      await api.deleteConversation(id);
      setSelectedId((cur) => (cur === id ? null : cur));
      setSelectedConversationIds((cur) => { if (!cur.has(id)) return cur; const next = new Set(cur); next.delete(id); return next; });
      void reloadConvs();
    } catch (e) {
      toast.error(t("Delete failed: {error}", { error: errorMessage(e) }));
    }
  }, [reloadConvs]);

  async function deleteSelectedConversations() {
    const ids = [...selectedConversationIds];
    if (!ids.length || bulkDeleting) return;
    setBulkDeleting(true);
    const deleted = new Set<number>();
    const failed: { id: number; error: string }[] = [];
    try {
      for (let offset = 0; offset < ids.length; offset += 100) {
        const result = await api.deleteConversations(ids.slice(offset, offset + 100));
        for (const item of result.items) {
          if (item.ok) deleted.add(item.id);
          else failed.push({ id: item.id, error: item.error ?? t("conversation not found") });
        }
      }
      if (deleted.has(selectedId ?? -1)) selectConversation(null);
      setSelectedConversationIds((cur) => { const next = new Set(cur); for (const id of deleted) next.delete(id); return next; });
      if (deleted.size > 0) toast.success(t("Deleted {count} conversations", { count: deleted.size }));
      if (failed.length > 0) {
        const details = failed.slice(0, 3).map((i) => `#${i.id} (${i.error})`).join("; ");
        toast.error(t("Failed to delete {count} conversations: {details}", {
          count: failed.length, details: failed.length > 3 ? t("{items} etc.", { items: details }) : details,
        }));
      }
      setBulkDeleteOpen(false);
      if (!failed.length) setSelectionMode(false);
      void reloadConvs();
    } catch (error) {
      toast.error(t("Bulk delete failed: {error}", { error: errorMessage(error) }));
      void reloadConvs();
    } finally { setBulkDeleting(false); }
  }

  const togglePinned = React.useCallback(async (c: Conversation) => {
    const pinned = conversationIsPinned(c);
    try { await api.pinConversation(c.id, !pinned); void reloadConvs(); }
    catch (e) {
      const error = errorMessage(e);
      toast.error(pinned ? t("Failed to unpin: {error}", { error }) : t("Failed to pin: {error}", { error }));
    }
  }, [reloadConvs]);

  const startRename = React.useCallback((c: Conversation) => { setRenamingId(c.id); setRenameText(c.title || ""); }, []);
  const commitRename = React.useCallback(async (id: number, value: string) => {
    const title = value.trim();
    setRenamingId(null);
    if (!title) return;
    try { await api.renameConversation(id, title); void reloadConvs(); }
    catch (e) { toast.error(t("Rename failed: {error}", { error: errorMessage(e) })); }
  }, [reloadConvs]);
  const cancelRename = React.useCallback(() => setRenamingId(null), []);

  const renderConv = (c: Conversation, showAgent = true) => (
    <ConversationItem
      key={c.id} conv={c} agent={agentByKey.get(c.agent_key)} showAgent={showAgent}
      active={selectedId === c.id} renaming={renamingId === c.id}
      renameText={renamingId === c.id ? renameText : ""}
      onSelect={selectConversation} onStartRename={startRename} onRenameText={setRenameText}
      onCommitRename={commitRename} onCancelRename={cancelRename}
      onTogglePinned={togglePinned} onDelete={del}
      selectionMode={selectionMode} selectedForDelete={selectedConversationIds.has(c.id)}
      onSelectedForDeleteChange={toggleConversationSelected}
    />
  );

  return (
    <div data-content-padding="false" className="flex h-[calc(100svh-3rem)] min-w-0 flex-col overflow-hidden p-3 sm:p-4 md:h-[calc(100svh-4rem)] md:p-6">
      <div className={cn("grid min-h-0 min-w-0 flex-1 grid-cols-1 grid-rows-[minmax(10rem,15rem)_minmax(0,1fr)] gap-3 md:grid-rows-[minmax(0,1fr)] md:gap-4", railCollapsed ? "md:grid-cols-1" : "md:grid-cols-[18rem_minmax(0,1fr)]")}>
        <div className={cn("bg-card flex flex-col overflow-hidden rounded-lg border", railCollapsed && "md:hidden")}>
          <div className="flex flex-col gap-2 border-b p-2">
            <div className="flex items-center gap-1.5">
              <Button size="sm" className="min-w-0 flex-1" onClick={() => selectConversation(null)}>
                <PlusIcon /> {t("New conversation")}
              </Button>
              <Button type="button" size="icon-sm" variant="ghost" className="hidden shrink-0 text-muted-foreground md:inline-flex" onClick={() => setRailCollapsed(true)} aria-label={t("Collapse")} title={t("Collapse")}>
                <PanelLeftCloseIcon />
              </Button>
            </div>
            <Select value={agentFilter === null ? "all" : `agent:${agentFilter}`} onValueChange={(v) => changeAgentFilter(v === "all" ? null : v.slice(6))} disabled={bulkDeleting}>
              <SelectTrigger size="sm" className="w-full min-w-0" aria-label={t("Filter conversations by agent")}>
                <Bot /><SelectValue placeholder={t("All agents")} />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value="all">{t("All agents")}</SelectItem>
                  {agentFilterOptions.map((a) => <SelectItem key={a.key} value={`agent:${a.key}`}>{a.name} ({a.count})</SelectItem>)}
                </SelectGroup>
              </SelectContent>
            </Select>
            {convs.length > 0 && (selectionMode ? (
              <div className="flex items-center gap-2 px-1">
                <Checkbox
                  checked={headerChecked}
                  onCheckedChange={(c) => setSelectedConversationIds(c === true ? new Set(filteredConversations.map((x) => x.id)) : new Set())}
                  aria-label={t("Select all conversations matching the current filter")}
                  disabled={!filteredConversations.length || bulkDeleting}
                />
                <span className="text-muted-foreground min-w-0 flex-1 text-xs tabular-nums">
                  {selectedCount > 0 ? t("{count} selected", { count: selectedCount }) : conversationCountLabel}
                </span>
                {selectedCount > 0 && (
                  <Button size="sm" variant="destructive" disabled={bulkDeleting} onClick={() => setBulkDeleteOpen(true)}>
                    <Trash2Icon data-icon="inline-start" />{t("Delete")}
                  </Button>
                )}
                <Button size="sm" variant="ghost" onClick={() => { setSelectionMode(false); setSelectedConversationIds(new Set()); }}>{t("Done")}</Button>
              </div>
            ) : (
              <div className="flex items-center gap-2 px-1">
                <span className="text-muted-foreground min-w-0 flex-1 text-xs tabular-nums">{conversationCountLabel}</span>
                <Button size="sm" variant="ghost" className="text-muted-foreground" onClick={() => setSelectionMode(true)} disabled={!filteredConversations.length}>
                  <ListChecksIcon data-icon="inline-start" />{t("Select")}
                </Button>
              </div>
            ))}
          </div>
          <ScrollArea key={agentFilter === null ? "all" : `agent:${agentFilter}`} type="auto" className="min-h-0 min-w-0 flex-1 [&_[data-slot=scroll-area-viewport]>div]:block!">
            <div className="flex min-w-0 flex-col gap-0.5 p-2">
              {!filteredConversations.length && (
                <p className="text-muted-foreground px-2 py-6 text-center text-xs">
                  {agentFilter === null ? t("No conversations yet") : t("No conversations for this agent")}
                </p>
              )}
              {pinnedConversations.map((c) => renderConv(c, true))}
              {agentGroups.map((group) => {
                const collapsed = collapsedAgents.has(group.key);
                return (
                  <React.Fragment key={group.key}>
                    <AgentGroupHeader group={group} collapsed={collapsed} hasActive={group.conversations.some((c) => c.id === selectedId)} onToggle={toggleAgentCollapsed} />
                    {!collapsed && group.conversations.map((c) => renderConv(c, false))}
                  </React.Fragment>
                );
              })}
              {visibleConversationCount < filteredConversations.length && (
                <Button type="button" variant="ghost" size="sm" className="mt-1 w-full" onClick={() => setVisibleConversationCount((n) => n + CONVERSATION_LIST_PAGE)}>
                  {t("Load more")}
                </Button>
              )}
            </div>
          </ScrollArea>
        </div>

        <div className="bg-card relative flex min-w-0 flex-col overflow-hidden rounded-lg border">
          {railCollapsed && !selected && (
            <Button type="button" size="icon-xs" variant="outline" className="absolute top-2 left-2 z-20 hidden bg-background/90 text-muted-foreground backdrop-blur md:inline-flex" onClick={() => setRailCollapsed(false)} aria-label={t("Expand")} title={t("Expand")}>
              <PanelLeftOpenIcon />
            </Button>
          )}
          {selected ? (
            <ChatView
              key={selected.id} conv={selected} agents={agents} profiles={profiles}
              initial={pendingByConv[selected.id]}
              onInitialConsumed={() => {
                const id = selected.id;
                setPendingByConv((prev) => { if (!(id in prev)) return prev; const next = { ...prev }; delete next[id]; return next; });
              }}
              onTitleMaybeChanged={reloadConvs} onConvUpdated={reloadConvs}
              leadingControl={railCollapsed ? (
                <Button type="button" size="icon-xs" variant="ghost" className="-ml-1 hidden shrink-0 text-muted-foreground md:inline-flex" onClick={() => setRailCollapsed(false)} aria-label={t("Expand")} title={t("Expand")}>
                  <PanelLeftOpenIcon />
                </Button>
              ) : undefined}
            />
          ) : sourceRequested ? (
            <div role="status" className="p-6 text-sm text-muted-foreground">
              {convsLoaded ? t("The conversation has been deleted") : t("Loading the conversation…")}
            </div>
          ) : (
            <DraftChat
              agents={chatAgents} profiles={profiles} profilesLoaded={profilesLoaded}
              onStarted={(c, pending) => {
                if (agentFilter !== null && agentFilter !== c.agent_key) changeAgentFilter(null);
                if (pending) setPendingByConv((p) => ({ ...p, [c.id]: pending }));
                setConvs((prev) => {
                  if (prev.some((i) => i.id === c.id)) return prev;
                  const idx = prev.findIndex((i) => !conversationIsPinned(i));
                  const at = idx < 0 ? prev.length : idx;
                  return [...prev.slice(0, at), c, ...prev.slice(at)];
                });
                setSelectedId(c.id);
                void reloadConvs();
              }}
            />
          )}
        </div>
      </div>

      <ConfirmDialog
        open={bulkDeleteOpen} onOpenChange={setBulkDeleteOpen}
        title={t("Delete {count} selected conversations?", { count: selectedCount })}
        description={t("Conversation messages and execution records will be deleted with them. This action cannot be undone.")}
        cancelLabel={t("Cancel")} destructive busy={bulkDeleting} disabled={selectedCount === 0}
        confirmLabel={<>{bulkDeleting && <Loader2Icon data-icon="inline-start" className="animate-spin" />}{bulkDeleting ? t("Deleting") : t("Confirm delete")}</>}
        onConfirm={deleteSelectedConversations}
      />
    </div>
  );
}
