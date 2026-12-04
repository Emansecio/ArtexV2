"use client";

import * as React from "react";
import { toast } from "sonner";
import {
  ActivityIcon,
  AlertTriangleIcon,
  ChevronDownIcon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  SearchIcon,
  ServerIcon,
  Trash2Icon,
  ZapIcon,
} from "lucide-react";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { toneClasses } from "@/lib/status";
import type { Agent, MCPCallResult, MCPServer, MCPTool } from "@/lib/types";
import { cn } from "@/lib/utils";

type Transport = "stdio" | "http" | "sse";
type FormState = {
  name: string;
  transport: Transport;
  command: string;
  args: string;
  url: string;
  env: string;
  insecure: boolean;
  timeoutSeconds: string;
};
const emptyForm: FormState = {
  name: "",
  transport: "stdio",
  command: "",
  args: "",
  url: "",
  env: "",
  insecure: false,
  timeoutSeconds: "",
};

// Shell-quote-aware argument parser so paths with spaces survive editing.
function parseShellArgs(text: string): string[] {
  const out: string[] = [];
  let cur = "";
  let quote: '"' | "'" | null = null;
  let escaping = false;
  let hasToken = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (escaping) {
      cur += ch;
      escaping = false;
      hasToken = true;
      continue;
    }
    if (ch === "\\" && quote !== "'") {
      escaping = true;
      hasToken = true;
      continue;
    }
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        cur += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      hasToken = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (hasToken) {
        out.push(cur);
        cur = "";
        hasToken = false;
      }
      continue;
    }
    cur += ch;
    hasToken = true;
  }
  if (hasToken) out.push(cur);
  return out;
}

function formatShellArgs(args: string[] | undefined): string {
  return (args ?? [])
    .map((arg) => {
      if (!arg) return '""';
      if (/[\s"'\\]/.test(arg)) return `"${arg.replace(/(["\\])/g, "\\$1")}"`;
      return arg;
    })
    .join(" ");
}

interface SchemaParamRow {
  name: string;
  type: string;
  required: boolean;
  description: string;
  enumValues?: string[];
}

function extractSchemaParams(schema?: Record<string, unknown>): SchemaParamRow[] {
  if (!schema || typeof schema !== "object") return [];
  const props = schema.properties as Record<string, Record<string, unknown>> | undefined;
  if (!props || typeof props !== "object") return [];
  const reqSet = new Set(Array.isArray(schema.required) ? schema.required.map(String) : []);
  return Object.entries(props).map(([name, spec]) => {
    let type = typeof spec?.type === "string" ? spec.type : "any";
    let enumValues: string[] | undefined;
    if (Array.isArray(spec?.enum)) {
      enumValues = spec.enum.map(String);
    } else if (Array.isArray(spec?.anyOf)) {
      const types = new Set<string>();
      for (const opt of spec.anyOf as Record<string, unknown>[]) {
        if (typeof opt?.type === "string") types.add(opt.type);
        if (Array.isArray(opt?.enum)) {
          enumValues = opt.enum.map(String);
        }
      }
      if (types.size > 0) type = [...types].join(" | ");
    }
    return {
      name,
      type,
      required: reqSet.has(name),
      description: typeof spec?.description === "string" ? spec.description : "",
      enumValues,
    };
  });
}

function buildSampleArguments(schema?: Record<string, unknown>): string {
  const params = extractSchemaParams(schema);
  const sample: Record<string, unknown> = {};
  for (const p of params) {
    if (!p.required) continue;
    if (p.enumValues && p.enumValues.length > 0) sample[p.name] = p.enumValues[0];
    else if (p.type.includes("integer") || p.type.includes("number")) sample[p.name] = 0;
    else if (p.type.includes("boolean")) sample[p.name] = false;
    else if (p.type.includes("array")) sample[p.name] = [];
    else if (p.type.includes("object")) sample[p.name] = {};
    else sample[p.name] = "";
  }
  return JSON.stringify(sample, null, 2);
}

function getRuntimeBadge(s: MCPServer): { label: string; className: string } {
  const rt = s.runtime;
  if (rt?.circuit_state === "open") {
    const secs = Math.max(1, Math.ceil((rt.retry_after_ms ?? 0) / 1000));
    return {
      label: t("Circuit open ({secs}s)", { secs }),
      className: toneClasses.red,
    };
  }
  if (rt?.state === "connected") {
    return {
      label: rt.in_flight > 0 ? t("Connected ({n} active)", { n: rt.in_flight }) : t("Connected"),
      className: toneClasses.green,
    };
  }
  if (rt?.circuit_state === "half_open") {
    return { label: t("Recovering"), className: toneClasses.amber };
  }
  if (rt?.state === "error" || s.last_connect_ok === false) {
    return { label: t("Error"), className: toneClasses.red };
  }
  if (s.last_connect_ok === true) {
    return {
      label: t("ok {time}", {
        time: s.last_connect_at ? new Date(s.last_connect_at).toLocaleTimeString(intlLocale) : "",
      }),
      className: toneClasses.slate,
    };
  }
  return { label: t("not connected yet"), className: toneClasses.neutral };
}

export default function MCPPage() {
  const [servers, setServers] = React.useState<MCPServer[]>([]);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [visibility, setVisibility] = React.useState<Record<number, string[]>>({});

  const [open, setOpen] = React.useState(false);
  const [editingId, setEditingId] = React.useState<number | null>(null);
  const editing = React.useMemo(
    () => (editingId === null ? null : (servers.find((s) => s.id === editingId) ?? null)),
    [editingId, servers],
  );
  const editingIdRef = React.useRef<number | null>(null);
  editingIdRef.current = editingId;
  const toolsReqSeqRef = React.useRef(0);
  const [tab, setTab] = React.useState<"config" | "tools">("config");
  const [form, setForm] = React.useState<FormState>(emptyForm);
  const [saving, setSaving] = React.useState(false);
  const [tools, setTools] = React.useState<MCPTool[]>([]);
  const [toolsLoading, setToolsLoading] = React.useState(false);
  const [refreshing, setRefreshing] = React.useState(false);
  const [testingId, setTestingId] = React.useState<number | null>(null);
  const [resettingId, setResettingId] = React.useState<number | null>(null);

  // Tools tab search + interactive tool runner
  const [toolSearch, setToolSearch] = React.useState("");
  const [activeRunnerTool, setActiveRunnerTool] = React.useState<string | null>(null);
  const [runnerArgs, setRunnerArgs] = React.useState("{}");
  const [runnerBusy, setRunnerBusy] = React.useState(false);
  const [runnerResult, setRunnerResult] = React.useState<MCPCallResult | null>(null);

  React.useEffect(() => {
    return () => {
      toolsReqSeqRef.current += 1;
    };
  }, []);

  const loadSeqRef = React.useRef(0);

  const load = React.useCallback(() => {
    const seq = ++loadSeqRef.current;
    api
      .agents()
      .then((items) => {
        if (seq === loadSeqRef.current) setAgents(items);
      })
      .catch(() => {});
    api
      .mcpServers()
      .then(async (ss) => {
        if (seq !== loadSeqRef.current) return;
        setServers(ss);
        const results = await Promise.allSettled(
          ss.map((s) => api.resourceVisibility("mcp", s.id).then((ids) => [s.id, ids] as const)),
        );
        if (seq !== loadSeqRef.current) return;
        setVisibility((prev) => {
          const next: Record<number, string[]> = {};
          for (let i = 0; i < ss.length; i++) {
            const r = results[i];
            const id = ss[i].id;
            if (r.status === "fulfilled") {
              next[id] = r.value[1];
            } else if (prev[id] !== undefined) {
              next[id] = prev[id];
            }
          }
          return next;
        });
      })
      .catch(() => {});
  }, []);

  React.useEffect(() => {
    load();
    return () => {
      loadSeqRef.current += 1;
    };
  }, [load]);

  function setF(patch: Partial<FormState>) {
    setForm((f) => ({ ...f, ...patch }));
  }

  function parseEnv(text: string): Record<string, string> {
    const out: Record<string, string> = {};
    for (const line of text.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const idx = trimmed.indexOf("=");
      if (idx > 0) {
        const key = trimmed.slice(0, idx).trim();
        if (key) out[key] = trimmed.slice(idx + 1).trim();
      }
    }
    return out;
  }

  function envToText(env: Record<string, string> | undefined): string {
    return Object.entries(env ?? {})
      .map(([k, v]) => `${k}=${v}`)
      .join("\n");
  }

  function openAdd() {
    toolsReqSeqRef.current += 1;
    editingIdRef.current = null;
    setEditingId(null);
    setForm(emptyForm);
    setTools([]);
    setToolsLoading(false);
    setRefreshing(false);
    setToolSearch("");
    setActiveRunnerTool(null);
    setRunnerResult(null);
    setTab("config");
    setOpen(true);
  }

  function openEdit(s: MCPServer, initialTab: "config" | "tools" = "config") {
    toolsReqSeqRef.current += 1;
    editingIdRef.current = s.id;
    setEditingId(s.id);
    setForm({
      name: s.name,
      transport: s.transport,
      command: s.command ?? "",
      args: formatShellArgs(s.args),
      url: s.url ?? "",
      env: envToText(s.env),
      insecure: s.insecure ?? false,
      timeoutSeconds: s.timeout_seconds ? String(s.timeout_seconds) : "",
    });
    setTools([]);
    setRefreshing(false);
    setToolSearch("");
    setActiveRunnerTool(null);
    setRunnerResult(null);
    setTab(initialTab);
    setOpen(true);
    void loadTools(s.id);
  }

  async function loadTools(id: number) {
    const seq = ++toolsReqSeqRef.current;
    setToolsLoading(true);
    try {
      const found = await api.mcpTools(id);
      if (seq !== toolsReqSeqRef.current || editingIdRef.current !== id) return;
      setTools(found);
    } catch {
      if (seq !== toolsReqSeqRef.current || editingIdRef.current !== id) return;
      setTools([]);
    } finally {
      if (seq === toolsReqSeqRef.current && editingIdRef.current === id) {
        setToolsLoading(false);
      }
    }
  }

  async function saveForm() {
    if (!form.name.trim()) {
      toast.error(t("Please fill in the name"));
      return;
    }
    if (form.transport === "stdio" && !form.command.trim()) {
      toast.error(t("Please fill in the command"));
      return;
    }
    if (form.transport !== "stdio" && !form.url.trim()) {
      toast.error(t("Please fill in the remote URL"));
      return;
    }
    const target = editing;
    setSaving(true);
    try {
      const timeoutVal =
        Number.isFinite(Number(form.timeoutSeconds)) && Number(form.timeoutSeconds) > 0
          ? { timeout_seconds: Number(form.timeoutSeconds) }
          : {};
      const base =
        form.transport !== "stdio"
          ? {
              transport: form.transport,
              url: form.url.trim(),
              command: "",
              args: [] as string[],
              env: parseEnv(form.env),
              insecure: form.insecure,
              ...timeoutVal,
            }
          : {
              transport: "stdio" as const,
              command: form.command.trim(),
              args: form.args.trim() ? parseShellArgs(form.args.trim()) : [],
              env: parseEnv(form.env),
              insecure: false,
              ...timeoutVal,
            };
      await api.saveMcpServer({
        ...(target ? { id: target.id } : {}),
        name: form.name.trim(),
        enabled: target ? target.enabled : true,
        ...base,
      });
      toast.success(target ? t("Saved") : t("MCP server added"));
      if (!target) setOpen(false);
      load();
    } catch (e) {
      toast.error(t("Save failed: {error}", { error: (e as Error).message }));
    } finally {
      setSaving(false);
    }
  }

  async function refreshTools() {
    if (!editing) return;
    const serverId = editing.id;
    const seq = ++toolsReqSeqRef.current;
    setToolsLoading(false);
    setRefreshing(true);
    try {
      const found = await api.refreshMcpServer(serverId);
      if (seq !== toolsReqSeqRef.current || editingIdRef.current !== serverId) return;
      setTools(found);
      toast.success(t("Found {count} tools", { count: found.length }));
      load();
    } catch (e) {
      if (seq !== toolsReqSeqRef.current || editingIdRef.current !== serverId) return;
      toast.error(t("Refresh failed: {error}", { error: (e as Error).message }));
    } finally {
      if (seq === toolsReqSeqRef.current && editingIdRef.current === serverId) {
        setRefreshing(false);
      }
    }
  }

  async function testServer(s: MCPServer) {
    if (testingId !== null) return;
    setTestingId(s.id);
    try {
      const res = await api.testMcpServer(s.id);
      if (res.ok) {
        toast.success(
          t("{name} healthy ({ms}ms, {count} tools)", {
            name: s.name,
            ms: res.latency_ms,
            count: res.tool_count,
          }),
        );
        if (editingIdRef.current === s.id && res.tools) {
          setTools(res.tools);
        }
      } else {
        toast.error(t("Connection test failed: {error}", { error: res.error || t("connect failed") }));
      }
      load();
    } catch (e) {
      toast.error(t("Connection test failed: {error}", { error: (e as Error).message }));
    } finally {
      setTestingId(null);
    }
  }

  async function resetCircuit(s: MCPServer) {
    if (resettingId !== null) return;
    setResettingId(s.id);
    try {
      await api.resetMcpCircuit(s.id);
      toast.success(t("Circuit reset for {name}", { name: s.name }));
      load();
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    } finally {
      setResettingId(null);
    }
  }

  async function runToolTest(tool: MCPTool) {
    if (!editing || runnerBusy) return;
    let parsed: unknown = {};
    try {
      parsed = runnerArgs.trim() ? JSON.parse(runnerArgs) : {};
    } catch (e) {
      toast.error(t("Invalid JSON arguments: {error}", { error: (e as Error).message }));
      return;
    }
    setRunnerBusy(true);
    setRunnerResult(null);
    try {
      const res = await api.callMcpTool(editing.id, tool.name, parsed);
      setRunnerResult(res);
      load();
    } catch (e) {
      setRunnerResult({ output: (e as Error).message, is_error: true, duration_ms: 0 });
    } finally {
      setRunnerBusy(false);
    }
  }

  async function removeServer(s: MCPServer) {
    try {
      await api.deleteMcpServer(s.id);
      toast.success(t("Deleted: {name}", { name: s.name }));
      toolsReqSeqRef.current += 1;
      editingIdRef.current = null;
      setEditingId(null);
      setTools([]);
      setToolsLoading(false);
      setRefreshing(false);
      setOpen(false);
      load();
    } catch (e) {
      toast.error(t("Delete failed: {error}", { error: (e as Error).message }));
    }
  }

  async function toggleEnabled(s: MCPServer) {
    try {
      await api.saveMcpServer({ ...s, enabled: !s.enabled });
      load();
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    }
  }

  async function toggleVisibility(serverId: number, agentId: string, agentName: string) {
    const on = (visibility[serverId] ?? []).includes(agentId);
    try {
      await api.toggleVisibility(agentId, "mcp", serverId, !on);
      loadSeqRef.current += 1;
      toast.success(
        on
          ? t('Revoked visibility from "{agent}"', { agent: agentName })
          : t('Granted visibility to "{agent}"', { agent: agentName }),
      );
      load();
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    }
  }

  const filteredTools = React.useMemo(() => {
    const q = toolSearch.trim().toLowerCase();
    if (!q) return tools;
    return tools.filter(
      (tool) => tool.name.toLowerCase().includes(q) || (tool.description ?? "").toLowerCase().includes(q),
    );
  }, [toolSearch, tools]);

  function renderForm() {
    const activeError = editing?.runtime?.last_error || editing?.last_connect_err;
    const instructions = editing?.runtime?.instructions || editing?.instructions;
    return (
      <div className="grid gap-4 py-4">
        {editing && (
          <div className="flex flex-col gap-2 rounded-lg border bg-muted/20 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                {(() => {
                  const rb = getRuntimeBadge(editing);
                  return (
                    <span className={cn("inline-flex items-center rounded-md border px-2 py-0.5 font-medium", rb.className)}>
                      {rb.label}
                    </span>
                  );
                })()}
                {editing.runtime?.protocol && (
                  <Badge variant="outline" className="font-mono text-[11px]">
                    MCP {editing.runtime.protocol}
                  </Badge>
                )}
              </div>
              <div className="flex items-center gap-1.5">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={testingId === editing.id}
                  onClick={() => void testServer(editing)}
                >
                  <ZapIcon className={cn("size-3.5", testingId === editing.id && "animate-pulse")} />
                  {t("Test connection")}
                </Button>
                {(editing.runtime?.circuit_state === "open" || editing.last_connect_ok === false) && (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={resettingId === editing.id}
                    onClick={() => void resetCircuit(editing)}
                  >
                    <RotateCcwIcon className="size-3.5" />
                    {t("Reset circuit")}
                  </Button>
                )}
              </div>
            </div>
            {editing.runtime && (editing.runtime.total_calls > 0 || editing.runtime.reconnects > 0) && (
              <div className="grid grid-cols-4 gap-2 pt-1 text-xs">
                <div className="rounded bg-background px-2 py-1">
                  <div className="text-muted-foreground text-[11px]">{t("Calls")}</div>
                  <div className="font-mono font-medium tabular-nums">{editing.runtime.total_calls}</div>
                </div>
                <div className="rounded bg-background px-2 py-1">
                  <div className="text-muted-foreground text-[11px]">{t("Errors")}</div>
                  <div className="font-mono font-medium tabular-nums">
                    {editing.runtime.error_count}
                    {editing.runtime.timeout_count > 0 ? ` (${editing.runtime.timeout_count} TO)` : ""}
                  </div>
                </div>
                <div className="rounded bg-background px-2 py-1">
                  <div className="text-muted-foreground text-[11px]">p50 / p95</div>
                  <div className="font-mono font-medium tabular-nums">
                    {editing.runtime.p50_ms} / {editing.runtime.p95_ms}ms
                  </div>
                </div>
                <div className="rounded bg-background px-2 py-1">
                  <div className="text-muted-foreground text-[11px]">{t("Reconnects")}</div>
                  <div className="font-mono font-medium tabular-nums">{editing.runtime.reconnects}</div>
                </div>
              </div>
            )}
            {activeError && (
              <Alert variant="destructive" className="py-2">
                <AlertTriangleIcon className="size-4" />
                <AlertDescription className="max-h-28 overflow-auto font-mono text-xs break-all whitespace-pre-wrap">
                  {activeError}
                </AlertDescription>
              </Alert>
            )}
            {instructions && (
              <div className="rounded bg-background/80 px-2.5 py-2 text-xs text-muted-foreground">
                <span className="font-medium text-foreground">{t("Server instructions")}: </span>
                {instructions}
              </div>
            )}
          </div>
        )}

        <div className="grid gap-2">
          <Label>{t("Transport")}</Label>
          <div className="flex gap-2">
            <Button
              type="button"
              variant={form.transport === "stdio" ? "default" : "outline"}
              onClick={() => setF({ transport: "stdio" })}
            >
              {t("stdio (local)")}
            </Button>
            <Button
              type="button"
              variant={form.transport === "http" ? "default" : "outline"}
              onClick={() => setF({ transport: "http" })}
            >
              {t("http (remote)")}
            </Button>
            <Button
              type="button"
              variant={form.transport === "sse" ? "default" : "outline"}
              onClick={() => setF({ transport: "sse" })}
            >
              {t("sse (legacy)")}
            </Button>
          </div>
        </div>
        <div className="grid gap-2">
          <Label htmlFor="m-name">{t("Name")}</Label>
          <Input
            id="m-name"
            placeholder="filesystem"
            value={form.name}
            onChange={(e) => setF({ name: e.target.value })}
          />
        </div>
        {form.transport === "stdio" ? (
          <>
            <div className="grid gap-2">
              <Label htmlFor="m-cmd">{t("Command")}</Label>
              <Input
                id="m-cmd"
                className="font-mono"
                placeholder="npx"
                value={form.command}
                onChange={(e) => setF({ command: e.target.value })}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="m-args">{t("Arguments (supports quotes for spaces)")}</Label>
              <Input
                id="m-args"
                className="font-mono"
                placeholder='-y @modelcontextprotocol/server-filesystem "/path with spaces"'
                value={form.args}
                onChange={(e) => setF({ args: e.target.value })}
              />
            </div>
          </>
        ) : (
          <div className="grid gap-2">
            <Label htmlFor="m-url">{t("Remote URL")}</Label>
            <Input
              id="m-url"
              className="font-mono"
              placeholder="https://mcp.example.com/mcp"
              value={form.url}
              onChange={(e) => setF({ url: e.target.value })}
            />
            <label className="flex items-center gap-2 text-sm">
              <Checkbox
                checked={form.insecure}
                onCheckedChange={(v) => setF({ insecure: v === true })}
              />
              {t("Skip TLS certificate verification (self-signed certs)")}
            </label>
          </div>
        )}
        <div className="grid gap-2">
          <Label htmlFor="m-timeout">{t("Request timeout (seconds, default 120)")}</Label>
          <Input
            id="m-timeout"
            type="number"
            min={5}
            placeholder="120"
            value={form.timeoutSeconds}
            onChange={(e) => setF({ timeoutSeconds: e.target.value })}
          />
        </div>
        <div className="grid gap-2">
          <Label htmlFor="m-env">
            {form.transport !== "stdio"
              ? t("Request headers (one KEY=VALUE per line, e.g. Authorization=Bearer xxx)")
              : t("Environment variables (one KEY=VALUE per line)")}
          </Label>
          <Textarea
            id="m-env"
            className="font-mono"
            placeholder={
              form.transport !== "stdio" ? "Authorization=Bearer xxxx" : "API_KEY=xxxx\nFOO=bar"
            }
            value={form.env}
            onChange={(e) => setF({ env: e.target.value })}
          />
        </div>
      </div>
    );
  }

  function renderTools() {
    return (
      <div className="flex flex-col gap-3 py-4">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative flex-1 min-w-[12rem]">
            <SearchIcon className="text-muted-foreground pointer-events-none absolute top-2.5 left-2.5 size-3.5" />
            <Input
              value={toolSearch}
              onChange={(e) => setToolSearch(e.target.value)}
              placeholder={t("Search tools by name or description")}
              className="h-8 pl-8 text-xs"
            />
          </div>
          <span className="text-muted-foreground text-xs tabular-nums">
            {t("{count} tools", { count: filteredTools.length })}
          </span>
          <Button size="sm" variant="outline" disabled={refreshing} onClick={refreshTools}>
            <RefreshCwIcon className={cn("size-3.5", refreshing && "animate-spin")} /> {t("Refresh")}
          </Button>
        </div>

        {toolsLoading ? (
          <p className="text-muted-foreground text-sm">{t("Loading…")}</p>
        ) : tools.length === 0 ? (
          <p className="text-muted-foreground text-sm">{t("No tools discovered yet; click refresh to fetch again.")}</p>
        ) : filteredTools.length === 0 ? (
          <p className="text-muted-foreground text-sm">{t("No tools match your search.")}</p>
        ) : (
          <div className="flex flex-col gap-2.5">
            {filteredTools.map((tool) => {
              const params = extractSchemaParams(tool.input_schema);
              const isRunnerOpen = activeRunnerTool === tool.name;
              const ann = tool.annotations;
              return (
                <div key={tool.name} className="rounded-lg border p-3">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <code className="break-all font-mono text-xs font-semibold">{tool.name}</code>
                        {ann?.readOnlyHint && (
                          <span className={cn("rounded border px-1.5 py-0 text-[10px] font-medium", toneClasses.green)}>
                            {t("Read-only")}
                          </span>
                        )}
                        {ann?.idempotentHint && (
                          <span className={cn("rounded border px-1.5 py-0 text-[10px] font-medium", toneClasses.blue)}>
                            {t("Idempotent")}
                          </span>
                        )}
                        {ann?.destructiveHint && (
                          <span className={cn("rounded border px-1.5 py-0 text-[10px] font-medium", toneClasses.red)}>
                            {t("Destructive")}
                          </span>
                        )}
                      </div>
                      {tool.description && (
                        <p className="text-muted-foreground mt-1 text-xs leading-relaxed">
                          {tool.description}
                        </p>
                      )}
                    </div>
                    <Button
                      type="button"
                      size="sm"
                      variant={isRunnerOpen ? "secondary" : "outline"}
                      className="h-7 shrink-0 text-xs"
                      onClick={() => {
                        if (isRunnerOpen) {
                          setActiveRunnerTool(null);
                          setRunnerResult(null);
                        } else {
                          setActiveRunnerTool(tool.name);
                          setRunnerArgs(buildSampleArguments(tool.input_schema));
                          setRunnerResult(null);
                        }
                      }}
                    >
                      <PlayIcon className="size-3" />
                      {t("Test tool")}
                    </Button>
                  </div>

                  {params.length > 0 && (
                    <details className="mt-2">
                      <summary className="flex cursor-pointer items-center gap-1 text-xs text-muted-foreground hover:text-foreground">
                        <ChevronDownIcon className="size-3" />
                        {t("Parameters ({count})", { count: params.length })}
                      </summary>
                      <div className="mt-1.5 overflow-x-auto rounded border bg-muted/20 text-xs">
                        {params.map((p) => (
                          <div
                            key={p.name}
                            className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 border-b px-2.5 py-1.5 last:border-b-0"
                          >
                            <code className="font-mono font-medium">
                              {p.name}
                              {p.required && <span className="text-destructive">*</span>}
                            </code>
                            <span className="rounded bg-muted px-1 py-0 font-mono text-[11px] text-muted-foreground">
                              {p.type}
                            </span>
                            {p.enumValues && p.enumValues.length > 0 && (
                              <span className="font-mono text-[11px] text-muted-foreground">
                                [{p.enumValues.slice(0, 6).join(", ")}
                                {p.enumValues.length > 6 ? ", ..." : ""}]
                              </span>
                            )}
                            {p.description && (
                              <span className="w-full text-[11px] text-muted-foreground">{p.description}</span>
                            )}
                          </div>
                        ))}
                      </div>
                    </details>
                  )}

                  {isRunnerOpen && (
                    <div className="mt-2.5 flex flex-col gap-2 rounded-md border bg-muted/30 p-2.5">
                      <Label className="text-xs">{t("JSON arguments")}</Label>
                      <Textarea
                        rows={4}
                        className="font-mono text-xs"
                        value={runnerArgs}
                        onChange={(e) => setRunnerArgs(e.target.value)}
                      />
                      <div className="flex items-center gap-2">
                        <Button
                          type="button"
                          size="sm"
                          disabled={runnerBusy}
                          onClick={() => void runToolTest(tool)}
                        >
                          <PlayIcon className="size-3.5" />
                          {runnerBusy ? t("Running…") : t("Run tool")}
                        </Button>
                        {runnerResult && (
                          <span className="text-xs text-muted-foreground tabular-nums">
                            {runnerResult.is_error ? t("Error") : t("OK")} · {runnerResult.duration_ms}ms
                          </span>
                        )}
                      </div>
                      {runnerResult && (
                        <pre
                          className={cn(
                            "max-h-56 overflow-auto rounded border p-2 font-mono text-[11px] whitespace-pre-wrap break-all",
                            runnerResult.is_error
                              ? "border-destructive/40 bg-destructive/5 text-destructive"
                              : "bg-background",
                          )}
                        >
                          {runnerResult.output || t("(empty output)")}
                        </pre>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">MCP</h1>
        <p className="text-muted-foreground text-sm">{t("External MCP tool servers · visibility granted per agent")}</p>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3">
        <button
          type="button"
          onClick={openAdd}
          className="text-foreground/70 border-foreground/40 hover:bg-muted/60 hover:shadow-sm flex min-h-[140px] flex-col items-center justify-center gap-2 rounded-xl border border-dashed transition"
        >
          <PlusIcon className="size-6" />
          <span className="text-sm">{t("Add MCP")}</span>
        </button>

        {servers.map((s) => {
          const rb = getRuntimeBadge(s);
          const rt = s.runtime;
          const errText = rt?.last_error || s.last_connect_err;
          return (
            <Card
              key={s.id}
              onClick={() => openEdit(s)}
              className="hover:border-primary/60 cursor-pointer gap-3 transition hover:shadow-sm"
            >
              <CardHeader className="pb-0">
                <div className="flex flex-wrap items-center gap-2">
                  <ServerIcon className="text-muted-foreground size-4 shrink-0" />
                  <CardTitle className="truncate text-base">{s.name}</CardTitle>
                  <Badge variant="outline" className="uppercase" lang="en">
                    {s.transport}
                  </Badge>
                  <span
                    className={cn(
                      "inline-flex items-center whitespace-nowrap rounded-md border px-2 py-0.5 text-xs font-medium",
                      rb.className,
                    )}
                  >
                    {rb.label}
                  </span>
                  {rt?.protocol && (
                    <Badge variant="outline" className="font-mono text-[10px]">
                      {rt.protocol}
                    </Badge>
                  )}
                  <div className="ml-auto flex items-center gap-1.5" onClick={(e) => e.stopPropagation()}>
                    <Button
                      size="icon"
                      variant="ghost"
                      className="size-7"
                      title={t("Test connection")}
                      aria-label={t("Test connection")}
                      disabled={testingId === s.id}
                      onClick={() => void testServer(s)}
                    >
                      <ZapIcon className={cn("size-3.5", testingId === s.id && "animate-pulse")} />
                    </Button>
                    {(rt?.circuit_state === "open" || s.last_connect_ok === false) && (
                      <Button
                        size="icon"
                        variant="ghost"
                        className="size-7"
                        title={t("Reset circuit")}
                        aria-label={t("Reset circuit")}
                        disabled={resettingId === s.id}
                        onClick={() => void resetCircuit(s)}
                      >
                        <RotateCcwIcon className="size-3.5" />
                      </Button>
                    )}
                    <Switch
                      checked={s.enabled}
                      onCheckedChange={() => toggleEnabled(s)}
                      aria-label={t("Enable")}
                    />
                    <Button
                      size="icon"
                      variant="outline"
                      className="size-7"
                      aria-label={t("Delete")}
                      onClick={() => removeServer(s)}
                    >
                      <Trash2Icon className="text-destructive size-3.5" />
                    </Button>
                  </div>
                </div>
              </CardHeader>
              <CardContent className="grid gap-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
                  <span>
                    {s.tools && s.tools.length > 0
                      ? t("{count} tools", { count: s.tools.length })
                      : t("No tools discovered yet")}
                  </span>
                  {rt && rt.total_calls > 0 && (
                    <span className="inline-flex items-center gap-1.5 font-mono tabular-nums">
                      <ActivityIcon className="size-3" />
                      {rt.total_calls} {t("calls")}
                      {rt.error_count > 0 ? ` · ${rt.error_count} err` : ""}
                      {rt.p50_ms > 0 ? ` · p50 ${rt.p50_ms}ms` : ""}
                      {rt.p95_ms > 0 ? ` / p95 ${rt.p95_ms}ms` : ""}
                    </span>
                  )}
                </div>

                {errText && (
                  <div
                    className="rounded-md border border-destructive/30 bg-destructive/5 px-2.5 py-1.5 font-mono text-[11px] text-destructive break-all line-clamp-2"
                    title={errText}
                  >
                    {errText}
                  </div>
                )}

                <div className="grid gap-1.5" onClick={(e) => e.stopPropagation()}>
                  <span className="text-muted-foreground text-xs">{t("Visibility (granted per agent)")}</span>
                  <div className="flex flex-wrap gap-x-4 gap-y-1.5">
                    {agents.map((a) => (
                      <label key={a.key} className="flex items-center gap-1.5 text-xs">
                        <Checkbox
                          checked={(visibility[s.id] ?? []).includes(a.id)}
                          onCheckedChange={() => toggleVisibility(s.id, a.id, a.name)}
                        />
                        {a.name}
                      </label>
                    ))}
                  </div>
                </div>
              </CardContent>
            </Card>
          );
        })}
      </div>

      <Sheet
        open={open}
        onOpenChange={(nextOpen) => {
          if (!nextOpen) {
            toolsReqSeqRef.current += 1;
            setToolsLoading(false);
            setRefreshing(false);
            setActiveRunnerTool(null);
            setRunnerResult(null);
          }
          setOpen(nextOpen);
        }}
      >
        <SheetContent side="right" className="w-full data-[side=right]:sm:max-w-2xl">
          <SheetHeader>
            <SheetTitle>{editing ? editing.name : t("Add MCP server")}</SheetTitle>
            <SheetDescription>
              {t("stdio (local process), http (Streamable HTTP), or sse (legacy)")}
            </SheetDescription>
          </SheetHeader>

          {editing ? (
            <Tabs
              value={tab}
              onValueChange={(v) => setTab(v as "config" | "tools")}
              className="flex min-h-0 flex-1 flex-col px-4"
            >
              <TabsList>
                <TabsTrigger value="config">{t("Config")}</TabsTrigger>
                <TabsTrigger value="tools">
                  {tools.length ? t("Tools ({count})", { count: tools.length }) : t("Tools")}
                </TabsTrigger>
              </TabsList>
              <TabsContent value="config" className="min-h-0 flex-1 overflow-y-auto">
                {renderForm()}
                <div className="flex gap-2 pt-2 pb-6">
                  <Button onClick={saveForm} disabled={saving}>
                    {t("Save")}
                  </Button>
                </div>
              </TabsContent>
              <TabsContent value="tools" className="min-h-0 flex-1 overflow-y-auto">
                {renderTools()}
              </TabsContent>
            </Tabs>
          ) : (
            <div className="flex min-h-0 flex-1 flex-col overflow-y-auto px-4">
              {renderForm()}
              <div className="pt-2 pb-6">
                <Button onClick={saveForm} disabled={saving}>
                  <PlusIcon /> {t("Add")}
                </Button>
              </div>
            </div>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
