"use client";

import * as React from "react";
import { toast } from "sonner";
import { BotIcon, ListFilterIcon, PencilIcon, PlusIcon, ShieldAlertIcon, Trash2Icon } from "lucide-react";

import { SwitchField } from "@/components/form-field";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { errorMessage } from "@/hooks/use-async-action";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { fmtTokens } from "@/lib/format";
import type { InterceptAction, InterceptRule, JudgeConfig, JudgeDayUsage, JudgeUsage, LLMProfile, Tool } from "@/lib/types";

const tRich = (key: string, nodes: Record<string, React.ReactNode>): React.ReactNode[] =>
  t(key).split(/(\{\w+\})/).map((part, i) => {
    const name = /^\{(\w+)\}$/.exec(part)?.[1];
    // biome-ignore lint/suspicious/noArrayIndexKey: static sentence fragments
    return name && name in nodes ? <React.Fragment key={i}>{nodes[name]}</React.Fragment> : part;
  });

function JudgeSparkbars({ daily }: { daily: JudgeDayUsage[] }) {
  const max = Math.max(1, ...daily.map((d) => d.input_tokens + d.output_tokens));
  return (
    <div className="flex h-16 items-end gap-0.5">
      {daily.map((d) => {
        const total = d.input_tokens + d.output_tokens;
        return (
          <div key={d.date} title={t("{date} · {calls} calls · {tokens} tokens", { date: d.date, calls: d.calls, tokens: fmtTokens(total) })}
            className="min-w-[2px] flex-1 rounded-sm bg-violet-500/60 hover:bg-violet-500" style={{ height: `${Math.max(2, Math.round((total / max) * 100))}%` }} />
        );
      })}
    </div>
  );
}

const mkSdk = (pairs: [string, string][]): Tool[] =>
  pairs.map(([key, description]) => ({ key, system: true, description, schema: {}, agents: [], enabled: true, kind: "builtin" }));

function groupTools(dbTools: Tool[]) {
  const sdkExec = mkSdk([
    ["Bash", t("Execute commands in a shell")], ["WebFetch", t("Make HTTP/HTTPS requests (with proxy support)")],
    ["web_search", t("Web search")], ["shell_open", t("Open a persistent PTY interactive session")],
    ["shell_send", t("Send input to an interactive session")], ["shell_read", t("Read output from an interactive session")],
    ["shell_close", t("Close an interactive session")], ["shell_list", t("List all interactive sessions")],
    ["ExecuteExtraTool", t("Dispatch deferred built-in and MCP tools")],
    ["Monitor", t("Run and watch a background shell command")],
  ]);
  const sdkWrite = mkSdk([["Write", t("Write files")], ["Edit", t("Edit files (exact replacement)")], ["MultiEdit", t("Edit files in batch")]]);
  const sdkKeys = new Set([...sdkExec, ...sdkWrite].map((x) => x.key));
  const sys: Tool[] = [], custom: Tool[] = [];
  for (const tool of dbTools) if (!sdkKeys.has(tool.key)) (tool.system ? sys : custom).push(tool);
  return [
    { label: t("Execution"), tools: sdkExec }, { label: t("Write/Edit"), tools: sdkWrite },
    { label: t("System tools"), tools: sys }, { label: t("Custom tools"), tools: custom },
  ].filter((g) => g.tools.length > 0);
}

type RuleForm = {
  name: string; enabled: boolean; priority: number; match_target: "tool_name" | "tool_input";
  match_type: "string" | "regex" | "argv"; pattern: string; action: InterceptAction;
  message: string; timeout_enabled: boolean; timeout_seconds: number; timeout_action: "deny" | "allow";
};

const defaultForm = (): RuleForm => ({
  name: "", enabled: true, priority: 0, match_target: "tool_name", match_type: "string",
  pattern: "", action: "deny", message: "", timeout_enabled: true, timeout_seconds: 60, timeout_action: "deny",
});

function argvLabel(pattern: string): string {
  try { const tokens: unknown = JSON.parse(pattern); if (Array.isArray(tokens)) return `${tokens.join(" ")} *`; } catch { /* raw */ }
  return pattern;
}

const ActionBadge = ({ action }: { action: InterceptAction }) =>
  action === "allow" ? <Badge variant="secondary">{t("Allow")}</Badge>
    : action === "deny" ? <Badge variant="destructive">{t("Block")}</Badge>
    : <Badge variant="outline" className="border-amber-400 text-amber-600">{t("Ask")}</Badge>;

const Field = ({ label, children }: { label: string; children: React.ReactNode }) => (
  <div className="space-y-1.5">
    <Label className="text-xs font-medium text-muted-foreground uppercase tracking-wide">{label}</Label>
    {children}
  </div>
);

const SelectField = ({ label, value, onChange, options, triggerClassName }: {
  label: string; value: string; onChange: (v: string) => void; options: { value: string; label: string }[]; triggerClassName?: string;
}) => (
  <Field label={label}>
    <Select value={value} onValueChange={onChange}>
      <SelectTrigger className={triggerClassName}><SelectValue /></SelectTrigger>
      <SelectContent>{options.map((o) => <SelectItem key={o.value} value={o.value}>{o.label}</SelectItem>)}</SelectContent>
    </Select>
  </Field>
);

const defaultJudge = (): JudgeConfig => ({
  enabled: false, mode: "closed", profile_id: 0, prompt: "",
  timeout_seconds: 15, fail_action: "ask", ask_timeout_seconds: 300, ask_timeout_action: "deny",
});

function JudgeCard() {
  const [cfg, setCfg] = React.useState<JudgeConfig>(defaultJudge());
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [usage, setUsage] = React.useState<JudgeUsage | null>(null);

  const loadUsage = React.useCallback(async () => { try { setUsage(await api.interceptJudgeUsage(30)); } catch { /* non-critical */ } }, []);
  const load = React.useCallback(async () => {
    setLoading(true);
    try { const [j, ps] = await Promise.all([api.interceptGetJudgeConfig(), api.llmProfiles()]); setCfg(j); setProfiles(ps); }
    catch (e) { toast.error(t("Failed to load model fallback config: {error}", { error: errorMessage(e) })); }
    finally { setLoading(false); }
  }, []);

  React.useEffect(() => { load(); }, [load]);
  React.useEffect(() => { if (cfg.enabled) loadUsage(); }, [cfg.enabled, loadUsage]);

  const patch = (p: Partial<JudgeConfig>) => setCfg((c) => ({ ...c, ...p }));
  const numChange = (k: "timeout_seconds" | "ask_timeout_seconds") => (e: React.ChangeEvent<HTMLInputElement>) => {
    const n = Number.parseInt(e.target.value, 10); if (n > 0) patch({ [k]: n });
  };

  async function save(restore = false) {
    setSaving(true);
    try {
      await api.interceptSetJudgeConfig(restore ? { ...cfg, prompt: "" } : cfg);
      if (restore) { setCfg(await api.interceptGetJudgeConfig()); toast.success(t("Built-in default template restored")); }
      else { toast.success(t("Model fallback config saved")); await load(); }
    } catch (e) {
      toast.error(restore ? t("Restore failed: {error}", { error: errorMessage(e) }) : t("Save failed: {error}", { error: errorMessage(e) }));
    } finally { setSaving(false); }
  }

  return (
    <div className="space-y-4">
      <div className={`flex items-center justify-between gap-3 rounded-lg border px-4 py-3 ${cfg.enabled ? "border-violet-400/50 bg-violet-50/40 dark:bg-violet-950/20" : "bg-muted/40"}`}>
        <div className="flex items-center gap-2.5">
          <BotIcon className={`h-5 w-5 shrink-0 ${cfg.enabled ? "text-violet-600" : "text-muted-foreground"}`} />
          <div>
            <p className="text-sm font-semibold leading-tight">{t("AI approval for unmatched commands")}</p>
            <p className="text-xs text-muted-foreground mt-0.5">
              {tRich("When a tool call in the {scope} {norule}, an AI model reviews it and decides whether to allow, ask you, or block it.", {
                scope: <span className="font-medium text-foreground">{t("interception scope")}</span>,
                norule: <span className="font-medium text-foreground">{t("matches no rule")}</span>,
              })}
            </p>
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <span className="text-xs text-muted-foreground">{cfg.enabled ? t("Enabled") : t("Disabled")}</span>
          <Switch checked={cfg.enabled} disabled={loading} onCheckedChange={(v) => patch({ enabled: v })} />
        </div>
      </div>

      {cfg.enabled && usage && (
        <Card>
          <CardContent className="p-4">
            <div className="mb-3 flex items-center justify-between">
              <div>
                <p className="text-sm font-medium">{t("Approval token consumption")}</p>
                <p className="text-xs text-muted-foreground">{t("Total tokens used by AI command reviews, tracked separately from agent model stats.")}</p>
              </div>
              <Button variant="ghost" size="sm" className="h-7 text-xs" onClick={loadUsage}>{t("Refresh")}</Button>
            </div>
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
              {[
                [t("Approval calls"), usage.calls.toLocaleString(intlLocale)], [t("Input tokens"), fmtTokens(usage.input_tokens)],
                [t("Output tokens"), fmtTokens(usage.output_tokens)], [t("Cache read"), fmtTokens(usage.cache_read_tokens)],
                [t("Cache write"), fmtTokens(usage.cache_write_tokens)],
              ].map(([label, value]) => (
                <div key={label} className="rounded-lg border bg-muted/20 px-3 py-2">
                  <div className="text-[10px] text-muted-foreground">{label}</div>
                  <div className="mt-0.5 text-lg font-semibold tabular-nums">{value}</div>
                </div>
              ))}
            </div>
            {usage.daily.length > 0 && (
              <div className="mt-4">
                <p className="mb-2 text-[10px] uppercase tracking-wider text-muted-foreground">{t("Daily consumption over the last 30 days (input + output)")}</p>
                <JudgeSparkbars daily={usage.daily} />
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {cfg.enabled && (
        <div className="grid gap-4 lg:grid-cols-5">
          <Card className="lg:col-span-3">
            <CardContent className="flex h-full flex-col gap-2 p-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm font-medium">{t("Approval prompt")}</p>
                  <p className="text-xs text-muted-foreground">{t("The model decides ALLOW / ASK / DENY based on this; directly editable")}</p>
                </div>
                <Button variant="ghost" size="sm" className="h-7 text-xs" onClick={() => void save(true)} disabled={saving}>{t("Restore default template")}</Button>
              </div>
              <Textarea className="min-h-[22rem] flex-1 resize-none font-mono text-xs leading-relaxed" value={cfg.prompt} onChange={(e) => patch({ prompt: e.target.value })} placeholder={t("Leave empty to use the built-in template")} spellCheck={false} />
              <p className="text-right text-[11px] text-muted-foreground">{t("{count} chars", { count: cfg.prompt.length })}</p>
            </CardContent>
          </Card>

          <Card className="lg:col-span-2">
            <CardContent className="space-y-5 p-4">
              <div className="space-y-4">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">{t("Judge model and policy")}</p>
                <SelectField label={t("Approval model")} value={String(cfg.profile_id || 0)} onChange={(v) => patch({ profile_id: Number(v) })}
                  options={[{ value: "0", label: t("Follow active profile") }, ...profiles.map((p) => ({ value: String(p.id), label: `${p.name} (${p.model})` }))]} />
                <SelectField label={t("Judge mode")} value={cfg.mode ?? "closed"} onChange={(v) => patch({ mode: v as JudgeConfig["mode"] })}
                  options={[
                    { value: "closed", label: t("Closed questions (code decides; prompt is the operator policy; failure asks)") },
                    { value: "freeform", label: t("Free-form prompt (model decides)") },
                  ]} />
                <Field label={t("Model judge timeout (seconds)")}><Input type="number" min={1} value={cfg.timeout_seconds} onChange={numChange("timeout_seconds")} /></Field>
                <SelectField label={t("When the model fails (error / timeout / unparsable)")} value={cfg.fail_action} onChange={(v) => patch({ fail_action: v as JudgeConfig["fail_action"] })}
                  options={[{ value: "allow", label: t("Allow") }, { value: "ask", label: t("Escalate to human approval") }, { value: "deny", label: t("Block") }]} />
              </div>
              <Separator />
              <div className="space-y-4">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">{t('Human approval (when the model decides "ask")')}</p>
                <Field label={t("Approval wait timeout (seconds)")}><Input type="number" min={5} value={cfg.ask_timeout_seconds} onChange={numChange("ask_timeout_seconds")} /></Field>
                <SelectField label={t("Default action after timeout")} value={cfg.ask_timeout_action} onChange={(v) => patch({ ask_timeout_action: v as JudgeConfig["ask_timeout_action"] })}
                  options={[{ value: "deny", label: t("Block") }, { value: "allow", label: t("Allow") }]} />
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      <div className="flex justify-end"><Button size="sm" onClick={() => void save(false)} disabled={saving || loading}>{saving ? t("Saving…") : t("Save config")}</Button></div>
    </div>
  );
}

export default function InterceptPage() {
  const [rules, setRules] = React.useState<InterceptRule[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [open, setOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<InterceptRule | null>(null);
  const [form, setForm] = React.useState<RuleForm>(defaultForm());
  const [saving, setSaving] = React.useState(false);
  const [regexState, setRegexState] = React.useState({ err: "", warn: false });
  const [scope, setScope] = React.useState({ open: false, allTools: [] as Tool[], enabled: new Set<string>(), loading: false, saving: false, tools: [] as string[] });
  const patchScope = (p: Partial<typeof scope>) => setScope((cur) => ({ ...cur, ...p }));

  const loadScope = React.useCallback(async () => { try { patchScope({ tools: (await api.interceptGetToolConfig()).enabled_tools }); } catch { /* non-critical */ } }, []);
  const load = React.useCallback(async () => {
    try { setRules(await api.interceptRules()); }
    catch { toast.error(t("Failed to load interception rules")); }
    finally { setLoading(false); }
  }, []);

  React.useEffect(() => { load(); loadScope(); }, [load, loadScope]);

  React.useEffect(() => {
    if (form.match_type !== "regex" || !form.pattern) { setRegexState({ err: "", warn: false }); return; }
    try { new RegExp(form.pattern); setRegexState({ err: "", warn: false }); }
    catch { setRegexState({ err: "", warn: true }); }
  }, [form.pattern, form.match_type]);

  const set = (patch: Partial<RuleForm>) => setForm((f) => ({ ...f, ...patch }));
  const openEditor = (rule: InterceptRule | null) => {
    setEditing(rule);
    setForm(rule ? {
      name: rule.name, enabled: rule.enabled, priority: rule.priority, match_target: rule.match_target,
      match_type: rule.match_type, pattern: rule.pattern, action: rule.action, message: rule.message,
      timeout_enabled: rule.timeout_enabled, timeout_seconds: rule.timeout_seconds, timeout_action: rule.timeout_action,
    } : defaultForm());
    setRegexState((s) => ({ ...s, err: "" })); setOpen(true);
  };

  async function handleSave() {
    if (!form.name.trim()) { toast.error(t("Name cannot be empty")); return; }
    if (!form.pattern.trim()) { toast.error(t("Pattern cannot be empty")); return; }
    if (regexState.err) { toast.error(t("Invalid regex syntax")); return; }
    setSaving(true);
    try {
      if (editing) { await api.updateInterceptRule(editing.id, form); toast.success(t("Rule updated")); }
      else { await api.createInterceptRule(form); toast.success(t("Rule created")); }
      setOpen(false); load();
    } catch (e) { toast.error(errorMessage(e)); }
    finally { setSaving(false); }
  }

  async function handleDelete(id: number) {
    try { await api.deleteInterceptRule(id); toast.success(t("Rule deleted")); load(); }
    catch (e) { toast.error(errorMessage(e)); }
  }

  async function handleToggle(rule: InterceptRule) {
    try { await api.toggleInterceptRule(rule.id, !rule.enabled); load(); }
    catch (e) { toast.error(errorMessage(e)); }
  }

  async function openScope() {
    patchScope({ open: true, loading: true });
    try {
      const [tools, cfg] = await Promise.all([api.tools(), api.interceptGetToolConfig()]);
      patchScope({ allTools: tools, enabled: new Set(cfg.enabled_tools) });
    } catch (e) { toast.error(t("Load failed: {error}", { error: errorMessage(e) })); }
    finally { patchScope({ loading: false }); }
  }

  const toggleTool = (key: string, val: boolean) =>
    setScope((cur) => { const next = new Set(cur.enabled); if (val) next.add(key); else next.delete(key); return { ...cur, enabled: next }; });

  async function saveScope() {
    patchScope({ saving: true });
    try {
      const list = [...scope.enabled];
      await api.interceptSetToolConfig(list);
      toast.success(t("Interception scope saved"));
      patchScope({ tools: list, open: false });
    } catch (e) { toast.error(t("Save failed: {error}", { error: errorMessage(e) })); }
    finally { patchScope({ saving: false }); }
  }

  const toolGroups = React.useMemo(() => groupTools(scope.allTools), [scope.allTools]);

  return (
    <div className="flex flex-1 flex-col gap-5">
      <div className="flex items-center gap-2.5">
        <ShieldAlertIcon className="h-5 w-5 shrink-0" />
        <div>
          <h1 className="text-lg font-semibold leading-tight">{t("Command interception")}</h1>
          <p className="text-sm text-muted-foreground mt-0.5">{t("Check tool calls against your rules before they run; unmatched commands can be reviewed by AI.")}</p>
        </div>
      </div>

      <div className={`flex items-center justify-between gap-3 rounded-lg border px-4 py-2.5 ${scope.tools.length === 0 ? "border-amber-400/60 bg-amber-50/50 dark:bg-amber-950/20" : "bg-muted/40"}`}>
        <div className="flex min-w-0 items-center gap-2 text-sm">
          <ListFilterIcon className="h-4 w-4 shrink-0 text-muted-foreground" />
          <span className="shrink-0 font-medium">{t("Interception scope")}</span>
          {scope.tools.length === 0 ? (
            <span className="text-amber-700 dark:text-amber-500">{t("No tools in scope — interception rules and AI review will not run")}</span>
          ) : (<>
            <Badge variant="secondary" className="shrink-0">{t("{count} tools", { count: scope.tools.length })}</Badge>
            <span className="truncate text-muted-foreground" title={scope.tools.join(", ")}>{scope.tools.join(", ")}</span>
          </>)}
        </div>
        <Button variant={scope.tools.length === 0 ? "default" : "outline"} size="sm" className="shrink-0" onClick={openScope}>
          <ListFilterIcon className="h-4 w-4" />{t("Adjust scope")}
        </Button>
      </div>

      <Tabs defaultValue="rules" className="flex-1">
        <TabsList>
          <TabsTrigger value="rules">{t("Interception rules")}</TabsTrigger>
          <TabsTrigger value="judge">{t("AI reviewer")}</TabsTrigger>
        </TabsList>

        <TabsContent value="rules" className="mt-4 flex flex-col gap-4">
          <div className="flex items-center justify-between gap-3">
            <p className="text-xs text-muted-foreground">{t("Rules are matched one by one in priority order (higher numbers first); the first match wins")}</p>
            <Button onClick={() => openEditor(null)} size="sm" className="shrink-0"><PlusIcon className="h-4 w-4" />{t("Create rule")}</Button>
          </div>
          <Card>
            <CardContent className="p-0">
              {loading ? <p className="p-6 text-sm text-muted-foreground">{t("Loading…")}</p>
                : rules.length === 0 ? (
                <div className="flex flex-col items-center justify-center gap-2 py-16 text-center">
                  <ShieldAlertIcon className="h-8 w-8 text-muted-foreground/40" />
                  <p className="text-sm text-muted-foreground">{t("No rules yet")}</p>
                  <Button size="sm" variant="outline" onClick={() => openEditor(null)}><PlusIcon className="h-4 w-4" />{t("Create the first rule")}</Button>
                </div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      {[[t("Priority"), "w-[72px]"], [t("Name"), ""], [t("Target"), "w-[90px]"], [t("Type"), "w-[80px]"], [t("Pattern"), ""], [t("Policy"), "w-[72px]"], [t("Enabled"), "w-[64px] text-center"], ["", "w-[80px]"]].map(([label, cls], i) => (
                        <TableHead key={label || i} className={cls || undefined}>{label}</TableHead>
                      ))}
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {rules.map((rule) => (
                      <TableRow key={rule.id} className={!rule.enabled ? "opacity-40" : ""}>
                        <TableCell><span className="font-mono text-xs tabular-nums">{rule.priority}</span></TableCell>
                        <TableCell className="font-medium text-sm">{rule.name}</TableCell>
                        <TableCell><span className="text-xs text-muted-foreground">{rule.match_target === "tool_name" ? t("Tool name") : t("Input content")}</span></TableCell>
                        <TableCell><span className="text-xs text-muted-foreground">{rule.match_type === "regex" ? t("Regex") : rule.match_type === "argv" ? t("Argv prefix") : t("String")}</span></TableCell>
                        <TableCell className="max-w-[220px]"><code className="block truncate rounded bg-muted px-1.5 py-0.5 text-xs font-mono">{rule.match_type === "argv" ? argvLabel(rule.pattern) : rule.pattern}</code></TableCell>
                        <TableCell><ActionBadge action={rule.action} /></TableCell>
                        <TableCell className="text-center"><Switch checked={rule.enabled} onCheckedChange={() => handleToggle(rule)} /></TableCell>
                        <TableCell>
                          <div className="flex items-center justify-end gap-0.5">
                            <Button size="icon" variant="ghost" className="h-7 w-7" onClick={() => openEditor(rule)}><PencilIcon className="h-3.5 w-3.5" /></Button>
                            <Button size="icon" variant="ghost" className="h-7 w-7 text-destructive hover:text-destructive" onClick={() => handleDelete(rule.id)}><Trash2Icon className="h-3.5 w-3.5" /></Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="judge" className="mt-4"><JudgeCard /></TabsContent>
      </Tabs>

      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent side="right" className="flex flex-col gap-0 p-0 sm:max-w-md">
          <SheetHeader className="border-b px-6 py-4">
            <SheetTitle>{editing ? t("Edit rule") : t("Create rule")}</SheetTitle>
            <SheetDescription className="text-xs">{t("Higher priority matches first; the first matching rule wins and the rest are skipped")}</SheetDescription>
          </SheetHeader>
          <div className="flex-1 min-h-0 overflow-y-auto px-6 py-5 space-y-5">
            <Field label={t("Name")}><Input placeholder={t("Give the rule a name")} value={form.name} onChange={(e) => set({ name: e.target.value })} /></Field>
            <Field label={t("Priority (higher numbers match first)")}><Input type="number" value={form.priority} onChange={(e) => set({ priority: Number.parseInt(e.target.value, 10) || 0 })} /></Field>
            <Separator />
            <SelectField label={t("Match target")} value={form.match_target} onChange={(v) => set({ match_target: v as RuleForm["match_target"] })}
              options={[{ value: "tool_name", label: t("Tool name (tool_name)") }, { value: "tool_input", label: t("Input content (tool_input JSON)") }]} />
            <SelectField label={t("Match type")} value={form.match_type}
              onChange={(v) => { const match_type = v as RuleForm["match_type"]; set(match_type === "argv" ? { match_type, match_target: "tool_input" } : { match_type }); }}
              options={[{ value: "string", label: t("String contains") }, { value: "regex", label: t("Regular expression") }, { value: "argv", label: t("Argv prefix (Bash only)") }]} />
            <Field label={t("Pattern")}>
              <Input placeholder={form.match_type === "regex" ? "^Bash$" : form.match_type === "argv" ? '["git","push"]' : "rm -rf"} value={form.pattern} onChange={(e) => set({ pattern: e.target.value })} className={regexState.err ? "border-destructive focus-visible:ring-destructive" : ""} />
              {regexState.err && <p className="text-xs text-destructive mt-1">{regexState.err}</p>}
              {regexState.warn && <p className="text-xs text-amber-600 mt-1">{tRich("Contains Go RE2 extended syntax (e.g. {example}); the browser cannot preview it, and the server validates on submission", { example: <code className="font-mono">(?i)</code> })}</p>}
              {form.match_type === "argv" && (
                <p className="text-xs text-amber-600 mt-1">
                  {t("JSON array of 1 to 8 tokens: the program and its subcommands, no flags.")}{" "}
                  {tRich("Matches a single simple Bash command whose prefix is exactly {prefix}.", { prefix: <code className="font-mono">{argvLabel(form.pattern)}</code> })}{" "}
                  {tRich("Flags are not constrained: {pattern} also covers {command}.", { pattern: <code className="font-mono">[&quot;git&quot;,&quot;push&quot;]</code>, command: <code className="font-mono">git push --force</code> })}
                </p>
              )}
            </Field>
            <Separator />
            <SelectField label={t("Interception policy")} value={form.action} onChange={(v) => set({ action: v as InterceptAction })}
              options={[
                { value: "allow", label: t("Allow — pass through directly, skipping the remaining rules") },
                { value: "deny", label: t("Block — cut it off and return a denial message to the model") },
                { value: "ask", label: t("Ask the user — wait for approval") },
              ]} />
            {form.action !== "allow" && (
              <Field label={form.action === "deny" ? t("Denial message (returned to the model)") : t("Approval note (optional)")}>
                <Textarea placeholder={form.action === "deny" ? t("Blocked by the security policy") : ""} value={form.message} onChange={(e) => set({ message: e.target.value })} rows={2} className="resize-none" />
              </Field>
            )}
            {form.action === "ask" && (<>
              <Separator />
              <SwitchField label={t("Auto-decide on timeout")} description={t("Automatically allow or block the command if you don't respond in time, so tasks don't stall.")} checked={form.timeout_enabled} onCheckedChange={(v) => set({ timeout_enabled: v })} />
              {form.timeout_enabled && (
                <div className="flex items-end gap-3">
                  <Field label={t("Timeout (seconds)")}><Input type="number" min={5} className="w-28" value={form.timeout_seconds} onChange={(e) => { const n = Number.parseInt(e.target.value, 10); if (n > 0) set({ timeout_seconds: n }); }} /></Field>
                  <SelectField label={t("Timeout action")} value={form.timeout_action} onChange={(v) => set({ timeout_action: v as "deny" | "allow" })} triggerClassName="w-32"
                    options={[{ value: "deny", label: t("Auto-deny") }, { value: "allow", label: t("Auto-allow") }]} />
                </div>
              )}
            </>)}
            <Separator />
            <div className="flex items-center gap-3">
              <Switch id="rule-enabled" checked={form.enabled} onCheckedChange={(v) => set({ enabled: v })} />
              <Label htmlFor="rule-enabled" className="cursor-pointer">{t("Enable this rule")}</Label>
            </div>
          </div>
          <SheetFooter className="border-t px-6 py-4 flex-row justify-end gap-2">
            <Button variant="outline" onClick={() => setOpen(false)}>{t("Cancel")}</Button>
            <Button onClick={handleSave} disabled={saving || !!regexState.err}>{saving ? t("Saving…") : t("Save")}</Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>

      <Dialog open={scope.open} onOpenChange={(o) => patchScope({ open: o })}>
        <DialogContent className="sm:max-w-lg flex flex-col overflow-hidden p-0 gap-0" style={{ maxHeight: "min(80vh, 560px)" }}>
          <DialogHeader className="shrink-0 border-b px-6 py-4">
            <DialogTitle className="flex items-center gap-2"><ListFilterIcon className="h-4 w-4" />{t("Interception scope")}</DialogTitle>
            <DialogDescription className="text-xs">{t("Only tools with interception enabled go through rule matching; all other tools pass through directly")}</DialogDescription>
          </DialogHeader>
          <div className="flex-1 min-h-0 overflow-y-auto px-6 py-4 space-y-5">
            {scope.loading ? <p className="text-sm text-muted-foreground py-4">{t("Loading…")}</p> : toolGroups.map((group, gi) => (
              <div key={group.label}>
                {gi > 0 && <Separator className="mb-5" />}
                <p className="text-[10px] font-semibold text-muted-foreground uppercase tracking-wider mb-2">{group.label}</p>
                <div className="space-y-0.5">
                  {group.tools.map((tool) => (
                    <div key={tool.key} className="flex items-center gap-3 rounded-md px-2 py-1.5 hover:bg-muted/50">
                      <Switch id={`scope-${tool.key}`} checked={scope.enabled.has(tool.key)} onCheckedChange={(v) => toggleTool(tool.key, v)} />
                      <label htmlFor={`scope-${tool.key}`} className="flex-1 min-w-0 cursor-pointer">
                        <div className="flex items-center gap-1.5">
                          <span className="font-mono text-sm">{tool.key}</span>
                          {tool.kind && tool.kind !== "builtin" && <Badge variant="outline" className="px-1 py-0 text-[10px]">{tool.kind}</Badge>}
                        </div>
                        {tool.description && <p className="text-[11px] text-muted-foreground line-clamp-1">{tool.description}</p>}
                      </label>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
          <div className="shrink-0 border-t px-6 py-3 flex justify-end gap-2">
            <Button variant="outline" size="sm" onClick={() => patchScope({ open: false })}>{t("Cancel")}</Button>
            <Button size="sm" onClick={saveScope} disabled={scope.saving || scope.loading}>{scope.saving ? t("Saving…") : t("Save")}</Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
