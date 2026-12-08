"use client";
import * as React from "react";
import { toast } from "sonner";
import { EyeIcon, GitCompareIcon, PencilIcon, RotateCcwIcon, SaveIcon, Trash2Icon, XIcon } from "lucide-react";
import { SwitchField } from "@/components/form-field";
import { Markdown } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { errorMessage } from "@/hooks/use-async-action";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { fmtShortTime, formatDateTime } from "@/lib/format";
import { TRAFFIC_TOOL_KEYS } from "@/lib/traffic-tools";
import type { Agent, AgentDetail, AgentTrigger, MCPServer, PromptVersion, Settings, SkillItem, Tool } from "@/lib/types";
import { cn } from "@/lib/utils";

const rich = (s: string): React.ReactNode[] =>
  s.split(/<b>(.*?)<\/b>/).map((part, i) => (i % 2 === 1 ? <b key={i}>{part}</b> : part));
const nonNegInt = (v: string) => Math.max(0, Math.floor(Number(v) || 0));
const TAB_CLS = "min-h-0 flex-1 overflow-y-auto px-4 pb-4";

export function AgentEditor({ agentKey, onSaved }: { agentKey: string; onSaved?: () => void }) {
  const [detail, setDetail] = React.useState<AgentDetail | null>(null);
  const [loaded, setLoaded] = React.useState(false);
  const [mcp, setMcp] = React.useState<MCPServer[]>([]);
  const [skills, setSkills] = React.useState<SkillItem[]>([]);
  const [tools, setTools] = React.useState<Tool[]>([]);
  const [settings, setSettings] = React.useState<Settings | null>(null);
  const [viewVer, setViewVer] = React.useState<PromptVersion | null>(null);
  const [diffVer, setDiffVer] = React.useState<PromptVersion | null>(null);
  const [prompt, setPrompt] = React.useState("");
  const [preview, setPreview] = React.useState("");
  const [vis, setVis] = React.useState<{ mcp: number[]; skill: string[] }>({ mcp: [], skill: [] });
  const [cfg, setCfg] = React.useState({ maxTurns: "0", runSecs: "600", llmProfileId: "", webSearch: false, interactiveShell: false });
  const [wrap, setWrap] = React.useState({ text: "", turns: "0", ttText: "", ttTurns: "0" });

  React.useEffect(() => {
    api.mcpServers().then(setMcp).catch(() => {});
    api.skills().then(setSkills).catch(() => {});
    api.tools().then(setTools).catch(() => {});
    api.settings().then(setSettings).catch(() => {});
  }, []);

  const loadGenRef = React.useRef(0);
  const reload = React.useCallback(() => {
    const gen = ++loadGenRef.current;
    api.getAgent(agentKey)
      .then((d) => {
        if (gen !== loadGenRef.current) return;
        setDetail(d);
        setPrompt(d.prompt ?? "");
        setVis({ mcp: d.visibility?.mcp ?? [], skill: d.visibility?.skill ?? [] });
        setCfg({
          maxTurns: String(d.agent?.max_turns ?? 0), runSecs: String(d.agent?.run_seconds ?? 600),
          llmProfileId: d.agent?.llm_profile_id != null ? String(d.agent.llm_profile_id) : "",
          webSearch: !!d.agent?.web_search, interactiveShell: !!d.agent?.interactive_shell,
        });
        setWrap({
          text: d.wrapup_prompt ?? "", turns: String(d.wrapup_max_turns ?? 0),
          ttText: d.task_timeout_wrapup_prompt ?? "", ttTurns: String(d.task_timeout_wrapup_max_turns ?? 0),
        });
      })
      .catch(() => { if (gen === loadGenRef.current) setDetail(null); })
      .finally(() => { if (gen === loadGenRef.current) setLoaded(true); });
  }, [agentKey]);

  React.useEffect(() => {
    setDetail(null); setLoaded(false); setPreview(""); setViewVer(null); setDiffVer(null);
    reload();
    return () => { loadGenRef.current += 1; };
  }, [reload]);

  const versions = detail?.versions ?? [], variables = detail?.variables ?? [], llmProfiles = detail?.llm_profiles ?? [];
  const captureOn = !!settings?.traffic_capture, webSearchGlobalOn = !!settings?.web_search_enabled;
  const showConfig = agentKey !== "mainagent" && agentKey !== "goals";
  const showWebSearch = agentKey !== "goals", showInteractiveShell = agentKey !== "goals";
  const isCustom = !!detail && !detail.agent?.builtin;
  const saveErr = (error: string) => t("Save failed: {error}", { error });
  const restoreErr = (error: string) => t("Restore failed: {error}", { error });

  async function runAction(fn: () => Promise<string>, errMsg: (error: string) => string, notify = false) {
    try { toast.success(await fn()); reload(); if (notify) onSaved?.(); }
    catch (e) { toast.error(errMsg(errorMessage(e))); }
  }
  async function doPreview() {
    try {
      const r = await api.previewAgentPrompt(agentKey, prompt);
      setPreview(r.error ? t("Render error: {error}", { error: r.error }) : r.rendered);
    } catch (e) { setPreview(t("Preview failed: {error}", { error: errorMessage(e) })); }
  }
  const savePrompt = () => runAction(async () => t("Saved as version v{version}", { version: (await api.saveAgentPrompt(agentKey, prompt)).version }), saveErr, true);
  const resetPrompt = () => runAction(async () => t("Restored to built-in default (v{version})", { version: (await api.resetAgentPrompt(agentKey)).version }), restoreErr);
  const saveWrapup = () => runAction(async () => {
    const turns = nonNegInt(wrap.turns);
    await api.saveAgentWrapup(agentKey, wrap.text, turns);
    return wrap.text.trim() || turns > 0 ? t("Wrap-up config saved (takes effect on the next run)") : t("Cleared; the built-in default will be used");
  }, saveErr);
  const resetWrapup = () => runAction(async () => { await api.resetAgentWrapup(agentKey); return t("Restored to built-in default"); }, restoreErr);
  const saveTaskTimeoutWrapup = () => runAction(async () => {
    await api.saveAgentTaskTimeoutWrapup(agentKey, wrap.ttText, nonNegInt(wrap.ttTurns));
    return t("Task timeout wrap-up config saved (takes effect on the next run)");
  }, saveErr);
  const resetTaskTimeoutWrapup = () => runAction(async () => { await api.resetAgentTaskTimeoutWrapup(agentKey); return t("Restored to built-in default"); }, restoreErr);
  const saveConfig = () => runAction(async () => {
    const patch: Parameters<typeof api.saveAgentConfig>[1] = { llm_profile_id: cfg.llmProfileId === "" ? null : Number(cfg.llmProfileId) };
    if (showConfig) { patch.max_turns = nonNegInt(cfg.maxTurns); patch.run_seconds = nonNegInt(cfg.runSecs); }
    if (showWebSearch) patch.web_search = cfg.webSearch;
    if (showInteractiveShell) patch.interactive_shell = cfg.interactiveShell;
    await api.saveAgentConfig(agentKey, patch);
    return t("Run config saved (effective immediately)");
  }, saveErr);

  async function applyVis(next: { mcp: number[]; skill: string[] }, okMsg: string) {
    const prev = vis; setVis(next);
    try { await api.setAgentVisibility(agentKey, next.mcp, next.skill); toast.success(okMsg); onSaved?.(); }
    catch (e) { setVis(prev); toast.error(saveErr(errorMessage(e))); }
  }
  function toggleMcp(id: number) {
    const on = vis.mcp.includes(id), name = mcp.find((m) => m.id === id)?.name ?? String(id);
    void applyVis({ ...vis, mcp: on ? vis.mcp.filter((x) => x !== id) : [...vis.mcp, id] },
      on ? t('Revoked MCP "{name}" visibility', { name }) : t('Granted MCP "{name}" visibility', { name }));
  }
  function toggleSkill(name: string) {
    const on = vis.skill.includes(name);
    void applyVis({ ...vis, skill: on ? vis.skill.filter((x) => x !== name) : [...vis.skill, name] },
      on ? t('Revoked Skill "{name}" visibility', { name }) : t('Granted Skill "{name}" visibility', { name }));
  }
  async function toggleTool(tool: Tool) {
    const on = tool.agents.includes(agentKey);
    const nextAgents = on ? tool.agents.filter((k) => k !== agentKey) : [...tool.agents, agentKey];
    setTools((ts) => ts.map((x) => (x.key === tool.key ? { ...x, agents: nextAgents } : x)));
    try {
      await api.saveTool(tool.key, { description: tool.description, schema: tool.schema, agents: nextAgents, enabled: tool.enabled });
      toast.success(on ? t('Unbound tool "{key}"', { key: tool.key }) : t('Bound tool "{key}"', { key: tool.key }));
      onSaved?.();
    } catch (e) {
      toast.error(t("Failed to save tool bindings: {error}", { error: errorMessage(e) }));
      reload(); api.tools().then(setTools).catch(() => {});
    }
  }

  if (loaded && !detail) return <div className="text-muted-foreground p-6 text-center text-sm">{t("Agent not found: {key}", { key: agentKey })}</div>;

  return (
    <Tabs defaultValue="prompt" className="flex min-h-0 flex-1 flex-col">
      <TabsList className="mx-4 mt-2 w-fit">
        <TabsTrigger value="prompt">{t("Config & Prompt")}</TabsTrigger>
        <TabsTrigger value="wrapup">{t("Wrap-up Prompt")}</TabsTrigger>
        <TabsTrigger value="mcp">MCP</TabsTrigger>
        <TabsTrigger value="skill">{t("Skill")}</TabsTrigger>
        <TabsTrigger value="tools">{t("Tools")}</TabsTrigger>
        {isCustom && <TabsTrigger value="triggers">{t("Triggers")}</TabsTrigger>}
      </TabsList>

      <TabsContent value="prompt" className={TAB_CLS}>
        <div className="grid gap-4">
          <div className="grid gap-3 rounded-md border p-3">
            <div className="grid gap-1.5">
              <Label htmlFor="llm-profile" className="text-xs">{t("Default model (LLM profile)")}</Label>
              <div className="flex flex-wrap items-center gap-3">
                <Select value={cfg.llmProfileId || "__follow__"} onValueChange={(v) => setCfg((c) => ({ ...c, llmProfileId: v === "__follow__" ? "" : v }))}>
                  <SelectTrigger id="llm-profile" className="h-8 w-72"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="__follow__">{t("Follow task / globally active profile")}</SelectItem>
                    {llmProfiles.map((p) => (
                      <SelectItem key={p.id} value={String(p.id)}>
                        {p.is_default ? t("{name} ({model}) · default", { name: p.name, model: p.model }) : `${p.name} (${p.model})`}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <span className="text-muted-foreground max-w-md text-xs">
                  {t('Bind a fixed LLM profile to this Agent (click "Save config" to apply). Priority: Agent binding > task/session override > global active.')}
                </span>
              </div>
            </div>
            <div className="flex flex-wrap items-end gap-3">
              {showConfig && ([
                ["max-turns", t("Max loop turns (0 = unlimited)"), cfg.maxTurns, (maxTurns: string) => setCfg((c) => ({ ...c, maxTurns }))],
                ["run-seconds", t("Run duration (seconds, 0 = unlimited)"), cfg.runSecs, (runSecs: string) => setCfg((c) => ({ ...c, runSecs }))],
              ] as const).map(([id, label, val, onChange]) => (
                <div key={id} className="grid gap-1.5">
                  <Label htmlFor={id} className="text-xs">{label}</Label>
                  <Input id={id} type="number" min={0} className="h-8 w-32" value={val} onChange={(e) => onChange(e.target.value)} />
                </div>
              ))}
              <Button size="sm" variant="outline" onClick={saveConfig}><SaveIcon /> {t("Save config")}</Button>
            </div>
            {showWebSearch && (
              <SwitchField className="border-t pt-3" label={t("Web search")} checked={cfg.webSearch} disabled={!webSearchGlobalOn}
                onCheckedChange={(webSearch) => setCfg((c) => ({ ...c, webSearch }))}
                description={webSearchGlobalOn
                  ? t("Lets this agent search the internet using the provider set in System settings. Click Save above to apply.")
                  : t("Turn on Web search in System settings first to enable it for this agent.")} />
            )}
            {showInteractiveShell && (
              <SwitchField className="border-t pt-3" label={t("Interactive shell")} checked={cfg.interactiveShell}
                onCheckedChange={(interactiveShell) => setCfg((c) => ({ ...c, interactiveShell }))}
                description={t("Lets this agent run persistent interactive terminal sessions (such as SSH, msfconsole, or REPLs). Click Save above to apply.")} />
            )}
          </div>

          <div className="grid gap-2">
            <Label className="text-muted-foreground text-xs">{t("Variables (click to insert a placeholder; replaced with runtime data when rendered)")}</Label>
            <div className="flex flex-wrap gap-2">
              {variables.map((v) => (
                <Tooltip key={v.name}>
                  <TooltipTrigger asChild>
                    <button type="button" onClick={() => setPrompt((p) => `${p}{{.${v.name}}}`)}
                      className="hover:bg-muted inline-flex items-center gap-1 rounded-md border bg-muted/40 px-2 py-1 font-mono text-xs">
                      {`{{.${v.name}}}`}<Badge variant="secondary" className="px-1 py-0 text-[10px]">{t(v.source)}</Badge>
                    </button>
                  </TooltipTrigger>
                  <TooltipContent className="max-w-xs">
                    <p className="font-medium">{v.description}</p>
                    <p className="text-muted-foreground mt-1">{t("Example: {example}", { example: v.example })}</p>
                  </TooltipContent>
                </Tooltip>
              ))}
              {variables.length === 0 && <span className="text-muted-foreground text-xs">{t("(no variables)")}</span>}
            </div>
          </div>

          <Textarea className="font-mono text-xs" rows={16} value={prompt}
            placeholder={t("Leave empty to use the built-in default prompt")} onChange={(e) => setPrompt(e.target.value)} />

          <div className="flex flex-wrap gap-2">
            <Dialog>
              <DialogTrigger asChild><Button variant="outline" size="sm" onClick={doPreview}><EyeIcon /> {t("Render preview")}</Button></DialogTrigger>
              <DialogContent className="sm:max-w-2xl">
                <DialogHeader>
                  <DialogTitle>{t("Render preview")}</DialogTitle>
                  <DialogDescription>{t("All {var} have been replaced by the backend with sample values.", { var: "{{.Var}}" })}</DialogDescription>
                </DialogHeader>
                <div className="max-h-[60vh] overflow-auto rounded-md border bg-muted/30 p-3"><Markdown text={preview} /></div>
              </DialogContent>
            </Dialog>
            <Button size="sm" onClick={savePrompt}><SaveIcon /> {t("Save as new version")}</Button>
            <Button variant="outline" size="sm" onClick={resetPrompt}><RotateCcwIcon /> {t("Restore default")}</Button>
          </div>

          <Separator />
          <div className="grid gap-2">
            <Label className="text-muted-foreground text-xs">{t("Version history")}</Label>
            <ul className="grid gap-1">
              {versions.map((ver, i) => (
                <li key={ver.version} className="flex items-center gap-2 rounded-md px-1 py-0.5 text-xs hover:bg-muted/50">
                  <span className="font-mono shrink-0">v{ver.version}</span>
                  {i === 0 && <Badge variant="secondary" className="px-1.5 py-0 shrink-0">{t("Current")}</Badge>}
                  <span className="text-muted-foreground truncate flex-1">{ver.note}</span>
                  {ver.ts && <span className="text-muted-foreground/60 shrink-0 tabular-nums">{fmtShortTime(ver.ts)}</span>}
                  <Button variant="ghost" size="icon-sm" className="size-6 shrink-0" onClick={() => setViewVer(ver)} aria-label={t("View version")} title={t("View version")}><EyeIcon className="size-3" /></Button>
                  {i > 0 && versions[0] && (
                    <Button variant="ghost" size="icon-sm" className="size-6 shrink-0" onClick={() => setDiffVer(ver)} aria-label={t("Compare with current")} title={t("Compare with current")}><GitCompareIcon className="size-3" /></Button>
                  )}
                </li>
              ))}
              {versions.length === 0 && <li className="text-muted-foreground text-xs">{t("(no saved versions; using the built-in default)")}</li>}
            </ul>
          </div>

          <Dialog open={!!viewVer} onOpenChange={(o) => { if (!o) setViewVer(null); }}>
            <DialogContent className="sm:max-w-2xl">
              <DialogHeader>
                <DialogTitle>
                  v{viewVer?.version}
                  {viewVer?.version === versions[0]?.version && <Badge variant="secondary" className="ml-2 px-1.5 py-0 align-middle">{t("Current")}</Badge>}
                </DialogTitle>
                <DialogDescription>{viewVer?.note || t("(no note)")}{viewVer?.ts && <span className="ml-2 text-muted-foreground/60">{formatDateTime(viewVer.ts)}</span>}</DialogDescription>
              </DialogHeader>
              <pre className="bg-muted max-h-[55vh] overflow-auto whitespace-pre-wrap rounded-md p-3 font-mono text-xs">{viewVer?.template_text || t("(empty)")}</pre>
              <div className="flex gap-2 justify-end">
                {viewVer && viewVer.version !== versions[0]?.version && (
                  <Button variant="outline" size="sm" onClick={() => { setDiffVer(viewVer); setViewVer(null); }}>
                    <GitCompareIcon className="mr-1 size-3.5" /> {t("Compare with current")}
                  </Button>
                )}
                <Button size="sm" onClick={() => {
                  if (!viewVer) return;
                  setPrompt(viewVer.template_text); setViewVer(null);
                  toast.success(t('Loaded v{version} into the editor; click "Save as new version" to confirm', { version: viewVer.version }));
                }}>{t("Load into editor")}</Button>
              </div>
            </DialogContent>
          </Dialog>

          <Dialog open={!!diffVer} onOpenChange={(o) => { if (!o) setDiffVer(null); }}>
            <DialogContent className="sm:max-w-3xl">
              <DialogHeader>
                <DialogTitle>{t("Version diff: v{from} → v{to} (current)", { from: diffVer?.version ?? "", to: versions[0]?.version ?? "" })}</DialogTitle>
                <DialogDescription>
                  <span className="inline-flex items-center gap-3 text-xs">
                    <span className="rounded bg-red-500/15 px-1.5 py-0.5 text-red-600 dark:text-red-400">{t("- removed")}</span>
                    <span className="rounded bg-green-500/15 px-1.5 py-0.5 text-green-600 dark:text-green-400">{t("+ added")}</span>
                  </span>
                </DialogDescription>
              </DialogHeader>
              <DiffView oldText={diffVer?.template_text ?? ""} newText={versions[0]?.template_text ?? ""} />
            </DialogContent>
          </Dialog>
        </div>
      </TabsContent>

      <TabsContent value="wrapup" className={TAB_CLS}>
        <div className="grid gap-3">
          <WrapupSection
            intro={t('When this Agent is terminated due to <b>timeout</b> or <b>exhausted turns</b>, the system injects this "wrap-up prompt" for one wrap-up round: It first writes back anything identified but not yet stored, then outputs a one-line summary (to avoid an abrupt ending). Leave empty to use the built-in default.')}
            bodyLabel={t("Wrap-up prompt body")} placeholder={detail?.wrapup_default || t("Leave empty to use the built-in default wrap-up prompt")}
            value={wrap.text} onChange={(text) => setWrap((w) => ({ ...w, text }))}
            turnsId="wrapup-turns" turns={wrap.turns} onTurnsChange={(turns) => setWrap((w) => ({ ...w, turns }))}
            turnsLabel={t("Wrap-up turns (max turns for the wrap-up phase itself; 0 = built-in default of {count} turns)", { count: detail?.wrapup_max_turns_default ?? 5 })}
            onSave={saveWrapup} onReset={resetWrapup} defaultText={detail?.wrapup_default ?? ""} separatorBeforeDefault
          />
          {detail?.task_timeout_wrapup_supported && (
            <>
              <Separator className="my-2" />
              <WrapupSection
                intro={t("<b>Task timeout wrap-up</b> (<b>separate</b> from the per-run wrap-up above): injected when the <b>entire task</b> hits its timeout cap and is about to end. Its semantics are often the opposite of per-run (e.g. planner: per-run says \"don't stop, keep planning\", task timeout says \"time's up, stop and make the final call\"). Leave empty to use the built-in default.")}
                bodyLabel={t("Task timeout wrap-up prompt body")} placeholder={detail.task_timeout_wrapup_default || t("Leave empty to use the built-in default task timeout wrap-up prompt")}
                value={wrap.ttText} onChange={(ttText) => setWrap((w) => ({ ...w, ttText }))}
                turnsId="tt-turns" turns={wrap.ttTurns} onTurnsChange={(ttTurns) => setWrap((w) => ({ ...w, ttTurns }))}
                turnsLabel={t("Wrap-up turns (0 = built-in default of {count} turns)", { count: detail.task_timeout_wrapup_max_turns_default ?? 5 })}
                onSave={saveTaskTimeoutWrapup} onReset={resetTaskTimeoutWrapup} defaultText={detail.task_timeout_wrapup_default ?? ""}
              />
            </>
          )}
        </div>
      </TabsContent>

      <CheckTab value="mcp" hint={t("Check the MCP servers visible to this Agent.")} empty={mcp.length === 0 ? t("(no MCP servers)") : null}>
        {mcp.map((m) => (
          <label key={m.id} className="flex items-center gap-2 rounded-md border p-2 text-sm">
            <Checkbox checked={vis.mcp.includes(m.id)} onCheckedChange={() => toggleMcp(m.id)} />{m.name}
            <span className="text-muted-foreground ml-auto text-xs">{m.transport}</span>
          </label>
        ))}
      </CheckTab>
      <CheckTab value="skill" hint={t("Check the Skills visible to this Agent.")} empty={skills.length === 0 ? t("(no Skills)") : null}>
        {skills.map((s) => (
          <label key={s.name} className="flex items-center gap-2 rounded-md border p-2 text-sm">
            <Checkbox checked={vis.skill.includes(s.name)} onCheckedChange={() => toggleSkill(s.name)} />
            <span className="font-mono text-xs">{s.name}</span>
            {s.description && <span className="text-muted-foreground ml-auto truncate text-xs">{s.description}</span>}
          </label>
        ))}
      </CheckTab>
      <CheckTab value="tools" hint={t("Check the built-in tools bound to this Agent.")} empty={tools.length === 0 ? t("(no tools)") : null}>
        {tools.map((tool) => {
          const isTraffic = TRAFFIC_TOOL_KEYS.has(tool.key), gated = isTraffic && !captureOn;
          return (
            <label key={tool.key} className={cn("flex items-center gap-2 rounded-md border p-2 text-sm", gated && "opacity-60")}>
              <Checkbox checked={tool.agents.includes(agentKey)} disabled={gated} onCheckedChange={() => toggleTool(tool)} />
              <span className="font-mono text-xs">{tool.key}</span>
              {isTraffic && <Badge variant="secondary" className="px-1 py-0 text-[9px]">{t("Traffic")}</Badge>}
              {!tool.enabled && <Badge variant="outline" className="text-destructive px-1 py-0 text-[9px]">{t("Disabled")}</Badge>}
              {gated ? <span className="text-muted-foreground ml-auto text-xs">{t("Requires traffic capture")}</span>
                : tool.description ? <span className="text-muted-foreground ml-auto line-clamp-1 max-w-[55%] text-xs">{tool.description}</span> : null}
            </label>
          );
        })}
      </CheckTab>
      {isCustom && <TabsContent value="triggers" className={TAB_CLS}><AgentTriggersTab agentKey={agentKey} agent={detail?.agent} /></TabsContent>}
    </Tabs>
  );
}

function CheckTab({ value, hint, empty, children }: { value: string; hint: string; empty: string | null; children: React.ReactNode }) {
  return (
    <TabsContent value={value} className={TAB_CLS}>
      <p className="text-muted-foreground mb-3 text-xs">{hint}</p>
      <div className="grid gap-2">{children}{empty && <span className="text-muted-foreground text-xs">{empty}</span>}</div>
    </TabsContent>
  );
}

function WrapupSection(p: {
  intro: string; bodyLabel: string; placeholder: string; value: string; onChange: (v: string) => void;
  turnsId: string; turnsLabel: string; turns: string; onTurnsChange: (v: string) => void;
  onSave: () => void; onReset: () => void; defaultText: string; separatorBeforeDefault?: boolean;
}) {
  return (
    <>
      <p className="text-muted-foreground text-xs leading-relaxed">{rich(p.intro)}</p>
      <div className="flex items-center gap-2">
        <Label className="text-xs">{p.bodyLabel}</Label>
        <Badge variant={p.value.trim() ? "secondary" : "outline"} className="px-1.5 py-0">{p.value.trim() ? t("Custom") : t("Using built-in default")}</Badge>
      </div>
      <Textarea className="font-mono text-xs" rows={10} value={p.value} placeholder={p.placeholder} onChange={(e) => p.onChange(e.target.value)} />
      <div className="grid gap-1.5">
        <Label htmlFor={p.turnsId} className="text-xs">{p.turnsLabel}</Label>
        <Input id={p.turnsId} type="number" min={0} className="h-8 w-32" value={p.turns} onChange={(e) => p.onTurnsChange(e.target.value)} />
      </div>
      <div className="flex gap-2">
        <Button size="sm" onClick={p.onSave}>{t("Save")}</Button>
        <Button size="sm" variant="outline" onClick={p.onReset}>{t("Restore default")}</Button>
      </div>
      {p.defaultText && (
        <>
          {p.separatorBeforeDefault && <Separator />}
          <div className="grid gap-1.5">
            <Label className="text-muted-foreground text-xs">{t("Built-in default (read-only, for reference)")}</Label>
            <pre className="text-muted-foreground max-h-40 overflow-y-auto rounded-md border bg-muted/30 p-2 text-xs whitespace-pre-wrap">{p.defaultText}</pre>
          </div>
        </>
      )}
    </>
  );
}

function DiffView({ oldText, newText }: { oldText: string; newText: string }) {
  const lines = React.useMemo(() => {
    const a = oldText.split("\n"), b = newText.split("\n"), m = a.length, n = b.length;
    const dp = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
    for (let i = 1; i <= m; i++)
      for (let j = 1; j <= n; j++)
        dp[i][j] = a[i - 1] === b[j - 1] ? dp[i - 1][j - 1] + 1 : Math.max(dp[i - 1][j], dp[i][j - 1]);
    const out: { type: "same" | "add" | "del"; text: string }[] = [];
    for (let i = m, j = n; i > 0 || j > 0;) {
      if (i > 0 && j > 0 && a[i - 1] === b[j - 1]) out.push({ type: "same", text: a[--i] }), j--;
      else if (j > 0 && (i === 0 || dp[i][j - 1] >= dp[i - 1][j])) out.push({ type: "add", text: b[--j] });
      else out.push({ type: "del", text: a[--i] });
    }
    return out.reverse();
  }, [oldText, newText]);
  return (
    <pre className="max-h-[60vh] overflow-auto rounded-md border bg-muted/30 p-2 font-mono text-xs leading-5">
      {lines.map((l, idx) => (
        <div key={idx} className={cn("whitespace-pre-wrap px-1",
          l.type === "del" && "bg-red-500/15 text-red-700 dark:text-red-400",
          l.type === "add" && "bg-green-500/15 text-green-700 dark:text-green-400",
          l.type === "same" && "text-muted-foreground",
        )}>
          <span className="select-none mr-1 opacity-50">{l.type === "del" ? "-" : l.type === "add" ? "+" : " "}</span>{l.text}
        </div>
      ))}
    </pre>
  );
}

type TriggerPayload = Omit<AgentTrigger, "id" | "agent_key" | "created_at">;
interface TriggerDraft extends Omit<TriggerPayload, "enabled" | "interval_sec"> { onInterval: boolean; intervalSec: string; }
const EMPTY_DRAFT: TriggerDraft = {
  onInterval: false, intervalSec: "60", interval_message: "", on_finding: false, finding_message: "",
  on_goal_met: false, goal_message: "", on_task_timeout: false, task_timeout_message: "",
  on_tool_call: false, tool_call_message: "", tool_names: [], on_task_create: false, task_create_message: "",
};
const pickPayload = (trg: AgentTrigger, enabled = trg.enabled): TriggerPayload => ({
  enabled, interval_sec: trg.interval_sec, on_finding: trg.on_finding, on_goal_met: trg.on_goal_met,
  on_task_timeout: trg.on_task_timeout, on_tool_call: trg.on_tool_call, on_task_create: trg.on_task_create,
  interval_message: trg.interval_message, finding_message: trg.finding_message, goal_message: trg.goal_message,
  task_timeout_message: trg.task_timeout_message, tool_call_message: trg.tool_call_message,
  task_create_message: trg.task_create_message, tool_names: trg.tool_names ?? [],
});

function AgentTriggersTab({ agentKey, agent }: { agentKey: string; agent?: Agent }) {
  const [triggers, setTriggers] = React.useState<AgentTrigger[]>([]);
  const [tools, setTools] = React.useState<Tool[]>([]);
  const [policy, setPolicy] = React.useState({
    runMode: (agent?.trigger_run_mode ?? "serial") as "serial" | "parallel",
    mergeMode: (agent?.trigger_merge_mode ?? "all") as "by_task" | "all" | "none",
    maxParallel: String(agent?.trigger_max_parallel ?? 5),
  });
  const [draft, setDraft] = React.useState<TriggerDraft>(EMPTY_DRAFT);
  const [saving, setSaving] = React.useState(false);
  const [editingId, setEditingId] = React.useState<number | null>(null);

  React.useEffect(() => {
    setPolicy({
      runMode: agent?.trigger_run_mode ?? "serial",
      mergeMode: agent?.trigger_merge_mode ?? "all",
      maxParallel: String(agent?.trigger_max_parallel ?? 5),
    });
  }, [agent?.trigger_run_mode, agent?.trigger_merge_mode, agent?.trigger_max_parallel]);

  const reload = React.useCallback(() => { api.agentTriggers(agentKey).then(setTriggers).catch(() => setTriggers([])); }, [agentKey]);
  React.useEffect(() => { reload(); }, [reload]);
  React.useEffect(() => { api.tools().then(setTools).catch(() => setTools([])); }, []);

  async function saveBehavior(patch: { trigger_run_mode?: "serial" | "parallel"; trigger_merge_mode?: "by_task" | "all" | "none"; trigger_max_parallel?: number }) {
    try { await api.saveAgentConfig(agentKey, patch); }
    catch (e) { toast.error(t("Failed to save policy: {error}", { error: errorMessage(e) })); }
  }
  const patchDraft = (p: Partial<TriggerDraft>) => setDraft((d) => ({ ...d, ...p }));
  const toggleTool = (key: string) =>
    setDraft((d) => ({ ...d, tool_names: d.tool_names.includes(key) ? d.tool_names.filter((k) => k !== key) : [...d.tool_names, key] }));
  const resetForm = () => { setEditingId(null); setDraft(EMPTY_DRAFT); };
  const startEdit = (trg: AgentTrigger) => {
    setEditingId(trg.id);
    const { enabled: _, interval_sec, ...rest } = pickPayload(trg);
    setDraft({ ...rest, onInterval: interval_sec > 0, intervalSec: interval_sec > 0 ? String(interval_sec) : "60" });
  };

  async function submit() {
    const n = draft.onInterval ? Math.max(1, Math.floor(Number(draft.intervalSec) || 0)) : 0;
    if (n === 0 && !draft.on_finding && !draft.on_goal_met && !draft.on_task_timeout && !draft.on_tool_call && !draft.on_task_create) {
      toast.error(t("Select at least one trigger condition")); return;
    }
    if (draft.on_tool_call && draft.tool_names.length === 0) { toast.error(t("Tool-call triggers require at least one tool")); return; }
    const body = {
      interval_sec: n, on_finding: draft.on_finding, on_goal_met: draft.on_goal_met,
      on_task_timeout: draft.on_task_timeout, on_tool_call: draft.on_tool_call, on_task_create: draft.on_task_create,
      interval_message: draft.interval_message.trim(), finding_message: draft.finding_message.trim(),
      goal_message: draft.goal_message.trim(), task_timeout_message: draft.task_timeout_message.trim(),
      tool_call_message: draft.tool_call_message.trim(), task_create_message: draft.task_create_message.trim(),
      tool_names: draft.on_tool_call ? draft.tool_names : [],
    };
    setSaving(true);
    try {
      if (editingId != null) {
        await api.updateTrigger(editingId, { ...body, enabled: triggers.find((x) => x.id === editingId)?.enabled ?? true });
        toast.success(t("Changes saved"));
      } else {
        await api.createTrigger(agentKey, { ...body, enabled: true });
        toast.success(t("Trigger added"));
      }
      resetForm(); reload();
    } catch (e) {
      const error = errorMessage(e);
      toast.error(editingId != null ? t("Save failed: {error}", { error }) : t("Add failed: {error}", { error }));
    } finally { setSaving(false); }
  }
  async function toggleEnabled(trg: AgentTrigger) {
    try { await api.updateTrigger(trg.id, pickPayload(trg, !trg.enabled)); reload(); }
    catch (e) { toast.error(t("Save failed: {error}", { error: errorMessage(e) })); }
  }
  async function del(id: number) {
    try { await api.deleteTrigger(id); if (editingId === id) resetForm(); reload(); }
    catch (e) { toast.error(t("Delete failed: {error}", { error: errorMessage(e) })); }
  }
  const condLabel = (trg: AgentTrigger) => [
    trg.interval_sec > 0 && t("every {n}s", { n: trg.interval_sec }),
    trg.on_finding && t("finding found"), trg.on_goal_met && t("goal met"), trg.on_task_timeout && t("task timeout"),
    trg.on_tool_call && t("tool call ({count})", { count: trg.tool_names.length }), trg.on_task_create && t("task created"),
  ].filter(Boolean).join(" · ") || t("(no conditions)");

  const conditions: {
    key: string; checked: boolean; onToggle: (v: boolean) => void; label: string;
    msg: string; onMsg: (v: string) => void; placeholder: string; extra?: React.ReactNode;
  }[] = [
    {
      key: "interval", checked: draft.onInterval, onToggle: (onInterval) => patchDraft({ onInterval }),
      label: t("Scheduled trigger"), msg: draft.interval_message, onMsg: (interval_message) => patchDraft({ interval_message }),
      placeholder: t("Message sent to the agent when the schedule fires, e.g. inspect all tasks"),
      extra: (
        <div className="flex items-center gap-2">
          <Label htmlFor="tr-interval" className="text-xs">{t("Every")}</Label>
          <Input id="tr-interval" type="number" min={1} className="h-8 w-24" value={draft.intervalSec} onChange={(e) => patchDraft({ intervalSec: e.target.value })} />
          <span className="text-muted-foreground text-xs">{t("seconds")}</span>
        </div>
      ),
    },
    { key: "finding", checked: draft.on_finding, onToggle: (on_finding) => patchDraft({ on_finding }), label: t("Trigger on finding"), msg: draft.finding_message, onMsg: (finding_message) => patchDraft({ finding_message }), placeholder: t("Message sent to the agent when a finding is found (the system attaches task and finding details)") },
    { key: "goal", checked: draft.on_goal_met, onToggle: (on_goal_met) => patchDraft({ on_goal_met }), label: t("Trigger on goal met"), msg: draft.goal_message, onMsg: (goal_message) => patchDraft({ goal_message }), placeholder: t("Message sent to the agent when a goal is met (the system attaches the task and the met goal)") },
    { key: "timeout", checked: draft.on_task_timeout, onToggle: (on_task_timeout) => patchDraft({ on_task_timeout }), label: t("Trigger on task timeout"), msg: draft.task_timeout_message, onMsg: (task_timeout_message) => patchDraft({ task_timeout_message }), placeholder: t("Message sent to the agent on task timeout (the system attaches the task id and goals)") },
    {
      key: "tool", checked: draft.on_tool_call, onToggle: (on_tool_call) => patchDraft({ on_tool_call }),
      label: t("Trigger on tool call"), msg: draft.tool_call_message, onMsg: (tool_call_message) => patchDraft({ tool_call_message }),
      placeholder: t("Message sent to the agent when a tool is called (the system attaches task info, tool input and output)"),
      extra: (
        <>
          <div className="text-muted-foreground text-xs">{rich(t("Select the tools to watch (at least one); each time these tools finish a <b>call</b> during task execution, a trigger fires. {count} selected.", { count: draft.tool_names.length }))}</div>
          <div className="max-h-40 overflow-y-auto rounded-md border p-2">
            {tools.length === 0 && <span className="text-muted-foreground text-xs">{t("(tool list is empty)")}</span>}
            <div className="grid gap-1">
              {tools.map((tool) => (
                <label key={tool.key} className="flex items-start gap-2 text-xs">
                  <Checkbox className="mt-0.5" checked={draft.tool_names.includes(tool.key)} onCheckedChange={() => toggleTool(tool.key)} />
                  <span className="min-w-0"><span className="font-medium">{tool.key}</span>{tool.description && <span className="text-muted-foreground line-clamp-1"> {tool.description}</span>}</span>
                </label>
              ))}
            </div>
          </div>
        </>
      ),
    },
    { key: "create", checked: draft.on_task_create, onToggle: (on_task_create) => patchDraft({ on_task_create }), label: t("Trigger on task created"), msg: draft.task_create_message, onMsg: (task_create_message) => patchDraft({ task_create_message }), placeholder: t("Message sent to the agent when a task is created (the system attaches the task id and goals)") },
  ];

  const policyDesc = policy.runMode === "parallel"
    ? t("Parallel: each trigger immediately starts its own concurrent session, no merging; triggers beyond the max concurrency queue for a free slot.")
    : policy.mergeMode === "by_task"
      ? t("Serial · merge by task: one run at a time per agent; queued events for the same task merge into one conversation.")
      : policy.mergeMode === "all"
        ? t("Serial · merge all: one run at a time per agent; when dequeuing, all currently queued triggers merge into one conversation.")
        : t("Serial · no merge: one run at a time per agent; each trigger gets its own conversation.");

  return (
    <div className="grid gap-4">
      <p className="text-muted-foreground text-xs">
        {rich(t('Triggers make this custom Agent run automatically: each trigger <b>starts a new conversation</b> (visible on the Chat page). Multiple trigger conditions can be selected; the system automatically appends "why this fired + related task/finding/goal" to the base message you write.'))}
      </p>
      <div className="grid gap-3 rounded-md border p-3">
        <Label className="text-muted-foreground text-xs">{t("Post-trigger handling policy (how triggers are queued/merged to run)")}</Label>
        <div className="flex flex-wrap items-center gap-4">
          <div className="grid gap-1">
            <Label className="text-xs">{t("Run mode")}</Label>
            <Select value={policy.runMode} onValueChange={(v) => { const runMode = v as "serial" | "parallel"; setPolicy((p) => ({ ...p, runMode })); void saveBehavior({ trigger_run_mode: runMode }); }}>
              <SelectTrigger size="sm" className="h-8 w-40"><SelectValue /></SelectTrigger>
              <SelectContent position="popper">
                <SelectItem value="serial">{t("Serial (queued, one at a time)")}</SelectItem>
                <SelectItem value="parallel">{t("Parallel (independent concurrent sessions)")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="grid gap-1">
            <Label className="text-xs">{t("Merge mode")}</Label>
            <Select value={policy.mergeMode} disabled={policy.runMode === "parallel"} onValueChange={(v) => { const mergeMode = v as "by_task" | "all" | "none"; setPolicy((p) => ({ ...p, mergeMode })); void saveBehavior({ trigger_merge_mode: mergeMode }); }}>
              <SelectTrigger size="sm" className="h-8 w-44"><SelectValue /></SelectTrigger>
              <SelectContent position="popper">
                <SelectItem value="by_task">{t("Merge by task")}</SelectItem>
                <SelectItem value="all">{t("Merge all into one")}</SelectItem>
                <SelectItem value="none">{t("No merge")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
          {policy.runMode === "parallel" && (
            <div className="grid gap-1">
              <Label htmlFor="tr-maxpar" className="text-xs">{t("Max concurrency (0 = unlimited)")}</Label>
              <Input id="tr-maxpar" type="number" min={0} className="h-8 w-28" value={policy.maxParallel}
                onChange={(e) => setPolicy((p) => ({ ...p, maxParallel: e.target.value }))}
                onBlur={() => { const n = nonNegInt(policy.maxParallel); setPolicy((p) => ({ ...p, maxParallel: String(n) })); void saveBehavior({ trigger_max_parallel: n }); }} />
            </div>
          )}
        </div>
        <p className="text-muted-foreground text-xs">{policyDesc}</p>
      </div>
      <div className="grid gap-3 rounded-md border p-3">
        <Label className="text-muted-foreground text-xs">
          {editingId != null ? t('Edit trigger #{id} (click "Save changes" when done)', { id: editingId }) : t("New trigger (each condition can have its own user message)")}
        </Label>
        {conditions.map((c) => (
          <div key={c.key} className="grid gap-1.5">
            <label className="flex items-center gap-2 text-sm"><Checkbox checked={c.checked} onCheckedChange={(v) => c.onToggle(!!v)} /> {c.label}</label>
            {c.checked && <div className="grid gap-1.5">{c.extra}<Textarea className="text-xs" rows={2} value={c.msg} placeholder={c.placeholder} onChange={(e) => c.onMsg(e.target.value)} /></div>}
          </div>
        ))}
        <div className="flex items-center gap-2">
          <Button size="sm" onClick={submit} disabled={saving}><SaveIcon /> {editingId != null ? t("Save changes") : t("Add trigger")}</Button>
          {editingId != null && <Button size="sm" variant="ghost" onClick={resetForm} disabled={saving}><XIcon /> {t("Cancel edit")}</Button>}
        </div>
      </div>
      <div className="grid gap-2">
        <Label className="text-muted-foreground text-xs">{t("Existing triggers")}</Label>
        {triggers.length === 0 && <span className="text-muted-foreground text-xs">{t("(none)")}</span>}
        {triggers.map((trg) => {
          const notes = [
            trg.interval_sec > 0 && trg.interval_message && t("Schedule: {message}", { message: trg.interval_message }),
            trg.on_finding && trg.finding_message && t("Finding: {message}", { message: trg.finding_message }),
            trg.on_goal_met && trg.goal_message && t("Goal: {message}", { message: trg.goal_message }),
            trg.on_task_timeout && trg.task_timeout_message && t("Timeout: {message}", { message: trg.task_timeout_message }),
            trg.on_task_create && trg.task_create_message && t("Task created: {message}", { message: trg.task_create_message }),
            trg.on_tool_call && t("Tools: {tools}", { tools: trg.tool_names.join(", ") || t("(none selected)") }),
            trg.on_tool_call && trg.tool_call_message && t("Message: {message}", { message: trg.tool_call_message }),
          ].filter(Boolean) as string[];
          return (
            <div key={trg.id} className={cn("flex items-start gap-2 rounded-md border p-2 text-sm", editingId === trg.id && "border-primary bg-primary/5")}>
              <Switch checked={trg.enabled} onCheckedChange={() => toggleEnabled(trg)} className="mt-0.5" />
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="font-medium">{condLabel(trg)}</span>
                  {!trg.enabled && <Badge variant="outline" className="text-destructive px-1 py-0 text-[9px]">{t("Disabled")}</Badge>}
                </div>
                <div className="text-muted-foreground grid gap-0.5 text-xs">{notes.map((line, i) => <div key={i} className="line-clamp-1">{line}</div>)}</div>
              </div>
              <Button variant="ghost" size="icon-sm" className="text-muted-foreground hover:text-foreground" onClick={() => startEdit(trg)} title={t("Edit")} aria-label={t("Edit")}><PencilIcon className="size-3.5" /></Button>
              <Button variant="ghost" size="icon-sm" className="text-muted-foreground hover:text-destructive" onClick={() => del(trg.id)} title={t("Delete")} aria-label={t("Delete")}><Trash2Icon className="size-3.5" /></Button>
            </div>
          );
        })}
      </div>
    </div>
  );
}
