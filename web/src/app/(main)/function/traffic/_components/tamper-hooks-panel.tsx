"use client";

import * as React from "react";
import {
  AlertTriangleIcon, Code2Icon, HistoryIcon, Loader2Icon, PencilIcon, PlayIcon,
  PlusIcon, RefreshCwIcon, RotateCcwIcon, ShieldAlertIcon, ShieldCheckIcon, Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { ConfirmDialog } from "@/components/confirm-dialog";
import { FormField } from "@/components/form-field";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { errorMessage } from "@/hooks/use-async-action";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { fmtShortTime } from "@/lib/format";
import {
  buildMatchers, DEFAULT_REQUEST_HOOK_SOURCE, DEFAULT_RESPONSE_HOOK_SOURCE, decodeTraceAfter,
  exchangeDetailToDryRunIO, formatHeaderLines, formatHeaderMatcherLines, isTraceLineMasked, parseHeaderLines,
} from "@/lib/tamper-hooks";
import type {
  TamperDryRunRequest, TamperDryRunResult, TamperHook, TamperHookPhase, TamperHookVersion, TrafficExchange,
} from "@/lib/types";

type EditorState = {
  mode: "create" | "edit"; id?: number; enabled: boolean; name: string; phase: TamperHookPhase;
  priority: string; note: string; methods: string; host: string; urlRegex: string; headers: string;
  bodyRegex: string; status: string; respHeaders: string; respBodyRegex: string; source: string;
};
type StringFieldKey = "methods" | "host" | "urlRegex" | "bodyRegex" | "status" | "respBodyRegex";
type DryRunTarget = {
  label: string; hookId?: number;
  inline?: { name: string; phase: TamperHookPhase; matchers: ReturnType<typeof buildMatchers>; source: string };
};

const defaultSource = (phase: TamperHookPhase) => phase === "response" ? DEFAULT_RESPONSE_HOOK_SOURCE : DEFAULT_REQUEST_HOOK_SOURCE;
const emptyEditor = (phase: TamperHookPhase = "request"): EditorState => ({
  mode: "create", enabled: false, name: "", phase, priority: "100", note: "", methods: "", host: "",
  urlRegex: "", headers: "", bodyRegex: "", status: "", respHeaders: "", respBodyRegex: "", source: defaultSource(phase),
});
const editorFromHook = (h: TamperHook): EditorState => ({
  mode: "edit", id: h.id, enabled: h.enabled, name: h.name, phase: h.phase, priority: String(h.priority),
  note: h.note ?? "", methods: (h.matchers?.methods ?? []).join(", "), host: h.matchers?.host ?? "",
  urlRegex: h.matchers?.url_regex ?? "", headers: formatHeaderMatcherLines(h.matchers?.headers),
  bodyRegex: h.matchers?.body_regex ?? "", status: (h.matchers?.status ?? []).join(", "),
  respHeaders: formatHeaderMatcherLines(h.matchers?.resp_headers), respBodyRegex: h.matchers?.resp_body_regex ?? "", source: h.source,
});

const INITIAL_IO = {
  method: "GET", url: "https://example.test/api/v1/items", reqHeaders: "Accept: application/json",
  reqBody: "", status: "200", respHeaders: "Content-Type: application/json", respBody: '{"ok":true}',
};
const INITIAL_VERSIONS = {
  hook: null as TamperHook | null, list: [] as TamperHookVersion[], loading: false,
  expanded: null as number | null, rollback: null as TamperHookVersion | null, rollingBack: false,
};
const INITIAL_DRY_RUN = {
  target: null as DryRunTarget | null, mode: "synthetic" as "synthetic" | "exchange", exId: "",
  loadingEx: false, warn: null as string | null, running: false, err: null as string | null,
  res: null as TamperDryRunResult | null, io: INITIAL_IO,
};

export function TamperHooksPanel({ recentExchanges = [] }: { recentExchanges?: TrafficExchange[] }) {
  const [hooks, setHooks] = React.useState<TamperHook[]>([]);
  const [enabledByEnv, setEnabledByEnv] = React.useState(true);
  const [loading, setLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [togglingId, setTogglingId] = React.useState<number | null>(null);
  const [editor, setEditor] = React.useState<EditorState | null>(null);
  const [saving, setSaving] = React.useState(false);
  const [formError, setFormError] = React.useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = React.useState<TamperHook | null>(null);
  const [deleting, setDeleting] = React.useState(false);
  const [vers, setVers] = React.useState(INITIAL_VERSIONS);
  const [dr, setDr] = React.useState(INITIAL_DRY_RUN);

  const patchEditor = (p: Partial<EditorState>) => setEditor((cur) => (cur ? { ...cur, ...p } : cur));
  const patchVers = (p: Partial<typeof INITIAL_VERSIONS>) => setVers((cur) => ({ ...cur, ...p }));
  const patchDr = (p: Partial<typeof INITIAL_DRY_RUN>) => setDr((cur) => ({ ...cur, ...p }));
  const patchIO = (p: Partial<typeof INITIAL_IO>) => setDr((cur) => ({ ...cur, io: { ...cur.io, ...p } }));

  const loadHooks = React.useCallback(async () => {
    setLoading(true); setLoadError(null);
    try {
      const res = await api.trafficHooks();
      setHooks(res.hooks ?? []); setEnabledByEnv(Boolean(res.enabled_by_env));
    } catch (e) { setLoadError(errorMessage(e)); }
    finally { setLoading(false); }
  }, []);

  React.useEffect(() => { void loadHooks(); }, [loadHooks]);

  const handleToggle = async (hook: TamperHook, next: boolean) => {
    setTogglingId(hook.id);
    try {
      const updated = await api.toggleTrafficHook(hook.id, next);
      setHooks((prev) => prev.map((h) => (h.id === hook.id ? updated : h)));
      toast.success(next ? t('Hook "{name}" enabled', { name: hook.name }) : t('Hook "{name}" disabled', { name: hook.name }));
    } catch (e) { toast.error(errorMessage(e)); }
    finally { setTogglingId(null); }
  };

  const handleSave = async () => {
    if (!editor) return;
    setFormError(null);
    const priority = Number.parseInt(editor.priority, 10);
    if (Number.isNaN(priority)) { setFormError(t("Priority must be an integer")); return; }
    const payload = {
      name: editor.name.trim(), enabled: editor.mode === "create" ? false : editor.enabled,
      phase: editor.phase, priority, matchers: buildMatchers(editor), source: editor.source, note: editor.note.trim(),
    };
    setSaving(true);
    try {
      if (editor.mode === "create") { await api.createTrafficHook(payload); toast.success(t("Hook created (disabled by default)")); }
      else if (editor.id !== undefined) { await api.updateTrafficHook(editor.id, payload); toast.success(t("Hook updated")); }
      setEditor(null); await loadHooks();
    } catch (e) { setFormError(errorMessage(e)); }
    finally { setSaving(false); }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api.deleteTrafficHook(deleteTarget.id);
      toast.success(t("Hook deleted")); setDeleteTarget(null); await loadHooks();
    } catch (e) { toast.error(errorMessage(e)); }
    finally { setDeleting(false); }
  };

  const openVersions = async (hook: TamperHook) => {
    patchVers({ hook, list: [], expanded: null, loading: true });
    try { patchVers({ list: (await api.trafficHookVersions(hook.id)).versions ?? [] }); }
    catch (e) { toast.error(errorMessage(e)); }
    finally { patchVers({ loading: false }); }
  };

  const handleRollback = async () => {
    if (!vers.hook || !vers.rollback) return;
    patchVers({ rollingBack: true });
    try {
      const updated = await api.rollbackTrafficHook(vers.hook.id, vers.rollback.version);
      toast.success(t("Rolled back to v{version} (now v{current})", { version: vers.rollback.version, current: updated.version }));
      patchVers({ rollback: null, hook: updated });
      await loadHooks();
      patchVers({ list: (await api.trafficHookVersions(updated.id)).versions ?? [] });
    } catch (e) { toast.error(errorMessage(e)); }
    finally { patchVers({ rollingBack: false }); }
  };

  const openDryRun = (target: DryRunTarget) => patchDr({ target, err: null, res: null, warn: null });

  const loadExchangeIntoDryRun = async (id: string) => {
    const trimmed = id.trim();
    if (!trimmed) return;
    patchDr({ loadingEx: true, err: null, warn: null });
    try {
      const detail = await api.trafficExchange(trimmed);
      const conv = exchangeDetailToDryRunIO(detail, recentExchanges.find((ex) => ex.id === trimmed)?.url);
      const warns = [
        (conv.reqBinary || conv.respBinary) && t("Binary body detected; binary bodies are skipped by hooks in 0.7."),
        (conv.reqPreviewOnly || conv.respPreviewOnly) && t("Body was truncated in the recorded preview; only the inline preview was loaded."),
      ].filter(Boolean) as string[];
      patchDr({
        warn: warns.length ? warns.join(" ") : null,
        io: {
          method: conv.io.request.method, url: conv.io.request.url, reqHeaders: formatHeaderLines(conv.io.request.headers),
          reqBody: conv.io.request.body, status: String(conv.io.response.status),
          respHeaders: formatHeaderLines(conv.io.response.headers), respBody: conv.io.response.body,
        },
      });
      toast.success(t("Loaded exchange {id}", { id: trimmed }));
    } catch (e) { patchDr({ err: errorMessage(e) }); }
    finally { patchDr({ loadingEx: false }); }
  };

  const runDryRun = async () => {
    if (!dr.target) return;
    patchDr({ running: true, err: null, res: null });
    const statusNum = Number.parseInt(dr.io.status, 10);
    const body: TamperDryRunRequest = {
      ...(dr.target.hookId ? { hook_id: dr.target.hookId } : dr.target.inline),
      request: { method: dr.io.method.trim().toUpperCase() || "GET", url: dr.io.url.trim() || "https://example.test/", headers: parseHeaderLines(dr.io.reqHeaders), body: dr.io.reqBody },
      response: { status: Number.isNaN(statusNum) ? 200 : statusNum, headers: parseHeaderLines(dr.io.respHeaders), body: dr.io.respBody },
    };
    try { patchDr({ res: await api.dryRunTrafficHook(body) }); }
    catch (e) { patchDr({ err: errorMessage(e) }); }
    finally { patchDr({ running: false }); }
  };

  const reqFields: [string, StringFieldKey, string, string?][] = [
    ["m-methods", "methods", t("Methods (comma-separated)"), "POST, PUT"],
    ["m-host", "host", t("Host (exact or *.suffix)"), "*.example.test"],
    ["m-url", "urlRegex", t("URL regex"), "^/api/v1/"],
    ["m-body", "bodyRegex", t("Request body regex"), "token"],
  ];
  const respFields: [string, StringFieldKey, string, string?][] = [
    ["m-status", "status", t("Status codes (comma-separated, e.g. 200, 4xx)"), "200, 2xx"],
    ["m-resp-body", "respBodyRegex", t("Response body regex")],
  ];

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      {!enabledByEnv && (
        <Alert className="border-amber-500/40 bg-amber-500/10 py-2.5">
          <AlertTriangleIcon className="size-4 text-amber-500" />
          <AlertDescription className="text-xs">{t("Live hook execution is disabled (ARTEX_TAMPER_HOOKS_ENABLED is off). You can create, edit, version, and dry-run hooks, but none will run on live proxy traffic until enabled.")}</AlertDescription>
        </Alert>
      )}
      {loadError && <Alert variant="destructive" className="py-2"><AlertDescription className="text-xs">{loadError}</AlertDescription></Alert>}

      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs text-muted-foreground">{t("Operator-only Go-subset tampering hooks run after declarative rewrite rules per phase and fail open on error.")}</p>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" className="h-8" onClick={() => void loadHooks()} disabled={loading}>
            <RefreshCwIcon className={`size-3.5 ${loading ? "animate-spin" : ""}`} />{t("Refresh")}
          </Button>
          <Button size="sm" className="h-8" onClick={() => { setFormError(null); setEditor(emptyEditor("request")); }}>
            <PlusIcon className="size-3.5" />{t("New hook")}
          </Button>
        </div>
      </div>

      <Card className="min-h-0 flex-1 overflow-auto p-0">
        <Table>
          <TableHeader>
            <TableRow>
              {[[t("Name"), ""], [t("Phase"), "w-28"], [t("Priority"), "w-24"], [t("Version"), "w-24"], [t("Enabled"), "w-24"], [t("Last error"), "w-44"], [t("Actions"), "w-48 text-right"]].map(([label, cls]) => (
                <TableHead key={label} className={cls || undefined}>{label}</TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {loading && hooks.length === 0 ? (
              <TableRow><TableCell colSpan={7} className="py-10 text-center text-sm text-muted-foreground"><Loader2Icon className="mx-auto mb-2 size-5 animate-spin" />{t("Loading hooks…")}</TableCell></TableRow>
            ) : hooks.length === 0 ? (
              <TableRow><TableCell colSpan={7} className="py-10 text-center text-sm text-muted-foreground">{t("No tampering hooks configured yet.")}</TableCell></TableRow>
            ) : hooks.map((hook) => (
              <TableRow key={hook.id}>
                <TableCell>
                  <div className="font-medium">{hook.name}</div>
                  {hook.note && <div className="line-clamp-1 text-xs text-muted-foreground">{hook.note}</div>}
                </TableCell>
                <TableCell><Badge variant="outline" className="font-mono text-xs">{hook.phase}</Badge></TableCell>
                <TableCell className="font-mono text-xs tabular-nums">{hook.priority}</TableCell>
                <TableCell className="font-mono text-xs tabular-nums">v{hook.version}</TableCell>
                <TableCell>
                  <Switch checked={hook.enabled} disabled={togglingId === hook.id} aria-label={t("Toggle hook {name}", { name: hook.name })} onCheckedChange={(c) => void handleToggle(hook, c)} />
                </TableCell>
                <TableCell>
                  {hook.load_error ? (
                    <Tooltip>
                      <TooltipTrigger asChild><Badge variant="destructive" className="gap-1 font-mono text-xs"><ShieldAlertIcon className="size-3" />{t("load_error")}</Badge></TooltipTrigger>
                      <TooltipContent className="max-w-xs font-mono text-xs">{hook.load_error}</TooltipContent>
                    </Tooltip>
                  ) : hook.last_error ? (
                    <Tooltip>
                      <TooltipTrigger asChild><Badge variant="destructive" className="gap-1 font-mono text-xs"><AlertTriangleIcon className="size-3" />{hook.last_error.class} ({hook.last_error.count})</Badge></TooltipTrigger>
                      <TooltipContent className="text-xs">{t("Last seen at {time}", { time: fmtShortTime(hook.last_error.at, "") })}</TooltipContent>
                    </Tooltip>
                  ) : (
                    <Badge variant="secondary" className="gap-1 text-xs text-muted-foreground"><ShieldCheckIcon className="size-3" />{t("None")}</Badge>
                  )}
                </TableCell>
                <TableCell className="text-right">
                  <div className="flex items-center justify-end gap-1">
                    {([
                      [PlayIcon, t("Dry-run"), "", () => openDryRun({ label: `${hook.name} (v${hook.version}, ${hook.phase})`, hookId: hook.id })],
                      [HistoryIcon, t("Versions"), "", () => void openVersions(hook)],
                      [PencilIcon, t("Edit"), "", () => { setFormError(null); setEditor(editorFromHook(hook)); }],
                      [Trash2Icon, t("Delete"), "text-destructive hover:text-destructive", () => setDeleteTarget(hook)],
                    ] as const).map(([Icon, label, cls, onClick]) => (
                      <Button key={label} variant="ghost" size="icon-xs" title={label} aria-label={label} className={cls || undefined} onClick={onClick}><Icon className="size-3.5" /></Button>
                    ))}
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Card>

      <Dialog open={editor !== null} onOpenChange={(o) => { if (!o) { setEditor(null); setFormError(null); } }}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-3xl">
          <DialogHeader>
            <DialogTitle>{editor?.mode === "edit" ? t("Edit tampering hook") : t("New tampering hook")}</DialogTitle>
            <DialogDescription>{editor?.mode === "create" ? t("New hooks are created disabled. Save and dry-run before enabling.") : t("Saving creates a new version in history. Source and matchers are sealed at rest.")}</DialogDescription>
          </DialogHeader>
          {editor && (
            <div className="space-y-4 py-2">
              {formError && <Alert variant="destructive"><AlertTriangleIcon className="size-4" /><AlertDescription className="font-mono text-xs whitespace-pre-wrap">{formError}</AlertDescription></Alert>}
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <FormField label={t("Name")} htmlFor="hook-name" className="sm:col-span-1">
                  <Input id="hook-name" value={editor.name} placeholder="sign-api-requests" onChange={(e) => patchEditor({ name: e.target.value })} />
                </FormField>
                <FormField label={t("Phase")} htmlFor="hook-phase">
                  <Select value={editor.phase} onValueChange={(val) => {
                    const nextPhase = val as TamperHookPhase;
                    const isDef = editor.mode === "create" && (editor.source.trim() === DEFAULT_REQUEST_HOOK_SOURCE.trim() || editor.source.trim() === DEFAULT_RESPONSE_HOOK_SOURCE.trim());
                    patchEditor({ phase: nextPhase, source: isDef ? defaultSource(nextPhase) : editor.source });
                  }}>
                    <SelectTrigger id="hook-phase"><SelectValue /></SelectTrigger>
                    <SelectContent><SelectItem value="request">request</SelectItem><SelectItem value="response">response</SelectItem></SelectContent>
                  </Select>
                </FormField>
                <FormField label={t("Priority")} htmlFor="hook-priority">
                  <Input id="hook-priority" type="number" value={editor.priority} onChange={(e) => patchEditor({ priority: e.target.value })} />
                </FormField>
              </div>
              <FormField label={t("Note")} htmlFor="hook-note">
                <Input id="hook-note" value={editor.note} placeholder={t("Optional operator note")} onChange={(e) => patchEditor({ note: e.target.value })} />
              </FormField>

              <div className="space-y-3 rounded-md border p-3">
                <div className="text-xs font-medium text-muted-foreground">{t("Matchers (prefilter — empty matches all)")}</div>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  {reqFields.map(([id, key, label, ph]) => (
                    <FormField key={id} label={label} htmlFor={id}>
                      <Input id={id} className="h-8 font-mono text-xs" value={editor[key]} placeholder={ph} onChange={(e) => patchEditor({ [key]: e.target.value })} />
                    </FormField>
                  ))}
                </div>
                <FormField label={t("Request headers (one per line: Name or Name: value_regex)")} htmlFor="m-headers">
                  <Textarea id="m-headers" rows={2} className="font-mono text-xs" value={editor.headers} placeholder={"Content-Type: application/json\nX-Api-Key"} onChange={(e) => patchEditor({ headers: e.target.value })} />
                </FormField>
                {editor.phase === "response" && (
                  <div className="grid grid-cols-1 gap-3 border-t pt-3 sm:grid-cols-2">
                    {respFields.map(([id, key, label, ph]) => (
                      <FormField key={id} label={label} htmlFor={id}>
                        <Input id={id} className="h-8 font-mono text-xs" value={editor[key]} placeholder={ph} onChange={(e) => patchEditor({ [key]: e.target.value })} />
                      </FormField>
                    ))}
                    <FormField label={t("Response headers (one per line: Name or Name: value_regex)")} htmlFor="m-resp-headers" className="sm:col-span-2">
                      <Textarea id="m-resp-headers" rows={2} className="font-mono text-xs" value={editor.respHeaders} placeholder="Content-Type: application/json" onChange={(e) => patchEditor({ respHeaders: e.target.value })} />
                    </FormField>
                  </div>
                )}
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <Label htmlFor="hook-source" className="flex items-center gap-1.5"><Code2Icon className="size-3.5" />{t("Go-subset source")}</Label>
                  <Button type="button" variant="ghost" size="sm" className="h-6 px-2 text-xs" onClick={() => patchEditor({ source: defaultSource(editor.phase) })}>{t("Reset template")}</Button>
                </div>
                <Textarea id="hook-source" rows={12} spellCheck={false} className="font-mono text-xs leading-relaxed" value={editor.source} onChange={(e) => patchEditor({ source: e.target.value })} />
                <p className="text-xs text-muted-foreground">
                  {editor.phase === "response" ? t("Entrypoint: package hook · func OnResponse(req *Request, resp *Response) error") : t("Entrypoint: package hook · func OnRequest(req *Request) error")}
                </p>
              </div>
            </div>
          )}
          <DialogFooter className="gap-2 sm:justify-between">
            <Button type="button" variant="outline" size="sm" disabled={!editor} onClick={() => editor && openDryRun({
              label: t("Draft: {name} ({phase})", { name: editor.name.trim() || t("untitled"), phase: editor.phase }),
              inline: { name: editor.name.trim() || "dry-run", phase: editor.phase, matchers: buildMatchers(editor), source: editor.source },
            })}>
              <PlayIcon className="size-3.5" />{t("Dry-run draft")}
            </Button>
            <div className="flex items-center gap-2">
              <Button type="button" variant="outline" onClick={() => setEditor(null)} disabled={saving}>{t("Cancel")}</Button>
              <Button type="button" onClick={() => void handleSave()} disabled={saving}>
                {saving && <Loader2Icon className="size-3.5 animate-spin" />}{editor?.mode === "edit" ? t("Save changes") : t("Create hook")}
              </Button>
            </div>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={deleteTarget !== null} onOpenChange={(o) => !o && setDeleteTarget(null)} destructive busy={deleting} onConfirm={handleDelete}
        title={t("Delete tampering hook?")} description={t('This permanently removes "{name}" and its stored version history.', { name: deleteTarget?.name ?? "" })}
        confirmLabel={<>{deleting && <Loader2Icon className="size-3.5 animate-spin" />}{t("Delete")}</>}
      />

      <Sheet open={vers.hook !== null} onOpenChange={(o) => !o && patchVers({ hook: null })}>
        <SheetContent className="w-full overflow-y-auto sm:max-w-2xl">
          <SheetHeader>
            <SheetTitle>{t("Versions: {name}", { name: vers.hook?.name ?? "" })}</SheetTitle>
            <SheetDescription>{t("Up to 20 newest revisions are retained. Rolling back creates a new monotonic version.")}</SheetDescription>
          </SheetHeader>
          <div className="mt-4 space-y-3">
            {vers.loading ? (
              <div className="py-10 text-center text-sm text-muted-foreground"><Loader2Icon className="mx-auto mb-2 size-5 animate-spin" />{t("Loading versions…")}</div>
            ) : vers.list.length === 0 ? (
              <div className="py-8 text-center text-sm text-muted-foreground">{t("No stored versions.")}</div>
            ) : vers.list.map((v) => {
              const isCurrent = vers.hook?.version === v.version, isExp = vers.expanded === v.version;
              return (
                <Card key={v.id} className="space-y-2 p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Badge variant={isCurrent ? "default" : "outline"} className="font-mono text-xs">v{v.version}</Badge>
                      {isCurrent && <Badge variant="secondary">{t("Current")}</Badge>}
                      <Badge variant="outline" className="font-mono text-xs">{v.phase}</Badge>
                      <span className="font-mono text-xs text-muted-foreground">{t("prio {n}", { n: v.priority })} · {v.source_sha256.slice(0, 12)}</span>
                    </div>
                    <span className="text-xs text-muted-foreground">{fmtShortTime(v.created_at, "")}</span>
                  </div>
                  {v.note && <p className="text-xs text-muted-foreground">{v.note}</p>}
                  <div className="flex items-center justify-between gap-2 pt-1">
                    <Button variant="ghost" size="sm" className="h-7 px-2 text-xs" onClick={() => patchVers({ expanded: isExp ? null : v.version })}>
                      <Code2Icon className="size-3.5" />{isExp ? t("Hide source") : t("View source")}
                    </Button>
                    {!isCurrent && (
                      <Button variant="outline" size="sm" className="h-7 px-2.5 text-xs" onClick={() => patchVers({ rollback: v })}>
                        <RotateCcwIcon className="size-3.5" />{t("Rollback to v{version}", { version: v.version })}
                      </Button>
                    )}
                  </div>
                  {isExp && <pre className="max-h-72 overflow-auto rounded-md border bg-muted/40 p-2.5 font-mono text-xs">{v.source}</pre>}
                </Card>
              );
            })}
          </div>
        </SheetContent>
      </Sheet>

      <ConfirmDialog
        open={vers.rollback !== null} onOpenChange={(o) => !o && patchVers({ rollback: null })} busy={vers.rollingBack} onConfirm={handleRollback}
        title={t("Rollback hook to v{version}?", { version: vers.rollback?.version ?? 0 })}
        description={t('This restores the matchers and source from v{version} as a new version on "{name}".', { version: vers.rollback?.version ?? 0, name: vers.hook?.name ?? "" })}
        confirmLabel={<>{vers.rollingBack && <Loader2Icon className="size-3.5 animate-spin" />}{t("Rollback")}</>}
      />

      <Sheet open={dr.target !== null} onOpenChange={(o) => !o && patchDr({ target: null })}>
        <SheetContent className="w-full overflow-y-auto sm:max-w-3xl">
          <SheetHeader>
            <SheetTitle>{t("Dry-run: {target}", { target: dr.target?.label ?? "" })}</SheetTitle>
            <SheetDescription>{t("Runs the hook in the sandbox against a recorded exchange or synthetic HTTP message without touching live traffic.")}</SheetDescription>
          </SheetHeader>
          <div className="mt-4 space-y-4">
            <Tabs value={dr.mode} onValueChange={(v) => patchDr({ mode: v as "synthetic" | "exchange" })}>
              <TabsList className="grid w-full grid-cols-2">
                <TabsTrigger value="exchange">{t("From exchange ID")}</TabsTrigger>
                <TabsTrigger value="synthetic">{t("Synthetic input")}</TabsTrigger>
              </TabsList>
              <TabsContent value="exchange" className="space-y-3 pt-2">
                <div className="flex items-end gap-2">
                  <FormField label={t("Exchange ID")} htmlFor="dryrun-ex-id" className="flex-1">
                    <Input id="dryrun-ex-id" className="h-8 font-mono text-xs" value={dr.exId} placeholder={t("Paste a recorded exchange ID")} onChange={(e) => patchDr({ exId: e.target.value })} />
                  </FormField>
                  <Button type="button" variant="outline" size="sm" className="h-8" disabled={dr.loadingEx || !dr.exId.trim()} onClick={() => void loadExchangeIntoDryRun(dr.exId)}>
                    {dr.loadingEx && <Loader2Icon className="size-3.5 animate-spin" />}{t("Load exchange")}
                  </Button>
                </div>
                {recentExchanges.length > 0 && (
                  <FormField label={t("Or pick a recent captured exchange")}>
                    <Select value="" onValueChange={(id) => { patchDr({ exId: id }); void loadExchangeIntoDryRun(id); }}>
                      <SelectTrigger className="h-8 font-mono text-xs"><SelectValue placeholder={t("Select recent exchange…")} /></SelectTrigger>
                      <SelectContent>
                        {recentExchanges.slice(0, 20).map((ex) => (
                          <SelectItem key={ex.id} value={ex.id} className="font-mono text-xs">
                            {ex.method} {ex.host}{ex.url.replace(/^https?:\/\/[^/]+/, "").slice(0, 48)} ({ex.status})
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </FormField>
                )}
                {dr.warn && <Alert className="border-amber-500/40 bg-amber-500/10 py-2"><AlertTriangleIcon className="size-4 text-amber-500" /><AlertDescription className="text-xs">{dr.warn}</AlertDescription></Alert>}
              </TabsContent>
              <TabsContent value="synthetic" className="pt-1">
                <p className="text-xs text-muted-foreground">{t("Edit the synthetic request and response below, then click Run dry-run.")}</p>
              </TabsContent>
            </Tabs>

            <div className="grid grid-cols-1 gap-3 rounded-md border p-3 sm:grid-cols-2">
              <div className="space-y-2">
                <div className="text-xs font-medium">{t("Request")}</div>
                <div className="flex gap-2">
                  <Input className="h-8 w-24 font-mono text-xs" value={dr.io.method} onChange={(e) => patchIO({ method: e.target.value })} aria-label={t("Method")} />
                  <Input className="h-8 flex-1 font-mono text-xs" value={dr.io.url} onChange={(e) => patchIO({ url: e.target.value })} aria-label={t("URL")} />
                </div>
                <Textarea rows={3} className="font-mono text-xs" value={dr.io.reqHeaders} placeholder="Header: value" onChange={(e) => patchIO({ reqHeaders: e.target.value })} />
                <Textarea rows={3} className="font-mono text-xs" value={dr.io.reqBody} placeholder={t("Request body")} onChange={(e) => patchIO({ reqBody: e.target.value })} />
              </div>
              <div className="space-y-2">
                <div className="text-xs font-medium">{t("Response")}</div>
                <Input className="h-8 w-28 font-mono text-xs" type="number" value={dr.io.status} onChange={(e) => patchIO({ status: e.target.value })} aria-label={t("Status")} />
                <Textarea rows={3} className="font-mono text-xs" value={dr.io.respHeaders} placeholder="Header: value" onChange={(e) => patchIO({ respHeaders: e.target.value })} />
                <Textarea rows={3} className="font-mono text-xs" value={dr.io.respBody} placeholder={t("Response body")} onChange={(e) => patchIO({ respBody: e.target.value })} />
              </div>
            </div>

            <div className="flex justify-end">
              <Button type="button" size="sm" onClick={() => void runDryRun()} disabled={dr.running}>
                {dr.running ? <Loader2Icon className="size-3.5 animate-spin" /> : <PlayIcon className="size-3.5" />}{t("Run dry-run")}
              </Button>
            </div>
            {dr.err && <Alert variant="destructive"><AlertTriangleIcon className="size-4" /><AlertDescription className="font-mono text-xs whitespace-pre-wrap">{dr.err}</AlertDescription></Alert>}
            {dr.res && (
              <div className="space-y-3 border-t pt-3">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-medium">{t("Dry-run result")}</span>
                  <Badge variant={dr.res.changed ? "default" : "secondary"}>{dr.res.changed ? t("Modified") : t("Unchanged")}</Badge>
                </div>
                <div className="space-y-1.5">
                  <div className="text-xs font-medium text-muted-foreground">{t("Trace lines ({count})", { count: dr.res.lines?.length ?? 0 })}</div>
                  {!dr.res.lines?.length ? (
                    <p className="text-xs text-muted-foreground">{t("No trace lines recorded (matcher did not match or hook made no changes).")}</p>
                  ) : (
                    <div className="overflow-x-auto rounded-md border">
                      <Table>
                        <TableHeader>
                          <TableRow>{[t("Field"), t("Outcome"), t("After / Masked"), t("Hashes")].map((h) => <TableHead key={h} className="text-xs">{h}</TableHead>)}</TableRow>
                        </TableHeader>
                        <TableBody>
                          {dr.res.lines.map((line, idx) => {
                            const masked = isTraceLineMasked(line), decoded = decodeTraceAfter(line.After);
                            return (
                              <TableRow key={`${line.Field}-${line.Outcome}-${idx}`}>
                                <TableCell className="font-mono text-xs">
                                  <div>{line.Field || "—"}</div>
                                  <div className="text-[11px] text-muted-foreground">{line.Phase} · {line.Action}</div>
                                </TableCell>
                                <TableCell className="text-xs">
                                  <Badge variant={line.Outcome === "error" ? "destructive" : line.Outcome === "applied" ? "default" : "secondary"} className="font-mono text-[11px]">{line.Outcome}</Badge>
                                  {line.Reason && <div className="mt-1 font-mono text-[11px] text-muted-foreground">{line.Reason}</div>}
                                </TableCell>
                                <TableCell className="max-w-xs font-mono text-xs">
                                  {masked ? <Badge variant="outline" className="border-amber-500/50 text-amber-600 dark:text-amber-400">{t("Masked (HMAC)")}</Badge>
                                    : decoded !== null ? <span className="break-all">{decoded.slice(0, 160)}</span> : <span className="text-muted-foreground">—</span>}
                                </TableCell>
                                <TableCell className="font-mono text-[11px] text-muted-foreground">
                                  {line.BeforeHash && <div>{line.BeforeHash.slice(0, 12)}</div>}
                                  {line.AfterHash && <div>→ {line.AfterHash.slice(0, 12)}</div>}
                                </TableCell>
                              </TableRow>
                            );
                          })}
                        </TableBody>
                      </Table>
                    </div>
                  )}
                </div>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  {[
                    [t("Resulting request"), `${dr.res.request.method} ${dr.res.request.url}\n${formatHeaderLines(dr.res.request.headers)}${dr.res.request.body ? `\n\n${dr.res.request.body}` : ""}`],
                    [t("Resulting response"), `HTTP ${dr.res.response.status}\n${formatHeaderLines(dr.res.response.headers)}${dr.res.response.body ? `\n\n${dr.res.response.body}` : ""}`],
                  ].map(([label, text]) => (
                    <div key={label} className="space-y-1">
                      <div className="text-xs font-medium text-muted-foreground">{label}</div>
                      <pre className="max-h-48 overflow-auto rounded-md border bg-muted/40 p-2 font-mono text-xs">{text}</pre>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </SheetContent>
      </Sheet>
    </div>
  );
}
