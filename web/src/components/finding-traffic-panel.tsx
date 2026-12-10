"use client";

import * as React from "react";

import { ArrowDownIcon, ArrowUpIcon, Columns2Icon, PlusIcon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { TrafficEvidenceViewer } from "@/components/traffic-evidence-viewer";
import { TrafficPickerDialog } from "@/components/traffic-picker-dialog";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { FindingTraffic, FindingTrafficBinding, FindingTrafficDetail, TrafficEvidenceRole } from "@/lib/types";
import { cn } from "@/lib/utils";
import { intlLocale, t } from "@/i18n";

function getTrafficRoles(): Record<TrafficEvidenceRole, string> {
  return {
    baseline: t("Baseline"),
    proof: t("Vulnerability proof"),
    verification: t("Supplementary verification"),
    supporting: t("Supporting evidence"),
  };
}

function parseHttpHeaders(head?: string): { statusLine: string; headers: Record<string, string> } {
  const lines = (head ?? "").replace(/\r\n/g, "\n").split("\n");
  const statusLine = lines[0]?.trim() ?? "";
  const headers: Record<string, string> = {};
  for (let i = 1; i < lines.length; i++) {
    const idx = lines[i].indexOf(":");
    if (idx <= 0) continue;
    const k = lines[i].slice(0, idx).trim();
    const v = lines[i].slice(idx + 1).trim();
    if (!k) continue;
    headers[k] = headers[k] ? `${headers[k]}, ${v}` : v;
  }
  return { statusLine, headers };
}

function TrafficDiffDialog({
  findingId,
  contextTask,
  bindings,
  open,
  onClose,
}: {
  findingId: string;
  contextTask?: string;
  bindings: FindingTrafficBinding[];
  open: boolean;
  onClose: () => void;
}) {
  const roles = getTrafficRoles();
  const defaultLeft = React.useMemo(
    () => bindings.find((b) => b.role === "baseline")?.id ?? bindings[0]?.id ?? "",
    [bindings],
  );
  const defaultRight = React.useMemo(
    () =>
      bindings.find((b) => b.role === "proof" && b.id !== defaultLeft)?.id ??
      bindings.find((b) => b.id !== defaultLeft)?.id ??
      "",
    [bindings, defaultLeft],
  );
  const [leftId, setLeftId] = React.useState(defaultLeft);
  const [rightId, setRightId] = React.useState(defaultRight);
  const [leftDetail, setLeftDetail] = React.useState<FindingTrafficDetail | null>(null);
  const [rightDetail, setRightDetail] = React.useState<FindingTrafficDetail | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [err, setErr] = React.useState("");

  React.useEffect(() => {
    if (open) {
      setLeftId(defaultLeft);
      setRightId(defaultRight);
    }
  }, [defaultLeft, defaultRight, open]);

  React.useEffect(() => {
    if (!open || !leftId || !rightId) return;
    let active = true;
    setLoading(true);
    setErr("");
    Promise.all([
      api.findingTrafficDetail(findingId, leftId, contextTask),
      api.findingTrafficDetail(findingId, rightId, contextTask),
    ])
      .then(([l, r]) => {
        if (!active) return;
        setLeftDetail(l);
        setRightDetail(r);
      })
      .catch((e: Error) => {
        if (active) setErr(e.message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [contextTask, findingId, leftId, open, rightId]);

  const leftParsed = parseHttpHeaders(leftDetail?.binding.snapshot.resp_head);
  const rightParsed = parseHttpHeaders(rightDetail?.binding.snapshot.resp_head);
  const allHeaderKeys = React.useMemo(() => {
    const keys = new Set<string>([...Object.keys(leftParsed.headers), ...Object.keys(rightParsed.headers)]);
    return [...keys].sort((a, b) => a.localeCompare(b));
  }, [leftParsed.headers, rightParsed.headers]);

  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-5xl">
        <DialogHeader>
          <DialogTitle>{t("Compare traffic evidence")}</DialogTitle>
          <DialogDescription>
            {t("Inspect status, header, and response body differences between baseline and proof requests.")}
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="flex flex-col gap-1">
            <span className="text-xs font-medium text-muted-foreground">{t("Baseline / Left")}</span>
            <Select value={leftId} onValueChange={setLeftId}>
              <SelectTrigger size="sm">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {bindings.map((b, i) => (
                  <SelectItem key={b.id} value={b.id}>
                    {i + 1}. {roles[b.role]} · {b.snapshot.method} {b.snapshot.status}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="flex flex-col gap-1">
            <span className="text-xs font-medium text-muted-foreground">{t("Proof / Right")}</span>
            <Select value={rightId} onValueChange={setRightId}>
              <SelectTrigger size="sm">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {bindings.map((b, i) => (
                  <SelectItem key={b.id} value={b.id}>
                    {i + 1}. {roles[b.role]} · {b.snapshot.method} {b.snapshot.status}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </div>
        {err ? (
          <Alert variant="destructive">
            <AlertDescription>{err}</AlertDescription>
          </Alert>
        ) : loading || !leftDetail || !rightDetail ? (
          <Skeleton className="h-56 w-full" />
        ) : (
          <div className="flex flex-col gap-4">
            <div className="grid gap-2 rounded-md border p-3 sm:grid-cols-2">
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <Badge variant="outline">{roles[leftDetail.binding.role]}</Badge>
                  <Badge variant="secondary">{leftDetail.binding.snapshot.status}</Badge>
                  <span className="text-xs text-muted-foreground tabular-nums">
                    {leftDetail.response.total.toLocaleString(intlLocale)} B
                  </span>
                </div>
                <p className="mt-1 break-all font-mono text-xs text-muted-foreground">
                  {leftDetail.binding.snapshot.method} {leftDetail.binding.snapshot.url}
                </p>
              </div>
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <Badge variant="outline">{roles[rightDetail.binding.role]}</Badge>
                  <Badge
                    variant={
                      leftDetail.binding.snapshot.status !== rightDetail.binding.snapshot.status
                        ? "destructive"
                        : "secondary"
                    }
                  >
                    {rightDetail.binding.snapshot.status}
                  </Badge>
                  <span className="text-xs text-muted-foreground tabular-nums">
                    {rightDetail.response.total.toLocaleString(intlLocale)} B
                    {rightDetail.response.total !== leftDetail.response.total
                      ? ` (${rightDetail.response.total - leftDetail.response.total >= 0 ? "+" : ""}${rightDetail.response.total - leftDetail.response.total} B)`
                      : ""}
                  </span>
                </div>
                <p className="mt-1 break-all font-mono text-xs text-muted-foreground">
                  {rightDetail.binding.snapshot.method} {rightDetail.binding.snapshot.url}
                </p>
              </div>
            </div>

            <div className="flex flex-col gap-1.5">
              <span className="text-xs font-medium text-muted-foreground">{t("Response header diff")}</span>
              <div className="max-h-52 overflow-auto rounded-md border font-mono text-xs">
                {allHeaderKeys.map((k) => {
                  const lv = leftParsed.headers[k];
                  const rv = rightParsed.headers[k];
                  const changed = lv !== rv;
                  return (
                    <div
                      key={k}
                      className={cn(
                        "grid grid-cols-[12rem_1fr_1fr] gap-2 border-b px-2.5 py-1 last:border-b-0",
                        changed && "bg-amber-500/10",
                      )}
                    >
                      <span className="truncate font-semibold" title={k}>
                        {k}
                      </span>
                      <span className={cn("break-all", lv === undefined && "text-muted-foreground italic")}>
                        {lv ?? "—"}
                      </span>
                      <span className={cn("break-all", rv === undefined && "text-muted-foreground italic")}>
                        {rv ?? "—"}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="flex min-w-0 flex-col gap-1">
                <span className="text-xs font-medium text-muted-foreground">{t("Left response body")}</span>
                <pre className="max-h-72 overflow-auto rounded-md border bg-muted/40 p-2.5 font-mono text-xs whitespace-pre-wrap break-all">
                  {leftDetail.response.content || t("(empty body)")}
                </pre>
              </div>
              <div className="flex min-w-0 flex-col gap-1">
                <span className="text-xs font-medium text-muted-foreground">{t("Right response body")}</span>
                <pre className="max-h-72 overflow-auto rounded-md border bg-muted/40 p-2.5 font-mono text-xs whitespace-pre-wrap break-all">
                  {rightDetail.response.content || t("(empty body)")}
                </pre>
              </div>
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}

export function FindingTrafficPanel({
  findingId,
  contextTask,
  readOnly,
  onChanged,
}: {
  findingId: string;
  contextTask?: string;
  readOnly?: boolean;
  onChanged: () => void;
}) {
  const roles = getTrafficRoles();
  const [data, setData] = React.useState<FindingTraffic | null>(null);
  const [error, setError] = React.useState("");
  const [adding, setAdding] = React.useState(false);
  const [comparing, setComparing] = React.useState(false);
  const [preview, setPreview] = React.useState<string | null>(null);
  const [editing, setEditing] = React.useState<FindingTrafficBinding | null>(null);
  const [role, setRole] = React.useState<TrafficEvidenceRole>("supporting");
  const [note, setNote] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [reload, setReload] = React.useState(0);
  // biome-ignore lint/correctness/useExhaustiveDependencies: retry token intentionally refreshes this request.
  React.useEffect(() => {
    let active = true;
    setData(null);
    setError("");
    api
      .findingTraffic(findingId, contextTask)
      .then((value) => {
        if (active) setData(value);
      })
      .catch((e: Error) => {
        if (active) setError(e.message);
      });
    return () => {
      active = false;
    };
  }, [findingId, contextTask, reload]);

  async function mutate(action: () => Promise<FindingTraffic>) {
    setBusy(true);
    try {
      setData(await action());
      setEditing(null);
      onChanged();
      toast.success(t("Traffic evidence updated"));
    } catch (e) {
      toast.error((e as Error).message);
      setReload((n) => n + 1);
    } finally {
      setBusy(false);
    }
  }

  function move(index: number, delta: number) {
    if (!data) return;
    const ids = data.bindings.map((b) => b.id);
    [ids[index], ids[index + delta]] = [ids[index + delta], ids[index]];
    void mutate(() => api.orderFindingTraffic(findingId, ids, data.version, contextTask));
  }

  return (
    <>
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle>{t("Linked traffic")} {data ? `(${data.bindings.length})` : ""}</CardTitle>
            <div className="flex flex-wrap items-center gap-2">
              {data && data.bindings.length >= 2 ? (
                <Button variant="outline" size="sm" onClick={() => setComparing(true)}>
                  <Columns2Icon data-icon="inline-start" />
                  {t("Compare baseline vs proof")}
                </Button>
              ) : null}
              {!readOnly ? (
                <Button variant="outline" size="sm" disabled={!data || busy} onClick={() => setAdding(true)}>
                  <PlusIcon data-icon="inline-start" />
                  {t("Link traffic")}
                </Button>
              ) : (
                <Badge variant="outline">{t("Inherited evidence · read-only")}</Badge>
              )}
            </div>
          </div>
          <CardDescription>{t("Requests and responses organized in reproduction order. Bound evidence is kept even after raw traffic is purged.")}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {error ? (
            <Alert variant="destructive">
              <AlertDescription>
                {error}
                <Button variant="link" onClick={() => setReload((n) => n + 1)}>
                  {t("Retry")}
                </Button>
              </AlertDescription>
            </Alert>
          ) : null}
          {!data ? (
            <Skeleton className="h-28 w-full" />
          ) : (
            <>
              {(() => {
                const reproducers =
                  data.reproducers && data.reproducers.length > 0
                    ? data.reproducers
                    : data.reproducer
                      ? [data.reproducer]
                      : [];
                if (reproducers.length === 0) return null;
                return (
                  <div className="flex flex-col gap-2 rounded-md border bg-muted/20 p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-medium">{t("Sanitized reproducers")}</span>
                      <span className="text-xs text-muted-foreground">
                        {t("Deterministic curl and Raw HTTP commands generated from linked traffic evidence.")}
                      </span>
                    </div>
                    <div className="flex flex-col gap-2">
                      {reproducers.map((rep, idx) => (
                        <div key={`${rep.binding_id ?? idx}-${rep.url}`} className="flex min-w-0 flex-col gap-2 rounded-md border bg-background p-2.5">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-1.5">
                              {rep.role ? (
                                <Badge variant="outline">
                                  {roles[rep.role as TrafficEvidenceRole] ?? rep.role}
                                </Badge>
                              ) : null}
                              <Badge variant="secondary">{rep.method}</Badge>
                              {rep.redacted_count != null && rep.redacted_count > 0 ? (
                                <Badge variant="outline">{t("Redacted {count}", { count: rep.redacted_count })}</Badge>
                              ) : null}
                              {rep.body_truncated ? <Badge variant="outline">{t("Truncated")}</Badge> : null}
                            </div>
                            <CopyButton text={rep.curl} successMessage={t("Copy curl")} />
                          </div>
                          <pre className="max-h-36 overflow-auto rounded bg-muted p-2 font-mono text-xs whitespace-pre-wrap break-all">
                            {rep.curl}
                          </pre>
                          {rep.raw_http_request ? (
                            <details>
                              <summary className="cursor-pointer text-xs text-muted-foreground hover:text-foreground">
                                {t("Raw HTTP request")}
                              </summary>
                              <pre className="mt-1.5 max-h-48 overflow-auto rounded bg-muted p-2 font-mono text-[11px] whitespace-pre-wrap break-all">
                                {rep.raw_http_request}
                              </pre>
                            </details>
                          ) : null}
                        </div>
                      ))}
                    </div>
                  </div>
                );
              })()}
              {data.bindings.length === 0 ? (
                <Empty>
                  <EmptyHeader>
                    <EmptyTitle>{t("No linked traffic")}</EmptyTitle>
                    <EmptyDescription>{t("Link baseline, vulnerability proof, and supplementary verification requests.")}</EmptyDescription>
                  </EmptyHeader>
                </Empty>
              ) : (
                data.bindings.map((b, index) => (
                  <div key={b.id} className="flex min-w-0 flex-col gap-2 rounded-md border p-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant="outline">
                        {index + 1}. {roles[b.role]}
                      </Badge>
                      <Badge variant="secondary">
                        {b.snapshot.method} · {b.snapshot.status}
                      </Badge>
                      <span className="text-xs text-muted-foreground">{t("Evidence #{id}", { id: b.id })}</span>
                    </div>
                    <Button
                      variant="link"
                      className="h-auto justify-start p-0 text-left whitespace-normal"
                      onClick={() => setPreview(b.id)}
                    >
                      <span className="break-all font-mono text-xs">{b.snapshot.url}</span>
                    </Button>
                    {b.note ? <p className="text-sm whitespace-pre-wrap">{b.note}</p> : null}
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs text-muted-foreground">
                        {new Date(b.snapshot.captured_at * 1000).toLocaleString(intlLocale)}
                      </span>
                      <div className="flex flex-wrap gap-1">
                        <Button variant="outline" size="sm" onClick={() => setPreview(b.id)}>
                          {t("View message")}
                        </Button>
                        {!readOnly ? (
                          <>
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={busy}
                              onClick={() => {
                                setEditing(b);
                                setRole(b.role);
                                setNote(b.note);
                              }}
                            >
                              {t("Edit note")}
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              aria-label={t("Move evidence {id} up", { id: b.id })}
                              disabled={busy || index === 0}
                              onClick={() => move(index, -1)}
                            >
                              <ArrowUpIcon />
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              aria-label={t("Move evidence {id} down", { id: b.id })}
                              disabled={busy || index === data.bindings.length - 1}
                              onClick={() => move(index, 1)}
                            >
                              <ArrowDownIcon />
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={busy}
                              onClick={() =>
                                void mutate(() => api.removeFindingTraffic(findingId, b.id, data.version, contextTask))
                              }
                            >
                              {t("Unlink")}
                            </Button>
                          </>
                        ) : null}
                      </div>
                    </div>
                  </div>
                ))
              )}
            </>
          )}
        </CardContent>
      </Card>
      {adding && data ? (
        <TrafficPickerDialog
          findingId={findingId}
          contextTask={contextTask}
          bound={data.bindings}
          onClose={() => setAdding(false)}
          onBound={() => {
            setReload((n) => n + 1);
            onChanged();
          }}
        />
      ) : null}
      <TrafficEvidenceViewer
        findingId={findingId}
        bindingId={preview}
        contextTask={contextTask}
        onClose={() => setPreview(null)}
      />
      {data && data.bindings.length >= 2 ? (
        <TrafficDiffDialog
          findingId={findingId}
          contextTask={contextTask}
          bindings={data.bindings}
          open={comparing}
          onClose={() => setComparing(false)}
        />
      ) : null}
      <Dialog
        open={editing !== null}
        onOpenChange={(open) => {
          if (!open && !busy) setEditing(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("Edit traffic evidence")}</DialogTitle>
            <DialogDescription>{t("Explain how this set of requests/responses supports the vulnerability conclusion.")}</DialogDescription>
          </DialogHeader>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="evidence-role">{t("Role")}</FieldLabel>
              <Select value={role} onValueChange={(v) => setRole(v as TrafficEvidenceRole)}>
                <SelectTrigger id="evidence-role">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {Object.entries(roles).map(([value, label]) => (
                      <SelectItem key={value} value={value}>
                        {label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>
            <Field>
              <FieldLabel htmlFor="evidence-note">{t("Evidence note")}</FieldLabel>
              <Textarea id="evidence-note" value={note} onChange={(e) => setNote(e.target.value)} />
            </Field>
          </FieldGroup>
          <DialogFooter>
            <Button variant="outline" disabled={busy} onClick={() => setEditing(null)}>
              {t("Cancel")}
            </Button>
            <Button
              disabled={busy || !editing || !data}
              onClick={() => {
                if (editing && data)
                  void mutate(() =>
                    api.editFindingTraffic(findingId, editing.id, data.version, { role, note }, contextTask),
                  );
              }}
            >
              {t("Save note")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
