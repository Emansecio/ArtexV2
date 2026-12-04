"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import {
  AlertTriangleIcon,
  ArrowLeftIcon,
  ArrowUpRightIcon,
  BookOpenIcon,
  CheckCircle2Icon,
  Loader2Icon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  SparklesIcon,
  Trash2Icon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { FindingRetestPanel } from "@/components/finding-retest-panel";
import { FindingTrafficPanel } from "@/components/finding-traffic-panel";
import { Markdown } from "@/components/markdown";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { statusMeta } from "@/lib/status";
import type { Finding, FindingReportState, FindingStatus, Severity } from "@/lib/types";
import { intlLocale, t } from "@/i18n";

import {
  FINDING_REPORT_STATES,
  getReportStateMeta,
  ReportStateBadge,
  VerificationBadge,
} from "../_components/findings-table";
import { FindingLineageView } from "./lineage";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const PLAYBOOK_CATEGORIES = [
  "writeups",
  "web",
  "api",
  "cloud",
  "mobile",
  "ad",
  "privesc",
  "network",
  "binary",
  "detection",
  "exploits",
  "cve",
] as const;
const FINDING_STATUSES: FindingStatus[] = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
];

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString(intlLocale);
}

// FieldRow is one label/value line in the right-hand status panel.
function FieldRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-3 py-2.5">
      <span className="shrink-0 pt-0.5 text-xs text-muted-foreground">{label}</span>
      <div className="flex min-w-0 flex-col items-end gap-1 text-right text-sm">{children}</div>
    </div>
  );
}

function FindingDetailInner() {
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const contextTaskId = searchParams.get("context_task") ?? "";
  const [finding, setFinding] = React.useState<Finding | null>(null);
  const [loaded, setLoaded] = React.useState(false);
  const [tab, setTab] = React.useState("overview");
  const [savingPlaybook, setSavingPlaybook] = React.useState(false);
  const [removingPlaybook, setRemovingPlaybook] = React.useState(false);
  const [playbookOpen, setPlaybookOpen] = React.useState(false);
  const [playbookPreviewLoading, setPlaybookPreviewLoading] = React.useState(false);
  const [playbookTitle, setPlaybookTitle] = React.useState("");
  const [playbookCategory, setPlaybookCategory] = React.useState("writeups");
  const [playbookMarkdown, setPlaybookMarkdown] = React.useState("");
  const [playbookWarnings, setPlaybookWarnings] = React.useState<string[]>([]);
  const [playbookForce, setPlaybookForce] = React.useState(false);
  const [verifyingMode, setVerifyingMode] = React.useState<"oracle" | "full" | null>(null);
  const [manualOpen, setManualOpen] = React.useState(false);
  const [manualStatus, setManualStatus] = React.useState<"verified" | "needs_review" | "false_positive">("verified");
  const [manualPoe, setManualPoe] = React.useState("3");
  const [manualNote, setManualNote] = React.useState("");
  const [savingManual, setSavingManual] = React.useState(false);

  const loadGenRef = React.useRef(0);
  const load = React.useCallback(() => {
    const gen = ++loadGenRef.current;
    if (!id) {
      setFinding(null);
      setLoaded(true);
      return;
    }
    api
      .getFinding(id, contextTaskId || undefined)
      .then((f) => {
        if (gen !== loadGenRef.current) return;
        setFinding(f);
      })
      .catch(() => {
        if (gen !== loadGenRef.current) return;
        setFinding(null);
      })
      .finally(() => {
        if (gen !== loadGenRef.current) return;
        setLoaded(true);
      });
  }, [contextTaskId, id]);
  React.useEffect(() => {
    setFinding(null);
    setLoaded(false);
    setSavingPlaybook(false);
    setRemovingPlaybook(false);
    setPlaybookPreviewLoading(false);
    setPlaybookOpen(false);
    load();
    return () => {
      loadGenRef.current += 1;
    };
  }, [load]);

  const changeSeverity = React.useCallback(
    async (next: Severity) => {
      if (!finding || finding.inherited || next === finding.severity) return;
      const prev = finding.severity;
      setFinding({ ...finding, severity: next });
      try {
        const updated = await api.setFindingSeverity(id, next);
        setFinding(updated);
        toast.success(t('Severity changed to "{label}"', { label: statusMeta("severity", next).label }));
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, severity: prev } : cur));
        toast.error(t("Update failed: {error}", { error: (e as Error).message }));
      }
    },
    [finding, id],
  );

  const changeStatus = React.useCallback(
    async (next: FindingStatus) => {
      if (!finding || finding.inherited || next === finding.status) return;
      const prev = finding.status;
      setFinding({ ...finding, status: next });
      try {
        const updated = await api.setFindingStatus(id, next);
        setFinding(updated);
        toast.success(t('Status changed to "{label}"', { label: statusMeta("finding", next).label }));
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, status: prev } : cur));
        toast.error(t("Update failed: {error}", { error: (e as Error).message }));
      }
    },
    [finding, id],
  );

  const changeReportState = React.useCallback(
    async (next: FindingReportState) => {
      if (!finding || finding.inherited || next === (finding.report_state ?? "none")) return;
      const prev = finding.report_state ?? "none";
      setFinding({ ...finding, report_state: next });
      try {
        const updated = await api.setFindingReportState(id, next);
        setFinding(updated);
        toast.success(t('Report stage changed to "{label}"', { label: getReportStateMeta(next).label }));
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, report_state: prev } : cur));
        toast.error(t("Update failed: {error}", { error: (e as Error).message }));
      }
    },
    [finding, id],
  );

  const runVerification = React.useCallback(
    async (mode: "oracle" | "full") => {
      if (!finding || finding.inherited || verifyingMode) return;
      const targetId = finding.finding_id ?? id;
      if (!targetId) return;
      setVerifyingMode(mode);
      try {
        const res = await api.verifyFinding(targetId, mode);
        if (res.finding) setFinding(res.finding);
        else load();
        if (res.retest_queued) {
          toast.success(t("Blind AI re-verification started"));
        } else {
          toast.success(
            t("Oracle completed: {verdict}", {
              verdict: res.oracle?.verdict || res.finding?.verification_status || "done",
            }),
          );
        }
      } catch (e) {
        toast.error(t("Verification failed: {error}", { error: (e as Error).message }));
      } finally {
        setVerifyingMode(null);
      }
    },
    [finding, id, load, verifyingMode],
  );

  const openManualReview = React.useCallback(
    (preset: "verified" | "needs_review" | "false_positive") => {
      setManualStatus(preset);
      setManualPoe(String(finding?.poe_level && finding.poe_level > 0 ? finding.poe_level : preset === "verified" ? 3 : 0));
      setManualNote(finding?.verification_note ?? "");
      setManualOpen(true);
    },
    [finding],
  );

  const submitManualReview = React.useCallback(async () => {
    if (!finding || finding.inherited || savingManual) return;
    const targetId = finding.finding_id ?? id;
    if (!targetId) return;
    setSavingManual(true);
    try {
      const updated = await api.updateFinding(targetId, {
        verification_status: manualStatus,
        poe_level: manualStatus === "verified" ? Number(manualPoe) || 3 : 0,
        verification_note: manualNote.trim(),
      });
      setFinding(updated);
      setManualOpen(false);
      toast.success(t("Verification status updated"));
    } catch (e) {
      toast.error(t("Update failed: {error}", { error: (e as Error).message }));
    } finally {
      setSavingManual(false);
    }
  }, [finding, id, manualNote, manualPoe, manualStatus, savingManual]);

  const openPlaybookPreview = React.useCallback(async () => {
    if (!finding || finding.inherited || playbookPreviewLoading || savingPlaybook) return;
    const targetId = finding.finding_id ?? id;
    if (!targetId) return;
    const gen = loadGenRef.current;
    setPlaybookPreviewLoading(true);
    try {
      const res = await api.exportFindingPlaybook(targetId, { dry_run: true });
      if (gen !== loadGenRef.current) return;
      setPlaybookTitle(res.title);
      setPlaybookCategory(res.category || "writeups");
      setPlaybookMarkdown(res.markdown ?? "");
      setPlaybookWarnings(res.warnings ?? []);
      setPlaybookForce(false);
      setPlaybookOpen(true);
    } catch (e) {
      if (gen !== loadGenRef.current) return;
      toast.error(t("Save failed: {error}", { error: (e as Error).message }));
    } finally {
      if (gen === loadGenRef.current) {
        setPlaybookPreviewLoading(false);
      }
    }
  }, [finding, id, playbookPreviewLoading, savingPlaybook]);

  const confirmPlaybookSave = React.useCallback(async () => {
    if (!finding || finding.inherited || savingPlaybook) return;
    const targetId = finding.finding_id ?? id;
    if (!targetId) return;
    const gen = loadGenRef.current;
    setSavingPlaybook(true);
    try {
      const res = await api.exportFindingPlaybook(targetId, {
        title: playbookTitle,
        category: playbookCategory,
        markdown: playbookMarkdown,
        force: playbookForce,
      });
      if (gen !== loadGenRef.current) return;
      const docId = res.doc_id ?? res.playbook_doc_id ?? undefined;
      setFinding((cur) =>
        cur
          ? {
              ...cur,
              playbook_doc_id: docId ?? cur.playbook_doc_id,
              playbook_exported_at: res.playbook_exported_at ?? cur.playbook_exported_at,
              playbook_content_hash: res.playbook_content_hash ?? cur.playbook_content_hash,
            }
          : cur,
      );
      setPlaybookOpen(false);
      if (res.unchanged) {
        toast.success(t("Playbook already up to date (doc #{id})", { id: docId ?? 0 }));
      } else {
        toast.success(t("Saved to Knowledge Base (doc #{id})", { id: docId ?? 0 }));
      }
    } catch (e) {
      if (gen !== loadGenRef.current) return;
      toast.error(t("Save failed: {error}", { error: (e as Error).message }));
    } finally {
      if (gen === loadGenRef.current) {
        setSavingPlaybook(false);
      }
    }
  }, [finding, id, playbookCategory, playbookForce, playbookMarkdown, playbookTitle, savingPlaybook]);

  const removeFromKnowledgeBase = React.useCallback(async () => {
    if (!finding || finding.inherited || removingPlaybook || savingPlaybook) return;
    const targetId = finding.finding_id ?? id;
    if (!targetId) return;
    const gen = loadGenRef.current;
    setRemovingPlaybook(true);
    try {
      await api.deleteFindingPlaybook(targetId);
      if (gen !== loadGenRef.current) return;
      setFinding((cur) =>
        cur
          ? {
              ...cur,
              playbook_doc_id: undefined,
              playbook_exported_at: undefined,
              playbook_content_hash: undefined,
            }
          : cur,
      );
      toast.success(t("Removed from Knowledge Base"));
    } catch (e) {
      if (gen !== loadGenRef.current) return;
      toast.error(t("Remove failed: {error}", { error: (e as Error).message }));
    } finally {
      if (gen === loadGenRef.current) {
        setRemovingPlaybook(false);
      }
    }
  }, [finding, id, removingPlaybook, savingPlaybook]);

  if (!finding) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-muted-foreground">{loaded ? t("Finding {id} not found", { id }) : t("Loading…")}</p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href="/function/findings">
              <ArrowLeftIcon /> {t("Back to findings")}
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const title = finding.name || finding.vulnclass || t("Uncategorized");

  return (
    <Tabs value={tab} onValueChange={setTab} className="flex flex-1 flex-col gap-0">
      {/* Sticky header */}
      <header className="sticky top-0 z-10 flex flex-col gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
        <div className="flex flex-wrap items-center gap-2">
          <SidebarTrigger className="-ml-1" />
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href="/function/findings">
              <ArrowLeftIcon />
            </Link>
          </Button>
          <ShieldAlertIcon className="size-4 text-muted-foreground" />
          <h1 className="max-w-md truncate text-sm font-semibold" title={title}>
            {title}
          </h1>
          <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">#{finding.id}</code>
          <Separator orientation="vertical" className="mx-1 h-4" />
          <StatusBadge domain="severity" value={finding.severity} dot />
          <StatusBadge domain="finding" value={finding.status} dot />
          <ReportStateBadge state={finding.report_state} />
          <VerificationBadge finding={finding} />
          {finding.inherited && finding.source_task_id && (
            <Badge variant="outline">{t("Source task #{id} · read-only", { id: finding.source_task_id })}</Badge>
          )}
        </div>
        <TabsList>
          <TabsTrigger value="overview">{t("Overview")}</TabsTrigger>
          <TabsTrigger value="lineage">{t("Exploration graph")}</TabsTrigger>
        </TabsList>
      </header>

      {/* Tab content */}
      <div className="flex-1 p-4 lg:p-6">
        {/* Overview: left (digest + evidence) / right (status panel) */}
        <TabsContent value="overview" className="mt-0">
          <div className="grid gap-4 lg:grid-cols-3">
            {/* Left column */}
            <div className="flex flex-col gap-4 lg:col-span-2">
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">{t("Digest")}</CardTitle>
                </CardHeader>
                <CardContent>
                  <p className="text-sm leading-relaxed whitespace-pre-wrap">{finding.summary || t("(no digest)")}</p>
                </CardContent>
              </Card>

              {/* Verification & Deterministic Oracle Diagnostics Card */}
              <Card>
                <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <CardTitle className="text-sm">{t("Verification & Oracle Diagnostics")}</CardTitle>
                    <VerificationBadge finding={finding} />
                  </div>
                  {!finding.inherited && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={verifyingMode !== null}
                        onClick={() => void runVerification("oracle")}
                      >
                        {verifyingMode === "oracle" ? (
                          <Loader2Icon className="size-3.5 animate-spin" />
                        ) : (
                          <ShieldCheckIcon className="size-3.5" />
                        )}
                        {t("Run oracle")}
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={verifyingMode !== null}
                        onClick={() => void runVerification("full")}
                      >
                        {verifyingMode === "full" ? (
                          <Loader2Icon className="size-3.5 animate-spin" />
                        ) : (
                          <SparklesIcon className="size-3.5" />
                        )}
                        {t("Re-verify (AI)")}
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => openManualReview("verified")}
                      >
                        <CheckCircle2Icon className="size-3.5 text-emerald-600" />
                        {t("Manual review")}
                      </Button>
                    </div>
                  )}
                </CardHeader>
                <CardContent className="flex flex-col gap-3">
                  {/* PoE L0-L4 ladder */}
                  <div className="flex flex-wrap items-center gap-1.5 text-xs">
                    <span className="mr-1 text-muted-foreground">{t("Proof level")}:</span>
                    {([0, 1, 2, 3, 4] as const).map((lvl) => {
                      const active = (finding.poe_level ?? 0) === lvl;
                      const reached = (finding.poe_level ?? 0) >= lvl && (finding.poe_level ?? 0) > 0;
                      return (
                        <span
                          key={lvl}
                          className={
                            active
                              ? "rounded-md border border-primary bg-primary px-2 py-0.5 font-mono font-semibold text-primary-foreground"
                              : reached
                                ? "rounded-md border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 font-mono text-emerald-700 dark:text-emerald-300"
                                : "rounded-md border bg-muted/40 px-2 py-0.5 font-mono text-muted-foreground"
                          }
                        >
                          L{lvl}
                        </span>
                      );
                    })}
                  </div>

                  {finding.oracle_result?.auth_stale ? (
                    <Alert variant="destructive">
                      <AlertTriangleIcon className="size-4" />
                      <AlertDescription>
                        {t("Session or authentication credentials appeared stale during oracle replay. Re-verify with fresh auth before confirming or dismissing.")}
                      </AlertDescription>
                    </Alert>
                  ) : null}

                  {finding.verification_note?.trim() ? (
                    <div className="rounded-md border bg-muted/30 px-3 py-2 text-xs leading-relaxed whitespace-pre-wrap">
                      <span className="font-medium text-foreground">{t("Verification note")}: </span>
                      <span className="text-muted-foreground">{finding.verification_note}</span>
                    </div>
                  ) : null}

                  {finding.oracle_result?.oracle && finding.oracle_result.oracle !== "none" ? (
                    <div className="flex flex-col gap-1.5 rounded-md border bg-muted/20 p-3 text-xs">
                      <div className="flex flex-wrap items-center gap-2 font-mono">
                        <Badge variant="outline">{finding.oracle_result.oracle}</Badge>
                        <Badge
                          variant={
                            finding.oracle_result.verdict === "proven"
                              ? "default"
                              : finding.oracle_result.verdict === "disproved"
                                ? "destructive"
                                : "secondary"
                          }
                        >
                          {finding.oracle_result.verdict}
                        </Badge>
                        {finding.oracle_result.controls_used ? (
                          <span className="text-muted-foreground">
                            {t("Controls")}: {finding.oracle_result.controls_used}
                          </span>
                        ) : null}
                        {finding.oracle_result.duration_ms ? (
                          <span className="text-muted-foreground tabular-nums">
                            {finding.oracle_result.duration_ms}ms
                          </span>
                        ) : null}
                      </div>
                      {finding.oracle_result.summary ? (
                        <p className="text-foreground leading-relaxed">{finding.oracle_result.summary}</p>
                      ) : null}
                      {finding.oracle_result.details ? (
                        <details className="mt-1">
                          <summary className="cursor-pointer text-muted-foreground hover:text-foreground">
                            {t("Oracle probe details")}
                          </summary>
                          <pre className="mt-1.5 max-h-48 overflow-auto rounded bg-muted p-2 font-mono text-[11px] whitespace-pre-wrap break-all">
                            {finding.oracle_result.details}
                          </pre>
                        </details>
                      ) : null}
                    </div>
                  ) : (
                    <p className="text-xs text-muted-foreground">
                      {t("No deterministic oracle result recorded yet. Run the oracle to validate bound traffic evidence.")}
                    </p>
                  )}
                </CardContent>
              </Card>

              <FindingRetestPanel key={id} findingId={id} readOnly={finding.inherited} onCompleted={load} />
              <Card>
                <CardHeader className="flex flex-row items-center justify-between gap-2">
                  <CardTitle className="text-sm">{t("Evidence / PoC")}</CardTitle>
                  {finding.evidence ? <CopyButton text={finding.evidence} successMessage={t("Evidence copied")} /> : null}
                </CardHeader>
                <CardContent>
                  {finding.evidence ? (
                    <pre className="max-h-[46vh] overflow-auto rounded-md bg-muted px-3 py-2 font-mono text-xs whitespace-pre-wrap">
                      {finding.evidence}
                    </pre>
                  ) : (
                    <p className="text-sm text-muted-foreground">{t("(no evidence)")}</p>
                  )}
                </CardContent>
              </Card>
              {finding.counterevidence?.trim() && (
                <Card>
                  <CardHeader>
                    <CardTitle className="text-sm">{t("Counterevidence")}</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <p className="text-sm leading-relaxed whitespace-pre-wrap">{finding.counterevidence}</p>
                  </CardContent>
                </Card>
              )}
              {finding.confidence_rationale?.trim() && (
                <Card>
                  <CardHeader>
                    <CardTitle className="text-sm">{t("Confidence rationale")}</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <p className="text-sm leading-relaxed whitespace-pre-wrap">{finding.confidence_rationale}</p>
                  </CardContent>
                </Card>
              )}
              <FindingTrafficPanel
                key={id}
                findingId={id}
                contextTask={contextTaskId || undefined}
                readOnly={finding.inherited}
                onChanged={load}
              />
              {/* Below evidence: detailed report (rendered Markdown) */}
              <Card>
                <CardHeader className="flex flex-row items-center justify-between gap-2">
                  <CardTitle className="text-sm">{t("Detailed report")}</CardTitle>
                  {finding.report && <CopyButton text={finding.report} successMessage={t("Detailed report copied")} />}
                </CardHeader>
                <CardContent>
                  {finding.report_stale ? (
                    <Alert>
                      <AlertDescription>
                        {t("Traffic evidence has changed; the detailed report is pending an update.")}
                      </AlertDescription>
                    </Alert>
                  ) : null}
                  {finding.report ? (
                    <Markdown text={finding.report} />
                  ) : (
                    <p className="text-sm text-muted-foreground">{t("No detailed report yet.")}</p>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* Right column: status panel */}
            <Card className="h-fit lg:sticky lg:top-24">
              <CardHeader>
                <CardTitle className="text-sm">{t("Status")}</CardTitle>
              </CardHeader>
              <CardContent className="divide-y">
                {/* Vulnerability ID */}
                <FieldRow label={t("Vulnerability ID")}>
                  <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">
                    #{finding.id}
                  </code>
                </FieldRow>

                {/* Severity */}
                <FieldRow label={t("Severity")}>
                  {finding.inherited ? (
                    <StatusBadge domain="severity" value={finding.severity} dot />
                  ) : (
                    <Select value={finding.severity} onValueChange={(v) => changeSeverity(v as Severity)}>
                      <SelectTrigger size="sm" className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0">
                        <StatusBadge domain="severity" value={finding.severity} dot />
                      </SelectTrigger>
                      <SelectContent position="popper" align="end">
                        <SelectGroup>
                          {SEVERITIES.map((sv) => (
                            <SelectItem key={sv} value={sv}>
                              {statusMeta("severity", sv).label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  )}
                </FieldRow>

                {/* Triage status */}
                <FieldRow label={t("Triage status")}>
                  {finding.inherited ? (
                    <StatusBadge domain="finding" value={finding.status} dot />
                  ) : (
                    <Select value={finding.status} onValueChange={(v) => changeStatus(v as FindingStatus)}>
                      <SelectTrigger size="sm" className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0">
                        <StatusBadge domain="finding" value={finding.status} dot />
                      </SelectTrigger>
                      <SelectContent position="popper" align="end">
                        <SelectGroup>
                          {FINDING_STATUSES.map((st) => (
                            <SelectItem key={st} value={st}>
                              {statusMeta("finding", st).label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  )}
                </FieldRow>

                <FieldRow label={t("Report stage")}>
                  {finding.inherited ? (
                    <ReportStateBadge state={finding.report_state} />
                  ) : (
                    <Select
                      value={finding.report_state ?? "none"}
                      onValueChange={(v) => changeReportState(v as FindingReportState)}
                    >
                      <SelectTrigger size="sm" className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0">
                        <ReportStateBadge state={finding.report_state} />
                      </SelectTrigger>
                      <SelectContent position="popper" align="end">
                        <SelectGroup>
                          {FINDING_REPORT_STATES.map((st) => (
                            <SelectItem key={st} value={st}>
                              {getReportStateMeta(st).label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  )}
                </FieldRow>

                {/* Verification: automated outcome and operator note */}
                {finding.verification_status && (
                  <FieldRow label={t("Verification")}>
                    <VerificationBadge finding={finding} />
                    {finding.verification_note?.trim() && (
                      <p className="whitespace-pre-wrap break-words text-muted-foreground text-xs">
                        {finding.verification_note}
                      </p>
                    )}
                    {finding.oracle_result?.oracle && finding.oracle_result.oracle !== "none" && (
                      <p className="mt-1 whitespace-pre-wrap break-words font-mono text-muted-foreground text-xs">
                        {t("Deterministic oracle")}: {finding.oracle_result.oracle} ({finding.oracle_result.verdict})
                        {finding.oracle_result.controls_used ? ` · ${t("Controls")}: ${finding.oracle_result.controls_used}` : ""}
                        {finding.oracle_result.duration_ms ? ` · ${finding.oracle_result.duration_ms}ms` : ""}
                        {finding.oracle_result.summary ? ` - ${finding.oracle_result.summary}` : ""}
                      </p>
                    )}
                  </FieldRow>
                )}

                {/* Vulnerability type */}
                <FieldRow label={t("Vulnerability type")}>
                  {finding.vulnclass ? (
                    <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{finding.vulnclass}</code>
                  ) : (
                    <span className="text-muted-foreground">—</span>
                  )}
                </FieldRow>

                {/* Assets */}
                <FieldRow label={t("Assets")}>
                  {finding.assets && finding.assets.length > 0 ? (
                    <div className="flex flex-wrap justify-end gap-1">
                      {finding.assets.map((a) => (
                        <code
                          key={a.id}
                          className="max-w-[16rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs"
                          title={`${a.type} · ${a.label}`}
                        >
                          {a.label}
                        </code>
                      ))}
                    </div>
                  ) : (
                    <span className="text-muted-foreground">—</span>
                  )}
                </FieldRow>

                {/* Task */}
                <FieldRow label={t("Task")}>
                  {finding.task_id ? (
                    <Link
                      href={`/function/tasks/detail?id=${finding.task_id}`}
                      className="inline-flex max-w-[16rem] items-center gap-1 text-primary hover:underline"
                      title={finding.task_description}
                    >
                      <span className="truncate">{finding.task_description || `#${finding.task_id}`}</span>
                      <ArrowUpRightIcon className="size-3 shrink-0" />
                    </Link>
                  ) : (
                    <span className="text-muted-foreground">{t("— (task deleted)")}</span>
                  )}
                </FieldRow>

                {/* Found at */}
                <FieldRow label={t("Found at")}>
                  <span className="tabular-nums">{fmtTime(finding.ts)}</span>
                </FieldRow>

                {!finding.inherited && (
                  <div className="flex flex-col gap-2 pt-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs text-muted-foreground">{t("Knowledge Base")}</span>
                      {finding.playbook_doc_id ? (
                        <Badge variant="secondary">{t("In KB (#{id})", { id: finding.playbook_doc_id })}</Badge>
                      ) : null}
                    </div>
                    {finding.playbook_doc_id ? (
                      <div className="flex items-center gap-2">
                        <Button
                          variant="outline"
                          size="sm"
                          className="flex-1 justify-center"
                          disabled={playbookPreviewLoading || removingPlaybook || savingPlaybook}
                          onClick={openPlaybookPreview}
                        >
                          {playbookPreviewLoading ? (
                            <Loader2Icon className="size-3.5 animate-spin" />
                          ) : (
                            <BookOpenIcon className="size-3.5" />
                          )}
                          {t("Update in KB")}
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          disabled={removingPlaybook || playbookPreviewLoading || savingPlaybook}
                          onClick={removeFromKnowledgeBase}
                          title={t("Remove")}
                        >
                          {removingPlaybook ? (
                            <Loader2Icon className="size-3.5 animate-spin" />
                          ) : (
                            <Trash2Icon className="size-3.5" />
                          )}
                        </Button>
                      </div>
                    ) : (
                      <Button
                        variant="outline"
                        size="sm"
                        className="w-full justify-center"
                        disabled={playbookPreviewLoading || savingPlaybook}
                        onClick={openPlaybookPreview}
                      >
                        {playbookPreviewLoading ? (
                          <Loader2Icon className="size-3.5 animate-spin" />
                        ) : (
                          <BookOpenIcon className="size-3.5" />
                        )}
                        {t("Save to Knowledge Base")}
                      </Button>
                    )}
                    <p className="text-muted-foreground text-xs leading-relaxed">
                      {t("Target domains, IPs, URLs, and credentials are stripped before indexing.")}
                    </p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          <Dialog
            open={playbookOpen}
            onOpenChange={(open) => {
              if (!savingPlaybook) setPlaybookOpen(open);
            }}
          >
            <DialogContent className="sm:max-w-2xl">
              <DialogHeader>
                <DialogTitle>{t("Review Sanitized Playbook")}</DialogTitle>
                <DialogDescription>
                  {t("Verify stripped content before indexing into Knowledge Base.")}
                </DialogDescription>
              </DialogHeader>
              <div className="flex flex-col gap-3">
                {playbookWarnings.length > 0 && (
                  <Alert>
                    <AlertDescription className="flex flex-col gap-2 text-xs">
                      {playbookWarnings.map((w) => (
                        <p key={w}>{w}</p>
                      ))}
                      <label htmlFor="pb-force" className="flex items-center gap-2 font-medium text-foreground">
                        <Checkbox
                          id="pb-force"
                          checked={playbookForce}
                          onCheckedChange={(v) => setPlaybookForce(v === true)}
                        />
                        <span>{t("Confirm exporting a non-confirmed finding")}</span>
                      </label>
                    </AlertDescription>
                  </Alert>
                )}
                <div className="grid gap-3 sm:grid-cols-[1fr_11rem]">
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="pb-title">{t("Title")}</Label>
                    <Input
                      id="pb-title"
                      value={playbookTitle}
                      onChange={(e) => setPlaybookTitle(e.target.value)}
                    />
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label>{t("Category")}</Label>
                    <Select value={playbookCategory} onValueChange={setPlaybookCategory}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {PLAYBOOK_CATEGORIES.map((cat) => (
                          <SelectItem key={cat} value={cat}>
                            {cat}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="pb-markdown">{t("Sanitized Markdown")}</Label>
                  <Textarea
                    id="pb-markdown"
                    rows={12}
                    className="font-mono text-xs"
                    value={playbookMarkdown}
                    onChange={(e) => setPlaybookMarkdown(e.target.value)}
                  />
                </div>
              </div>
              <DialogFooter>
                <Button variant="outline" onClick={() => setPlaybookOpen(false)} disabled={savingPlaybook}>
                  {t("Cancel")}
                </Button>
                <Button
                  onClick={confirmPlaybookSave}
                  disabled={savingPlaybook || (playbookWarnings.length > 0 && !playbookForce)}
                >
                  {savingPlaybook ? <Loader2Icon className="size-3.5 animate-spin" /> : null}
                  {savingPlaybook ? t("Saving…") : t("Save")}
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>

          <Dialog open={manualOpen} onOpenChange={(next) => !savingManual && setManualOpen(next)}>
            <DialogContent className="sm:max-w-md">
              <DialogHeader>
                <DialogTitle>{t("Manual verification review")}</DialogTitle>
                <DialogDescription>
                  {t("Override verification status and record a reviewer note.")}
                </DialogDescription>
              </DialogHeader>
              <div className="flex flex-col gap-3">
                <div className="flex flex-col gap-1.5">
                  <Label>{t("Verification status")}</Label>
                  <div className="flex flex-wrap gap-2">
                    <Button
                      type="button"
                      size="sm"
                      variant={manualStatus === "verified" ? "default" : "outline"}
                      onClick={() => setManualStatus("verified")}
                    >
                      <CheckCircle2Icon className="size-3.5" />
                      {t("Verified")}
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant={manualStatus === "needs_review" ? "default" : "outline"}
                      onClick={() => setManualStatus("needs_review")}
                    >
                      <AlertTriangleIcon className="size-3.5" />
                      {t("Needs review")}
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant={manualStatus === "false_positive" ? "destructive" : "outline"}
                      onClick={() => setManualStatus("false_positive")}
                    >
                      <XCircleIcon className="size-3.5" />
                      {t("False positive")}
                    </Button>
                  </div>
                </div>
                {manualStatus === "verified" && (
                  <div className="flex flex-col gap-1.5">
                    <Label>{t("Proof level")}</Label>
                    <Select value={manualPoe} onValueChange={setManualPoe}>
                      <SelectTrigger size="sm">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="3">L3 · {t("Verified exploit")}</SelectItem>
                        <SelectItem value="4">L4 · {t("Full impact proven")}</SelectItem>
                        <SelectItem value="2">L2 · {t("Partial signal")}</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                )}
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="manual-verify-note">{t("Verification note")}</Label>
                  <Textarea
                    id="manual-verify-note"
                    rows={3}
                    placeholder={t("Document why this finding was confirmed or dismissed…")}
                    value={manualNote}
                    onChange={(e) => setManualNote(e.target.value)}
                  />
                </div>
              </div>
              <DialogFooter>
                <Button variant="outline" disabled={savingManual} onClick={() => setManualOpen(false)}>
                  {t("Cancel")}
                </Button>
                <Button disabled={savingManual} onClick={() => void submitManualReview()}>
                  {savingManual ? <Loader2Icon className="size-3.5 animate-spin" /> : null}
                  {savingManual ? t("Saving…") : t("Save")}
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </TabsContent>

        {/* Exploration graph: the attack chain traced back from the task's initial node to this finding's node */}
        <TabsContent value="lineage" className="mt-0">
          <FindingLineageView findingId={finding.id} />
        </TabsContent>
      </div>
    </Tabs>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function FindingDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <FindingDetailInner />
    </React.Suspense>
  );
}
