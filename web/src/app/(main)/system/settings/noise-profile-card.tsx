"use client";

import * as React from "react";

import { GaugeIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { NoiseProfileName, NoiseStatus } from "@/lib/types";

// Mirrors egress.Profiles in egress/egress.go; the jitter of one send is
// min(Jitter/RPS, 250 ms). Evaluated at render time so locale changes apply.
function getProfiles(): { value: NoiseProfileName; label: string; limits: string }[] {
  return [
    { value: "off", label: t("Off"), limits: t("Off: full speed, no throttling or request counting.") },
    {
      value: "quiet",
      label: t("Quiet"),
      limits: t(
        "2 req/s per host (burst 4), 1 in flight per host, 8 overall, jitter up to 250 ms, identical GETs of a task cached 60 s, up to 3 retries on 429/503.",
      ),
    },
    {
      value: "balanced",
      label: t("Balanced"),
      limits: t(
        "5 req/s per host (burst 10), 2 in flight per host, 16 overall, jitter up to 40 ms, identical GETs of a task cached 30 s, up to 3 retries on 429/503.",
      ),
    },
    {
      value: "aggressive",
      label: t("Aggressive"),
      limits: t(
        "20 req/s per host (burst 40), 4 in flight per host, 32 overall, jitter up to 5 ms, identical GETs of a task cached 10 s, up to 2 retries on 429/503.",
      ),
    },
  ];
}

// NoiseProfileCard sets the target noise profile and shows the per-host
// counters of the current minute.
export function NoiseProfileCard() {
  const profiles = getProfiles();
  const [status, setStatus] = React.useState<NoiseStatus | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  const refresh = React.useCallback(() => {
    setLoading(true);
    api
      .noiseStatus()
      .then(setStatus)
      .catch((e) => toast.error(t("Failed to load the noise counters: {error}", { error: (e as Error).message })))
      .finally(() => setLoading(false));
  }, []);
  React.useEffect(() => {
    refresh();
  }, [refresh]);

  const save = (value: NoiseProfileName) => {
    setSaving(true);
    api
      .setSettings({ noise_profile: value })
      .then(() => {
        toast.success(
          t("Noise profile set to {profile}", { profile: profiles.find((p) => p.value === value)?.label ?? value }),
        );
        refresh();
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSaving(false));
  };

  const current = profiles.find((p) => p.value === status?.profile) ?? profiles[0];
  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <GaugeIcon className="size-4" />
          {t("Target request pacing")}
        </CardTitle>
        <CardDescription>
          {t(
            "Throttles request speed to targets to reduce load and avoid WAF blocks, and tells agents how aggressively to probe. Applies immediately to the next request.",
          )}
          <details className="mt-2 text-xs">
            <summary className="cursor-pointer select-none font-medium text-foreground/80 hover:text-foreground">
              {t("Details")}
            </summary>
            <p className="mt-1">
              {t(
                "Limits ARTEX's own requests (WebFetch, HTTP tools, probes) by rate, concurrency, GET cache, and retries. With traffic capture on, proxied Bash tools (curl, wget, python) are also rate-limited. Raw scanners like nmap and direct connections are not throttled — best-effort pacing, not a hard security limit.",
              )}
            </p>
          </details>
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="noise-profile" className="text-sm font-normal text-muted-foreground">
            {t("Profile")}
          </Label>
          <Select
            value={status?.profile ?? ""}
            disabled={!status || saving}
            onValueChange={(v) => save(v as NoiseProfileName)}
          >
            <SelectTrigger id="noise-profile" className="w-48 shrink-0">
              <SelectValue placeholder={t("Loading…")} />
            </SelectTrigger>
            <SelectContent>
              {profiles.map((p) => (
                <SelectItem key={p.value} value={p.value}>
                  {p.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <p className="text-muted-foreground text-xs">{current.limits}</p>
        <div className="flex items-center justify-between gap-4">
          <span className="font-medium text-sm">{t("Hosts, current minute")}</span>
          <Button variant="outline" size="sm" onClick={refresh} disabled={loading}>
            <RefreshCwIcon data-icon="inline-start" className={loading ? "animate-spin" : undefined} />
            {t("Refresh")}
          </Button>
        </div>
        {status?.hosts.length ? (
          <Table aria-label={t("Noise counters per host")}>
            <TableHeader>
              <TableRow>
                <TableHead>{t("Host")}</TableHead>
                <TableHead className="text-right">RPM</TableHead>
                <TableHead className="text-right">{t("Peak RPM")}</TableHead>
                <TableHead className="text-right">{t("In flight (peak)")}</TableHead>
                <TableHead className="text-right">{t("Duplicates")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {status.hosts.map((h) => (
                <TableRow key={h.host}>
                  <TableCell className="max-w-48 truncate font-mono text-xs" title={h.host}>
                    {h.host}
                  </TableCell>
                  <TableCell className="text-right">{h.rpm}</TableCell>
                  <TableCell className="text-right">{h.peak_rpm}</TableCell>
                  <TableCell className="text-right">
                    {h.inflight} ({h.peak_inflight})
                  </TableCell>
                  <TableCell className="text-right">{h.duplicates_avoided}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        ) : (
          <p className="text-muted-foreground text-sm">
            {status?.profile === "off"
              ? t("Request counting is disabled while pacing is off.")
              : t("No paced request yet.")}
          </p>
        )}
      </CardContent>
    </Card>
  );
}
