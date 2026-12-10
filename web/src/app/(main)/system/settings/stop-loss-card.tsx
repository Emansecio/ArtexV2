"use client";

import * as React from "react";

import { OctagonPauseIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";

export function StopLossSettingsCard() {
  const [loaded, setLoaded] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [minutes, setMinutes] = React.useState("0");
  const [tokensK, setTokensK] = React.useState("0");
  const [minFindings, setMinFindings] = React.useState("1");
  const [minSeverity, setMinSeverity] = React.useState<string>("any");
  const [requireVerified, setRequireVerified] = React.useState(false);
  const [action, setAction] = React.useState<"stop" | "pause">("stop");

  const applyFromSettings = React.useCallback((s: Awaited<ReturnType<typeof api.settings>>) => {
    setMinutes(String(Math.round((s.stop_loss_seconds ?? 0) / 60)));
    setTokensK(String(Math.round((s.stop_loss_tokens ?? 0) / 1000)));
    setMinFindings(String(Math.max(1, s.stop_loss_min_findings ?? 1)));
    setMinSeverity(s.stop_loss_min_severity ? s.stop_loss_min_severity : "any");
    setRequireVerified(!!s.stop_loss_require_verified);
    setAction(s.stop_loss_action === "pause" ? "pause" : "stop");
    setLoaded(true);
  }, []);

  React.useEffect(() => {
    api
      .settings()
      .then(applyFromSettings)
      .catch((e) => toast.error(t("Failed to load stop-loss defaults: {error}", { error: (e as Error).message })));
  }, [applyFromSettings]);

  const parsedMinutes = Math.max(0, Math.floor(Number(minutes) || 0));
  const parsedTokensK = Math.max(0, Math.floor(Number(tokensK) || 0));
  const enabled = parsedMinutes > 0 || parsedTokensK > 0;

  const savePayload = async (next: {
    stop_loss_seconds: number;
    stop_loss_tokens: number;
    stop_loss_min_findings: number;
    stop_loss_min_severity: string;
    stop_loss_require_verified: boolean;
    stop_loss_action: "stop" | "pause";
  }) => {
    setSaving(true);
    try {
      const updated = await api.setSettings(next);
      applyFromSettings(updated);
      toast.success(t("Result-based stop-loss defaults saved"));
    } catch (e) {
      toast.error(t("Save failed: {error}", { error: (e as Error).message }));
    } finally {
      setSaving(false);
    }
  };

  const toggleMaster = (nextOn: boolean) => {
    let nextSec = 0;
    let nextTok = 0;
    if (nextOn) {
      nextSec = parsedMinutes > 0 ? parsedMinutes * 60 : 1800;
      nextTok = parsedTokensK > 0 ? parsedTokensK * 1000 : 1500000;
    }
    setMinutes(String(Math.round(nextSec / 60)));
    setTokensK(String(Math.round(nextTok / 1000)));
    void savePayload({
      stop_loss_seconds: nextSec,
      stop_loss_tokens: nextTok,
      stop_loss_min_findings: Math.max(1, Math.floor(Number(minFindings) || 1)),
      stop_loss_min_severity: minSeverity === "any" ? "" : minSeverity,
      stop_loss_require_verified: requireVerified,
      stop_loss_action: action,
    });
  };

  const handleSave = () => {
    const sec = parsedMinutes > 0 ? Math.max(60, parsedMinutes * 60) : 0;
    const tok = parsedTokensK > 0 ? Math.max(50000, parsedTokensK * 1000) : 0;
    void savePayload({
      stop_loss_seconds: sec,
      stop_loss_tokens: tok,
      stop_loss_min_findings: Math.max(1, Math.floor(Number(minFindings) || 1)),
      stop_loss_min_severity: minSeverity === "any" ? "" : minSeverity,
      stop_loss_require_verified: requireVerified,
      stop_loss_action: action,
    });
  };

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <OctagonPauseIcon className="size-4" />
          {t("Auto-stop without findings (stop-loss)")}
        </CardTitle>
        <CardDescription>
          {t(
            "Automatically halts or pauses dry targets that spend active time or tokens without producing qualifying findings. Inherited by new tasks unless overridden.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="stop-loss-master" className="font-normal text-muted-foreground text-sm">
            {enabled ? t("Enabled for new tasks (whichever threshold crosses first)") : t("Off by default")}
          </Label>
          <Switch
            id="stop-loss-master"
            checked={enabled}
            disabled={!loaded || saving}
            onCheckedChange={toggleMaster}
          />
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="grid gap-1.5">
            <Label htmlFor="sl-minutes" className="text-xs">
              {t("Active runtime limit (minutes, 0 = off)")}
            </Label>
            <Input
              id="sl-minutes"
              type="number"
              min={0}
              value={minutes}
              onChange={(e) => setMinutes(e.target.value)}
              disabled={!loaded || saving}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="sl-tokens-k" className="text-xs">
              {t("Token limit (k tokens, 0 = off)")}
            </Label>
            <Input
              id="sl-tokens-k"
              type="number"
              min={0}
              step={50}
              value={tokensK}
              onChange={(e) => setTokensK(e.target.value)}
              disabled={!loaded || saving}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="sl-min-findings" className="text-xs">
              {t("Minimum qualifying findings")}
            </Label>
            <Input
              id="sl-min-findings"
              type="number"
              min={1}
              value={minFindings}
              onChange={(e) => setMinFindings(e.target.value)}
              disabled={!loaded || saving}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="sl-min-sev" className="text-xs">
              {t("Minimum severity")}
            </Label>
            <Select value={minSeverity} onValueChange={setMinSeverity} disabled={!loaded || saving}>
              <SelectTrigger id="sl-min-sev">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="any">{t("Any severity")}</SelectItem>
                <SelectItem value="low">{t("Low+")}</SelectItem>
                <SelectItem value="medium">{t("Medium+")}</SelectItem>
                <SelectItem value="high">{t("High+")}</SelectItem>
                <SelectItem value="critical">{t("Critical only")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="grid gap-1.5">
            <Label htmlFor="sl-action" className="text-xs">
              {t("Action on trigger")}
            </Label>
            <Select value={action} onValueChange={(v) => setAction(v === "pause" ? "pause" : "stop")} disabled={!loaded || saving}>
              <SelectTrigger id="sl-action">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="stop">{t("Stop task immediately")}</SelectItem>
                <SelectItem value="pause">{t("Pause for operator review")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="flex items-end pb-1">
            <label htmlFor="sl-verified" className="flex items-center gap-2 text-muted-foreground text-xs">
              <Switch
                id="sl-verified"
                checked={requireVerified}
                disabled={!loaded || saving}
                onCheckedChange={setRequireVerified}
              />
              {t("Require verified or confirmed finding")}
            </label>
          </div>
        </div>

        <div className="flex justify-end">
          <Button type="button" size="sm" onClick={handleSave} disabled={!loaded || saving}>
            {t("Save stop-loss defaults")}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
