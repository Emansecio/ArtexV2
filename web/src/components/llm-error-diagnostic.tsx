"use client";

import * as React from "react";

import { AlertCircleIcon, AlertTriangleIcon, ChevronDownIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { t } from "@/i18n";
import { describeLLMError } from "@/lib/llm-error-ui";
import { cn } from "@/lib/utils";

interface LLMErrorDiagnosticProps {
  raw?: string;
  provider?: string;
  compact?: boolean;
  collapsibleRaw?: boolean;
  className?: string;
  extraActions?: React.ReactNode;
}

/**
 * Renders a plain-language diagnostic banner for any LLM/provider error:
 * category badge, human summary, concrete next step, tried-profiles trail
 * (on pool exhaustion), and optional collapsible raw technical details.
 */
export function LLMErrorDiagnostic({
  raw,
  provider,
  compact = false,
  collapsibleRaw = true,
  className,
  extraActions,
}: LLMErrorDiagnosticProps) {
  const [showRaw, setShowRaw] = React.useState(false);
  if (!raw?.trim()) return null;

  const diag = describeLLMError(raw, { provider });
  const isWarn = diag.severity === "warning";
  const Icon = isWarn ? AlertTriangleIcon : AlertCircleIcon;

  return (
    <div
      className={cn(
        "grid gap-1.5 rounded-lg border text-xs",
        compact ? "px-2.5 py-2" : "px-3 py-2.5",
        isWarn
          ? "border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-200"
          : "border-destructive/40 bg-destructive/10 text-destructive",
        className,
      )}
    >
      <div className="flex items-start gap-2">
        <Icon className="mt-0.5 size-3.5 shrink-0" />
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge
              variant="outline"
              className={cn(
                "h-4.5 px-1.5 py-0 font-medium text-[10px]",
                isWarn
                  ? "border-amber-500/50 text-amber-800 dark:text-amber-200"
                  : "border-destructive/50 text-destructive",
              )}
            >
              {diag.badge}
            </Badge>
            {diag.retryHint && (
              <span className="font-mono text-[10px] opacity-80">{diag.retryHint}</span>
            )}
          </div>
          <p className="font-medium leading-snug">{diag.summary}</p>
          {!compact && <p className="leading-snug opacity-90">{diag.action}</p>}
          {compact && <p className="line-clamp-2 leading-snug opacity-85">{diag.action}</p>}
          {diag.triedProfiles.length > 1 && (
            <p className="font-mono text-[11px] opacity-80">
              {t("Tried: {profiles}", { profiles: diag.triedProfiles.join(" → ") })}
            </p>
          )}
          {(collapsibleRaw || extraActions) && (
            <div className="flex flex-wrap items-center gap-2 pt-0.5">
              {extraActions}
              {collapsibleRaw && (
                <button
                  type="button"
                  className="inline-flex items-center gap-1 text-[11px] underline underline-offset-2 opacity-80 hover:opacity-100"
                  onClick={(e) => {
                    e.stopPropagation();
                    setShowRaw((v) => !v);
                  }}
                >
                  <ChevronDownIcon className={cn("size-3 transition-transform", showRaw && "rotate-180")} />
                  {showRaw ? t("Hide technical details") : t("Technical details")}
                </button>
              )}
            </div>
          )}
        </div>
      </div>
      {collapsibleRaw && showRaw && (
        <pre
          className="max-h-28 overflow-auto whitespace-pre-wrap break-all rounded bg-background/75 p-2 font-mono text-[11px] text-foreground"
          onClick={(e) => e.stopPropagation()}
        >
          {diag.raw}
        </pre>
      )}
    </div>
  );
}
