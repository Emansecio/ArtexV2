import { cn } from "@/lib/utils";
import { t } from "@/i18n";
import {
  statusMeta,
  toneClasses,
  toneDot,
  type StatusDomain,
  type Tone,
} from "@/lib/status";

export function StatusBadge({
  domain,
  value,
  endReason,
  dot = false,
  className,
}: {
  domain: StatusDomain;
  value: string;
  endReason?: string;
  dot?: boolean;
  className?: string;
}) {
  let meta = statusMeta(domain, value);
  if (endReason === "no_result" && value === "timeout") {
    meta = { label: t("Stopped: no results"), tone: "amber" };
  } else if (endReason === "no_result_paused" && value === "paused") {
    meta = { label: t("Paused: no results"), tone: "amber" };
  } else if (endReason === "budget" && value === "timeout") {
    meta = { label: t("Stopped: budget"), tone: "violet" };
  }
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium whitespace-nowrap",
        toneClasses[meta.tone],
        className,
      )}
    >
      {dot && (
        <span className={cn("size-1.5 rounded-full", toneDot[meta.tone])} />
      )}
      {meta.label}
    </span>
  );
}

export function ToneDot({ tone }: { tone: Tone }) {
  return <span className={cn("size-2 rounded-full", toneDot[tone])} />;
}
