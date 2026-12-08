import { intlLocale, t } from "@/i18n";

const dateTimeFmt = new Intl.DateTimeFormat(intlLocale, { dateStyle: "short", timeStyle: "medium" });
const dateFmt = new Intl.DateTimeFormat(intlLocale, { dateStyle: "short" });
const timeFmt = new Intl.DateTimeFormat(intlLocale, { timeStyle: "medium" });
const numberFmt = new Intl.NumberFormat(intlLocale);

const toDate = (v?: Date | number | string | null): Date | null => {
  if (v === undefined || v === null || v === "") return null;
  const d = v instanceof Date ? v : new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
};

export const formatDateTime = (v: Date | number | string): string => { const d = toDate(v); return d ? dateTimeFmt.format(d) : ""; };
export const formatDate = (v: Date | number | string): string => { const d = toDate(v); return d ? dateFmt.format(d) : ""; };
export const formatTime = (v: Date | number | string): string => { const d = toDate(v); return d ? timeFmt.format(d) : ""; };
export const formatNumber = (n: number): string => numberFmt.format(n);

export function fmtBytes(n?: number | null): string {
  if (n === undefined || n === null || n < 0) return "0 B";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 ** 3) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / 1024 ** 3).toFixed(2)} GB`;
}

export function fmtTokens(n: number): string {
  if (n >= 1e9) return `${(n / 1e9).toFixed(2)}B`;
  if (n >= 1e6) return `${(n / 1e6).toFixed(1)}M`;
  if (n >= 1e3) return `${(n / 1e3).toFixed(1)}K`;
  return String(n);
}

export function fmtDurationSec(sec: number): string {
  const s = Math.max(0, Math.floor(sec));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60), r = s % 60;
  if (m < 60) return r ? `${m}m ${r}s` : `${m}m`;
  const h = Math.floor(m / 60), rm = m % 60;
  return rm ? `${h}h ${rm}m` : `${h}h`;
}

export function fmtDurationMs(ms: number): string {
  if (ms < 1000) return `${Math.round(ms)}ms`;
  return fmtDurationSec(ms / 1000);
}

export function fmtLatency(ms: number): string {
  return ms >= 1000 ? `${(ms / 1000).toFixed(1)}s` : `${Math.round(ms)}ms`;
}

export function fmtShortTime(ts?: string | number | null, fallback = "—"): string {
  const d = toDate(ts);
  if (!d) return typeof ts === "string" && ts ? ts : fallback;
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export function fmtDateTimeUnix(unix?: number): string {
  if (!unix) return "—";
  const d = new Date(unix * 1000);
  if (Number.isNaN(d.getTime())) return "—";
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

export function fmtRelTime(ts?: string | number | null): string {
  if (!ts) return "—";
  const ms = Date.now() - (typeof ts === "number" ? (ts > 1e12 ? ts : ts * 1000) : Date.parse(ts));
  if (Number.isNaN(ms)) return "—";
  const s = Math.max(0, Math.floor(ms / 1000));
  if (s < 60) return t("{n}s ago", { n: s });
  const m = Math.floor(s / 60);
  if (m < 60) return t("{n}m ago", { n: m });
  const h = Math.floor(m / 60);
  if (h < 24) return t("{n}h ago", { n: h });
  return t("{n}d ago", { n: Math.floor(h / 24) });
}
