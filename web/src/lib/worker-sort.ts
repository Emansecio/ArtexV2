import type { SortDirection } from "./sort-preference";
import type { Session } from "./types";

const DIGITS_RE = /^#?(\d+)$/;

export function parseWorkerNumber(session: Pick<Session, "id" | "intent_id">): number | null {
  const raw = (session.intent_id ?? "").trim();
  if (raw) {
    const m = DIGITS_RE.exec(raw);
    if (m) {
      const n = Number(m[1]);
      if (Number.isSafeInteger(n)) return n;
    }
  }
  const fallback = DIGITS_RE.exec((session.id ?? "").trim());
  if (fallback) {
    const n = Number(fallback[1]);
    if (Number.isSafeInteger(n)) return n;
  }
  return null;
}

export function toggleWorkerSortDirection(current: SortDirection): SortDirection {
  return current === "desc" ? "asc" : "desc";
}

export function sortWorkerSessions<T extends Pick<Session, "id" | "intent_id">>(
  sessions: readonly T[],
  direction: SortDirection,
): T[] {
  if (sessions.length <= 1) return [...sessions];
  const sign = direction === "asc" ? 1 : -1;
  const decorated = sessions.map((session) => ({ session, num: parseWorkerNumber(session) }));
  decorated.sort((a, b) => {
    if (a.num !== null && b.num !== null && a.num !== b.num) {
      return (a.num - b.num) * sign;
    }
    if (a.num !== null && b.num === null) return -1;
    if (a.num === null && b.num !== null) return 1;
    return (a.session.id ?? "").localeCompare(b.session.id ?? "") * sign;
  });
  return decorated.map((entry) => entry.session);
}
