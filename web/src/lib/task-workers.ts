export const MAX_TASK_WORKERS = 2_147_483_647;

/**
 * Parses a parallel worker count input string for task creation or live scaling.
 * Empty / whitespace-only input returns 0 (inherit global default).
 * Non-empty input must be a positive 32-bit integer (1..2147483647) containing digits only.
 */
export function parseTaskMaxWorkersInput(raw: string): { ok: true; value: number } | { ok: false } {
  const trimmed = raw.trim();
  if (trimmed === "") {
    return { ok: true, value: 0 };
  }
  if (!/^\d+$/.test(trimmed)) {
    return { ok: false };
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > MAX_TASK_WORKERS) {
    return { ok: false };
  }
  return { ok: true, value: parsed };
}
