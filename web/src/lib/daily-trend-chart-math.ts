export type DailyTokenPoint = {
  date: string;
  input: number;
  output: number;
  cacheRead: number;
};

export type StackedSegmentKey = "input" | "output" | "cacheRead";

export type StackedSegment = {
  key: StackedSegmentKey;
  value: number;
  y: number;
  height: number;
  roundTop: boolean;
};

const STACK_KEYS: readonly StackedSegmentKey[] = ["input", "output", "cacheRead"];

function niceCeil125(value: number): number {
  if (!Number.isFinite(value) || value <= 0) return 1;
  const exp = Math.floor(Math.log10(value));
  const pow = 10 ** exp;
  const norm = value / pow;
  const eps = 1e-12;
  let niceNorm = 10;
  if (norm <= 1 + eps) niceNorm = 1;
  else if (norm <= 2 + eps) niceNorm = 2;
  else if (norm <= 5 + eps) niceNorm = 5;
  return niceNorm * pow;
}

/** Computes a clean ceiling and 4 evenly spaced Y-axis ticks (0 to ceiling). */
export function computeYScale(maxValue: number): { maxY: number; ticks: number[] } {
  if (!Number.isFinite(maxValue) || maxValue <= 0) {
    return { maxY: 3, ticks: [0, 1, 2, 3] };
  }
  const step = niceCeil125(maxValue / 3);
  const maxY = Number((step * 3).toPrecision(12));
  return {
    maxY,
    ticks: [0, Number(step.toPrecision(12)), Number((step * 2).toPrecision(12)), maxY],
  };
}

/** Picks evenly spaced X-axis tick indices preserving start and end without overlap. */
export function pickXAxisTickIndices(count: number, maxTicks: number): number[] {
  if (count <= 0 || maxTicks <= 0) return [];
  if (count === 1 || maxTicks === 1) return [0];
  if (count <= maxTicks) {
    return Array.from({ length: count }, (_, i) => i);
  }
  const indices: number[] = [];
  for (let i = 0; i < maxTicks; i++) {
    const idx = Math.round((i * (count - 1)) / (maxTicks - 1));
    if (indices[indices.length - 1] !== idx) {
      indices.push(idx);
    }
  }
  return indices;
}

/** Computes stacked vertical segments for a day point, rounding only the topmost visible segment. */
export function computeStackedSegments(point: DailyTokenPoint, maxY: number, plotHeight: number): StackedSegment[] {
  if (!Number.isFinite(maxY) || maxY <= 0 || !Number.isFinite(plotHeight) || plotHeight <= 0) {
    return STACK_KEYS.map((key) => ({
      key,
      value: Math.max(0, Number.isFinite(point[key]) ? point[key] : 0),
      y: Math.max(0, Number.isFinite(plotHeight) ? plotHeight : 0),
      height: 0,
      roundTop: false,
    }));
  }

  let cursorY = plotHeight;
  let topVisibleIdx = -1;
  const segments: StackedSegment[] = STACK_KEYS.map((key, idx) => {
    const raw = point[key];
    const value = Number.isFinite(raw) && raw > 0 ? raw : 0;
    const rawHeight = (value / maxY) * plotHeight;
    const height = Math.min(cursorY, Math.max(0, rawHeight));
    const y = cursorY - height;
    cursorY = y;
    if (height > 0) topVisibleIdx = idx;
    return { key, value, y, height, roundTop: false };
  });

  if (topVisibleIdx >= 0) {
    segments[topVisibleIdx].roundTop = true;
  }

  return segments;
}
