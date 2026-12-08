"use client";

import * as React from "react";

import { t } from "@/i18n";
import {
  computeStackedSegments,
  computeYScale,
  type DailyTokenPoint,
  pickXAxisTickIndices,
  type StackedSegmentKey,
} from "@/lib/daily-trend-chart-math";
import { fmtTokens } from "@/lib/format";
import { useOptionalResolvedThemeMode } from "@/stores/preferences/preferences-provider";

export type { DailyTokenPoint };

const THEMES = { light: "", dark: ".dark" } as const;

export type ChartConfig = Record<
  string,
  {
    label?: React.ReactNode;
    icon?: React.ComponentType;
  } & ({ color?: string; theme?: never } | { color?: never; theme: Record<keyof typeof THEMES, string> })
>;

const SERIES_KEYS: readonly StackedSegmentKey[] = ["input", "output", "cacheRead"];
const MARGIN = { top: 8, right: 8, bottom: 24, left: 44 } as const;
const DEFAULT_HEIGHT = 200;
const MAX_BAR_SIZE = 40;

function resolveSeriesColor(
  config: ChartConfig,
  key: StackedSegmentKey,
  resolvedTheme: "light" | "dark" | "system",
): string {
  const entry = config[key];
  if (!entry) return "currentColor";
  if (entry.color) return entry.color;
  if (entry.theme) {
    return resolvedTheme === "dark" ? entry.theme.dark : entry.theme.light;
  }
  return "currentColor";
}

function barSegmentPath(x: number, y: number, width: number, height: number, roundTop: boolean): string {
  if (!roundTop) {
    return `M${x},${y}h${width}v${height}h${-width}Z`;
  }
  const r = Math.min(4, width / 2, height);
  return `M${x},${y + r}Q${x},${y} ${x + r},${y}H${x + width - r}Q${x + width},${y} ${x + width},${y + r}V${y + height}H${x}Z`;
}

export function DailyTrendChart({ data, config }: { data: DailyTokenPoint[]; config: ChartConfig }) {
  const containerRef = React.useRef<HTMLDivElement>(null);
  const [size, setSize] = React.useState<{ width: number; height: number }>({
    width: 0,
    height: DEFAULT_HEIGHT,
  });
  const [activeIdx, setActiveIdx] = React.useState<number | null>(null);
  const resolvedTheme = useOptionalResolvedThemeMode();

  React.useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const update = () => {
      const rect = el.getBoundingClientRect();
      const nextWidth = Math.round(rect.width);
      const nextHeight = Math.round(rect.height) || DEFAULT_HEIGHT;
      setSize((prev) =>
        prev.width === nextWidth && prev.height === nextHeight ? prev : { width: nextWidth, height: nextHeight },
      );
    };

    update();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(update);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const width = size.width;
  const height = size.height || DEFAULT_HEIGHT;
  const plotWidth = Math.max(0, width - MARGIN.left - MARGIN.right);
  const plotHeight = Math.max(0, height - MARGIN.top - MARGIN.bottom);

  const maxTotal = React.useMemo(() => {
    let max = 0;
    for (const point of data) {
      const sum =
        (Number.isFinite(point.input) ? Math.max(0, point.input) : 0) +
        (Number.isFinite(point.output) ? Math.max(0, point.output) : 0) +
        (Number.isFinite(point.cacheRead) ? Math.max(0, point.cacheRead) : 0);
      if (sum > max) max = sum;
    }
    return max;
  }, [data]);

  const { maxY, ticks } = React.useMemo(() => computeYScale(maxTotal), [maxTotal]);

  const slotWidth = data.length > 0 ? plotWidth / data.length : 0;
  const barWidth = Math.min(MAX_BAR_SIZE, Math.max(1, slotWidth * 0.7));

  const xTickIndices = React.useMemo(() => {
    const maxTicks = Math.max(2, Math.floor(plotWidth / 56));
    return pickXAxisTickIndices(data.length, maxTicks);
  }, [data.length, plotWidth]);

  const activePoint = activeIdx !== null ? data[activeIdx] : undefined;
  const tooltipStyle = React.useMemo<React.CSSProperties | undefined>(() => {
    if (activeIdx === null || width <= 0 || data.length === 0) return undefined;
    const colCenterX = MARGIN.left + (activeIdx + 0.5) * slotWidth;
    if (colCenterX > width * 0.6) {
      return {
        top: MARGIN.top,
        right: Math.max(8, width - colCenterX + 10),
      };
    }
    return {
      top: MARGIN.top,
      left: Math.max(8, colCenterX + 10),
    };
  }, [activeIdx, data.length, slotWidth, width]);

  return (
    <div ref={containerRef} className="relative h-[200px] w-full select-none">
      {width > 0 && plotWidth > 0 && plotHeight > 0 && (
        <>
          <svg
            width={width}
            height={height}
            role="img"
            aria-label={t("LLM token usage")}
            className="block overflow-visible"
          >
            {ticks.map((tick) => {
              const y = MARGIN.top + plotHeight - (tick / maxY) * plotHeight;
              return (
                <g key={tick}>
                  <line
                    x1={MARGIN.left}
                    x2={MARGIN.left + plotWidth}
                    y1={y}
                    y2={y}
                    className="stroke-border/50"
                    strokeWidth={1}
                  />
                  <text
                    x={MARGIN.left - 8}
                    y={y}
                    textAnchor="end"
                    dominantBaseline="middle"
                    fontSize={10}
                    className="fill-muted-foreground tabular-nums"
                  >
                    {fmtTokens(tick)}
                  </text>
                </g>
              );
            })}

            {data.map((point, idx) => {
              const colX = MARGIN.left + idx * slotWidth;
              const barX = colX + (slotWidth - barWidth) / 2;
              const segments = computeStackedSegments(point, maxY, plotHeight);
              const isActive = activeIdx === idx;

              return (
                <g key={point.date}>
                  {isActive && (
                    <rect x={colX} y={MARGIN.top} width={slotWidth} height={plotHeight} className="fill-muted/40" />
                  )}
                  {segments.map((seg) =>
                    seg.height > 0 ? (
                      <path
                        key={seg.key}
                        d={barSegmentPath(barX, MARGIN.top + seg.y, barWidth, seg.height, seg.roundTop)}
                        fill={resolveSeriesColor(config, seg.key, resolvedTheme)}
                      />
                    ) : null,
                  )}
                </g>
              );
            })}

            {xTickIndices.map((idx, pos) => {
              const point = data[idx];
              if (!point) return null;
              const x = MARGIN.left + (idx + 0.5) * slotWidth;
              let textAnchor: "start" | "middle" | "end" = "middle";
              if (xTickIndices.length > 1) {
                if (pos === 0) textAnchor = "start";
                else if (pos === xTickIndices.length - 1) textAnchor = "end";
              }
              return (
                <text
                  key={point.date}
                  x={x}
                  y={MARGIN.top + plotHeight + 16}
                  textAnchor={textAnchor}
                  fontSize={10}
                  className="fill-muted-foreground tabular-nums"
                >
                  {point.date}
                </text>
              );
            })}
          </svg>

          {data.map((point, idx) => {
            const colX = MARGIN.left + idx * slotWidth;
            const total = point.input + point.output + point.cacheRead;
            return (
              <button
                key={point.date}
                type="button"
                aria-label={`${point.date}: ${fmtTokens(total)}`}
                style={{
                  left: colX,
                  top: MARGIN.top,
                  width: slotWidth,
                  height: plotHeight,
                }}
                className="absolute cursor-pointer bg-transparent p-0 outline-none focus-visible:ring-1 focus-visible:ring-ring/60"
                onMouseEnter={() => setActiveIdx(idx)}
                onMouseLeave={() => setActiveIdx((cur) => (cur === idx ? null : cur))}
                onFocus={() => setActiveIdx(idx)}
                onBlur={() => setActiveIdx((cur) => (cur === idx ? null : cur))}
              />
            );
          })}
        </>
      )}

      {activePoint && tooltipStyle && (
        <div
          style={tooltipStyle}
          className="pointer-events-none absolute z-10 grid min-w-36 gap-1.5 rounded-lg border border-border/50 bg-background/95 px-2.5 py-1.5 text-xs shadow-xl backdrop-blur-xs"
        >
          <div className="font-medium text-foreground">{activePoint.date}</div>
          <div className="grid gap-1">
            {SERIES_KEYS.map((key) => (
              <div key={key} className="flex items-center justify-between gap-4">
                <span className="flex items-center gap-1.5 text-muted-foreground">
                  <span
                    className="inline-block h-2.5 w-1 shrink-0 rounded-[1px]"
                    style={{ backgroundColor: resolveSeriesColor(config, key, resolvedTheme) }}
                  />
                  <span>{config[key]?.label ?? key}</span>
                </span>
                <span className="font-mono font-semibold text-foreground tabular-nums">
                  {fmtTokens(activePoint[key])}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
