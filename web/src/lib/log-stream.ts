import type { LogLine } from "@/lib/types";

export type IncomingLogLine = Omit<LogLine, "seq"> & { seq?: number };

export interface RenderedLogLine extends LogLine {
  renderKey: string;
}

interface SeenLogEntry {
  dbId: number;
  ts: string;
  level: LogLine["level"];
  tag: string;
  text: string;
}

export interface LogStreamTracker {
  epoch: number;
  highWaterSeq: number;
  seenBySeq: Map<number, SeenLogEntry>;
  seenDbIds: Set<number>;
  nextSynthetic: number;
}

export function createLogStreamTracker(): LogStreamTracker {
  return {
    epoch: 1,
    highWaterSeq: 0,
    seenBySeq: new Map(),
    seenDbIds: new Set(),
    nextSynthetic: 1,
  };
}

export function clearLogStream(tracker: LogStreamTracker): void {
  tracker.seenDbIds.clear();
}

export function recordHistoryLogs(
  tracker: LogStreamTracker,
  prev: RenderedLogLine[],
  items: IncomingLogLine[],
  maxLines = 5000,
): RenderedLogLine[] {
  const minSeq = prev.reduce((m, l) => Math.min(m, l.seq ?? 0), 0);
  const older: RenderedLogLine[] = items.map((l, i) => {
    const syntheticSeq = minSeq - items.length + i;
    if (l.db_id && l.db_id > 0) tracker.seenDbIds.add(l.db_id);
    return {
      ...l,
      seq: syntheticSeq,
      renderKey: l.db_id && l.db_id > 0 ? `hist:db:${l.db_id}` : `hist:${tracker.nextSynthetic++}`,
    };
  });
  const merged = [...older, ...prev];
  const seen = new Set<number>();
  const deduped = merged.filter((l) => {
    if (!l.db_id) return true;
    if (seen.has(l.db_id)) return false;
    seen.add(l.db_id);
    return true;
  });
  return deduped.slice(-maxLines);
}

function advanceEpoch(tracker: LogStreamTracker): void {
  tracker.epoch += 1;
  tracker.highWaterSeq = 0;
  tracker.seenBySeq.clear();
}

function pruneTracker(tracker: LogStreamTracker, maxSeen: number): void {
  while (tracker.seenBySeq.size > maxSeen) {
    const oldest = tracker.seenBySeq.keys().next().value;
    if (oldest === undefined) break;
    tracker.seenBySeq.delete(oldest);
  }
  while (tracker.seenDbIds.size > maxSeen) {
    const oldest = tracker.seenDbIds.values().next().value;
    if (oldest === undefined) break;
    tracker.seenDbIds.delete(oldest);
  }
}

export function ingestLogBatch(
  tracker: LogStreamTracker,
  batch: IncomingLogLine[],
  maxSeen = 6000,
): RenderedLogLine[] {
  const add: RenderedLogLine[] = [];
  for (let i = 0; i < batch.length; i++) {
    const l = batch[i];
    const dbId = l.db_id ?? 0;

    if (l.seq != null) {
      const prev = tracker.seenBySeq.get(l.seq);
      if (prev) {
        const dbIdDiverges = prev.dbId > 0 && dbId > 0 && prev.dbId !== dbId;
        const contentMatches =
          prev.ts === l.ts && prev.level === l.level && prev.tag === l.tag && prev.text === l.text;
        if (!dbIdDiverges && contentMatches) {
          if (prev.dbId === 0 && dbId > 0) {
            prev.dbId = dbId;
            tracker.seenDbIds.add(dbId);
          }
          continue;
        }
        advanceEpoch(tracker);
      } else if (l.seq < tracker.highWaterSeq) {
        advanceEpoch(tracker);
      }

      tracker.seenBySeq.set(l.seq, {
        dbId,
        ts: l.ts,
        level: l.level,
        tag: l.tag,
        text: l.text,
      });
      if (l.seq > tracker.highWaterSeq) {
        tracker.highWaterSeq = l.seq;
      }

      if (dbId > 0 && tracker.seenDbIds.has(dbId)) {
        continue;
      }
      if (dbId > 0) tracker.seenDbIds.add(dbId);

      add.push({
        ...l,
        seq: l.seq,
        renderKey: `${tracker.epoch}:${l.seq}`,
      });
    } else {
      if (dbId > 0 && tracker.seenDbIds.has(dbId)) continue;
      if (dbId > 0) tracker.seenDbIds.add(dbId);
      add.push({
        ...l,
        seq: 0,
        renderKey: `${tracker.epoch}:s:${tracker.nextSynthetic++}`,
      });
    }
  }

  pruneTracker(tracker, maxSeen);
  return add;
}
