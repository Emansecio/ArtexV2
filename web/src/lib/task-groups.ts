import type { Task, TaskCategory } from "./types";

export type TaskViewMode = "list" | "grouped";

export const UNCATEGORIZED_GROUP_KEY = "uncategorized";

export interface TaskGroupFindings {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export function taskGroupKey(categoryId: number | null | undefined): string {
  return categoryId != null ? `cat:${categoryId}` : UNCATEGORIZED_GROUP_KEY;
}

export interface TaskGroupSection<
  T extends Pick<Task, "id" | "category_id" | "category_name" | "status" | "findings">,
> {
  key: string;
  categoryId: number | null;
  name: string | null;
  tasks: T[];
  runningCount: number;
  findings: TaskGroupFindings;
}

function emptyFindings(): TaskGroupFindings {
  return { critical: 0, high: 0, medium: 0, low: 0 };
}

function accumulateGroupStats<T extends Pick<Task, "status" | "findings">>(
  tasks: readonly T[],
): { runningCount: number; findings: TaskGroupFindings } {
  let runningCount = 0;
  const findings = emptyFindings();
  for (const task of tasks) {
    if (task.status === "running") runningCount++;
    if (task.findings) {
      findings.critical += task.findings.critical;
      findings.high += task.findings.high;
      findings.medium += task.findings.medium;
      findings.low += task.findings.low;
    }
  }
  return { runningCount, findings };
}

export function buildTaskGroups<T extends Pick<Task, "id" | "category_id" | "category_name" | "status" | "findings">>(
  orderedTasks: readonly T[],
  categories: readonly Pick<TaskCategory, "id" | "name">[],
  options: { includeEmptyGroups: boolean; selectedCategoryFilter: string },
): TaskGroupSection<T>[] {
  const byCat = new Map<number, T[]>();
  const uncategorized: T[] = [];

  for (const task of orderedTasks) {
    if (task.category_id != null) {
      const bucket = byCat.get(task.category_id);
      if (bucket) bucket.push(task);
      else byCat.set(task.category_id, [task]);
    } else {
      uncategorized.push(task);
    }
  }

  const sections: TaskGroupSection<T>[] = [];
  const seenCatIDs = new Set<number>();

  for (const cat of categories) {
    if (seenCatIDs.has(cat.id)) continue;
    seenCatIDs.add(cat.id);
    const items = byCat.get(cat.id) ?? [];
    const targetedEmpty = options.selectedCategoryFilter === String(cat.id);
    if (items.length === 0 && !options.includeEmptyGroups && !targetedEmpty) continue;
    if (options.selectedCategoryFilter !== "all" && options.selectedCategoryFilter !== String(cat.id)) {
      continue;
    }
    const stats = accumulateGroupStats(items);
    sections.push({
      key: taskGroupKey(cat.id),
      categoryId: cat.id,
      name: cat.name,
      tasks: items,
      runningCount: stats.runningCount,
      findings: stats.findings,
    });
  }

  for (const [catID, items] of byCat) {
    if (seenCatIDs.has(catID)) continue;
    if (options.selectedCategoryFilter !== "all" && options.selectedCategoryFilter !== String(catID)) {
      continue;
    }
    const stats = accumulateGroupStats(items);
    sections.push({
      key: taskGroupKey(catID),
      categoryId: catID,
      name: items[0]?.category_name?.trim() || `#${catID}`,
      tasks: items,
      runningCount: stats.runningCount,
      findings: stats.findings,
    });
  }

  if (
    uncategorized.length > 0 &&
    (options.selectedCategoryFilter === "all" || options.selectedCategoryFilter === UNCATEGORIZED_GROUP_KEY)
  ) {
    const stats = accumulateGroupStats(uncategorized);
    sections.push({
      key: UNCATEGORIZED_GROUP_KEY,
      categoryId: null,
      name: null,
      tasks: uncategorized,
      runningCount: stats.runningCount,
      findings: stats.findings,
    });
  }

  return sections;
}

export function parseCollapsedGroupKeys(raw: string | null): Set<string> {
  if (!raw) return new Set();
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return new Set();
    return new Set(parsed.filter((item): item is string => typeof item === "string" && item.length > 0));
  } catch {
    return new Set();
  }
}

export function toggleCollapsedGroupKey(current: ReadonlySet<string>, key: string): Set<string> {
  const next = new Set(current);
  if (next.has(key)) next.delete(key);
  else next.add(key);
  return next;
}
