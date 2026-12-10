import type { LLMProfile, MCPServer, Task } from "@/lib/types";

export interface ReadinessSummary {
  hasLLM: boolean;
  defaultProfileName: string | null;
  unattendedMode: boolean;
  secragEnabled: boolean;
  hasTasks: boolean;
  completedSteps: number;
  totalSteps: 3;
  needsOnboarding: boolean;
}

export interface TaskGoalProgress {
  met: number;
  total: number;
  percent: number;
}

export interface PresetApplyResult {
  nextBrief: string;
  replacedManual: boolean;
  previousBrief: string;
}

export function hasConfiguredLLM(profiles: readonly LLMProfile[]): boolean {
  return profiles.length > 0;
}

export function evaluateReadiness(input: {
  profiles: readonly LLMProfile[];
  tasksCount: number;
  unattendedMode?: boolean;
  mcpServers?: readonly MCPServer[];
}): ReadinessSummary {
  const hasLLM = hasConfiguredLLM(input.profiles);
  const defaultProfile = input.profiles.find((p) => p.is_default) ?? input.profiles[0] ?? null;
  const unattendedMode = Boolean(input.unattendedMode);
  const secragEnabled = Boolean(input.mcpServers?.some((s) => s.name === "secrag" && s.enabled));
  const hasTasks = input.tasksCount > 0;
  const completedSteps = (hasLLM ? 1 : 0) + (unattendedMode || secragEnabled ? 1 : 0) + (hasTasks ? 1 : 0);

  return {
    hasLLM,
    defaultProfileName: defaultProfile ? defaultProfile.name : null,
    unattendedMode,
    secragEnabled,
    hasTasks,
    completedSteps,
    totalSteps: 3,
    needsOnboarding: !hasLLM || !hasTasks,
  };
}

export function computeTaskGoalProgress(
  task: Pick<Task, "goals_met" | "goals_total"> | null | undefined,
): TaskGoalProgress | null {
  const total = typeof task?.goals_total === "number" ? task.goals_total : 0;
  if (total <= 0) return null;
  const rawMet = typeof task?.goals_met === "number" ? task.goals_met : 0;
  const met = Math.max(0, Math.min(rawMet, total));
  const percent = Math.round((met / total) * 100);
  return { met, total, percent };
}

export function applyTaskPreset(
  currentBrief: string,
  lastAppliedPresetBrief: string | null,
  nextPresetBrief: string,
): PresetApplyResult {
  const trimmed = currentBrief.trim();
  const isUntouchedOrPreviousPreset =
    trimmed === "" || (lastAppliedPresetBrief !== null && currentBrief === lastAppliedPresetBrief);
  return {
    nextBrief: nextPresetBrief,
    replacedManual: !isUntouchedOrPreviousPreset,
    previousBrief: currentBrief,
  };
}
