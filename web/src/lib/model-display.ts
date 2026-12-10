import type { Task } from "./types";

export type TaskAgentRole = "planner" | "worker" | "mainagent";

const PROVIDER_PREFIX_RE = /^[^·|]+?(?:\s*[·|]\s*|\s+-\s+)/;

export function modelDisplayName(entry: { model?: string | null; name?: string | null }): string {
  const model = (entry.model ?? "").trim();
  if (model) return model;
  const name = (entry.name ?? "").trim();
  if (!name) return "";
  const stripped = name.replace(PROVIDER_PREFIX_RE, "").trim();
  return stripped || name;
}

const PROVIDER_LABELS: Record<string, string> = {
  "opencode-go": "OpenCode Go",
  "opencode-zen": "OpenCode Zen",
  opendesign: "OpenDesign",
  "antigravity-cli": "Antigravity CLI",
  "claude-cli": "Claude Code",
  "anthropic-oauth": "Claude Code",
  devin: "Devin",
  "qoder-cli": "Qoder CLI",
  chatgpt: "ChatGPT",
  anthropic: "Anthropic",
  openai: "OpenAI",
  "openai-responses": "OpenAI Responses",
  ollama: "Ollama",
};

export function providerShortLabel(format?: string | null): string {
  const trimmed = (format ?? "").trim();
  if (!trimmed) return "";
  return PROVIDER_LABELS[trimmed.toLowerCase()] ?? trimmed;
}

export function buildRoleOverrideMap(
  current: Record<string, number> | undefined,
  role: TaskAgentRole,
  profileId: number | null,
): Record<string, number> {
  const next: Record<string, number> = { ...(current ?? {}) };
  if (profileId !== null && profileId > 0) {
    next[role] = profileId;
  } else {
    delete next[role];
  }
  return next;
}

export function taskChainProfileIDs(
  task: Pick<Task, "llm_profile_ids" | "llm_profile_id"> | null | undefined,
): number[] {
  if (!task) return [];
  if (task.llm_profile_ids && task.llm_profile_ids.length > 0) {
    return task.llm_profile_ids.filter((id) => Number.isFinite(id) && id > 0);
  }
  const single = task.llm_profile_id ? Number(task.llm_profile_id) : 0;
  return Number.isFinite(single) && single > 0 ? [single] : [];
}
