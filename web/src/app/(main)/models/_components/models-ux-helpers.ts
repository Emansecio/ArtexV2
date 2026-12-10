export type SimpleReasoningLevel = "auto" | "off" | "low" | "medium" | "high" | "max";

export type ProviderGroupId = "subscription" | "apikey" | "local";

export type ConnectionErrorCategory =
  | "auth"
  | "quota"
  | "not_found"
  | "rate_limit"
  | "network"
  | "bad_request"
  | "unknown";

export interface ReasoningModelSpec {
  thinking_type?: string;
  reasoning_levels?: string[];
  default_reasoning_effort?: string;
  source?: string;
}

const FIXED_BUDGET_BY_LEVEL: Record<"low" | "medium" | "high" | "max", number> = {
  low: 4096,
  medium: 10000,
  high: 20000,
  max: 32000,
};

function isAuthoritativeSpec(detail?: ReasoningModelSpec): boolean {
  return detail?.source === "models.dev" || detail?.source === "known" || detail?.source === "api";
}

function isAnthropicFormat(format: string): boolean {
  return format === "anthropic" || format === "anthropic-oauth" || format === "claude-cli";
}

function isFixedBudgetThinkingModel(detail?: ReasoningModelSpec): boolean {
  return detail?.thinking_type === "enabled" && (detail.reasoning_levels?.length ?? 0) === 0;
}

/**
 * Returns which simple reasoning levels are valid for the selected model.
 * "auto" and "off" are always selectable; higher levels are constrained when an
 * authoritative spec explicitly declares the model's supported reasoning levels.
 */
export function supportedSimpleReasoningLevels(format: string, detail?: ReasoningModelSpec): Set<SimpleReasoningLevel> {
  const allowed = new Set<SimpleReasoningLevel>(["auto", "off"]);
  if (!detail || !isAuthoritativeSpec(detail)) {
    allowed.add("low");
    allowed.add("medium");
    allowed.add("high");
    allowed.add("max");
    return allowed;
  }

  const levels = detail.reasoning_levels ?? [];
  if (levels.length > 0) {
    for (const lvl of levels) {
      if (lvl === "low" || lvl === "medium" || lvl === "high" || lvl === "max") {
        allowed.add(lvl);
      } else if (lvl === "xhigh") {
        allowed.add("max");
      }
    }
    return allowed;
  }

  if (detail.thinking_type === "enabled" || detail.thinking_type === "adaptive") {
    allowed.add("low");
    allowed.add("medium");
    allowed.add("high");
    allowed.add("max");
  } else if (!isAnthropicFormat(format) && !detail.source) {
    allowed.add("low");
    allowed.add("medium");
    allowed.add("high");
    allowed.add("max");
  }

  return allowed;
}

/**
 * Projects raw (thinkingType, effort, thinkingBudget) fields onto the single
 * human-friendly reasoning level bar.
 */
export function deriveSimpleReasoningLevel(
  thinkingType: string,
  effort: string,
  thinkingBudget?: number | string,
): SimpleReasoningLevel {
  if (thinkingType === "disabled" || effort === "off") {
    return "off";
  }
  if (effort === "low" || effort === "medium" || effort === "high") {
    return effort;
  }
  if (effort === "xhigh" || effort === "max") {
    return "max";
  }
  if (thinkingType === "enabled") {
    const budget = Number(thinkingBudget) || 0;
    if (budget <= 0) return "medium";
    if (budget <= 5000) return "low";
    if (budget <= 14000) return "medium";
    if (budget <= 24000) return "high";
    return "max";
  }
  return "auto";
}

/**
 * Translates a simple reasoning level choice into backend-compatible
 * (thinkingType, effort, thinkingBudget) values matching validateProfileThinking.
 */
export function applySimpleReasoningLevel(
  level: SimpleReasoningLevel,
  format: string,
  detail?: ReasoningModelSpec,
): { thinkingType: string; effort: string; thinkingBudget: string } {
  const NONE = "none";

  if (level === "auto") {
    return {
      thinkingType: detail?.thinking_type ? detail.thinking_type : NONE,
      effort: NONE,
      thinkingBudget: "",
    };
  }

  if (level === "off") {
    return {
      thinkingType: "disabled",
      effort: NONE,
      thinkingBudget: "",
    };
  }

  if (
    isAuthoritativeSpec(detail) &&
    !(detail?.reasoning_levels?.length) &&
    detail?.thinking_type !== "enabled" &&
    detail?.thinking_type !== "adaptive"
  ) {
    return {
      thinkingType: NONE,
      effort: NONE,
      thinkingBudget: "",
    };
  }

  if (isFixedBudgetThinkingModel(detail)) {
    return {
      thinkingType: "enabled",
      effort: NONE,
      thinkingBudget: String(FIXED_BUDGET_BY_LEVEL[level]),
    };
  }

  const levels = detail?.reasoning_levels ?? [];
  let mappedEffort: string = level;
  if (level === "max") {
    if (levels.includes("max")) {
      mappedEffort = "max";
    } else if (levels.includes("xhigh")) {
      mappedEffort = "xhigh";
    } else if (levels.length > 0) {
      mappedEffort = levels[levels.length - 1];
    }
  } else if (levels.length > 0 && !levels.includes(level)) {
    mappedEffort =
      detail?.default_reasoning_effort && levels.includes(detail.default_reasoning_effort)
        ? detail.default_reasoning_effort
        : levels[0];
  }

  let nextThinkingType = NONE;
  if (detail?.thinking_type === "adaptive" || detail?.thinking_type === "enabled") {
    nextThinkingType = detail.thinking_type;
  } else if (isAnthropicFormat(format)) {
    nextThinkingType = "adaptive";
  }

  return {
    thinkingType: nextThinkingType,
    effort: mappedEffort,
    thinkingBudget: "",
  };
}

/**
 * Reorders a non-active fallback list by moving item at fromIndex to toIndex,
 * assigns strictly descending priorities (N..1), and returns only changed entries.
 */
export function computeReorderedPriorities(
  nonActive: ReadonlyArray<{ id: string; priority: number }>,
  fromIndex: number,
  toIndex: number,
): Array<{ id: string; priority: number }> {
  if (
    !Number.isInteger(fromIndex) ||
    !Number.isInteger(toIndex) ||
    fromIndex === toIndex ||
    fromIndex < 0 ||
    toIndex < 0 ||
    fromIndex >= nonActive.length ||
    toIndex >= nonActive.length
  ) {
    return [];
  }
  const reordered = [...nonActive];
  const [moved] = reordered.splice(fromIndex, 1);
  reordered.splice(toIndex, 0, moved);

  const total = reordered.length;
  const updates: Array<{ id: string; priority: number }> = [];
  for (let i = 0; i < total; i++) {
    const nextPriority = total - i;
    if ((reordered[i].priority ?? 0) !== nextPriority) {
      updates.push({ id: reordered[i].id, priority: nextPriority });
    }
  }
  return updates;
}

/**
 * Classifies raw provider connection errors into user-friendly categories so
 * inline test banners can explain what went wrong in plain language.
 */
export function classifyConnectionError(raw?: string): ConnectionErrorCategory {
  const s = (raw ?? "").toLowerCase();
  if (!s.trim()) return "unknown";
  if (
    s.includes("402") ||
    ((s.includes("insufficient_quota") ||
      s.includes("credit") ||
      s.includes("billing") ||
      s.includes("balance") ||
      s.includes("payment required")) &&
      !s.includes("rate limit") &&
      !s.includes("too many requests"))
  ) {
    return "quota";
  }
  if (s.includes("429") || s.includes("rate limit") || s.includes("rate_limit") || s.includes("too many requests") || s.includes("resource_exhausted") || s.includes("529") || s.includes("overloaded")) {
    return "rate_limit";
  }
  if (
    s.includes("401") ||
    s.includes("403") ||
    s.includes("unauthorized") ||
    s.includes("invalid_api_key") ||
    s.includes("authentication") ||
    s.includes("incorrect api key") ||
    s.includes("not signed in") ||
    s.includes("session revoked") ||
    s.includes("oauth rejected")
  ) {
    return "auth";
  }
  if (s.includes("404") || s.includes("not found") || s.includes("does not exist") || s.includes("unknown model")) {
    return "not_found";
  }
  if (s.includes("400") || s.includes("413") || s.includes("422") || s.includes("unsupported_parameter") || s.includes("invalid_request") || s.includes("context_length") || s.includes("prompt is too long")) {
    return "bad_request";
  }
  if (
    s.includes("timeout") ||
    s.includes("timed out") ||
    s.includes("connection refused") ||
    s.includes("no such host") ||
    s.includes("dial tcp") ||
    s.includes("eof") ||
    s.includes("tls") ||
    s.includes("proxy") ||
    s.includes("500") ||
    s.includes("502") ||
    s.includes("503") ||
    s.includes("504")
  ) {
    return "network";
  }
  return "unknown";
}

/** Maps a 0-based position in the active failover chain to Primary vs Reserve #N. */
export function chainRoleKind(index: number): { isPrimary: boolean; reserveRank: number } {
  if (index <= 0) {
    return { isPrimary: true, reserveRank: 0 };
  }
  return { isPrimary: false, reserveRank: index };
}

/** Returns true when a form field still holds a backend masked-secret placeholder. */
export function isMaskedSecretValue(value?: string | null): boolean {
  return Boolean(value?.trim().startsWith("__masked__"));
}

export interface DuplicateSourceReuseInput {
  profileId?: string | number | null;
  duplicateFrom?: { id: string | number; format: string; base_url?: string } | null;
  format: string;
  effectiveBaseUrl: string;
  effectiveApiKey: string;
  proxy: string;
  keyHint: string;
  isOAuth: boolean;
}

export interface DuplicateSourceReuseResult {
  canReuseSourceKey: boolean;
  reusingSourceProxy: boolean;
  effectiveProfileId: number | undefined;
  sourceProfileId: number | undefined;
}

const CANONICAL_BASE_URLS: Record<string, string> = {
  "opencode-zen": "https://opencode.ai/zen/v1",
  "opencode-go": "https://opencode.ai/zen/go/v1",
  opendesign: "https://amr-link.open-design.ai/v1",
  chatgpt: "https://api.openai.com/v1",
  "anthropic-oauth": "https://api.anthropic.com",
  "qoder-cli": "acp://qoder-cli",
  ollama: "http://127.0.0.1:11434/v1",
};

export function normalizeBaseUrlForScope(format: string, baseUrl?: string | null): string {
  let u = (baseUrl ?? "").trim().replace(/\/+$/, "");
  if (format === "openai" || format === "opencode-zen" || format === "opencode-go" || format === "opendesign") {
    u = u.replace(/\/chat\/completions$/, "").replace(/\/+$/, "");
  } else if (format === "openai-responses" || format === "chatgpt") {
    u = u.replace(/\/responses$/, "").replace(/\/+$/, "");
  } else if (format === "anthropic" || format === "anthropic-oauth") {
    u = u.replace(/\/v1\/messages$/, "").replace(/\/+$/, "");
  }
  if (!u && CANONICAL_BASE_URLS[format]) {
    return CANONICAL_BASE_URLS[format];
  }
  return u;
}

function isCanonicalOpenCodeEndpoint(format: string, normBase: string): boolean {
  return (
    (format === "opencode-zen" && normBase === CANONICAL_BASE_URLS["opencode-zen"]) ||
    (format === "opencode-go" && normBase === CANONICAL_BASE_URLS["opencode-go"])
  );
}

export function sameApiKeyScope(
  fmtA: string,
  baseA: string | undefined | null,
  fmtB: string,
  baseB: string | undefined | null,
): boolean {
  const normA = normalizeBaseUrlForScope(fmtA, baseA);
  const normB = normalizeBaseUrlForScope(fmtB, baseB);
  if (fmtA === fmtB && normA === normB) {
    return true;
  }
  return isCanonicalOpenCodeEndpoint(fmtA, normA) && isCanonicalOpenCodeEndpoint(fmtB, normB);
}

export interface ReusableSiblingProfile {
  id: string;
  name: string;
  format: string;
  base_url?: string;
  proxy?: string;
  api_key_hint?: string;
  is_default?: boolean;
}

export function findReusableSiblingProfile<T extends ReusableSiblingProfile>(
  profiles: T[],
  opts: {
    format: string;
    effectiveBaseUrl: string;
    proxy: string;
    excludeProfileId?: string | null;
    isOAuth: boolean;
  },
): T | null {
  if (opts.isOAuth || opts.format === "ollama") return null;
  if (opts.proxy.trim()) return null;
  let best: T | null = null;
  for (const p of profiles) {
    if (opts.excludeProfileId && p.id === opts.excludeProfileId) continue;
    if (!p.api_key_hint) continue;
    const pFmt = p.format === "anthropic-oauth" ? "claude-cli" : p.format;
    if (!sameApiKeyScope(opts.format, opts.effectiveBaseUrl, pFmt, p.base_url)) continue;
    if (!best || (p.is_default && !best.is_default) || (!best.is_default && Number(p.id) > Number(best.id))) {
      best = p;
    }
  }
  return best;
}

/**
 * Resolves whether a duplicated profile reuses the source profile's stored API key
 * and/or masked proxy, and determines the profile IDs to send to test/list/save APIs.
 */
export function resolveDuplicateSourceReuse(input: DuplicateSourceReuseInput): DuplicateSourceReuseResult {
  const isEditing = input.profileId !== undefined && input.profileId !== null && String(input.profileId) !== "";
  const duplicateFrom = !isEditing ? input.duplicateFrom : null;
  const sameDuplicateEndpoint =
    Boolean(duplicateFrom) &&
    duplicateFrom?.format === input.format &&
    normalizeBaseUrlForScope(duplicateFrom.format, input.isOAuth ? "" : duplicateFrom.base_url) ===
      normalizeBaseUrlForScope(input.format, input.effectiveBaseUrl);
  const sameDuplicateKeyScope =
    duplicateFrom !== null &&
    duplicateFrom !== undefined &&
    !input.isOAuth &&
    sameApiKeyScope(duplicateFrom.format, duplicateFrom.base_url, input.format, input.effectiveBaseUrl);

  const canReuseSourceKey = sameDuplicateKeyScope && Boolean(input.keyHint);
  const reusingSourceKey = canReuseSourceKey && !input.effectiveApiKey.trim();
  const reusingSourceProxy = sameDuplicateEndpoint && isMaskedSecretValue(input.proxy);

  const duplicateId = duplicateFrom ? Number(duplicateFrom.id) : undefined;
  const sourceProfileId = reusingSourceKey || reusingSourceProxy ? duplicateId : undefined;
  const effectiveProfileId = isEditing ? Number(input.profileId) : sourceProfileId;

  return {
    canReuseSourceKey,
    reusingSourceProxy,
    effectiveProfileId,
    sourceProfileId,
  };
}

export interface TestConfigSigInput {
  format: string;
  model: string;
  effectiveBaseUrl: string;
  effectiveApiKey: string;
  proxy: string;
  thinkingType: string;
  thinkingBudget: string;
  thinkingDisplay: string;
  effort: string;
  maxTokensField: string;
  streaming: boolean;
  sessionHeaderKey: string;
  userAgent: string;
}

/** Builds a signature covering every field that affects inline connection tests. */
export function buildTestConfigSig(input: TestConfigSigInput): string {
  return [
    input.format,
    input.model,
    input.effectiveBaseUrl,
    input.effectiveApiKey,
    input.proxy,
    input.thinkingType,
    input.thinkingBudget,
    input.thinkingDisplay,
    input.effort,
    input.maxTokensField,
    String(input.streaming),
    input.sessionHeaderKey,
    input.userAgent,
  ].join("\u0000");
}
