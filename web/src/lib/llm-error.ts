export type LLMErrorCategory =
  | "pool_exhausted"
  | "anthropic_oauth_429"
  | "auth"
  | "permission"
  | "quota"
  | "rate_limit"
  | "overloaded"
  | "server_error"
  | "context_overflow"
  | "not_found"
  | "bad_request"
  | "timeout"
  | "network"
  | "refusal"
  | "unknown";

export type LLMRootErrorCategory = Exclude<LLMErrorCategory, "pool_exhausted">;

export interface LLMErrorAnalysis {
  category: LLMErrorCategory;
  rootCategory: LLMRootErrorCategory;
  statusCode?: number;
  retryHint?: string;
  triedProfiles: string[];
  underlyingError: string;
  terminalReason?: string;
  isTerminalBlock: boolean;
  suggestMaxTokensField?: "max_completion_tokens" | "max_tokens";
  thinkingMismatch?: boolean;
  cyberSafeguard?: boolean;
}

const POOL_EXHAUSTED_RE = /llm failover:\s*all profiles unavailable(?:\s*\[tried:\s*([^\]]+)\])?:\s*/i;
const TERMINAL_STATE_RE = /\*\*Terminal state\*\*:\s*`([^`]+)`/i;
const STATUS_CODE_RE = /(?:status(?:\s+code)?|http(?:\s+status)?)\s*[=:]?\s*(\d{3})\b/i;

function extractUnderlyingError(input: string): string | undefined {
  const marker = /\*\*Underlying error\*\*:\s*`/i.exec(input);
  if (!marker) return undefined;
  const rest = input.slice(marker.index + marker[0].length);
  const nextBullet = rest.search(/\n-\s+\*\*/);
  const slice = nextBullet >= 0 ? rest.slice(0, nextBullet) : rest;
  const trimmed = slice.trim().replace(/`+$/, "").trim();
  return trimmed || undefined;
}
const RESET_IN_RE = /(?:will\s+)?reset(?:s)?\s+in\s+([^.,\n\]]+(?:\s*\([^)]+\))?)/i;
const TRY_AGAIN_IN_RE = /try again in\s+([0-9.]+\s*(?:ms|s|sec(?:ond)?s?|m|min(?:ute)?s?|h|hours?))/i;
const RETRY_AFTER_HINT_RE = /\bretry-after=([^,\]]+)/i;
const RL_RESET_HINT_RE = /\brl-reset=([^,\]]+)/i;
const REQ_RESET_HINT_RE = /\b(?:req|tok)-reset=([^,\]]+)/i;
const TRANSIENT_RATE_RE =
  /(?:\b(?:rpm|tpm|rpd|qps)\b|quota[_\s-]*metric|rate[_\s-]*limit|too many requests|requests?\s+per\s+(?:second|minute)|tokens?\s+per\s+(?:second|minute))/i;

function extractRetryHint(s: string): string | undefined {
  const reset = RESET_IN_RE.exec(s);
  if (reset?.[1]) return reset[1].trim();
  const tryAgain = TRY_AGAIN_IN_RE.exec(s);
  if (tryAgain?.[1]) return tryAgain[1].trim();
  const ra = RETRY_AFTER_HINT_RE.exec(s);
  if (ra?.[1] && ra[1].trim() !== "0") {
    const v = ra[1].trim();
    return /^\d+$/.test(v) ? `${v}s` : v;
  }
  const rlReset = RL_RESET_HINT_RE.exec(s);
  if (rlReset?.[1]) return rlReset[1].trim();
  const reqReset = REQ_RESET_HINT_RE.exec(s);
  if (reqReset?.[1]) return reqReset[1].trim();
  return undefined;
}

const UNSUPPORTED_PARAM_RE =
  /\b(?:unsupported(?:_parameter)?|not supported|unknown(?:_parameter)?|unrecognized)\b|extra inputs are not permitted/;
const MAX_COMPLETION_REJECTED_RE =
  /['"`]?max_completion_tokens\b['"`]?\s+is\s+(?:not\s+supported|unsupported|unknown|unrecognized)|\b(?:unsupported|unknown|unrecognized)(?:[_\s]+(?:parameter|field|argument))?\s*[:=]?\s*['"`]?max_completion_tokens\b/;
const MAX_TOKENS_REJECTED_RE =
  /['"`]?max_tokens\b['"`]?\s+is\s+(?:not\s+supported|unsupported|unknown|unrecognized)|\b(?:unsupported|unknown|unrecognized)(?:[_\s]+(?:parameter|field|argument))?\s*[:=]?\s*['"`]?max_tokens\b/;

function mentionsUse(low: string, field: "max_tokens" | "max_completion_tokens"): boolean {
  const re = new RegExp(`\\b(?:(not|never|don't)\\s+)?use\\s+['"\`]?${field}\\b['"\`]?`, "g");
  for (const m of low.matchAll(re)) {
    if (!m[1]) return true;
  }
  return false;
}

function detectSuggestedMaxTokensField(low: string): "max_completion_tokens" | "max_tokens" | undefined {
  const useMaxTokens = mentionsUse(low, "max_tokens");
  const useMaxCompletion = mentionsUse(low, "max_completion_tokens");
  if (useMaxTokens && !useMaxCompletion) {
    return "max_tokens";
  }
  if (useMaxCompletion && !useMaxTokens) {
    return "max_completion_tokens";
  }

  const hasMaxCompletion = /\bmax_completion_tokens\b/.test(low);
  const hasMaxTokens = /\bmax_tokens\b/.test(low);

  if (
    hasMaxCompletion &&
    (MAX_COMPLETION_REJECTED_RE.test(low) || (!hasMaxTokens && UNSUPPORTED_PARAM_RE.test(low)))
  ) {
    return "max_tokens";
  }
  if (
    hasMaxTokens &&
    (MAX_TOKENS_REJECTED_RE.test(low) || (!hasMaxCompletion && UNSUPPORTED_PARAM_RE.test(low)))
  ) {
    return "max_completion_tokens";
  }
  return undefined;
}

function classifySingleError(
  raw: string,
  statusCode: number | undefined,
  provider: string | undefined,
  terminalReason: string | undefined,
): LLMRootErrorCategory {
  const low = raw.toLowerCase();
  if (!low.trim()) return "unknown";

  if (terminalReason === "prompt_too_long" || terminalReason === "blocking_limit") {
    return "context_overflow";
  }
  if (terminalReason === "image_error") {
    return "bad_request";
  }

  // Context overflow (413 or explicit prompt/context length message)
  if (
    statusCode === 413 ||
    low.includes("prompt is too long") ||
    low.includes("context_length") ||
    low.includes("context length") ||
    low.includes("maximum context") ||
    low.includes("too many tokens")
  ) {
    return "context_overflow";
  }

  // Provider safety refusal (including Anthropic real-time cyber safeguards HTTP 400)
  if (
    low.includes("provider refusal") ||
    low.includes("provider safeguard refusal") ||
    low.includes("safeguard refusal") ||
    low.includes("safeguards flagged this message") ||
    low.includes("real-time-cyber-safeguards") ||
    low.includes("output blocked by content filtering") ||
    low.includes("blocked by content filtering policy") ||
    low.includes("violate our usage policy") ||
    low.includes("violates our usage policy") ||
    low.includes("stop_reason refusal") ||
    low.includes("stop_reason `refusal`") ||
    low.includes("content_filter") ||
    low.includes("safety system declined")
  ) {
    return "refusal";
  }

  // Anthropic OAuth opaque 429: {"type":"error","error":{"type":"rate_limit_error","message":"Error"}}
  const isAnthropicSource = provider === "anthropic-oauth" || low.includes("anthropic");
  const isGenericAnthropic429 =
    (statusCode === 429 || low.includes("rate_limit_error")) &&
    isAnthropicSource &&
    /"message"\s*:\s*"error"/i.test(raw) &&
    !low.includes("per minute") &&
    !low.includes("tokens per");
  if (isGenericAnthropic429) {
    return "anthropic_oauth_429";
  }

  // Quota / credits / billing exhaustion (excluding transient rate limits)
  if (
    statusCode === 402 ||
    (!TRANSIENT_RATE_RE.test(low) &&
      (low.includes("insufficient_quota") ||
        low.includes("quota_exceeded") ||
        low.includes("quota exhausted") ||
        low.includes("exceeded your current quota") ||
        low.includes("credit balance") ||
        low.includes("insufficient credit") ||
        low.includes("insufficient balance") ||
        low.includes("balance is too low") ||
        low.includes("payment required") ||
        low.includes("billing_hard_limit") ||
        low.includes("billing_not_active") ||
        low.includes("billing") ||
        low.includes("out of credit") ||
        low.includes("insufficient funds") ||
        low.includes("in arrears")))
  ) {
    return "quota";
  }

  // Rate limit (429 / RPM / TPM / Devin free-tier resource_exhausted)
  if (
    statusCode === 429 ||
    low.includes("rate_limit") ||
    low.includes("rate limit") ||
    low.includes("too many requests") ||
    low.includes("resource_exhausted")
  ) {
    return "rate_limit";
  }

  // Overloaded / capacity (529)
  if (
    statusCode === 529 ||
    low.includes("overloaded_error") ||
    low.includes("overloaded") ||
    low.includes("high demand") ||
    low.includes("server_overloaded")
  ) {
    return "overloaded";
  }

  // Authentication (401 / revoked token / missing credentials)
  if (
    statusCode === 401 ||
    low.includes("unauthorized") ||
    low.includes("unauthenticated") ||
    low.includes("invalid_api_key") ||
    low.includes("authentication_error") ||
    low.includes("incorrect api key") ||
    low.includes("invalid api key") ||
    low.includes("not signed in") ||
    low.includes("session revoked") ||
    low.includes("invalid_grant") ||
    low.includes("oauth rejected") ||
    low.includes("oauth session") ||
    low.includes("no api key")
  ) {
    return "auth";
  }

  // Permission / region / model entitlement (403)
  if (
    statusCode === 403 ||
    low.includes("permission_denied") ||
    low.includes("forbidden") ||
    low.includes("access denied") ||
    low.includes("unsupported_country") ||
    low.includes("country, region, or territory not supported")
  ) {
    return "permission";
  }

  // Model or endpoint not found (404)
  if (
    statusCode === 404 ||
    low.includes("model_not_found") ||
    low.includes("does not exist") ||
    low.includes("unknown model") ||
    low.includes("not found")
  ) {
    return "not_found";
  }

  // Bad request / schema / parameter incompatibility (400 / 422)
  if (
    statusCode === 400 ||
    statusCode === 422 ||
    low.includes("unsupported_parameter") ||
    low.includes("unsupported parameter") ||
    low.includes("invalid_request") ||
    low.includes("invalid_argument") ||
    low.includes("unprocessable") ||
    low.includes("thinking.signature") ||
    low.includes("budget_tokens")
  ) {
    return "bad_request";
  }

  // Timeout (408 / 504 / 524 / idle timeout / deadline)
  if (
    statusCode === 408 ||
    statusCode === 504 ||
    statusCode === 524 ||
    low.includes("stream idle timeout") ||
    low.includes("timed out") ||
    low.includes("timeout") ||
    low.includes("deadline exceeded")
  ) {
    return "timeout";
  }

  // Upstream provider 5xx outage
  if (
    (statusCode !== undefined && statusCode >= 500 && statusCode < 600) ||
    low.includes("internal_error") ||
    low.includes("server_error") ||
    low.includes("bad gateway") ||
    low.includes("service unavailable")
  ) {
    return "server_error";
  }

  // Network / DNS / TLS / proxy / local server unreachable
  if (
    low.includes("connection refused") ||
    low.includes("no such host") ||
    low.includes("dial tcp") ||
    low.includes("connection reset") ||
    low.includes("broken pipe") ||
    low.includes("unexpected eof") ||
    low.includes(": eof") ||
    low === "eof" ||
    low.includes("tls") ||
    low.includes("x509") ||
    low.includes("certificate") ||
    low.includes("proxy")
  ) {
    return "network";
  }

  return "unknown";
}

/**
 * Parses and classifies any raw LLM error string — from a connection test,
 * circuit-breaker health row, pool exhaustion error, LLM record, or agent
 * terminal markdown block (`model_error`, `prompt_too_long`, etc.).
 */
export function analyzeLLMError(raw?: string, ctx?: { provider?: string }): LLMErrorAnalysis {
  const input = (raw ?? "").trim();
  if (!input) {
    return {
      category: "unknown",
      rootCategory: "unknown",
      triedProfiles: [],
      underlyingError: "",
      isTerminalBlock: false,
    };
  }

  const termMatch = TERMINAL_STATE_RE.exec(input);
  const terminalReason = termMatch?.[1]?.trim();
  const underlying = extractUnderlyingError(input);
  const isTerminalBlock =
    Boolean(terminalReason) ||
    input.includes("provider refusal (stop_reason") ||
    input.includes("provider safeguard refusal") ||
    input.includes("terminal state model_error");

  let core = underlying || input;
  let isPoolExhausted = false;
  let triedProfiles: string[] = [];

  const poolMatch = POOL_EXHAUSTED_RE.exec(core);
  if (poolMatch) {
    isPoolExhausted = true;
    if (poolMatch[1]) {
      triedProfiles = poolMatch[1]
        .split(/\s*(?:→|->)\s*/)
        .map((s) => s.trim())
        .filter(Boolean);
    }
    const stripped = core.slice(poolMatch.index + poolMatch[0].length).trim();
    if (stripped) {
      core = stripped;
    }
  } else if (/chain exhausted|all profiles unavailable/i.test(core)) {
    isPoolExhausted = true;
  }

  const statusMatch = STATUS_CODE_RE.exec(core);
  const statusCode = statusMatch ? Number(statusMatch[1]) : undefined;
  const retryHint = extractRetryHint(core);
  const lowCore = core.toLowerCase();
  const rootCategory = classifySingleError(core, statusCode, ctx?.provider, terminalReason);
  const category: LLMErrorCategory = isPoolExhausted ? "pool_exhausted" : rootCategory;

  const thinkingMismatch =
    rootCategory === "bad_request" &&
    (lowCore.includes("thinking") || lowCore.includes("reasoning") || lowCore.includes("budget_tokens"));
  const cyberSafeguard =
    rootCategory === "refusal" &&
    (lowCore.includes("safeguards flagged") ||
      lowCore.includes("real-time-cyber-safeguards") ||
      lowCore.includes("[cyber]"));

  return {
    category,
    rootCategory,
    statusCode,
    retryHint,
    triedProfiles,
    underlyingError: core,
    terminalReason,
    isTerminalBlock,
    suggestMaxTokensField: detectSuggestedMaxTokensField(lowCore),
    thinkingMismatch,
    cyberSafeguard,
  };
}

/**
 * Reports whether an activity/transcript text block represents an LLM or
 * terminal failure worth surfacing with a structured diagnostic banner.
 */
export function isDiagnosableTranscriptError(text?: string, isError?: boolean): boolean {
  const s = (text ?? "").trim();
  if (!s) return false;
  if (isError) return true;
  const termMatch = TERMINAL_STATE_RE.exec(s);
  if (termMatch?.[1]) {
    const r = termMatch[1].trim().toLowerCase();
    return r === "model_error" || r === "prompt_too_long" || r === "blocking_limit" || r === "image_error";
  }
  return (
    s.includes("provider refusal (stop_reason") ||
    s.includes("provider safeguard refusal") ||
    s.toLowerCase().includes("safeguards flagged this message") ||
    /llm failover:\s*all profiles unavailable/i.test(s)
  );
}
