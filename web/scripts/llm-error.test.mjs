import assert from "node:assert/strict";
import test from "node:test";

import { analyzeLLMError, isDiagnosableTranscriptError } from "../src/lib/llm-error.ts";

test("analyzeLLMError detects Anthropic OAuth opaque 429 rate_limit_error", () => {
  const raw =
    'anthropic: status 429: {"type":"error","error":{"type":"rate_limit_error","message":"Error"},"request_id":"req_011ChUL9y3ZBk3qc6AK4sU8h"} [retry-after=0, rl-status=rejected]';
  const a = analyzeLLMError(raw, { provider: "anthropic-oauth" });
  assert.equal(a.category, "anthropic_oauth_429");
  assert.equal(a.rootCategory, "anthropic_oauth_429");
  assert.equal(a.statusCode, 429);
  assert.equal(a.retryHint, undefined); // retry-after=0 is ignored as a wait duration
});

test("analyzeLLMError unpacks pool exhaustion, tried profile trail, and underlying error", () => {
  const raw =
    'LLM failover: all profiles unavailable [tried: Devin · SWE-2.1 (HTTP 429) → Devin · SWE-2 Flash (HTTP 429) → Opus 4.6 (HTTP 429)]: anthropic: status 429: {"type":"error","error":{"type":"rate_limit_error","message":"Error"}}';
  const a = analyzeLLMError(raw);
  assert.equal(a.category, "pool_exhausted");
  assert.equal(a.rootCategory, "anthropic_oauth_429");
  assert.deepEqual(a.triedProfiles, [
    "Devin · SWE-2.1 (HTTP 429)",
    "Devin · SWE-2 Flash (HTTP 429)",
    "Opus 4.6 (HTTP 429)",
  ]);
});

test("analyzeLLMError extracts Devin free-tier reset window without misclassifying as billing quota", () => {
  const raw =
    "devin: status 429: resource_exhausted: Reached free model rate limit. Your limit will reset in 3 minutes (at 23:56 UTC).";
  const a = analyzeLLMError(raw, { provider: "devin" });
  assert.equal(a.category, "rate_limit");
  assert.equal(a.statusCode, 429);
  assert.equal(a.retryHint, "3 minutes (at 23:56 UTC)");
});

test("analyzeLLMError extracts underlying error from worker terminal model_error markdown", () => {
  const md = [
    "(no text summary; terminal state model_error: the model or API call failed ...)",
    "",
    "- **Terminal state**: `model_error` - the model or API call failed",
    '- **Underlying error**: `LLM failover: all profiles unavailable: anthropic: status 429: {"type":"error","error":{"type":"rate_limit_error","message":"Error"}}`',
    "- **Executed**: 1 model turns",
  ].join("\n");
  assert.equal(isDiagnosableTranscriptError(md, false), true);
  const a = analyzeLLMError(md);
  assert.equal(a.isTerminalBlock, true);
  assert.equal(a.terminalReason, "model_error");
  assert.equal(a.category, "pool_exhausted");
  assert.equal(a.rootCategory, "anthropic_oauth_429");
});

test("analyzeLLMError distinguishes all major error categories cleanly", () => {
  assert.equal(analyzeLLMError("openai: status 401: invalid_api_key").category, "auth");
  assert.equal(analyzeLLMError("openai: status 403: unsupported_country_region_territory").category, "permission");
  assert.equal(analyzeLLMError("openai: status 402: insufficient balance").category, "quota");
  assert.equal(analyzeLLMError("anthropic: status 529: overloaded_error").category, "overloaded");
  assert.equal(analyzeLLMError("openai: status 503: service unavailable").category, "server_error");
  assert.equal(analyzeLLMError("anthropic: status 413: prompt is too long: 210000 tokens").category, "context_overflow");
  assert.equal(analyzeLLMError("openai: status 404: model does not exist").category, "not_found");
  assert.equal(analyzeLLMError("devin: status 504: stream idle timeout").category, "timeout");
  assert.equal(analyzeLLMError("dial tcp 127.0.0.1:11434: connection refused").category, "network");
  assert.equal(analyzeLLMError("provider refusal (stop_reason refusal)").category, "refusal");

  const cap = analyzeLLMError("openai: status 400: unsupported_parameter: use 'max_completion_tokens' instead");
  assert.equal(cap.category, "bad_request");
  assert.equal(cap.suggestMaxTokensField, "max_completion_tokens");

  const think = analyzeLLMError("anthropic: status 400: thinking.signature: Field required");
  assert.equal(think.category, "bad_request");
  assert.equal(think.thinkingMismatch, true);

  // An OAuth 429 or timeout must NOT be misclassified as auth just because "oauth" appears.
  assert.equal(analyzeLLMError("anthropic-oauth: status 429: too many requests [retry-after=15]").category, "rate_limit");
  assert.equal(analyzeLLMError("anthropic-oauth: status 429: too many requests [retry-after=15]").retryHint, "15s");
  assert.equal(analyzeLLMError("oauth request timed out").category, "timeout");

  // Claude CLI 429 must classify as standard rate_limit (not anthropic_oauth_429).
  const cli429 = analyzeLLMError('claude-cli: status 429: {"type":"error","error":{"type":"rate_limit_error","message":"Error"}}', { provider: "claude-cli" });
  assert.equal(cli429.category, "rate_limit");
  assert.equal(cli429.statusCode, 429);
});

test("analyzeLLMError classifies Anthropic real-time cyber safeguards HTTP 400 as refusal (including multiline blocks)", () => {
  const md = [
    "(no text summary; terminal state model_error: the model or API call failed ...)",
    "",
    "- **Terminal state**: `model_error` - the model or API call failed",
    "- **Underlying error**: `claude-cli: status 400: API Error: Opus 4.6's safeguards flagged this message. Our intentionally broad safeguards allow us to deliver more capabilities faster, but can sometimes flag legitimate cybersecurity work. Learn more: https://support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude",
    "",
    "Details: `[cyber]`",
    "",
    "Request ID: req_011ChV7ebpudfehHNv8iE27s`",
    "- **Executed**: 1 model turns",
  ].join("\n");
  assert.equal(isDiagnosableTranscriptError(md, false), true);
  const a = analyzeLLMError(md, { provider: "claude-cli" });
  assert.equal(a.category, "refusal");
  assert.equal(a.rootCategory, "refusal");
  assert.equal(a.statusCode, 400);
  assert.equal(a.cyberSafeguard, true);

  const single =
    "LLM failover: all profiles unavailable [tried: Opus 4.7 (safeguard refusal) → Opus 4.6 (safeguard refusal)]: claude-cli: status 400: API Error: Opus 4.6's safeguards flagged this message. Details: [cyber]";
  const b = analyzeLLMError(single);
  assert.equal(b.category, "pool_exhausted");
  assert.equal(b.rootCategory, "refusal");
  assert.equal(b.cyberSafeguard, true);
  assert.deepEqual(b.triedProfiles, ["Opus 4.7 (safeguard refusal)", "Opus 4.6 (safeguard refusal)"]);
});

test("isDiagnosableTranscriptError ignores normal assistant replies", () => {
  assert.equal(isDiagnosableTranscriptError("Found 2 endpoints on target.", false), false);
  assert.equal(isDiagnosableTranscriptError("- **Terminal state**: `max_turns` - reached cap", false), false);
  assert.equal(isDiagnosableTranscriptError("- **Terminal state**: `prompt_too_long` - too long", false), true);
  assert.equal(isDiagnosableTranscriptError("anything", true), true);
});

test("analyzeLLMError detects suggested max_tokens vs max_completion_tokens directionally (R3-WEB-04)", () => {
  // OpenAI-compatible gateway rejects max_completion_tokens and instructs switching to max_tokens
  const toMaxTokens = analyzeLLMError(
    "openai: status 400: Unsupported parameter: 'max_completion_tokens' is not supported with this model. Use 'max_tokens' instead.",
  );
  assert.equal(toMaxTokens.category, "bad_request");
  assert.equal(toMaxTokens.suggestMaxTokensField, "max_tokens");

  // Gateway rejects max_completion_tokens as unknown/unsupported without explicitly naming max_tokens
  assert.equal(
    analyzeLLMError("openai: status 400: Unknown parameter: 'max_completion_tokens'").suggestMaxTokensField,
    "max_tokens",
  );
  assert.equal(
    analyzeLLMError("openai: status 400: unsupported_parameter: max_completion_tokens").suggestMaxTokensField,
    "max_tokens",
  );

  // OpenAI rejects max_tokens and instructs switching to max_completion_tokens
  const toMaxCompletion = analyzeLLMError(
    "openai: status 400: Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead.",
  );
  assert.equal(toMaxCompletion.category, "bad_request");
  assert.equal(toMaxCompletion.suggestMaxTokensField, "max_completion_tokens");

  // Negated "do not use max_tokens" paired with "use max_completion_tokens"
  assert.equal(
    analyzeLLMError("openai: status 400: Do not use 'max_tokens'; use 'max_completion_tokens' instead.")
      .suggestMaxTokensField,
    "max_completion_tokens",
  );

  // Value/range errors should not suggest switching the field name
  assert.equal(
    analyzeLLMError("openai: status 400: invalid_request_error: max_tokens: 999999 exceeds model limit 8192")
      .suggestMaxTokensField,
    undefined,
  );
  assert.equal(
    analyzeLLMError("openai: status 400: max_completion_tokens must be at least 1").suggestMaxTokensField,
    undefined,
  );
});
