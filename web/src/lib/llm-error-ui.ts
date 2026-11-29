import { t } from "@/i18n";

import { analyzeLLMError, type LLMErrorAnalysis, type LLMRootErrorCategory } from "./llm-error";

export interface LLMErrorDiagnosis {
  analysis: LLMErrorAnalysis;
  badge: string;
  severity: "destructive" | "warning";
  summary: string;
  action: string;
  triedProfiles: string[];
  retryHint?: string;
  raw: string;
}

function rootDiagnosis(
  root: LLMRootErrorCategory,
  analysis: LLMErrorAnalysis,
): { badge: string; severity: "destructive" | "warning"; summary: string; action: string } {
  const code = analysis.statusCode;
  const retry = analysis.retryHint;

  switch (root) {
    case "anthropic_oauth_429":
      return {
        badge: t("Anthropic OAuth limited (429)"),
        severity: "destructive",
        summary: retry
          ? t("Anthropic rejected this OAuth request with a generic 429 rate limit ({retry}).", { retry })
          : t("Anthropic rejected this OAuth request with a generic 429 rate limit."),
        action: t(
          "On Claude Pro/Max OAuth, this usually means Anthropic blocked direct third-party OAuth calls or your subscription window is full. Switch to Claude Code (CLI) or an Anthropic API key, or check claude.ai/settings/usage.",
        ),
      };
    case "auth":
      return {
        badge: code ? t("Auth error ({code})", { code }) : t("Auth error"),
        severity: "destructive",
        summary: t("Authentication failed — the API key or OAuth session was rejected."),
        action: t("Check your API key or sign in again under Models."),
      };
    case "permission":
      return {
        badge: code ? t("Access denied ({code})", { code }) : t("Access denied"),
        severity: "destructive",
        summary: t("This account does not have permission to call this model or region."),
        action: t("Check your provider plan, model access, or region/proxy settings."),
      };
    case "quota":
      return {
        badge: code ? t("Out of credits ({code})", { code }) : t("Out of credits"),
        severity: "destructive",
        summary: t("Account credits, balance, or billing quota are exhausted."),
        action: t("Add balance on the provider dashboard or enable a backup model on another provider."),
      };
    case "rate_limit":
      return {
        badge: code ? t("Rate limit ({code})", { code }) : t("Rate limit"),
        severity: "warning",
        summary: retry
          ? t("Provider rate limit reached (resets {retry}).", { retry })
          : t("Provider rate limit reached right now."),
        action: t("Wait for the limit window to reset, reduce parallel workers, or add a backup model on another provider."),
      };
    case "overloaded":
      return {
        badge: code ? t("Provider overloaded ({code})", { code }) : t("Provider overloaded"),
        severity: "warning",
        summary: t("The provider is temporarily overloaded due to high demand."),
        action: t("No config change needed — ARTEX will retry or fail over automatically."),
      };
    case "server_error":
      return {
        badge: code ? t("Provider error ({code})", { code }) : t("Provider outage"),
        severity: "warning",
        summary: t("The upstream provider returned a server error."),
        action: t("This is on the provider's side — wait briefly or fail over to another provider."),
      };
    case "context_overflow":
      return {
        badge: t("Context too long"),
        severity: "destructive",
        summary: t("The conversation exceeded this model's context window."),
        action: t("Switch to a model with a larger context window or start a fresh session."),
      };
    case "not_found":
      return {
        badge: code ? t("Model not found ({code})", { code }) : t("Model not found"),
        severity: "destructive",
        summary: t("The configured model ID or endpoint path was not found."),
        action: t("Verify the model name and Base URL in Models."),
      };
    case "bad_request":
      if (analysis.suggestMaxTokensField) {
        return {
          badge: code ? t("Parameter rejected ({code})", { code }) : t("Parameter rejected"),
          severity: "destructive",
          summary: t("The provider rejected the token-limit field name for this model."),
          action: t("Switch the output cap field to {field} in the model settings.", {
            field: analysis.suggestMaxTokensField,
          }),
        };
      }
      if (analysis.thinkingMismatch) {
        return {
          badge: code ? t("Thinking not supported ({code})", { code }) : t("Thinking not supported"),
          severity: "destructive",
          summary: t("The provider rejected the reasoning/thinking parameters for this model."),
          action: t("Set Reasoning to Off or Auto in the model settings and test again."),
        };
      }
      return {
        badge: code ? t("Invalid request ({code})", { code }) : t("Invalid request"),
        severity: "destructive",
        summary: t("The provider rejected one of the request parameters."),
        action: t("Check the model's reasoning, token cap, or streaming settings."),
      };
    case "timeout":
      return {
        badge: code ? t("Timeout ({code})", { code }) : t("Timeout"),
        severity: "warning",
        summary: t("The provider took too long to respond or the stream stalled."),
        action: t("Check your network/proxy, try again, or keep a faster backup model in the failover chain."),
      };
    case "network":
      return {
        badge: t("Network error"),
        severity: "destructive",
        summary: t("Could not connect to the provider endpoint."),
        action: t("Check your internet connection, Base URL, TLS certificates, proxy, or local server status."),
      };
    case "refusal":
      if (analysis.cyberSafeguard) {
        return {
          badge: t("Cyber safeguards filter"),
          severity: "warning",
          summary: t("Anthropic's real-time cyber safeguards flagged this request before generating output."),
          action: t(
            "Keep Sonnet or another provider as fallback in the failover chain, or apply for Anthropic's Cyber Verification Program (CVP) for authorized security research.",
          ),
        };
      }
      return {
        badge: t("Safety refusal"),
        severity: "warning",
        summary: t("The provider's safety filter declined this request."),
        action: t("Rephrase the prompt or switch to another model in the failover chain."),
      };
    default:
      return {
        badge: code ? t("Error ({code})", { code }) : t("Provider error"),
        severity: "destructive",
        summary: t("The model request failed unexpectedly."),
        action: t("Open technical details below to inspect the raw response."),
      };
  }
}

/**
 * Produces localized, plain-language diagnostics (badge, cause, next step) for
 * any raw LLM error string. Always evaluates t() at call time (never module-level).
 */
export function describeLLMError(raw?: string, ctx?: { provider?: string }): LLMErrorDiagnosis {
  const analysis = analyzeLLMError(raw, ctx);
  const root = rootDiagnosis(analysis.rootCategory, analysis);

  if (analysis.category === "pool_exhausted") {
    const count = analysis.triedProfiles.length;
    const summary =
      count > 1
        ? t("All {count} models in the failover chain failed. Last error: {detail}", {
            count,
            detail: root.summary,
          })
        : t("All available models failed. Last error: {detail}", { detail: root.summary });
    return {
      analysis,
      badge: t("All models unavailable"),
      severity: "destructive",
      summary,
      action:
        analysis.rootCategory === "rate_limit" || analysis.rootCategory === "anthropic_oauth_429"
          ? t("Add a backup model on a different provider with independent quota, or wait for rate limits to reset.")
          : root.action,
      triedProfiles: analysis.triedProfiles,
      retryHint: analysis.retryHint,
      raw: (raw ?? "").trim(),
    };
  }

  return {
    analysis,
    badge: root.badge,
    severity: root.severity,
    summary: root.summary,
    action: root.action,
    triedProfiles: analysis.triedProfiles,
    retryHint: analysis.retryHint,
    raw: (raw ?? "").trim(),
  };
}
