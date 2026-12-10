"use client";

import * as React from "react";
import {
  CheckCircle2Icon, CheckIcon, ChevronDownIcon, ExternalLinkIcon, EyeIcon, EyeOffIcon,
  KeyRoundIcon, LayersIcon, Loader2Icon, LogInIcon, LogOutIcon, PlugZapIcon, PlusIcon,
  RefreshCwIcon, SaveIcon, SearchIcon, SlidersHorizontalIcon, SparklesIcon, StarIcon, XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { FormField, SwitchField } from "@/components/form-field";
import { LLMErrorDiagnostic } from "@/components/llm-error-diagnostic";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { errorMessage } from "@/hooks/use-async-action";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { LLMPoolMember, LLMProfile, LLMRetryOverride, ModelDetail, OAuthProviderStatus, OllamaStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

import {
  applySimpleReasoningLevel, buildTestConfigSig, CONTEXT_TOKEN_PRESETS, deriveSimpleReasoningLevel,
  findReusableSiblingProfile, formatTokensShort, fromStore, getEffortLevels, getMaxTokensFieldHint,
  getMaxTokensFields, getProviderGroups, getProviders, getSimpleReasoningOptions,
  getThinkingDisplayOptions, getThinkingTypes, isMaskedSecretValue, NONE, normalizeFormat,
  OUTPUT_TOKEN_PRESETS, type ProfileFormat, providerConnectionState, providerMeta,
  resolveDuplicateSourceReuse, rich, sameApiKeyScope, type SimpleReasoningLevel,
  supportedSimpleReasoningLevels, thinkingTypeMatchesDetected, toStore,
} from "./llm-helpers";
import { ProviderIcon } from "./provider-icons";
import { ProfileRetryFields, ZERO_OVERRIDE } from "./retry-panel";

type InlineTestState =
  | { status: "idle" }
  | { status: "testing" }
  | { status: "ok"; latencyMs?: number; model: string; reply?: string }
  | { status: "error"; rawError: string; suggestedField?: string };

type ProfileForm = {
  name: string; format: ProfileFormat; model: string; baseUrl: string; proxy: string;
  apiKey: string; keyHint: string; rps: string; rpm: string; cw: string;
  thinkingType: string; thinkingBudget: string; thinkingDisplay: string; effort: string;
  priority: string; poolExclude: boolean; streaming: boolean; maxTokens: string;
  maxTokensField: string; sessionHeaderKey: string; userAgent: string; retry: LLMRetryOverride;
};

function initForm(profile: LLMProfile | null, duplicateFrom: LLMProfile | null): ProfileForm {
  const seed = profile ?? duplicateFrom;
  return {
    name: profile?.name ?? "", format: normalizeFormat(seed?.format), model: profile?.model ?? "",
    baseUrl: seed?.base_url ?? "", proxy: seed?.proxy ?? "", apiKey: "", keyHint: seed?.api_key_hint ?? "",
    rps: String(seed?.rate_per_second ?? 0), rpm: String(seed?.rate_per_minute ?? 0),
    cw: seed?.context_window_k ? String(seed.context_window_k * 1000) : "0",
    thinkingType: fromStore(seed?.thinking_type), thinkingBudget: seed?.thinking_budget ? String(seed.thinking_budget) : "",
    thinkingDisplay: fromStore(seed?.thinking_display), effort: fromStore(seed?.reasoning_effort),
    priority: String(profile?.priority ?? 0), poolExclude: seed?.pool_exclude ?? false,
    streaming: seed?.streaming ?? true, maxTokens: String(seed?.max_tokens ?? 0),
    maxTokensField: fromStore(seed?.max_tokens_field), sessionHeaderKey: seed?.session_header_key ?? "",
    userAgent: seed?.user_agent ?? "", retry: seed?.retry ?? ZERO_OVERRIDE,
  };
}

function detectedContextTokens(detail?: ModelDetail): number {
  if (!detail) return 0;
  if (detail.context_window && detail.context_window > 0) return detail.context_window;
  if (detail.context_window_k && detail.context_window_k > 0) return detail.context_window_k * 1000;
  return 0;
}

const isAuthoritativeSpec = (d: ModelDetail) => d.source === "models.dev" || d.source === "known" || d.source === "api";

function StepBadge({ step, title }: { step: number; title: string }) {
  return (
    <div className="flex items-center gap-2">
      <span className="flex size-5 shrink-0 items-center justify-center rounded-full bg-primary/10 font-mono font-semibold text-primary text-xs">{step}</span>
      <h3 className="font-medium text-sm tracking-tight">{title}</h3>
    </div>
  );
}

function SegmentGroup<T extends string>({
  options, value, onChange, gridCls, supportedSet, activeRing,
}: {
  options: readonly { value: T; label: string }[];
  value: string;
  onChange: (v: T) => void;
  gridCls: string;
  supportedSet?: Set<T>;
  activeRing?: boolean;
}) {
  return (
    <div className={cn("grid gap-1.5 rounded-lg bg-muted/60 p-1", gridCls)}>
      {options.map((o) => {
        const active = value === o.value;
        const supported = !supportedSet || supportedSet.has(o.value);
        return (
          <button
            key={o.value} type="button" disabled={!supported} aria-pressed={active}
            title={!supported ? t("Not supported by this model") : undefined}
            onClick={() => onChange(o.value)}
            className={cn(
              "rounded-md px-2 py-1.5 text-xs font-medium transition-all duration-150",
              active ? (activeRing ? "bg-background text-foreground shadow-xs ring-1 ring-primary/25" : "bg-background text-foreground shadow-xs")
                : supported ? "text-muted-foreground hover:text-foreground" : "cursor-not-allowed text-muted-foreground/40",
            )}
          >
            {o.label}
          </button>
        );
      })}
    </div>
  );
}

function TokenLimitField({
  id, label, badge, value, onChange, presets, placeholder, step, max, zeroLabel,
}: {
  id: string; label: string; badge: string; value: string; onChange: (v: string) => void;
  presets: readonly number[]; placeholder: string; step: number; max?: number; zeroLabel?: string;
}) {
  return (
    <FormField
      htmlFor={id} label={label}
      labelExtra={<Badge variant="secondary" className="px-1.5 py-0 font-mono text-[10px]">{badge}</Badge>}
    >
      <Input id={id} type="number" min={0} max={max} step={step} className="font-mono" value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} />
      <div className="flex flex-wrap gap-1">
        {presets.map((tokens) => (
          <button
            key={tokens} type="button" onClick={() => onChange(String(tokens))}
            className={cn(
              "rounded px-1.5 py-0.5 font-mono text-[10px] transition-colors",
              Number(value) === tokens ? "bg-primary text-primary-foreground" : "bg-muted text-muted-foreground hover:bg-accent hover:text-foreground",
            )}
          >
            {tokens === 0 && zeroLabel ? zeroLabel : formatTokensShort(tokens)}
          </button>
        ))}
      </div>
    </FormField>
  );
}

export function ProfileEditorSheet({
  profile, duplicateFrom = null, open, onOpenChange, onSaved, oauthMap,
  onReloadOAuth, onPollOAuth, profiles = [], healthMap = new Map(), ollamaStatus = null,
}: {
  profile: LLMProfile | null;
  duplicateFrom?: LLMProfile | null;
  open: boolean;
  onOpenChange: (o: boolean) => void;
  onSaved: (id: string) => void | Promise<void>;
  oauthMap: Map<string, OAuthProviderStatus>;
  onReloadOAuth: () => Promise<void>;
  onPollOAuth?: () => Promise<void>;
  profiles?: LLMProfile[];
  healthMap?: Map<string, LLMPoolMember>;
  ollamaStatus?: OllamaStatus | null;
}) {
  const isNew = !profile;
  const sourceSeed = profile ?? duplicateFrom;
  const isDuplicating = isNew && Boolean(duplicateFrom);

  const [f, setF] = React.useState<ProfileForm>(() => initForm(null, null));
  const patch = React.useCallback((p: Partial<ProfileForm>) => setF((prev) => ({ ...prev, ...p })), []);
  const [batchMode, setBatchMode] = React.useState(false);
  const [batchModels, setBatchModels] = React.useState<string[]>([]);
  const [showApiKey, setShowApiKey] = React.useState(false);
  const [limitsOpen, setLimitsOpen] = React.useState(false);
  const [fineTuneOpen, setFineTuneOpen] = React.useState(false);
  const [advancedOpen, setAdvancedOpen] = React.useState(false);
  const [testState, setTestState] = React.useState<InlineTestState>({ status: "idle" });
  const [saving, setSaving] = React.useState(false);
  const [models, setModels] = React.useState<string[]>([]);
  const [modelDetails, setModelDetails] = React.useState<Map<string, ModelDetail>>(new Map());
  const [filteredCount, setFilteredCount] = React.useState(0);
  const [includeAllModels, setIncludeAllModels] = React.useState(false);
  const [lookedUpDetail, setLookedUpDetail] = React.useState<ModelDetail | null>(null);
  const [loadingModels, setLoadingModels] = React.useState(false);
  const [modelQuery, setModelQuery] = React.useState("");
  const [oauthBusy, setOauthBusy] = React.useState(false);
  const [manualCode, setManualCode] = React.useState("");
  const [manualOpen, setManualOpen] = React.useState(false);
  const [syncedKey, setSyncedKey] = React.useState("");
  const [touched, setTouched] = React.useState({ name: false, model: false, apiKey: false });
  const [submittedOnce, setSubmittedOnce] = React.useState(false);

  const nameInputRef = React.useRef<HTMLInputElement>(null);
  const modelInputRef = React.useRef<HTMLInputElement>(null);
  const apiKeyInputRef = React.useRef<HTMLInputElement>(null);
  const autoNameRef = React.useRef("");
  const fetchSeqRef = React.useRef(0);
  const testSeqRef = React.useRef(0);

  React.useEffect(() => () => { testSeqRef.current++; }, []);

  const clearFetchedModels = React.useCallback(() => {
    fetchSeqRef.current++;
    setLoadingModels(false); setModels([]); setModelDetails(new Map());
    setFilteredCount(0); setIncludeAllModels(false); setLookedUpDetail(null);
    setModelQuery(""); setBatchModels([]);
  }, []);

  const activeSyncKey = open
    ? profile ? `edit:${profile.id}:${profile.format}:${profile.base_url ?? ""}:${profile.proxy ?? ""}`
      : duplicateFrom ? `dup:${duplicateFrom.id}:${duplicateFrom.format}:${duplicateFrom.base_url ?? ""}:${duplicateFrom.proxy ?? ""}`
      : "new"
    : "";

  React.useEffect(() => {
    clearFetchedModels();
    testSeqRef.current++;
    setShowApiKey(false);
    setTestState({ status: "idle" });
    setBatchMode(false);
    setBatchModels([]);
    if (!open) {
      setSyncedKey("");
      setF((prev) => ({ ...prev, baseUrl: "", proxy: "", apiKey: "" }));
      return;
    }
    const next = initForm(profile, duplicateFrom);
    autoNameRef.current = "";
    setF(next);
    setManualCode(""); setManualOpen(false);
    setLimitsOpen(Boolean(next.baseUrl.trim()) || next.format === "ollama");
    setFineTuneOpen(false); setAdvancedOpen(false);
    setTouched({ name: false, model: false, apiKey: false });
    setSubmittedOnce(false);
    setSyncedKey(activeSyncKey);
  }, [open, profile, duplicateFrom, activeSyncKey, clearFetchedModels]);

  const { format, model, baseUrl, proxy, apiKey, keyHint, rps, rpm, cw, thinkingType, thinkingBudget, thinkingDisplay, effort, priority, poolExclude, streaming, maxTokens, maxTokensField, sessionHeaderKey, userAgent, retry, name } = f;
  const providers = getProviders();
  const providerGroups = getProviderGroups();
  const meta = providerMeta(format);
  const oauthProv = meta.oauthProvider ?? null;
  const oauthStatus = oauthProv ? oauthMap.get(oauthProv) : undefined;
  const effectiveBaseUrl = oauthProv ? "" : baseUrl.trim();
  const effectiveApiKey = oauthProv ? "" : apiKey;
  const pollOAuth = onPollOAuth ?? onReloadOAuth;

  const canReuseStoredKey = !isNew && Boolean(keyHint) && !oauthProv && sameApiKeyScope(normalizeFormat(profile?.format), profile?.base_url, format, effectiveBaseUrl);
  const { canReuseSourceKey, effectiveProfileId, sourceProfileId } = resolveDuplicateSourceReuse({
    profileId: profile?.id,
    duplicateFrom: duplicateFrom ? { id: duplicateFrom.id, format: normalizeFormat(duplicateFrom.format), base_url: duplicateFrom.base_url } : null,
    format, effectiveBaseUrl, effectiveApiKey, proxy, keyHint, isOAuth: Boolean(oauthProv),
  });
  const reusableSibling = React.useMemo(
    () => !canReuseStoredKey && !canReuseSourceKey
      ? findReusableSiblingProfile(profiles, { format, effectiveBaseUrl, proxy, excludeProfileId: profile?.id ?? null, isOAuth: Boolean(oauthProv) })
      : null,
    [canReuseStoredKey, canReuseSourceKey, profiles, format, effectiveBaseUrl, proxy, profile?.id, oauthProv],
  );
  const needsApiKeyInput = !oauthProv && format !== "ollama" && !canReuseStoredKey && !canReuseSourceKey && !reusableSibling;
  const apiKeyInvalid = needsApiKeyInput && (touched.apiKey || submittedOnce) && !effectiveApiKey.trim();

  const testConfigSig = buildTestConfigSig({
    format, model, effectiveBaseUrl, effectiveApiKey, proxy, thinkingType, thinkingBudget,
    thinkingDisplay, effort, maxTokensField, streaming, sessionHeaderKey, userAgent,
  });
  const prevTestConfigSigRef = React.useRef(testConfigSig);
  React.useEffect(() => {
    if (prevTestConfigSigRef.current === testConfigSig) return;
    prevTestConfigSigRef.current = testConfigSig;
    testSeqRef.current++;
    setTestState((prev) => (prev.status === "idle" ? prev : { status: "idle" }));
  }, [testConfigSig]);

  React.useEffect(() => {
    if (!open || !oauthProv || !oauthStatus?.pending) return;
    const timer = window.setInterval(() => void pollOAuth(), 2000);
    return () => window.clearInterval(timer);
  }, [open, oauthProv, oauthStatus?.pending, pollOAuth]);

  async function runOAuth(action: () => Promise<void>, onErr: (err: string) => string) {
    if (!oauthProv || oauthBusy) return;
    setOauthBusy(true);
    try { await action(); } catch (e) { toast.error(onErr(errorMessage(e))); } finally { setOauthBusy(false); }
  }

  const startOAuth = () => runOAuth(async () => {
    const res = await api.startLLMOAuth(oauthProv!);
    if (res?.browser_opened_by_cli) {
      toast.info(t("Claude Code opened your browser — finish sign-in there and ARTEX will connect automatically."));
      await pollOAuth();
      return;
    }
    if (!res?.auth_url) { toast.error(t("OAuth sign-in requires the ArtexV2 backend server to be running.")); return; }
    window.open(res.auth_url, "_blank", "noopener,noreferrer");
    if (res.manual_required) {
      setManualOpen(true);
      toast.info(t("Complete Google sign-in in the browser tab, then paste the authorization code or callback URL below."));
    } else {
      toast.info(t("Complete sign-in in the browser tab that just opened."));
    }
    await pollOAuth();
  }, (error) => t("OAuth sign-in failed: {error}", { error }));

  const submitManualOAuth = () => {
    if (!manualCode.trim()) return;
    void runOAuth(async () => {
      await api.completeLLMOAuth(oauthProv!, manualCode.trim());
      setManualCode(""); setManualOpen(false);
      await onReloadOAuth();
      toast.success(t("OAuth account connected"));
    }, (error) => t("OAuth sign-in failed: {error}", { error }));
  };

  const disconnectOAuth = () => runOAuth(async () => {
    await api.logoutLLMOAuth(oauthProv!);
    clearFetchedModels();
    await onReloadOAuth();
    toast.success(t("OAuth account disconnected"));
  }, (error) => t("Failed to disconnect: {error}", { error }));

  const existingModelsForFormat = React.useMemo(() => {
    const set = new Set<string>();
    for (const p of profiles) if (normalizeFormat(p.format) === format && p.id !== profile?.id) set.add(p.model.toLowerCase());
    return set;
  }, [profiles, format, profile?.id]);

  const filteredModels = React.useMemo(() => {
    const q = modelQuery.trim().toLowerCase();
    return !q ? models : models.filter((m) => m.toLowerCase().includes(q) || (modelDetails.get(m)?.label?.toLowerCase().includes(q) ?? false));
  }, [models, modelQuery, modelDetails]);

  const quickPickModels = React.useMemo(() => {
    if (!models.length) return [];
    const unsaved = models.filter((m) => !existingModelsForFormat.has(m.toLowerCase()));
    return (unsaved.length > 0 ? unsaved : models).slice(0, 6);
  }, [models, existingModelsForFormat]);

  const loadModels = React.useCallback(
    async (opts?: { silent?: boolean; force?: boolean; includeAll?: boolean }) => {
      const { silent = false, force = false } = opts ?? {};
      const incAll = opts?.includeAll ?? includeAllModels;
      const seq = ++fetchSeqRef.current;
      setLoadingModels(true);
      if (!silent) setModelQuery("");
      try {
        const r = await api.fetchLLMModels(format, effectiveBaseUrl, effectiveApiKey, proxy, effectiveProfileId, { force, include_all: incAll });
        if (seq !== fetchSeqRef.current) return;
        if (r.ok && r.models?.length) {
          setModels(r.models);
          setFilteredCount(r.filtered_count ?? 0);
          setIncludeAllModels(incAll);
          setModelDetails(new Map((r.model_details ?? []).map((d) => [d.id, d])));
          if (!silent) toast.success(t("Loaded {count} models", { count: r.models.length }));
        } else if (!silent) {
          toast.error(t("Failed to load models: {error}", { error: r.error ?? t("no models returned") }));
        }
      } catch (e) {
        if (seq === fetchSeqRef.current && !silent) toast.error(t("Error loading models: {error}", { error: errorMessage(e) }));
      } finally {
        if (seq === fetchSeqRef.current) setLoadingModels(false);
      }
    },
    [format, effectiveBaseUrl, effectiveApiKey, proxy, effectiveProfileId, includeAllModels],
  );
  const loadModelsRef = React.useRef(loadModels);
  loadModelsRef.current = loadModels;

  const canAutoFetch = open && (
    Boolean(oauthProv && oauthStatus?.connected) || (format === "ollama" && ollamaStatus?.state === "connected") ||
    format === "opencode-zen" || format === "opencode-go" || canReuseStoredKey || canReuseSourceKey || Boolean(reusableSibling)
  );
  const autoFetchTriggerKey = canAutoFetch
    ? `${syncedKey}|${activeSyncKey}|${format}|${oauthStatus?.connected ? 1 : 0}|${ollamaStatus?.state ?? ""}|${profile?.id ?? ""}|${duplicateFrom?.id ?? ""}`
    : "";

  React.useEffect(() => {
    if (autoFetchTriggerKey && syncedKey === activeSyncKey) void loadModelsRef.current({ silent: true });
  }, [autoFetchTriggerKey, syncedKey, activeSyncKey]);

  const keyAutoFetchSig = open && syncedKey === activeSyncKey && !oauthProv && effectiveApiKey.trim().length >= 8
    ? `${format}|${effectiveBaseUrl}|${effectiveApiKey.trim()}` : "";

  React.useEffect(() => {
    if (!keyAutoFetchSig) return;
    const timer = window.setTimeout(() => void loadModelsRef.current({ silent: true }), 600);
    return () => window.clearTimeout(timer);
  }, [keyAutoFetchSig]);

  React.useEffect(() => {
    if (!open) return;
    const trimmed = model.trim();
    if (!trimmed || modelDetails.has(trimmed)) { setLookedUpDetail(null); return; }
    let cancelled = false;
    const timer = window.setTimeout(() => {
      void api.lookupLLMModelSpec(format, trimmed, { base_url: effectiveBaseUrl, proxy, api_key: effectiveApiKey, profile_id: effectiveProfileId })
        .then((res) => { if (!cancelled) setLookedUpDetail(res.ok && res.found && res.detail ? res.detail : null); })
        .catch(() => { if (!cancelled) setLookedUpDetail(null); });
    }, 300);
    return () => { cancelled = true; window.clearTimeout(timer); };
  }, [open, format, model, modelDetails, effectiveBaseUrl, proxy, effectiveApiKey, effectiveProfileId]);

  const selectedModelDetail = React.useMemo(() => {
    const trimmed = model.trim();
    if (!trimmed) return undefined;
    return modelDetails.get(trimmed) ?? (lookedUpDetail?.id.toLowerCase() === trimmed.toLowerCase() ? lookedUpDetail : undefined);
  }, [model, modelDetails, lookedUpDetail]);

  function applyModelDetail(detail: ModelDetail, opts?: { notify?: boolean }) {
    const updates: Partial<ProfileForm> = {};
    const ctxTokens = detectedContextTokens(detail);
    if (ctxTokens > 0) updates.cw = String(ctxTokens);
    if (detail.max_output_tokens && detail.max_output_tokens > 0) updates.maxTokens = String(detail.max_output_tokens);
    if (format === "openai") updates.maxTokensField = detail.max_tokens_field || NONE;
    const authoritative = isAuthoritativeSpec(detail);
    if (detail.thinking_type) updates.thinkingType = detail.thinking_type;
    else if (authoritative) updates.thinkingType = NONE;
    if (detail.reasoning_levels?.length) {
      const def = detail.default_reasoning_effort && detail.reasoning_levels.includes(detail.default_reasoning_effort) ? detail.default_reasoning_effort : undefined;
      if (effort === NONE) { if (def) updates.effort = def; }
      else if (!detail.reasoning_levels.includes(effort)) updates.effort = def ?? (detail.reasoning_levels.includes("high") ? "high" : detail.reasoning_levels[0]);
    } else if (authoritative) {
      updates.effort = NONE;
    }
    if (isNew && (!name.trim() || name.trim() === autoNameRef.current)) {
      const suggested = `${meta.shortLabel} · ${detail.label?.trim() || detail.id}`;
      autoNameRef.current = suggested;
      updates.name = suggested;
    }
    patch(updates);
    if (opts?.notify) toast.success(t("Applied auto-detected defaults for {model}", { model: detail.id }));
  }

  function applySelectedModel(selectedId: string) {
    setTouched((prev) => ({ ...prev, model: false }));
    const detail = modelDetails.get(selectedId);
    if (detail) {
      patch({ model: selectedId });
      applyModelDetail(detail);
    } else {
      const updates: Partial<ProfileForm> = { model: selectedId };
      if (isNew && (!name.trim() || name.trim() === autoNameRef.current)) {
        const suggested = `${meta.shortLabel} · ${selectedId}`;
        autoNameRef.current = suggested;
        updates.name = suggested;
      }
      patch(updates);
    }
  }

  function toggleBatchModel(selectedId: string) {
    if (batchModels.includes(selectedId)) { setBatchModels((prev) => prev.filter((id) => id !== selectedId)); return; }
    setBatchModels((prev) => (prev.includes(selectedId) ? prev : [...prev, selectedId]));
    if (!model.trim()) applySelectedModel(selectedId);
  }

  const activeSimpleReasoning = deriveSimpleReasoningLevel(thinkingType, effort, thinkingBudget);
  const supportedReasoningSet = React.useMemo(() => supportedSimpleReasoningLevels(format, selectedModelDetail), [format, selectedModelDetail]);

  function selectSimpleReasoning(level: SimpleReasoningLevel) {
    const mapped = applySimpleReasoningLevel(level, format, selectedModelDetail);
    patch({ thinkingType: mapped.thinkingType, effort: mapped.effort, thinkingBudget: mapped.thinkingBudget });
  }

  async function testConnection() {
    if (testState.status === "testing") return;
    const testModel = model.trim() || batchModels[0] || "";
    if (!testModel) {
      setSubmittedOnce(true);
      setTouched((prev) => ({ ...prev, model: true }));
      modelInputRef.current?.focus();
      return;
    }
    const seq = ++testSeqRef.current;
    setTestState({ status: "testing" });
    try {
      const r = await api.testLLM(
        format, testModel, effectiveBaseUrl, effectiveApiKey, proxy,
        toStore(thinkingType), toStore(effort), effectiveProfileId, streaming,
        sessionHeaderKey.trim(), userAgent.trim(),
        format === "openai" ? (maxTokensField === NONE ? "max_tokens" : maxTokensField) : "",
        thinkingType === "enabled" ? Math.max(0, Math.round(Number(thinkingBudget) || 0)) : 0,
        toStore(thinkingDisplay),
      );
      if (seq !== testSeqRef.current) return;
      setTestState(r.ok
        ? { status: "ok", latencyMs: r.latency_ms, model: r.model ?? testModel, reply: r.reply }
        : { status: "error", rawError: r.error ?? t("unknown"), suggestedField: format === "openai" ? r.suggested_fix?.max_tokens_field : undefined });
    } catch (e) {
      if (seq !== testSeqRef.current) return;
      setTestState({ status: "error", rawError: errorMessage(e) });
    }
  }

  const isBatchCreate = isNew && batchMode && batchModels.length > 0;
  const nameInvalid = !isBatchCreate && (touched.name || submittedOnce) && !name.trim();
  const modelInvalid = !isBatchCreate && (touched.model || submittedOnce) && !model.trim();

  const buildPayload = (overrides: {
    id?: number; name: string; model: string; context_window_k: number;
    thinking_type: string; thinking_budget: number; reasoning_effort: string;
    max_tokens: number; max_tokens_field: string;
  }) => ({
    ...(sourceProfileId !== undefined ? { source_profile_id: sourceProfileId } : {}),
    format, base_url: effectiveBaseUrl, proxy: proxy.trim(), api_key: effectiveApiKey,
    rate_per_second: Number(rps) || 0, rate_per_minute: Number(rpm) || 0,
    thinking_display: toStore(thinkingDisplay), priority: Number(priority) || 0,
    pool_exclude: poolExclude, streaming, session_header_key: sessionHeaderKey.trim(),
    user_agent: userAgent.trim(), retry, ...overrides,
  });

  async function save(opts?: { activateAfter?: boolean }) {
    if (saving) return;
    setSubmittedOnce(true);
    if (needsApiKeyInput && !effectiveApiKey.trim()) {
      setTouched((prev) => ({ ...prev, apiKey: true }));
      apiKeyInputRef.current?.focus();
      return;
    }

    if (isBatchCreate) {
      setSaving(true);
      try {
        const createdIds: string[] = [];
        const failed: string[] = [];
        let firstErr = "";
        for (const mid of batchModels) {
          const d = modelDetails.get(mid);
          const detCtx = detectedContextTokens(d);
          const mappedReasoning = activeSimpleReasoning === "auto"
            ? { thinkingType: d?.thinking_type || NONE, effort: d?.default_reasoning_effort && d.reasoning_levels?.includes(d.default_reasoning_effort) ? d.default_reasoning_effort : NONE, thinkingBudget: "" }
            : applySimpleReasoningLevel(activeSimpleReasoning, format, d);
          try {
            const { id } = await api.saveLLMProfile(buildPayload({
              name: `${meta.shortLabel} · ${d?.label?.trim() || mid}`,
              model: mid,
              context_window_k: detCtx === 0 ? 0 : Math.min(2000, Math.max(1, Math.round(detCtx / 1000))),
              thinking_type: toStore(mappedReasoning.thinkingType),
              thinking_budget: mappedReasoning.thinkingType === "enabled" ? Math.max(0, Math.round(Number(mappedReasoning.thinkingBudget) || 0)) : 0,
              reasoning_effort: toStore(mappedReasoning.effort),
              max_tokens: d?.max_output_tokens && d.max_output_tokens > 0 ? d.max_output_tokens : 0,
              max_tokens_field: format === "openai" ? (d?.max_tokens_field ?? "") : "",
            }));
            createdIds.push(String(id));
          } catch (e) {
            failed.push(mid);
            if (!firstErr) firstErr = errorMessage(e);
          }
        }
        if (createdIds.length > 0) {
          if (profiles.length === 0) await api.activateLLMProfile(createdIds[0]).catch(() => {});
          toast.success(failed.length > 0
            ? t("Created {created} model(s); {failed} failed", { created: createdIds.length, failed: failed.length })
            : t("Created {count} model profiles", { count: createdIds.length }));
          await onSaved(createdIds[0]);
          onOpenChange(false);
        } else {
          toast.error(firstErr ? t("Failed to create selected models: {error}", { error: firstErr }) : t("Failed to create selected models"));
        }
      } finally { setSaving(false); }
      return;
    }

    if (!name.trim()) { setTouched((prev) => ({ ...prev, name: true })); nameInputRef.current?.focus(); return; }
    if (!model.trim()) { setTouched((prev) => ({ ...prev, model: true })); modelInputRef.current?.focus(); return; }

    setSaving(true);
    try {
      const cwRaw = Math.max(0, Math.round(Number(cw) || 0));
      const { id } = await api.saveLLMProfile(buildPayload({
        ...(profile ? { id: Number(profile.id) } : {}),
        name: name.trim(), model: model.trim(),
        context_window_k: cwRaw === 0 ? 0 : Math.min(2000, Math.max(1, Math.round(cwRaw / 1000))),
        thinking_type: toStore(thinkingType),
        thinking_budget: thinkingType === "enabled" ? Math.max(0, Math.round(Number(thinkingBudget) || 0)) : 0,
        reasoning_effort: toStore(effort),
        max_tokens: Math.max(0, Number(maxTokens) || 0),
        max_tokens_field: format === "openai" ? toStore(maxTokensField) : "",
      }));
      const shouldActivate = isNew && (Boolean(opts?.activateAfter) || profiles.length === 0);
      if (shouldActivate) {
        try {
          await api.activateLLMProfile(String(id));
          toast.success(t("Created and activated: {name}", { name: name.trim() }));
        } catch (activateErr) {
          toast.success(t("Created: {name}", { name: name.trim() }));
          toast.error(t("Activation failed: {error}", { error: errorMessage(activateErr) }));
        }
      } else if (isNew) {
        toast.success(t("Created: {name}", { name: name.trim() }));
      } else {
        toast.success(profile?.is_default ? t("Saved; the active profile takes effect immediately, no restart needed") : t("Saved"));
      }
      await onSaved(String(id));
      onOpenChange(false);
    } catch (e) {
      toast.error(t("Save failed: {error}", { error: errorMessage(e) }));
    } finally { setSaving(false); }
  }

  const reuseBannerSource = canReuseSourceKey && duplicateFrom ? duplicateFrom : reusableSibling;
  const keyPlaceholder = format === "ollama" ? t("optional — a local Ollama server runs keyless")
    : canReuseStoredKey ? t("Set ({hint}); leave empty to keep it", { hint: keyHint })
    : canReuseSourceKey && duplicateFrom ? t("Reusing key from {name} ({hint})", { name: duplicateFrom.name, hint: keyHint })
    : reusableSibling?.api_key_hint ? t("Reusing key from {name} ({hint})", { name: reusableSibling.name, hint: reusableSibling.api_key_hint })
    : "sk-…";

  const oauthLabels: Record<string, string> = {
    chatgpt: t("Sign in with ChatGPT"), "claude-cli": t("Sign in with Claude Code"),
    devin: t("Sign in with Devin"), "antigravity-cli": t("Sign in with Google"),
    "qoder-cli": t("Sign in with Qoder"),
  };

  const detectedSummary = React.useMemo(() => {
    if (!selectedModelDetail) return null;
    const detCtx = detectedContextTokens(selectedModelDetail);
    const detOut = selectedModelDetail.max_output_tokens ?? 0;
    if (detCtx <= 0 && detOut <= 0) return null;
    const authoritative = isAuthoritativeSpec(selectedModelDetail);
    const ctxMatches = detCtx === 0 || Math.abs(Math.round(Number(cw) || 0) - detCtx) < 1000;
    const outMatches = detOut === 0 || Math.round(Number(maxTokens) || 0) === detOut;
    const fieldMatches = format !== "openai" || (!authoritative && !selectedModelDetail.max_tokens_field) || maxTokensField === (selectedModelDetail.max_tokens_field || NONE);
    const thinkingMatches = thinkingTypeMatchesDetected(thinkingType, selectedModelDetail.thinking_type, authoritative);
    const effortMatches = !authoritative || ((selectedModelDetail.reasoning_levels?.length ?? 0) > 0
      ? effort === NONE || selectedModelDetail.reasoning_levels!.includes(effort)
      : effort === NONE);
    const sourceLabel = selectedModelDetail.source === "api" ? t("Live API")
      : selectedModelDetail.source === "ollama" ? "Ollama"
      : selectedModelDetail.source === "models.dev" ? "models.dev"
      : t("Known spec");
    return { detCtx, detOut, allMatch: ctxMatches && outMatches && fieldMatches && thinkingMatches && effortMatches, sourceLabel };
  }, [selectedModelDetail, cw, maxTokens, format, maxTokensField, thinkingType, effort]);

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex flex-col gap-0 p-0 data-[side=right]:min-w-[460px] data-[side=right]:sm:max-w-xl">
        <SheetHeader className="border-b px-5 py-4">
          <SheetTitle className="flex items-center gap-2">
            {isDuplicating ? t("Duplicate from: {name}", { name: duplicateFrom?.name ?? "" })
              : isNew ? t("New model profile") : t("Edit: {name}", { name: profile?.name ?? "" })}
            {profile?.is_default && <Badge variant="outline" className="border-amber-400/50 text-amber-500">{t("Active")}</Badge>}
          </SheetTitle>
          <SheetDescription>
            {isDuplicating ? t("Pick another model using the same provider and credentials.")
              : isNew ? t("Choose a provider, select one or more models, and tune its reasoning level.")
              : t("Click save after editing; saving the active profile takes effect immediately for all agents.")}
          </SheetDescription>
        </SheetHeader>

        <div className="flex min-h-0 flex-1 flex-col gap-5 overflow-y-auto px-5 py-5">
          {/* Step 1: Provider */}
          <section className="grid gap-4">
            <StepBadge step={1} title={t("Provider")} />
            <div className="grid gap-3.5">
              {providerGroups.map((group) => {
                const groupProviders = providers.filter((p) => p.group === group.id);
                if (!groupProviders.length) return null;
                return (
                  <div key={group.id} className="grid gap-2">
                    <div className="flex flex-wrap items-baseline justify-between gap-1">
                      <span className="font-medium text-foreground/90 text-xs">{group.title}</span>
                      <span className="text-[11px] text-muted-foreground">{group.subtitle}</span>
                    </div>
                    <div className="grid grid-cols-2 gap-2">
                      {groupProviders.map((p) => {
                        const selected = format === p.id;
                        const conn = providerConnectionState(p, profiles, healthMap, oauthMap, ollamaStatus);
                        const showConnectedPill = conn.state === "connected" && (Boolean(p.oauthProvider) || p.id === "ollama");
                        return (
                          <button
                            key={p.id} type="button" aria-pressed={selected}
                            title={`${p.shortLabel} — ${conn.label}: ${conn.hint}`}
                            onClick={() => {
                              if (format === p.id) return;
                              clearFetchedModels();
                              patch({
                                format: p.id,
                                baseUrl: sourceSeed && normalizeFormat(sourceSeed.format) === p.id && !p.oauthProvider ? (sourceSeed.base_url ?? "") : "",
                                ...(isDuplicating && isMaskedSecretValue(proxy) ? { proxy: "" } : {}),
                                ...(p.id !== "anthropic" && p.id !== "claude-cli" ? { thinkingType: NONE } : {}),
                              });
                              setLimitsOpen(p.id === "ollama");
                              setTouched((prev) => ({ ...prev, apiKey: false }));
                            }}
                            className={cn(
                              "group relative flex flex-col gap-1 rounded-xl border p-3 text-left transition-all duration-200",
                              selected ? "border-primary bg-primary/5 shadow-xs ring-1 ring-primary/30" : "border-border bg-card hover:border-foreground/25 hover:bg-muted/40",
                            )}
                          >
                            <div className="flex items-center justify-between gap-1.5">
                              <span className={cn("flex min-w-0 items-center gap-1.5 font-medium text-xs sm:text-sm", selected ? "text-foreground" : "text-foreground/85")}>
                                <span className={cn("shrink-0 transition-colors", selected ? "text-primary" : "text-muted-foreground")}>
                                  <ProviderIcon format={p.id} className="size-4" />
                                </span>
                                <span className="truncate">{p.shortLabel}</span>
                              </span>
                              <span className="flex shrink-0 items-center gap-1">
                                {showConnectedPill && (
                                  <Badge variant="outline" className="border-emerald-500/40 bg-emerald-500/10 px-1.5 py-0 text-[9px] font-medium text-emerald-600 dark:text-emerald-400">
                                    {t("Connected")}
                                  </Badge>
                                )}
                                {selected && (
                                  <span className="flex size-4 items-center justify-center rounded-full bg-primary text-primary-foreground animate-in zoom-in-75 duration-150">
                                    <CheckIcon className="size-2.5" />
                                  </span>
                                )}
                                {!showConnectedPill && (
                                  <span role="img" aria-label={`${p.shortLabel}: ${conn.label}`} title={`${conn.label} — ${conn.hint}`} className={cn("inline-block size-2 shrink-0 rounded-full", conn.dotCls)} />
                                )}
                              </span>
                            </div>
                            <p className="line-clamp-2 text-muted-foreground text-xs leading-snug">{p.desc}</p>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                );
              })}
            </div>

            {!oauthProv ? (
              <FormField
                htmlFor="p-api-key" required={needsApiKeyInput}
                label={format === "ollama" ? t("API Key (optional for Ollama)") : "API Key"}
                labelExtra={meta.keyPageUrl && (
                  <a href={meta.keyPageUrl} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-[11px] text-muted-foreground hover:text-foreground">
                    {t("Get key")} <ExternalLinkIcon className="size-2.5" />
                  </a>
                )}
                error={apiKeyInvalid ? <span id="p-api-key-err">{t("Enter an API key for this provider.")}</span> : undefined}
              >
                {reuseBannerSource && !apiKey.trim() && (
                  <div className="flex items-center gap-1.5 rounded-md border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1.5 text-emerald-700 text-xs dark:text-emerald-300">
                    <KeyRoundIcon className="size-3.5 shrink-0" />
                    <span>{t("Reusing saved API key from {name} — leave empty to keep it.", { name: reuseBannerSource.name })}</span>
                  </div>
                )}
                <div className="relative">
                  <Input
                    ref={apiKeyInputRef} id="p-api-key" type={showApiKey ? "text" : "password"}
                    className={cn("pr-9 font-mono text-xs", apiKeyInvalid && "border-destructive")}
                    placeholder={keyPlaceholder} value={apiKey}
                    onChange={(e) => { patch({ apiKey: e.target.value }); if (e.target.value.trim()) setTouched((prev) => ({ ...prev, apiKey: false })); }}
                    onBlur={() => setTouched((prev) => ({ ...prev, apiKey: true }))}
                    aria-invalid={apiKeyInvalid} aria-describedby={apiKeyInvalid ? "p-api-key-err" : undefined}
                    autoComplete="new-password" autoCapitalize="none" autoCorrect="off" spellCheck={false}
                    data-1p-ignore="true" data-lpignore="true"
                  />
                  <button
                    type="button" aria-pressed={showApiKey}
                    aria-label={showApiKey ? t("Hide API key") : t("Show API key")}
                    title={showApiKey ? t("Hide API key") : t("Show API key")}
                    onClick={() => setShowApiKey((v) => !v)}
                    className="absolute inset-y-0 right-0 flex items-center px-2.5 text-muted-foreground transition-colors hover:text-foreground"
                  >
                    {showApiKey ? <EyeOffIcon className="size-3.5" /> : <EyeIcon className="size-3.5" />}
                  </button>
                </div>
              </FormField>
            ) : (
              <div className="grid gap-2.5 rounded-xl border bg-muted/25 p-3.5 animate-in fade-in-0 duration-150">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <KeyRoundIcon className="size-4 text-primary" />
                    <div>
                      <p className="font-medium text-sm">
                        {oauthStatus?.connected ? t("Connected via OAuth") : oauthStatus?.pending ? t("Waiting for browser sign-in…") : t("Subscription sign-in")}
                      </p>
                      <p className="text-muted-foreground text-xs">{oauthStatus?.connected ? oauthStatus.account_hint || meta.shortLabel : meta.desc}</p>
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    {oauthStatus?.connected ? (
                      <Button type="button" size="sm" variant="outline" disabled={oauthBusy} onClick={() => void disconnectOAuth()}>
                        <LogOutIcon className="size-3.5" /> {t("Disconnect")}
                      </Button>
                    ) : (
                      <Button type="button" size="sm" disabled={oauthBusy} onClick={() => void startOAuth()}>
                        {oauthBusy || oauthStatus?.pending ? <Loader2Icon className="size-3.5 animate-spin" /> : <LogInIcon className="size-3.5" />}
                        {oauthLabels[oauthProv] ?? t("Sign in")}
                      </Button>
                    )}
                  </div>
                </div>
                {oauthStatus?.last_error && <LLMErrorDiagnostic raw={oauthStatus.last_error} provider={format} compact />}
                {!oauthStatus?.connected && oauthStatus?.pending && (
                  <div className="grid gap-1.5 border-t pt-2.5">
                    {oauthProv === "claude-cli" ? (
                      <p className="text-muted-foreground text-xs">{t("Waiting for Claude Code CLI sign-in to complete in your browser…")}</p>
                    ) : oauthProv === "qoder-cli" ? (
                      <p className="text-muted-foreground text-xs">{t("Waiting for Qoder CLI sign-in to complete in your browser…")}</p>
                    ) : (
                      <>
                        <button type="button" className="text-left text-muted-foreground text-xs hover:text-foreground" onClick={() => setManualOpen((v) => !v)}>
                          {t("Using a remote browser? Paste redirect URL or code")}
                        </button>
                        {(manualOpen || oauthProv === "antigravity-cli") && (
                          <div className="flex gap-2">
                            <Input className="h-8 font-mono text-xs" placeholder={t("Paste redirect URL or authorization code…")} value={manualCode} onChange={(e) => setManualCode(e.target.value)} />
                            <Button type="button" size="sm" variant="secondary" disabled={oauthBusy || !manualCode.trim()} onClick={submitManualOAuth}>{t("Complete")}</Button>
                          </div>
                        )}
                      </>
                    )}
                  </div>
                )}
              </div>
            )}
          </section>

          {/* Step 2: Model */}
          <section className="grid gap-3.5 border-t pt-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <StepBadge step={2} title={t("Model")} />
              <div className="flex items-center gap-1.5">
                {isNew && models.length > 1 && (
                  <Button
                    type="button" size="sm" variant={batchMode ? "secondary" : "ghost"} className="h-7 gap-1 px-2 text-xs" aria-pressed={batchMode}
                    onClick={() => {
                      const next = !batchMode;
                      setBatchMode(next);
                      const trimmed = model.trim();
                      setBatchModels(next ? (trimmed && !batchModels.includes(trimmed) ? [trimmed] : batchModels) : []);
                    }}
                  >
                    <LayersIcon className="size-3.5" />
                    {batchMode ? t("Selected ({count})", { count: batchModels.length }) : t("Add multiple")}
                  </Button>
                )}
                <Button
                  type="button" size="sm" variant="outline" className="h-7 gap-1 px-2 text-xs" disabled={loadingModels}
                  onClick={() => void loadModels({ silent: false, force: true })} title={t("Refresh available models from the API")}
                >
                  {loadingModels ? <Loader2Icon className="size-3.5 animate-spin" /> : <RefreshCwIcon className="size-3.5" />}
                  {models.length > 0 ? t("Refresh") : t("Fetch models")}
                </Button>
              </div>
            </div>

            {quickPickModels.length > 0 && !batchMode && (
              <div className="grid gap-1.5">
                <span className="text-[11px] text-muted-foreground">{t("Quick picks")}</span>
                <div className="flex flex-wrap gap-1.5">
                  {quickPickModels.map((mid) => {
                    const isPicked = model.trim() === mid;
                    return (
                      <button
                        key={mid} type="button" aria-pressed={isPicked} onClick={() => applySelectedModel(mid)}
                        className={cn(
                          "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs transition-colors",
                          isPicked ? "border-primary bg-primary text-primary-foreground" : "border-border bg-card text-foreground hover:border-foreground/30 hover:bg-muted/50",
                        )}
                      >
                        <span className="max-w-44 truncate font-medium">{modelDetails.get(mid)?.label || mid}</span>
                        {existingModelsForFormat.has(mid.toLowerCase()) && !isPicked && (
                          <span className="rounded bg-muted px-1 text-[10px] text-muted-foreground">{t("Saved")}</span>
                        )}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            {batchMode && batchModels.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 rounded-lg border border-primary/25 bg-primary/[0.04] p-2.5">
                <span className="w-full text-[11px] font-medium text-primary">{t("{count} models queued to create at once:", { count: batchModels.length })}</span>
                {batchModels.map((mid) => (
                  <Badge key={mid} variant="secondary" className="gap-1 pr-1 font-mono text-[11px]">
                    {mid}
                    <button type="button" aria-label={t("Remove {model}", { model: mid })} onClick={() => toggleBatchModel(mid)} className="rounded-full p-0.5 hover:bg-foreground/10">
                      <XIcon className="size-2.5" />
                    </button>
                  </Badge>
                ))}
              </div>
            )}

            {models.length > 0 && (
              <div className="overflow-hidden rounded-xl border bg-card">
                <div className="flex items-center gap-2 border-b px-2.5 py-1.5">
                  <SearchIcon className="size-3.5 shrink-0 text-muted-foreground" />
                  <Input
                    className="h-7 border-0 px-0 text-xs shadow-none focus-visible:ring-0 dark:bg-transparent"
                    placeholder={t("Filter {count} available models…", { count: models.length })}
                    value={modelQuery} onChange={(e) => setModelQuery(e.target.value)}
                    spellCheck={false} autoCapitalize="none" autoCorrect="off" aria-label={t("Search models")}
                  />
                  {modelQuery && (
                    <button type="button" aria-label={t("Clear search")} onClick={() => setModelQuery("")} className="text-muted-foreground hover:text-foreground">
                      <XIcon className="size-3.5" />
                    </button>
                  )}
                </div>
                <div className="max-h-64 overflow-y-auto overscroll-contain p-1">
                  {filteredModels.length === 0 ? (
                    <p className="px-2 py-5 text-center text-muted-foreground text-xs">{t("No model matches “{query}”", { query: modelQuery.trim() })}</p>
                  ) : (
                    filteredModels.map((m) => {
                      const d = modelDetails.get(m);
                      const ctxT = detectedContextTokens(d);
                      const outT = d?.max_output_tokens ?? 0;
                      const specParts = [
                        ctxT > 0 ? formatTokensShort(ctxT) : "",
                        outT > 0 ? t("{n} out", { n: formatTokensShort(outT) }) : "",
                        (d?.price_input_per_m ?? 0) > 0 || (d?.price_output_per_m ?? 0) > 0 ? `$${d?.price_input_per_m ?? 0}/$${d?.price_output_per_m ?? 0}` : "",
                      ].filter(Boolean);
                      const selected = batchMode ? batchModels.includes(m) : model.trim() === m;
                      return (
                        <button
                          key={m} type="button" onClick={() => (batchMode ? toggleBatchModel(m) : applySelectedModel(m))}
                          className={cn(
                            "flex w-full items-center justify-between gap-2 rounded-md px-2 py-1.5 text-left text-xs transition-colors",
                            selected ? "bg-primary/10 text-foreground" : "hover:bg-accent hover:text-accent-foreground",
                          )}
                        >
                          <span className="flex min-w-0 flex-1 items-center gap-2">
                            {batchMode ? (
                              <Checkbox checked={selected} tabIndex={-1} className="pointer-events-none" />
                            ) : (
                              <span className={cn("flex size-4 shrink-0 items-center justify-center rounded-full border", selected ? "border-primary bg-primary text-primary-foreground" : "border-muted-foreground/30")}>
                                {selected && <CheckIcon className="size-2.5" />}
                              </span>
                            )}
                            <span className="min-w-0 flex-1 truncate">
                              <span className="font-mono">{m}</span>
                              {d?.label && d.label !== m && <span className="ml-1.5 font-sans text-[11px] text-muted-foreground">{d.label}</span>}
                            </span>
                            {existingModelsForFormat.has(m.toLowerCase()) && (
                              <Badge variant="outline" className="shrink-0 px-1 py-0 text-[10px] text-muted-foreground">{t("Saved")}</Badge>
                            )}
                          </span>
                          {specParts.length > 0 && <Badge variant="outline" className="shrink-0 px-1.5 py-0 font-mono text-[10px]">{specParts.join(" · ")}</Badge>}
                        </button>
                      );
                    })
                  )}
                </div>
                {(filteredCount > 0 || includeAllModels) && (
                  <div className="flex items-center justify-between border-t px-2.5 py-1.5 text-[11px] text-muted-foreground">
                    <span>{includeAllModels ? t("Showing all models (including non-chat)") : t("{count} non-chat models hidden", { count: filteredCount })}</span>
                    <button type="button" className="font-medium text-primary hover:underline" disabled={loadingModels} onClick={() => void loadModels({ silent: false, force: false, includeAll: !includeAllModels })}>
                      {includeAllModels ? t("Chat only") : t("Show all")}
                    </button>
                  </div>
                )}
              </div>
            )}

            {!isBatchCreate && (
              <div className="grid gap-3 sm:grid-cols-2">
                <FormField
                  htmlFor="p-model" required label={models.length > 0 ? t("Model ID (or type custom)") : t("Model")}
                  error={modelInvalid ? <span id="p-model-err">{t("Choose a model from the list or type a model ID.")}</span> : undefined}
                >
                  <Input
                    ref={modelInputRef} id="p-model" className={cn("font-mono text-xs", modelInvalid && "border-destructive")}
                    placeholder={meta.modelPlaceholder} value={model}
                    onChange={(e) => { patch({ model: e.target.value }); if (e.target.value.trim()) setTouched((prev) => ({ ...prev, model: false })); }}
                    onBlur={() => setTouched((prev) => ({ ...prev, model: true }))}
                    aria-invalid={modelInvalid} aria-describedby={modelInvalid ? "p-model-err" : undefined}
                    autoCapitalize="none" autoCorrect="off" spellCheck={false} required
                  />
                </FormField>
                <FormField
                  htmlFor="p-name" required label={t("Display name")}
                  error={nameInvalid ? <span id="p-name-err">{t("Give this profile a recognizable name.")}</span> : undefined}
                >
                  <Input
                    ref={nameInputRef} id="p-name" className={cn(nameInvalid && "border-destructive")}
                    placeholder={oauthProv ? meta.shortLabel : t("e.g. OpenAI production")} value={name}
                    onChange={(e) => { patch({ name: e.target.value }); if (e.target.value.trim()) setTouched((prev) => ({ ...prev, name: false })); }}
                    onBlur={() => setTouched((prev) => ({ ...prev, name: true }))}
                    aria-invalid={nameInvalid} aria-describedby={nameInvalid ? "p-name-err" : undefined} required
                  />
                </FormField>
              </div>
            )}

            <Collapsible open={limitsOpen} onOpenChange={setLimitsOpen}>
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-primary/20 bg-primary/[0.03] px-3 py-2 text-xs">
                <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5">
                  <SparklesIcon className="size-3.5 shrink-0 text-primary" />
                  <span className="font-mono text-foreground">{t("Context {short}", { short: Number(cw) > 0 ? formatTokensShort(Number(cw)) : t("Auto (200K)") })}</span>
                  <span className="text-muted-foreground">·</span>
                  <span className="font-mono text-muted-foreground">{t("Output {short}", { short: Number(maxTokens) > 0 ? formatTokensShort(Number(maxTokens)) : t("Auto") })}</span>
                  {detectedSummary && (
                    <>
                      <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">{detectedSummary.sourceLabel}</Badge>
                      {detectedSummary.allMatch ? (
                        <Badge variant="outline" className="gap-0.5 border-emerald-500/40 px-1.5 py-0 text-[10px] text-emerald-600 dark:text-emerald-400">
                          <CheckIcon className="size-2.5" /> {t("Applied")}
                        </Badge>
                      ) : selectedModelDetail && (
                        <Button type="button" size="sm" variant="secondary" className="h-5 px-1.5 text-[10px]" onClick={() => applyModelDetail(selectedModelDetail, { notify: true })}>
                          {t("Apply defaults")}
                        </Button>
                      )}
                    </>
                  )}
                </div>
                <CollapsibleTrigger asChild>
                  <button type="button" aria-expanded={limitsOpen} className="inline-flex shrink-0 items-center gap-1 font-medium text-primary text-xs hover:underline">
                    {limitsOpen ? t("Hide limits") : t("Customize limits & URL")}
                    <ChevronDownIcon className={cn("size-3.5 transition-transform duration-150", limitsOpen && "rotate-180")} />
                  </button>
                </CollapsibleTrigger>
              </div>

              <CollapsibleContent className="grid gap-3 pt-3">
                {!oauthProv && (
                  <FormField htmlFor="p-base-url" label={t("Base URL (optional)")}>
                    <Input
                      id="p-base-url" className="font-mono text-xs" placeholder={meta.baseUrlPlaceholder} value={baseUrl}
                      onChange={(e) => {
                        clearFetchedModels();
                        const nextBaseUrl = e.target.value;
                        patch({
                          baseUrl: nextBaseUrl,
                          ...(isDuplicating && isMaskedSecretValue(proxy) && nextBaseUrl.trim() !== (duplicateFrom?.base_url ?? "").trim() ? { proxy: "" } : {}),
                        });
                      }}
                      autoCapitalize="none" autoCorrect="off" spellCheck={false}
                    />
                  </FormField>
                )}

                <div className="grid gap-3 sm:grid-cols-2">
                  <TokenLimitField
                    id="p-cw" label={t("Context window (tokens)")}
                    badge={Number(cw) > 0 ? formatTokensShort(Number(cw)) : t("Auto (200K)")}
                    value={cw} onChange={(v) => patch({ cw: v })} presets={CONTEXT_TOKEN_PRESETS}
                    placeholder="200000" step={1000} max={2_000_000}
                  />
                  <TokenLimitField
                    id="p-max-tokens" label={t("Output cap (max tokens)")}
                    badge={Number(maxTokens) > 0 ? formatTokensShort(Number(maxTokens)) : t("Provider default")}
                    value={maxTokens} onChange={(v) => patch({ maxTokens: v })} presets={OUTPUT_TOKEN_PRESETS}
                    placeholder="0" step={1024} zeroLabel={t("Auto")}
                  />
                </div>

                {format === "openai" && (
                  <div className="flex items-center justify-between gap-4 rounded-lg border bg-muted/25 p-3">
                    <div className="grid gap-0.5">
                      <Label className="text-xs font-medium">{t("Cap field name")}</Label>
                      <p className="text-muted-foreground text-xs">{getMaxTokensFieldHint("openai")}</p>
                    </div>
                    <Select value={maxTokensField} onValueChange={(v) => patch({ maxTokensField: v })}>
                      <SelectTrigger className="w-52 shrink-0"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        {getMaxTokensFields().map((o) => <SelectItem key={o.value} value={o.value}>{o.label}</SelectItem>)}
                      </SelectContent>
                    </Select>
                  </div>
                )}
              </CollapsibleContent>
            </Collapsible>
          </section>

          {/* Step 3: Reasoning */}
          <section className="grid gap-3 border-t pt-4">
            <StepBadge step={3} title={t("Reasoning level")} />
            <fieldset className="grid gap-2 border-0 p-0">
              <legend className="sr-only">{t("Reasoning level")}</legend>
              <SegmentGroup
                options={getSimpleReasoningOptions()} value={activeSimpleReasoning} onChange={selectSimpleReasoning}
                gridCls="grid-cols-3 sm:grid-cols-6" supportedSet={supportedReasoningSet} activeRing
              />
              <p className="text-muted-foreground text-xs">
                {t("Higher levels think deeper before answering (better for complex findings, slightly slower). Unsupported levels for this model are disabled automatically.")}
              </p>
            </fieldset>

            <Collapsible open={fineTuneOpen} onOpenChange={setFineTuneOpen}>
              <CollapsibleTrigger asChild>
                <button type="button" aria-expanded={fineTuneOpen} className="inline-flex items-center gap-1 text-muted-foreground text-xs hover:text-foreground">
                  <ChevronDownIcon className={cn("size-3.5 transition-transform duration-150", fineTuneOpen && "rotate-180")} />
                  {t("Fine-tune thinking parameters")}
                </button>
              </CollapsibleTrigger>
              <CollapsibleContent className="mt-2 grid gap-3.5 rounded-lg border bg-muted/20 p-3">
                <FormField label={t("Thinking switch · thinking.type")}>
                  <SegmentGroup options={getThinkingTypes()} value={thinkingType} onChange={(v) => patch({ thinkingType: v })} gridCls="grid-cols-2 sm:grid-cols-4" />
                </FormField>
                {thinkingType === "enabled" && (
                  <FormField htmlFor="llm-thinking-budget" label={t("Thinking budget · budget_tokens")}>
                    <Input id="llm-thinking-budget" type="number" min={0} step={1024} value={thinkingBudget} onChange={(e) => patch({ thinkingBudget: e.target.value })} placeholder="10000" className="h-8 font-mono text-xs" />
                  </FormField>
                )}
                <FormField label={t("Thinking display")}>
                  <SegmentGroup options={getThinkingDisplayOptions()} value={thinkingDisplay} onChange={(v) => patch({ thinkingDisplay: v })} gridCls="grid-cols-3" />
                </FormField>
                <FormField label={t("Thinking effort · reasoning_effort")}>
                  <SegmentGroup options={getEffortLevels()} value={effort} onChange={(v) => patch({ effort: v })} gridCls="grid-cols-3 sm:grid-cols-6" />
                </FormField>
              </CollapsibleContent>
            </Collapsible>
          </section>

          {/* Advanced */}
          <Collapsible open={advancedOpen} onOpenChange={setAdvancedOpen} className="border-t pt-4">
            <CollapsibleTrigger asChild>
              <button type="button" aria-expanded={advancedOpen} className="flex w-full items-center justify-between rounded-lg border bg-muted/25 px-3.5 py-2.5 text-left transition-colors hover:bg-muted/50">
                <span className="flex items-center gap-2 font-medium text-sm">
                  <SlidersHorizontalIcon className="size-4 text-muted-foreground" />
                  {t("Pool, network & retry overrides")}
                </span>
                <ChevronDownIcon className={cn("size-4 text-muted-foreground transition-transform duration-200", advancedOpen && "rotate-180")} />
              </button>
            </CollapsibleTrigger>
            <CollapsibleContent className="pt-3">
              <div className="grid gap-4">
                <div className="grid gap-3 rounded-lg border p-3">
                  <div className="flex items-center justify-between gap-4">
                    <div className="grid gap-0.5">
                      <Label htmlFor="p-priority" className="text-sm">{t("Pool priority")}</Label>
                      <p className="text-muted-foreground text-xs">
                        {t("Higher numbers are picked first; the active profile is always first regardless of this value. Profiles with equal priority take turns leading, spreading quota naturally.")}
                      </p>
                    </div>
                    <Input id="p-priority" type="number" className="w-24 shrink-0" value={priority} onChange={(e) => patch({ priority: e.target.value })} />
                  </div>
                  <SwitchField
                    className="border-t pt-3" checked={poolExclude} onCheckedChange={(v) => patch({ poolExclude: v })}
                    label={t("Exclude from failover pool")}
                    description={t("Never use this model as an automatic backup when another model fails. You can still assign it manually to a specific role or task — useful for expensive models.")}
                  />
                  <SwitchField
                    className="border-t pt-3" checked={streaming} onCheckedChange={(v) => patch({ streaming: v })}
                    label={t("Streaming output")}
                    description={t("On by default: shows output live as the model generates it. Turn off to wait for the full response at once — useful if a custom gateway breaks streaming or drops reasoning output.")}
                  />
                </div>

                <div className="grid gap-3 sm:grid-cols-2">
                  <FormField htmlFor="p-rps" label={t("Rate limit per second")}>
                    <Input id="p-rps" type="number" min={0} value={rps} onChange={(e) => patch({ rps: e.target.value })} />
                  </FormField>
                  <FormField htmlFor="p-rpm" label={t("Rate limit per minute")}>
                    <Input id="p-rpm" type="number" min={0} value={rpm} onChange={(e) => patch({ rpm: e.target.value })} />
                  </FormField>
                </div>

                <FormField
                  htmlFor="p-proxy" label={t("Proxy (optional)")}
                  description={t("Only outbound LLM requests go through this proxy; http/https/socks5 are supported, optionally with credentials (e.g. socks5://user:pass@host:port — URL-encode the password if it contains special characters). Leave empty for no proxy (direct connection).")}
                >
                  <Input
                    id="p-proxy" className="font-mono text-xs" placeholder="socks5://user:pass@127.0.0.1:1080 · http://127.0.0.1:8080"
                    value={proxy} onChange={(e) => { clearFetchedModels(); patch({ proxy: e.target.value }); }}
                  />
                </FormField>

                <FormField
                  htmlFor="p-session-header" label={t("Custom session header (optional)")}
                  description={rich(t("Once a header name is set, every request carries this HTTP header, with the value filled in automatically as the <b>current session's session id</b> (chat sessions like conv-12, workers like exp3-worker-i87). Meant for gateways that do prompt caching / sticky routing on a session-id header; stable across turns of one session, distinct across sessions. Leave empty to not send it."))}
                >
                  <Input id="p-session-header" className="font-mono text-xs" placeholder={t("e.g. x-session-id (empty = not sent)")} value={sessionHeaderKey} onChange={(e) => patch({ sessionHeaderKey: e.target.value })} />
                </FormField>

                <FormField
                  htmlFor="p-user-agent" label={t("Custom User-Agent (optional)")}
                  description={rich(t("Overrides the <b>User-Agent</b> header on every outbound LLM request. Useful for gateways that route or allow-list by User-Agent. Leave empty to keep the default User-Agent unchanged."))}
                >
                  <Input id="p-user-agent" className="font-mono text-xs" placeholder={t("e.g. my-app/1.0 (empty = default UA)")} value={userAgent} onChange={(e) => patch({ userAgent: e.target.value })} />
                </FormField>

                <ProfileRetryFields value={retry} onChange={(v) => patch({ retry: v })} />
              </div>
            </CollapsibleContent>
          </Collapsible>
        </div>

        {/* Connection test status banner */}
        <div role="status" aria-live="polite" className="px-5">
          {testState.status === "testing" && (
            <div className="mb-2 flex items-center gap-2 rounded-lg border bg-muted/40 px-3 py-2 text-xs">
              <Loader2Icon className="size-3.5 shrink-0 animate-spin text-primary" />
              <span>{t("Testing connection…")}</span>
            </div>
          )}
          {testState.status === "ok" && (
            <div className="mb-2 flex items-start gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-emerald-700 text-xs dark:text-emerald-300">
              <CheckCircle2Icon className="mt-0.5 size-3.5 shrink-0" />
              <div className="min-w-0 flex-1">
                <p className="font-medium">{t("Connected · {latency}ms · {model}", { latency: testState.latencyMs ?? "?", model: testState.model })}</p>
                {testState.reply && <p className="mt-0.5 truncate opacity-85">{t("Reply: {reply}", { reply: testState.reply })}</p>}
              </div>
            </div>
          )}
          {testState.status === "error" && (
            <LLMErrorDiagnostic
              key={testState.rawError} raw={testState.rawError} provider={format} className="mb-2"
              extraActions={testState.suggestedField !== undefined ? (() => {
                const isComp = testState.suggestedField === "max_completion_tokens";
                const fieldLabel = isComp ? "max_completion_tokens" : "max_tokens";
                return (
                  <Button
                    type="button" size="sm" variant="secondary" className="h-6 px-2 text-[11px]"
                    onClick={() => {
                      patch({ maxTokensField: isComp ? "max_completion_tokens" : NONE });
                      setLimitsOpen(true);
                      toast.success(t("Cap field switched to {field}; test again.", { field: fieldLabel }));
                    }}
                  >
                    {t("Use {field}", { field: fieldLabel })}
                  </Button>
                );
              })() : undefined}
            />
          )}
        </div>

        {/* Sticky Footer */}
        <div className="flex flex-wrap items-center gap-2 border-t bg-background/95 px-5 py-3">
          <Button type="button" variant="outline" onClick={() => void testConnection()} disabled={testState.status === "testing"}>
            {testState.status === "testing" ? <Loader2Icon className="animate-spin" /> : <PlugZapIcon />}
            {testState.status === "testing" ? t("Testing…") : t("Test connection")}
          </Button>
          {isBatchCreate ? (
            <Button type="button" onClick={() => void save()} disabled={saving} className="flex-1">
              {saving ? <Loader2Icon className="animate-spin" /> : <PlusIcon />}
              {t("Create {count} models", { count: batchModels.length })}
            </Button>
          ) : isNew && profiles.length > 0 ? (
            <>
              <Button type="button" variant="secondary" onClick={() => void save({ activateAfter: false })} disabled={saving}>
                {saving ? <Loader2Icon className="animate-spin" /> : <PlusIcon />}{t("Create")}
              </Button>
              <Button type="button" onClick={() => void save({ activateAfter: true })} disabled={saving} className="flex-1">
                {saving ? <Loader2Icon className="animate-spin" /> : <StarIcon />}{t("Create & activate")}
              </Button>
            </>
          ) : (
            <Button type="button" onClick={() => void save({ activateAfter: isNew })} disabled={saving} className="flex-1">
              {saving ? <Loader2Icon className="animate-spin" /> : isNew ? <StarIcon /> : <SaveIcon />}
              {isNew ? t("Create & activate") : t("Save")}
            </Button>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}
