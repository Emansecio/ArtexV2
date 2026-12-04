"use client";

import * as React from "react";

import {
  CheckCircle2Icon,
  CheckIcon,
  ChevronDownIcon,
  ExternalLinkIcon,
  EyeIcon,
  EyeOffIcon,
  KeyRoundIcon,
  LayersIcon,
  Loader2Icon,
  LogInIcon,
  LogOutIcon,
  PlugZapIcon,
  PlusIcon,
  RefreshCwIcon,
  SaveIcon,
  SearchIcon,
  SlidersHorizontalIcon,
  SparklesIcon,
  StarIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { LLMErrorDiagnostic } from "@/components/llm-error-diagnostic";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type {
  LLMPoolMember,
  LLMProfile,
  LLMRetryOverride,
  ModelDetail,
  OAuthProviderStatus,
  OllamaStatus,
} from "@/lib/types";
import { cn } from "@/lib/utils";

import {
  applySimpleReasoningLevel,
  buildTestConfigSig,
  CONTEXT_TOKEN_PRESETS,
  deriveSimpleReasoningLevel,
  findReusableSiblingProfile,
  formatTokensShort,
  fromStore,
  getEffortLevels,
  getMaxTokensFieldHint,
  getMaxTokensFields,
  getProviderGroups,
  getProviders,
  getSimpleReasoningOptions,
  getThinkingDisplayOptions,
  getThinkingTypes,
  isMaskedSecretValue,
  NONE,
  normalizeFormat,
  OUTPUT_TOKEN_PRESETS,
  type ProfileFormat,
  providerConnectionState,
  providerMeta,
  resolveDuplicateSourceReuse,
  rich,
  sameApiKeyScope,
  type SimpleReasoningLevel,
  supportedSimpleReasoningLevels,
  thinkingTypeMatchesDetected,
  toStore,
} from "./llm-helpers";
import { ProviderIcon } from "./provider-icons";
import { ProfileRetryFields, ZERO_OVERRIDE } from "./retry-panel";

type InlineTestState =
  | { status: "idle" }
  | { status: "testing" }
  | { status: "ok"; latencyMs?: number; model: string; reply?: string }
  | { status: "error"; rawError: string; suggestedField?: string };

function detectedContextTokens(detail?: ModelDetail): number {
  if (!detail) return 0;
  if (detail.context_window && detail.context_window > 0) return detail.context_window;
  if (detail.context_window_k && detail.context_window_k > 0) return detail.context_window_k * 1000;
  return 0;
}

function StepBadge({ step, title }: { step: number; title: string }) {
  return (
    <div className="flex items-center gap-2">
      <span className="flex size-5 shrink-0 items-center justify-center rounded-full bg-primary/10 font-mono font-semibold text-primary text-xs">
        {step}
      </span>
      <h3 className="font-medium text-sm tracking-tight">{title}</h3>
    </div>
  );
}

export function ProfileEditorSheet({
  profile,
  duplicateFrom = null,
  open,
  onOpenChange,
  onSaved,
  oauthMap,
  onReloadOAuth,
  onPollOAuth,
  profiles = [],
  healthMap = new Map(),
  ollamaStatus = null,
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

  const [name, setName] = React.useState("");
  const [format, setFormat] = React.useState<ProfileFormat>("anthropic");
  const [model, setModel] = React.useState("");
  const [batchMode, setBatchMode] = React.useState(false);
  const [batchModels, setBatchModels] = React.useState<string[]>([]);
  const [baseUrl, setBaseUrl] = React.useState("");
  const [proxy, setProxy] = React.useState("");
  const [apiKey, setApiKey] = React.useState("");
  const [showApiKey, setShowApiKey] = React.useState(false);
  const [keyHint, setKeyHint] = React.useState("");
  const [rps, setRps] = React.useState("0");
  const [rpm, setRpm] = React.useState("0");
  const [cw, setCw] = React.useState("0");
  const [thinkingType, setThinkingType] = React.useState(NONE);
  const [thinkingBudget, setThinkingBudget] = React.useState("");
  const [thinkingDisplay, setThinkingDisplay] = React.useState(NONE);
  const [effort, setEffort] = React.useState(NONE);
  const [priority, setPriority] = React.useState("0");
  const [poolExclude, setPoolExclude] = React.useState(false);
  const [streaming, setStreaming] = React.useState(true);
  const [maxTokens, setMaxTokens] = React.useState("0");
  const [maxTokensField, setMaxTokensField] = React.useState(NONE);
  const [sessionHeaderKey, setSessionHeaderKey] = React.useState("");
  const [userAgent, setUserAgent] = React.useState("");
  const [retry, setRetry] = React.useState<LLMRetryOverride>(ZERO_OVERRIDE);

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

  // Post-interaction validation state (shown on blur/submit, cleared on edit)
  const [touchedName, setTouchedName] = React.useState(false);
  const [touchedModel, setTouchedModel] = React.useState(false);
  const [touchedApiKey, setTouchedApiKey] = React.useState(false);
  const [submittedOnce, setSubmittedOnce] = React.useState(false);

  const nameInputRef = React.useRef<HTMLInputElement>(null);
  const modelInputRef = React.useRef<HTMLInputElement>(null);
  const apiKeyInputRef = React.useRef<HTMLInputElement>(null);
  const autoNameRef = React.useRef("");
  const fetchSeqRef = React.useRef(0);
  const testSeqRef = React.useRef(0);

  React.useEffect(() => {
    return () => {
      testSeqRef.current++;
    };
  }, []);

  const clearFetchedModels = React.useCallback(() => {
    fetchSeqRef.current++;
    setLoadingModels(false);
    setModels([]);
    setModelDetails(new Map());
    setFilteredCount(0);
    setIncludeAllModels(false);
    setLookedUpDetail(null);
    setModelQuery("");
    setBatchModels([]);
  }, []);

  const activeSyncKey = open
    ? profile
      ? `edit:${profile.id}:${profile.format}:${profile.base_url ?? ""}:${profile.proxy ?? ""}`
      : duplicateFrom
        ? `dup:${duplicateFrom.id}:${duplicateFrom.format}:${duplicateFrom.base_url ?? ""}:${duplicateFrom.proxy ?? ""}`
        : "new"
    : "";

  React.useEffect(() => {
    if (!open) {
      clearFetchedModels();
      testSeqRef.current++;
      setSyncedKey("");
      setBaseUrl("");
      setProxy("");
      setApiKey("");
      setShowApiKey(false);
      setTestState({ status: "idle" });
      setBatchMode(false);
      setBatchModels([]);
      return;
    }
    clearFetchedModels();
    testSeqRef.current++;
    const seed = profile ?? duplicateFrom;
    const initFormat = normalizeFormat(seed?.format);
    setName(profile?.name ?? "");
    autoNameRef.current = "";
    setFormat(initFormat);
    setModel(profile?.model ?? "");
    setBatchMode(false);
    setBatchModels([]);
    setBaseUrl(seed?.base_url ?? "");
    setProxy(seed?.proxy ?? "");
    setRps(String(seed?.rate_per_second ?? 0));
    setRpm(String(seed?.rate_per_minute ?? 0));
    setCw(seed?.context_window_k ? String(seed.context_window_k * 1000) : "0");
    setThinkingType(fromStore(seed?.thinking_type));
    setThinkingBudget(seed?.thinking_budget ? String(seed.thinking_budget) : "");
    setThinkingDisplay(fromStore(seed?.thinking_display));
    setEffort(fromStore(seed?.reasoning_effort));
    setPriority(String(profile?.priority ?? 0));
    setPoolExclude(seed?.pool_exclude ?? false);
    setStreaming(seed?.streaming ?? true);
    setMaxTokens(String(seed?.max_tokens ?? 0));
    setMaxTokensField(fromStore(seed?.max_tokens_field));
    setSessionHeaderKey(seed?.session_header_key ?? "");
    setUserAgent(seed?.user_agent ?? "");
    setRetry(seed?.retry ?? ZERO_OVERRIDE);
    setApiKey("");
    setShowApiKey(false);
    setKeyHint(seed?.api_key_hint ?? "");
    setManualCode("");
    setManualOpen(false);
    setLimitsOpen(Boolean((seed?.base_url ?? "").trim()) || initFormat === "ollama");
    setFineTuneOpen(false);
    setAdvancedOpen(false);
    setTestState({ status: "idle" });
    setTouchedName(false);
    setTouchedModel(false);
    setTouchedApiKey(false);
    setSubmittedOnce(false);
    setSyncedKey(activeSyncKey);
  }, [open, profile, duplicateFrom, activeSyncKey, clearFetchedModels]);

  const providers = getProviders();
  const providerGroups = getProviderGroups();
  const thinkingTypes = getThinkingTypes();
  const thinkingDisplayOptions = getThinkingDisplayOptions();
  const effortLevels = getEffortLevels();
  const maxTokensFields = getMaxTokensFields();
  const simpleReasoningOptions = getSimpleReasoningOptions();
  const meta = providerMeta(format);
  const oauthProv = meta.oauthProvider ?? null;
  const oauthStatus = oauthProv ? oauthMap.get(oauthProv) : undefined;
  const effectiveBaseUrl = oauthProv ? "" : baseUrl.trim();
  const effectiveApiKey = oauthProv ? "" : apiKey;
  const pollOAuth = onPollOAuth ?? onReloadOAuth;

  const canReuseStoredKey =
    !isNew &&
    Boolean(keyHint) &&
    !oauthProv &&
    sameApiKeyScope(normalizeFormat(profile?.format), profile?.base_url, format, effectiveBaseUrl);

  const { canReuseSourceKey, effectiveProfileId, sourceProfileId } = resolveDuplicateSourceReuse({
    profileId: profile?.id,
    duplicateFrom: duplicateFrom
      ? { id: duplicateFrom.id, format: normalizeFormat(duplicateFrom.format), base_url: duplicateFrom.base_url }
      : null,
    format,
    effectiveBaseUrl,
    effectiveApiKey,
    proxy,
    keyHint,
    isOAuth: Boolean(oauthProv),
  });

  const reusableSibling = React.useMemo(
    () =>
      !canReuseStoredKey && !canReuseSourceKey
        ? findReusableSiblingProfile(profiles, {
            format,
            effectiveBaseUrl,
            proxy,
            excludeProfileId: profile?.id ?? null,
            isOAuth: Boolean(oauthProv),
          })
        : null,
    [canReuseStoredKey, canReuseSourceKey, profiles, format, effectiveBaseUrl, proxy, profile?.id, oauthProv],
  );
  const needsApiKeyInput =
    !oauthProv && format !== "ollama" && !canReuseStoredKey && !canReuseSourceKey && !reusableSibling;
  const apiKeyInvalid = needsApiKeyInput && (touchedApiKey || submittedOnce) && !effectiveApiKey.trim();

  // Reset inline connection test banner when credentials, headers, or model tuning change.
  const testConfigSig = buildTestConfigSig({
    format,
    model,
    effectiveBaseUrl,
    effectiveApiKey,
    proxy,
    thinkingType,
    thinkingBudget,
    thinkingDisplay,
    effort,
    maxTokensField,
    streaming,
    sessionHeaderKey,
    userAgent,
  });
  const prevTestConfigSigRef = React.useRef(testConfigSig);
  React.useEffect(() => {
    if (prevTestConfigSigRef.current === testConfigSig) return;
    prevTestConfigSigRef.current = testConfigSig;
    testSeqRef.current++;
    setTestState((prev) => (prev.status === "idle" ? prev : { status: "idle" }));
  }, [testConfigSig]);

  // Poll OAuth status while a browser login is pending in this drawer.
  React.useEffect(() => {
    if (!open || !oauthProv || !oauthStatus?.pending) return;
    const timer = window.setInterval(() => void pollOAuth(), 2000);
    return () => window.clearInterval(timer);
  }, [open, oauthProv, oauthStatus?.pending, pollOAuth]);

  async function startOAuth() {
    if (!oauthProv || oauthBusy) return;
    setOauthBusy(true);
    try {
      const res = await api.startLLMOAuth(oauthProv);
      if (res?.browser_opened_by_cli) {
        toast.info(t("Claude Code opened your browser — finish sign-in there and ARTEX will connect automatically."));
        await pollOAuth();
        return;
      }
      if (!res?.auth_url) {
        toast.error(t("OAuth sign-in requires the ArtexV2 backend server to be running."));
        return;
      }
      window.open(res.auth_url, "_blank", "noopener,noreferrer");
      if (res.manual_required) {
        setManualOpen(true);
        toast.info(
          t("Complete Google sign-in in the browser tab, then paste the authorization code or callback URL below."),
        );
      } else {
        toast.info(t("Complete sign-in in the browser tab that just opened."));
      }
      await pollOAuth();
    } catch (e) {
      toast.error(t("OAuth sign-in failed: {error}", { error: (e as Error).message }));
    } finally {
      setOauthBusy(false);
    }
  }

  async function submitManualOAuth() {
    if (!oauthProv || !manualCode.trim() || oauthBusy) return;
    setOauthBusy(true);
    try {
      await api.completeLLMOAuth(oauthProv, manualCode.trim());
      setManualCode("");
      setManualOpen(false);
      await onReloadOAuth();
      toast.success(t("OAuth account connected"));
    } catch (e) {
      toast.error(t("OAuth sign-in failed: {error}", { error: (e as Error).message }));
    } finally {
      setOauthBusy(false);
    }
  }

  async function disconnectOAuth() {
    if (!oauthProv || oauthBusy) return;
    setOauthBusy(true);
    try {
      await api.logoutLLMOAuth(oauthProv);
      clearFetchedModels();
      await onReloadOAuth();
      toast.success(t("OAuth account disconnected"));
    } catch (e) {
      toast.error(t("Failed to disconnect: {error}", { error: (e as Error).message }));
    } finally {
      setOauthBusy(false);
    }
  }

  const existingModelsForFormat = React.useMemo(() => {
    const set = new Set<string>();
    for (const p of profiles) {
      if (normalizeFormat(p.format) === format && p.id !== profile?.id) {
        set.add(p.model.toLowerCase());
      }
    }
    return set;
  }, [profiles, format, profile?.id]);

  const filteredModels = React.useMemo(() => {
    const q = modelQuery.trim().toLowerCase();
    if (!q) return models;
    return models.filter((m) => {
      const d = modelDetails.get(m);
      return m.toLowerCase().includes(q) || (d?.label?.toLowerCase().includes(q) ?? false);
    });
  }, [models, modelQuery, modelDetails]);

  const quickPickModels = React.useMemo(() => {
    if (models.length === 0) return [];
    const unsaved = models.filter((m) => !existingModelsForFormat.has(m.toLowerCase()));
    const pool = unsaved.length > 0 ? unsaved : models;
    return pool.slice(0, 6);
  }, [models, existingModelsForFormat]);

  const loadModels = React.useCallback(
    async (opts?: { silent?: boolean; force?: boolean; includeAll?: boolean }) => {
      const silent = opts?.silent ?? false;
      const force = opts?.force ?? false;
      const incAll = opts?.includeAll ?? includeAllModels;
      const seq = ++fetchSeqRef.current;
      setLoadingModels(true);
      if (!silent) {
        setModelQuery("");
      }
      try {
        const r = await api.fetchLLMModels(format, effectiveBaseUrl, effectiveApiKey, proxy, effectiveProfileId, {
          force,
          include_all: incAll,
        });
        if (seq !== fetchSeqRef.current) return;
        if (r.ok && r.models && r.models.length > 0) {
          setModels(r.models);
          setFilteredCount(r.filtered_count ?? 0);
          setIncludeAllModels(incAll);
          const detailMap = new Map<string, ModelDetail>();
          for (const d of r.model_details ?? []) {
            detailMap.set(d.id, d);
          }
          setModelDetails(detailMap);
          if (!silent) {
            toast.success(t("Loaded {count} models", { count: r.models.length }));
          }
        } else if (!silent) {
          toast.error(t("Failed to load models: {error}", { error: r.error ?? t("no models returned") }));
        }
      } catch (e) {
        if (seq !== fetchSeqRef.current) return;
        if (!silent) {
          toast.error(t("Error loading models: {error}", { error: (e as Error).message }));
        }
      } finally {
        if (seq === fetchSeqRef.current) {
          setLoadingModels(false);
        }
      }
    },
    [format, effectiveBaseUrl, effectiveApiKey, proxy, effectiveProfileId, includeAllModels],
  );

  const loadModelsRef = React.useRef(loadModels);
  loadModelsRef.current = loadModels;

  // Automatically fetch available models in the background when a ready provider is active.
  const canAutoFetch =
    open &&
    (Boolean(oauthProv && oauthStatus?.connected) ||
      (format === "ollama" && ollamaStatus?.state === "connected") ||
      format === "opencode-zen" ||
      format === "opencode-go" ||
      Boolean(canReuseStoredKey) ||
      Boolean(canReuseSourceKey) ||
      Boolean(reusableSibling));

  const autoFetchTriggerKey = canAutoFetch
    ? `${syncedKey}|${activeSyncKey}|${format}|${oauthStatus?.connected ? 1 : 0}|${ollamaStatus?.state ?? ""}|${profile?.id ?? ""}|${duplicateFrom?.id ?? ""}`
    : "";

  React.useEffect(() => {
    if (!autoFetchTriggerKey || syncedKey !== activeSyncKey) return;
    void loadModelsRef.current({ silent: true });
  }, [autoFetchTriggerKey, syncedKey, activeSyncKey]);

  // Auto-fetch models shortly after pasting/entering a new API key.
  const keyAutoFetchSig =
    open && syncedKey === activeSyncKey && !oauthProv && effectiveApiKey.trim().length >= 8
      ? `${format}|${effectiveBaseUrl}|${effectiveApiKey.trim()}`
      : "";

  React.useEffect(() => {
    if (!keyAutoFetchSig) return;
    const timer = window.setTimeout(() => {
      void loadModelsRef.current({ silent: true });
    }, 600);
    return () => window.clearTimeout(timer);
  }, [keyAutoFetchSig]);

  // Debounced spec lookup for typed model IDs not yet present in the fetched list.
  React.useEffect(() => {
    if (!open) return;
    const trimmed = model.trim();
    if (!trimmed) {
      setLookedUpDetail(null);
      return;
    }
    if (modelDetails.has(trimmed)) {
      setLookedUpDetail(null);
      return;
    }
    let cancelled = false;
    const timer = window.setTimeout(() => {
      void api
        .lookupLLMModelSpec(format, trimmed, {
          base_url: effectiveBaseUrl,
          proxy,
          api_key: effectiveApiKey,
          profile_id: effectiveProfileId,
        })
        .then((res) => {
          if (cancelled) return;
          if (res.ok && res.found && res.detail) {
            setLookedUpDetail(res.detail);
          } else {
            setLookedUpDetail(null);
          }
        })
        .catch(() => {
          if (!cancelled) setLookedUpDetail(null);
        });
    }, 300);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [open, format, model, modelDetails, effectiveBaseUrl, proxy, effectiveApiKey, effectiveProfileId]);

  const selectedModelDetail = React.useMemo(() => {
    const trimmed = model.trim();
    if (!trimmed) return undefined;
    const exact = modelDetails.get(trimmed);
    if (exact) return exact;
    if (lookedUpDetail && lookedUpDetail.id.toLowerCase() === trimmed.toLowerCase()) {
      return lookedUpDetail;
    }
    return undefined;
  }, [model, modelDetails, lookedUpDetail]);

  function applyModelDetail(detail: ModelDetail, opts?: { notify?: boolean }) {
    const ctxTokens = detectedContextTokens(detail);
    if (ctxTokens > 0) {
      setCw(String(ctxTokens));
    }
    if (detail.max_output_tokens && detail.max_output_tokens > 0) {
      setMaxTokens(String(detail.max_output_tokens));
    }
    if (format === "openai") {
      setMaxTokensField(detail.max_tokens_field ? detail.max_tokens_field : NONE);
    }
    const authoritative = detail.source === "models.dev" || detail.source === "known" || detail.source === "api";
    if (detail.thinking_type) {
      setThinkingType(detail.thinking_type);
    } else if (authoritative) {
      setThinkingType(NONE);
    }
    if (detail.reasoning_levels && detail.reasoning_levels.length > 0) {
      if (effort === NONE) {
        if (detail.default_reasoning_effort && detail.reasoning_levels.includes(detail.default_reasoning_effort)) {
          setEffort(detail.default_reasoning_effort);
        }
      } else if (!detail.reasoning_levels.includes(effort)) {
        setEffort(
          detail.default_reasoning_effort && detail.reasoning_levels.includes(detail.default_reasoning_effort)
            ? detail.default_reasoning_effort
            : detail.reasoning_levels.includes("high")
              ? "high"
              : detail.reasoning_levels[0],
        );
      }
    } else if (authoritative) {
      setEffort(NONE);
    }
    if (isNew && (!name.trim() || name.trim() === autoNameRef.current)) {
      const displayLabel = detail.label?.trim() ? detail.label : detail.id;
      const suggested = `${meta.shortLabel} · ${displayLabel}`;
      autoNameRef.current = suggested;
      setName(suggested);
    }
    if (opts?.notify) {
      toast.success(t("Applied auto-detected defaults for {model}", { model: detail.id }));
    }
  }

  function applySelectedModel(selectedId: string) {
    setModel(selectedId);
    setTouchedModel(false);
    const detail = modelDetails.get(selectedId);
    if (detail) {
      applyModelDetail(detail);
    } else if (isNew && (!name.trim() || name.trim() === autoNameRef.current)) {
      const suggested = `${meta.shortLabel} · ${selectedId}`;
      autoNameRef.current = suggested;
      setName(suggested);
    }
  }

  function toggleBatchModel(selectedId: string) {
    if (batchModels.includes(selectedId)) {
      setBatchModels((prev) => prev.filter((id) => id !== selectedId));
      return;
    }
    setBatchModels((prev) => (prev.includes(selectedId) ? prev : [...prev, selectedId]));
    if (!model.trim()) {
      applySelectedModel(selectedId);
    }
  }

  const activeSimpleReasoning = deriveSimpleReasoningLevel(thinkingType, effort, thinkingBudget);
  const supportedReasoningSet = React.useMemo(
    () => supportedSimpleReasoningLevels(format, selectedModelDetail),
    [format, selectedModelDetail],
  );

  function selectSimpleReasoning(level: SimpleReasoningLevel) {
    const mapped = applySimpleReasoningLevel(level, format, selectedModelDetail);
    setThinkingType(mapped.thinkingType);
    setEffort(mapped.effort);
    setThinkingBudget(mapped.thinkingBudget);
  }

  async function testConnection() {
    if (testState.status === "testing") return;
    const testModel = model.trim() || batchModels[0] || "";
    if (!testModel) {
      setSubmittedOnce(true);
      setTouchedModel(true);
      modelInputRef.current?.focus();
      return;
    }
    const seq = ++testSeqRef.current;
    setTestState({ status: "testing" });
    try {
      const r = await api.testLLM(
        format,
        testModel,
        effectiveBaseUrl,
        effectiveApiKey,
        proxy,
        toStore(thinkingType),
        toStore(effort),
        effectiveProfileId,
        streaming,
        sessionHeaderKey.trim(),
        userAgent.trim(),
        format === "openai" ? (maxTokensField === NONE ? "max_tokens" : maxTokensField) : "",
        thinkingType === "enabled" ? Math.max(0, Math.round(Number(thinkingBudget) || 0)) : 0,
        toStore(thinkingDisplay),
      );
      if (seq !== testSeqRef.current) return;
      if (r.ok) {
        setTestState({
          status: "ok",
          latencyMs: r.latency_ms,
          model: r.model ?? testModel,
          reply: r.reply,
        });
      } else {
        setTestState({
          status: "error",
          rawError: r.error ?? t("unknown"),
          suggestedField: format === "openai" ? r.suggested_fix?.max_tokens_field : undefined,
        });
      }
    } catch (e) {
      if (seq !== testSeqRef.current) return;
      setTestState({
        status: "error",
        rawError: (e as Error).message,
      });
    }
  }

  const isBatchCreate = isNew && batchMode && batchModels.length > 0;
  const nameInvalid = !isBatchCreate && (touchedName || submittedOnce) && !name.trim();
  const modelInvalid = !isBatchCreate && (touchedModel || submittedOnce) && !model.trim();

  async function save(opts?: { activateAfter?: boolean }) {
    if (saving) return;
    setSubmittedOnce(true);

    if (needsApiKeyInput && !effectiveApiKey.trim()) {
      setTouchedApiKey(true);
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
          const contextWindowK = detCtx === 0 ? 0 : Math.min(2000, Math.max(1, Math.round(detCtx / 1000)));
          const outCap = d?.max_output_tokens && d.max_output_tokens > 0 ? d.max_output_tokens : 0;
          const mappedReasoning =
            activeSimpleReasoning === "auto"
              ? {
                  thinkingType: d?.thinking_type ? d.thinking_type : NONE,
                  effort:
                    d?.default_reasoning_effort && d.reasoning_levels?.includes(d.default_reasoning_effort)
                      ? d.default_reasoning_effort
                      : NONE,
                  thinkingBudget: "",
                }
              : applySimpleReasoningLevel(activeSimpleReasoning, format, d);
          const displayLabel = d?.label?.trim() ? d.label : mid;
          const profileName = `${meta.shortLabel} · ${displayLabel}`;
          try {
            const { id } = await api.saveLLMProfile({
              ...(sourceProfileId !== undefined ? { source_profile_id: sourceProfileId } : {}),
              name: profileName,
              format,
              model: mid,
              base_url: effectiveBaseUrl,
              proxy: proxy.trim(),
              api_key: effectiveApiKey,
              rate_per_second: Number(rps) || 0,
              rate_per_minute: Number(rpm) || 0,
              context_window_k: contextWindowK,
              thinking_type: toStore(mappedReasoning.thinkingType),
              thinking_budget:
                mappedReasoning.thinkingType === "enabled"
                  ? Math.max(0, Math.round(Number(mappedReasoning.thinkingBudget) || 0))
                  : 0,
              thinking_display: toStore(thinkingDisplay),
              reasoning_effort: toStore(mappedReasoning.effort),
              priority: Number(priority) || 0,
              pool_exclude: poolExclude,
              streaming,
              max_tokens: outCap,
              max_tokens_field: format === "openai" ? (d?.max_tokens_field ?? "") : "",
              session_header_key: sessionHeaderKey.trim(),
              user_agent: userAgent.trim(),
              retry,
            });
            createdIds.push(String(id));
          } catch (e) {
            failed.push(mid);
            if (!firstErr) firstErr = (e as Error).message;
          }
        }
        if (createdIds.length > 0) {
          if (profiles.length === 0) {
            await api.activateLLMProfile(createdIds[0]).catch(() => {
              /* ignore auto-activate failure on first batch create */
            });
          }
          toast.success(
            failed.length > 0
              ? t("Created {created} model(s); {failed} failed", { created: createdIds.length, failed: failed.length })
              : t("Created {count} model profiles", { count: createdIds.length }),
          );
          await onSaved(createdIds[0]);
          onOpenChange(false);
        } else {
          toast.error(
            firstErr
              ? t("Failed to create selected models: {error}", { error: firstErr })
              : t("Failed to create selected models"),
          );
        }
      } finally {
        setSaving(false);
      }
      return;
    }

    if (!name.trim()) {
      setTouchedName(true);
      nameInputRef.current?.focus();
      return;
    }
    if (!model.trim()) {
      setTouchedModel(true);
      modelInputRef.current?.focus();
      return;
    }

    setSaving(true);
    try {
      const cwRaw = Math.max(0, Math.round(Number(cw) || 0));
      const contextWindowK = cwRaw === 0 ? 0 : Math.min(2000, Math.max(1, Math.round(cwRaw / 1000)));
      const { id } = await api.saveLLMProfile({
        ...(profile ? { id: Number(profile.id) } : {}),
        ...(sourceProfileId !== undefined ? { source_profile_id: sourceProfileId } : {}),
        name: name.trim(),
        format,
        model: model.trim(),
        base_url: effectiveBaseUrl,
        proxy: proxy.trim(),
        api_key: effectiveApiKey,
        rate_per_second: Number(rps) || 0,
        rate_per_minute: Number(rpm) || 0,
        context_window_k: contextWindowK,
        thinking_type: toStore(thinkingType),
        thinking_budget: thinkingType === "enabled" ? Math.max(0, Math.round(Number(thinkingBudget) || 0)) : 0,
        thinking_display: toStore(thinkingDisplay),
        reasoning_effort: toStore(effort),
        priority: Number(priority) || 0,
        pool_exclude: poolExclude,
        streaming,
        max_tokens: Math.max(0, Number(maxTokens) || 0),
        max_tokens_field: format === "openai" ? toStore(maxTokensField) : "",
        session_header_key: sessionHeaderKey.trim(),
        user_agent: userAgent.trim(),
        retry,
      });

      const shouldActivate = isNew && (Boolean(opts?.activateAfter) || profiles.length === 0);
      if (shouldActivate) {
        try {
          await api.activateLLMProfile(String(id));
          toast.success(t("Created and activated: {name}", { name: name.trim() }));
        } catch (activateErr) {
          toast.success(t("Created: {name}", { name: name.trim() }));
          toast.error(t("Activation failed: {error}", { error: (activateErr as Error).message }));
        }
      } else if (isNew) {
        toast.success(t("Created: {name}", { name: name.trim() }));
      } else {
        toast.success(
          profile?.is_default ? t("Saved; the active profile takes effect immediately, no restart needed") : t("Saved"),
        );
      }
      await onSaved(String(id));
      onOpenChange(false);
    } catch (e) {
      toast.error(t("Save failed: {error}", { error: (e as Error).message }));
    } finally {
      setSaving(false);
    }
  }

  const reuseBannerSource = canReuseSourceKey && duplicateFrom ? duplicateFrom : reusableSibling;
  let keyPlaceholder = "sk-…";
  if (format === "ollama") {
    keyPlaceholder = t("optional — a local Ollama server runs keyless");
  } else if (canReuseStoredKey) {
    keyPlaceholder = t("Set ({hint}); leave empty to keep it", { hint: keyHint });
  } else if (canReuseSourceKey && duplicateFrom) {
    keyPlaceholder = t("Reusing key from {name} ({hint})", { name: duplicateFrom.name, hint: keyHint });
  } else if (reusableSibling?.api_key_hint) {
    keyPlaceholder = t("Reusing key from {name} ({hint})", {
      name: reusableSibling.name,
      hint: reusableSibling.api_key_hint,
    });
  }

  const oauthSignInLabel = () => {
    switch (oauthProv) {
      case "chatgpt":
        return t("Sign in with ChatGPT");
      case "claude-cli":
        return t("Sign in with Claude Code");
      case "devin":
        return t("Sign in with Devin");
      case "antigravity-cli":
        return t("Sign in with Google");
      default:
        return t("Sign in");
    }
  };

  // Summary match state for auto-detected limits card
  const detectedSummary = React.useMemo(() => {
    if (!selectedModelDetail) return null;
    const detCtx = detectedContextTokens(selectedModelDetail);
    const detOut = selectedModelDetail.max_output_tokens ?? 0;
    if (detCtx <= 0 && detOut <= 0) return null;
    const curCtx = Math.round(Number(cw) || 0);
    const curOut = Math.round(Number(maxTokens) || 0);
    const ctxMatches = detCtx === 0 || Math.abs(curCtx - detCtx) < 1000;
    const outMatches = detOut === 0 || curOut === detOut;
    const authoritative =
      selectedModelDetail.source === "models.dev" ||
      selectedModelDetail.source === "known" ||
      selectedModelDetail.source === "api";
    const expectedField = selectedModelDetail.max_tokens_field || NONE;
    const fieldMatches =
      format !== "openai" ||
      (!authoritative && !selectedModelDetail.max_tokens_field) ||
      maxTokensField === expectedField;
    const thinkingMatches = thinkingTypeMatchesDetected(thinkingType, selectedModelDetail.thinking_type, authoritative);
    const effortMatches =
      !authoritative ||
      ((selectedModelDetail.reasoning_levels?.length ?? 0) > 0
        ? effort === NONE || selectedModelDetail.reasoning_levels!.includes(effort)
        : effort === NONE);
    return {
      detCtx,
      detOut,
      allMatch: ctxMatches && outMatches && fieldMatches && thinkingMatches && effortMatches,
      sourceLabel:
        selectedModelDetail.source === "api"
          ? t("Live API")
          : selectedModelDetail.source === "ollama"
            ? "Ollama"
            : selectedModelDetail.source === "models.dev"
              ? "models.dev"
              : t("Known spec"),
      hasPrice: (selectedModelDetail.price_input_per_m ?? 0) > 0 || (selectedModelDetail.price_output_per_m ?? 0) > 0,
    };
  }, [selectedModelDetail, cw, maxTokens, format, maxTokensField, thinkingType, effort]);

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent
        side="right"
        className="flex flex-col gap-0 p-0 data-[side=right]:min-w-[460px] data-[side=right]:sm:max-w-xl"
      >
        <SheetHeader className="border-b px-5 py-4">
          <SheetTitle className="flex items-center gap-2">
            {isDuplicating
              ? t("Duplicate from: {name}", { name: duplicateFrom?.name ?? "" })
              : isNew
                ? t("New model profile")
                : t("Edit: {name}", { name: profile?.name ?? "" })}
            {profile?.is_default && (
              <Badge variant="outline" className="border-amber-400/50 text-amber-500">
                {t("Active")}
              </Badge>
            )}
          </SheetTitle>
          <SheetDescription>
            {isDuplicating
              ? t("Pick another model using the same provider and credentials.")
              : isNew
                ? t("Choose a provider, select one or more models, and tune its reasoning level.")
                : t("Click save after editing; saving the active profile takes effect immediately for all agents.")}
          </SheetDescription>
        </SheetHeader>

        <div className="flex min-h-0 flex-1 flex-col gap-5 overflow-y-auto px-5 py-5">
          {/* Step 1: Provider (grouped by subscription / API key / local) */}
          <section className="grid gap-4">
            <StepBadge step={1} title={t("Provider")} />

            <div className="grid gap-3.5">
              {providerGroups.map((group) => {
                const groupProviders = providers.filter((p) => p.group === group.id);
                if (groupProviders.length === 0) return null;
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
                        const showConnectedPill =
                          conn.state === "connected" && (Boolean(p.oauthProvider) || p.id === "ollama");
                        return (
                          <button
                            key={p.id}
                            type="button"
                            aria-pressed={selected}
                            title={`${p.shortLabel} — ${conn.label}: ${conn.hint}`}
                            onClick={() => {
                              if (format !== p.id) {
                                clearFetchedModels();
                                setFormat(p.id);
                                setBaseUrl(
                                  sourceSeed && normalizeFormat(sourceSeed.format) === p.id && !p.oauthProvider
                                    ? (sourceSeed.base_url ?? "")
                                    : "",
                                );
                                if (isDuplicating && isMaskedSecretValue(proxy)) {
                                  setProxy("");
                                }
                                setLimitsOpen(p.id === "ollama");
                                setTouchedApiKey(false);
                                if (p.id !== "anthropic" && p.id !== "claude-cli") {
                                  setThinkingType(NONE);
                                }
                              }
                            }}
                            className={cn(
                              "group relative flex flex-col gap-1 rounded-xl border p-3 text-left transition-all duration-200",
                              selected
                                ? "border-primary bg-primary/5 shadow-xs ring-1 ring-primary/30"
                                : "border-border bg-card hover:border-foreground/25 hover:bg-muted/40",
                            )}
                          >
                            <div className="flex items-center justify-between gap-1.5">
                              <span
                                className={cn(
                                  "flex min-w-0 items-center gap-1.5 font-medium text-xs sm:text-sm",
                                  selected ? "text-foreground" : "text-foreground/85",
                                )}
                              >
                                <span
                                  className={cn(
                                    "shrink-0 transition-colors",
                                    selected ? "text-primary" : "text-muted-foreground",
                                  )}
                                >
                                  <ProviderIcon format={p.id} className="size-4" />
                                </span>
                                <span className="truncate">{p.shortLabel}</span>
                              </span>
                              <span className="flex shrink-0 items-center gap-1">
                                {showConnectedPill && (
                                  <Badge
                                    variant="outline"
                                    className="border-emerald-500/40 bg-emerald-500/10 px-1.5 py-0 text-[9px] font-medium text-emerald-600 dark:text-emerald-400"
                                  >
                                    {t("Connected")}
                                  </Badge>
                                )}
                                {selected && (
                                  <span className="flex size-4 items-center justify-center rounded-full bg-primary text-primary-foreground animate-in zoom-in-75 duration-150">
                                    <CheckIcon className="size-2.5" />
                                  </span>
                                )}
                                {!showConnectedPill && (
                                  <span
                                    role="img"
                                    aria-label={`${p.shortLabel}: ${conn.label}`}
                                    title={`${conn.label} — ${conn.hint}`}
                                    className={cn("inline-block size-2 shrink-0 rounded-full", conn.dotCls)}
                                  />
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

            {!oauthProv && (
              <div className="grid gap-1.5">
                <div className="flex items-center justify-between gap-2">
                  <Label htmlFor="p-api-key">
                    {format === "ollama" ? t("API Key (optional for Ollama)") : "API Key"}
                    {needsApiKeyInput && (
                      <span className="text-destructive" aria-hidden="true">
                        {" "}
                        *
                      </span>
                    )}
                  </Label>
                  {meta.keyPageUrl && (
                    <a
                      href={meta.keyPageUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 text-[11px] text-muted-foreground hover:text-foreground"
                    >
                      {t("Get key")} <ExternalLinkIcon className="size-2.5" />
                    </a>
                  )}
                </div>
                {reuseBannerSource && !apiKey.trim() && (
                  <div className="flex items-center gap-1.5 rounded-md border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1.5 text-emerald-700 text-xs dark:text-emerald-300">
                    <KeyRoundIcon className="size-3.5 shrink-0" />
                    <span>
                      {t("Reusing saved API key from {name} — leave empty to keep it.", {
                        name: reuseBannerSource.name,
                      })}
                    </span>
                  </div>
                )}
                <div className="relative">
                  <Input
                    ref={apiKeyInputRef}
                    id="p-api-key"
                    type={showApiKey ? "text" : "password"}
                    className={cn("pr-9 font-mono text-xs", apiKeyInvalid && "border-destructive")}
                    placeholder={keyPlaceholder}
                    value={apiKey}
                    onChange={(e) => {
                      setApiKey(e.target.value);
                      if (e.target.value.trim()) setTouchedApiKey(false);
                    }}
                    onBlur={() => setTouchedApiKey(true)}
                    aria-invalid={apiKeyInvalid}
                    aria-describedby={apiKeyInvalid ? "p-api-key-err" : undefined}
                    autoComplete="new-password"
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    data-1p-ignore="true"
                    data-lpignore="true"
                  />
                  <button
                    type="button"
                    aria-pressed={showApiKey}
                    aria-label={showApiKey ? t("Hide API key") : t("Show API key")}
                    title={showApiKey ? t("Hide API key") : t("Show API key")}
                    onClick={() => setShowApiKey((v) => !v)}
                    className="absolute inset-y-0 right-0 flex items-center px-2.5 text-muted-foreground transition-colors hover:text-foreground"
                  >
                    {showApiKey ? <EyeOffIcon className="size-3.5" /> : <EyeIcon className="size-3.5" />}
                  </button>
                </div>
                {apiKeyInvalid && (
                  <p id="p-api-key-err" className="text-destructive text-xs">
                    {t("Enter an API key for this provider.")}
                  </p>
                )}
              </div>
            )}

            {oauthProv && (
              <div className="grid gap-2.5 rounded-xl border bg-muted/25 p-3.5 animate-in fade-in-0 duration-150">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <KeyRoundIcon className="size-4 text-primary" />
                    <div>
                      <p className="font-medium text-sm">
                        {oauthStatus?.connected
                          ? t("Connected via OAuth")
                          : oauthStatus?.pending
                            ? t("Waiting for browser sign-in…")
                            : t("Subscription sign-in")}
                      </p>
                      <p className="text-muted-foreground text-xs">
                        {oauthStatus?.connected ? oauthStatus.account_hint || meta.shortLabel : meta.desc}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    {oauthStatus?.connected ? (
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={oauthBusy}
                        onClick={() => void disconnectOAuth()}
                      >
                        <LogOutIcon className="size-3.5" /> {t("Disconnect")}
                      </Button>
                    ) : (
                      <Button type="button" size="sm" disabled={oauthBusy} onClick={() => void startOAuth()}>
                        {oauthBusy || oauthStatus?.pending ? (
                          <Loader2Icon className="size-3.5 animate-spin" />
                        ) : (
                          <LogInIcon className="size-3.5" />
                        )}
                        {oauthSignInLabel()}
                      </Button>
                    )}
                  </div>
                </div>
                {oauthStatus?.last_error && (
                  <LLMErrorDiagnostic raw={oauthStatus.last_error} provider={format} compact />
                )}
                {!oauthStatus?.connected && oauthStatus?.pending && (
                  <div className="grid gap-1.5 border-t pt-2.5">
                    {oauthProv === "claude-cli" ? (
                      <p className="text-muted-foreground text-xs">
                        {t("Waiting for Claude Code CLI sign-in to complete in your browser…")}
                      </p>
                    ) : (
                      <>
                        <button
                          type="button"
                          className="text-left text-muted-foreground text-xs hover:text-foreground"
                          onClick={() => setManualOpen((v) => !v)}
                        >
                          {t("Using a remote browser? Paste redirect URL or code")}
                        </button>
                        {(manualOpen || oauthProv === "antigravity-cli") && (
                          <div className="flex gap-2">
                            <Input
                              className="h-8 font-mono text-xs"
                              placeholder={t("Paste redirect URL or authorization code…")}
                              value={manualCode}
                              onChange={(e) => setManualCode(e.target.value)}
                            />
                            <Button
                              type="button"
                              size="sm"
                              variant="secondary"
                              disabled={oauthBusy || !manualCode.trim()}
                              onClick={() => void submitManualOAuth()}
                            >
                              {t("Complete")}
                            </Button>
                          </div>
                        )}
                      </>
                    )}
                  </div>
                )}
              </div>
            )}
          </section>

          {/* Step 2: Model (quick chips, inline catalog, batch select, collapsible limits) */}
          <section className="grid gap-3.5 border-t pt-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <StepBadge step={2} title={t("Model")} />
              <div className="flex items-center gap-1.5">
                {isNew && models.length > 1 && (
                  <Button
                    type="button"
                    size="sm"
                    variant={batchMode ? "secondary" : "ghost"}
                    className="h-7 gap-1 px-2 text-xs"
                    aria-pressed={batchMode}
                    onClick={() => {
                      const next = !batchMode;
                      setBatchMode(next);
                      const trimmedModel = model.trim();
                      if (next) {
                        if (trimmedModel && !batchModels.includes(trimmedModel)) {
                          setBatchModels([trimmedModel]);
                        }
                      } else {
                        setBatchModels([]);
                      }
                    }}
                  >
                    <LayersIcon className="size-3.5" />
                    {batchMode ? t("Selected ({count})", { count: batchModels.length }) : t("Add multiple")}
                  </Button>
                )}
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="h-7 gap-1 px-2 text-xs"
                  disabled={loadingModels}
                  onClick={() => void loadModels({ silent: false, force: true })}
                  title={t("Refresh available models from the API")}
                >
                  {loadingModels ? (
                    <Loader2Icon className="size-3.5 animate-spin" />
                  ) : (
                    <RefreshCwIcon className="size-3.5" />
                  )}
                  {models.length > 0 ? t("Refresh") : t("Fetch models")}
                </Button>
              </div>
            </div>

            {/* Quick pick chips for popular models */}
            {quickPickModels.length > 0 && !batchMode && (
              <div className="grid gap-1.5">
                <span className="text-[11px] text-muted-foreground">{t("Quick picks")}</span>
                <div className="flex flex-wrap gap-1.5">
                  {quickPickModels.map((mid) => {
                    const d = modelDetails.get(mid);
                    const isPicked = model.trim() === mid;
                    const alreadySaved = existingModelsForFormat.has(mid.toLowerCase());
                    return (
                      <button
                        key={mid}
                        type="button"
                        aria-pressed={isPicked}
                        onClick={() => applySelectedModel(mid)}
                        className={cn(
                          "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs transition-colors",
                          isPicked
                            ? "border-primary bg-primary text-primary-foreground"
                            : "border-border bg-card text-foreground hover:border-foreground/30 hover:bg-muted/50",
                        )}
                      >
                        <span className="max-w-44 truncate font-medium">{d?.label || mid}</span>
                        {alreadySaved && !isPicked && (
                          <span className="rounded bg-muted px-1 text-[10px] text-muted-foreground">{t("Saved")}</span>
                        )}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Selected batch chips */}
            {batchMode && batchModels.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 rounded-lg border border-primary/25 bg-primary/[0.04] p-2.5">
                <span className="w-full text-[11px] font-medium text-primary">
                  {t("{count} models queued to create at once:", { count: batchModels.length })}
                </span>
                {batchModels.map((mid) => (
                  <Badge key={mid} variant="secondary" className="gap-1 pr-1 font-mono text-[11px]">
                    {mid}
                    <button
                      type="button"
                      aria-label={t("Remove {model}", { model: mid })}
                      onClick={() => toggleBatchModel(mid)}
                      className="rounded-full p-0.5 hover:bg-foreground/10"
                    >
                      <XIcon className="size-2.5" />
                    </button>
                  </Badge>
                ))}
              </div>
            )}

            {/* Inline searchable catalog */}
            {models.length > 0 && (
              <div className="overflow-hidden rounded-xl border bg-card">
                <div className="flex items-center gap-2 border-b px-2.5 py-1.5">
                  <SearchIcon className="size-3.5 shrink-0 text-muted-foreground" />
                  <Input
                    className="h-7 border-0 px-0 text-xs shadow-none focus-visible:ring-0 dark:bg-transparent"
                    placeholder={t("Filter {count} available models…", { count: models.length })}
                    value={modelQuery}
                    onChange={(e) => setModelQuery(e.target.value)}
                    spellCheck={false}
                    autoCapitalize="none"
                    autoCorrect="off"
                    aria-label={t("Search models")}
                  />
                  {modelQuery && (
                    <button
                      type="button"
                      aria-label={t("Clear search")}
                      onClick={() => setModelQuery("")}
                      className="text-muted-foreground hover:text-foreground"
                    >
                      <XIcon className="size-3.5" />
                    </button>
                  )}
                </div>
                <div className="max-h-64 overflow-y-auto overscroll-contain p-1">
                  {filteredModels.length === 0 ? (
                    <p className="px-2 py-5 text-center text-muted-foreground text-xs">
                      {t("No model matches “{query}”", { query: modelQuery.trim() })}
                    </p>
                  ) : (
                    filteredModels.map((m) => {
                      const d = modelDetails.get(m);
                      const ctxT = detectedContextTokens(d);
                      const outT = d?.max_output_tokens ?? 0;
                      const specParts: string[] = [];
                      if (ctxT > 0) specParts.push(formatTokensShort(ctxT));
                      if (outT > 0) specParts.push(t("{n} out", { n: formatTokensShort(outT) }));
                      const hasPrice = (d?.price_input_per_m ?? 0) > 0 || (d?.price_output_per_m ?? 0) > 0;
                      if (hasPrice) {
                        specParts.push(`$${d?.price_input_per_m ?? 0}/$${d?.price_output_per_m ?? 0}`);
                      }
                      const selected = batchMode ? batchModels.includes(m) : model.trim() === m;
                      const alreadySaved = existingModelsForFormat.has(m.toLowerCase());
                      return (
                        <button
                          key={m}
                          type="button"
                          onClick={() => (batchMode ? toggleBatchModel(m) : applySelectedModel(m))}
                          className={cn(
                            "flex w-full items-center justify-between gap-2 rounded-md px-2 py-1.5 text-left text-xs transition-colors",
                            selected ? "bg-primary/10 text-foreground" : "hover:bg-accent hover:text-accent-foreground",
                          )}
                        >
                          <span className="flex min-w-0 flex-1 items-center gap-2">
                            {batchMode ? (
                              <Checkbox checked={selected} tabIndex={-1} className="pointer-events-none" />
                            ) : (
                              <span
                                className={cn(
                                  "flex size-4 shrink-0 items-center justify-center rounded-full border",
                                  selected
                                    ? "border-primary bg-primary text-primary-foreground"
                                    : "border-muted-foreground/30",
                                )}
                              >
                                {selected && <CheckIcon className="size-2.5" />}
                              </span>
                            )}
                            <span className="min-w-0 flex-1 truncate">
                              <span className="font-mono">{m}</span>
                              {d?.label && d.label !== m && (
                                <span className="ml-1.5 font-sans text-[11px] text-muted-foreground">{d.label}</span>
                              )}
                            </span>
                            {alreadySaved && (
                              <Badge variant="outline" className="shrink-0 px-1 py-0 text-[10px] text-muted-foreground">
                                {t("Saved")}
                              </Badge>
                            )}
                          </span>
                          {specParts.length > 0 && (
                            <Badge variant="outline" className="shrink-0 px-1.5 py-0 font-mono text-[10px]">
                              {specParts.join(" · ")}
                            </Badge>
                          )}
                        </button>
                      );
                    })
                  )}
                </div>
                {(filteredCount > 0 || includeAllModels) && (
                  <div className="flex items-center justify-between border-t px-2.5 py-1.5 text-[11px] text-muted-foreground">
                    <span>
                      {includeAllModels
                        ? t("Showing all models (including non-chat)")
                        : t("{count} non-chat models hidden", { count: filteredCount })}
                    </span>
                    <button
                      type="button"
                      className="font-medium text-primary hover:underline"
                      disabled={loadingModels}
                      onClick={() => void loadModels({ silent: false, force: false, includeAll: !includeAllModels })}
                    >
                      {includeAllModels ? t("Chat only") : t("Show all")}
                    </button>
                  </div>
                )}
              </div>
            )}

            {/* Custom model ID & profile name (single-model mode) */}
            {!isBatchCreate && (
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="grid gap-1.5">
                  <Label htmlFor="p-model">
                    {models.length > 0 ? t("Model ID (or type custom)") : t("Model")}
                    <span className="text-destructive" aria-hidden="true">
                      {" "}
                      *
                    </span>
                  </Label>
                  <Input
                    ref={modelInputRef}
                    id="p-model"
                    className={cn("font-mono text-xs", modelInvalid && "border-destructive")}
                    placeholder={meta.modelPlaceholder}
                    value={model}
                    onChange={(e) => {
                      setModel(e.target.value);
                      if (e.target.value.trim()) setTouchedModel(false);
                    }}
                    onBlur={() => setTouchedModel(true)}
                    aria-invalid={modelInvalid}
                    aria-describedby={modelInvalid ? "p-model-err" : undefined}
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    required
                  />
                  {modelInvalid && (
                    <p id="p-model-err" className="text-destructive text-xs">
                      {t("Choose a model from the list or type a model ID.")}
                    </p>
                  )}
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor="p-name">
                    {t("Display name")}
                    <span className="text-destructive" aria-hidden="true">
                      {" "}
                      *
                    </span>
                  </Label>
                  <Input
                    ref={nameInputRef}
                    id="p-name"
                    className={cn(nameInvalid && "border-destructive")}
                    placeholder={oauthProv ? meta.shortLabel : t("e.g. OpenAI production")}
                    value={name}
                    onChange={(e) => {
                      setName(e.target.value);
                      if (e.target.value.trim()) setTouchedName(false);
                    }}
                    onBlur={() => setTouchedName(true)}
                    aria-invalid={nameInvalid}
                    aria-describedby={nameInvalid ? "p-name-err" : undefined}
                    required
                  />
                  {nameInvalid && (
                    <p id="p-name-err" className="text-destructive text-xs">
                      {t("Give this profile a recognizable name.")}
                    </p>
                  )}
                </div>
              </div>
            )}

            {/* Collapsible Technical Limits & Base URL Summary */}
            <Collapsible open={limitsOpen} onOpenChange={setLimitsOpen}>
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-primary/20 bg-primary/[0.03] px-3 py-2 text-xs">
                <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5">
                  <SparklesIcon className="size-3.5 shrink-0 text-primary" />
                  <span className="font-mono text-foreground">
                    {t("Context {short}", {
                      short: Number(cw) > 0 ? formatTokensShort(Number(cw)) : t("Auto (200K)"),
                    })}
                  </span>
                  <span className="text-muted-foreground">·</span>
                  <span className="font-mono text-muted-foreground">
                    {t("Output {short}", {
                      short: Number(maxTokens) > 0 ? formatTokensShort(Number(maxTokens)) : t("Auto"),
                    })}
                  </span>
                  {detectedSummary && (
                    <>
                      <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
                        {detectedSummary.sourceLabel}
                      </Badge>
                      {detectedSummary.allMatch ? (
                        <Badge
                          variant="outline"
                          className="gap-0.5 border-emerald-500/40 px-1.5 py-0 text-[10px] text-emerald-600 dark:text-emerald-400"
                        >
                          <CheckIcon className="size-2.5" /> {t("Applied")}
                        </Badge>
                      ) : (
                        selectedModelDetail && (
                          <Button
                            type="button"
                            size="sm"
                            variant="secondary"
                            className="h-5 px-1.5 text-[10px]"
                            onClick={() => applyModelDetail(selectedModelDetail, { notify: true })}
                          >
                            {t("Apply defaults")}
                          </Button>
                        )
                      )}
                    </>
                  )}
                </div>
                <CollapsibleTrigger asChild>
                  <button
                    type="button"
                    aria-expanded={limitsOpen}
                    className="inline-flex shrink-0 items-center gap-1 font-medium text-primary text-xs hover:underline"
                  >
                    {limitsOpen ? t("Hide limits") : t("Customize limits & URL")}
                    <ChevronDownIcon
                      className={cn("size-3.5 transition-transform duration-150", limitsOpen && "rotate-180")}
                    />
                  </button>
                </CollapsibleTrigger>
              </div>

              <CollapsibleContent className="grid gap-3 pt-3">
                {!oauthProv && (
                  <div className="grid gap-1.5">
                    <Label htmlFor="p-base-url">{t("Base URL (optional)")}</Label>
                    <Input
                      id="p-base-url"
                      className="font-mono text-xs"
                      placeholder={meta.baseUrlPlaceholder}
                      value={baseUrl}
                      onChange={(e) => {
                        clearFetchedModels();
                        const nextBaseUrl = e.target.value;
                        setBaseUrl(nextBaseUrl);
                        if (
                          isDuplicating &&
                          isMaskedSecretValue(proxy) &&
                          nextBaseUrl.trim() !== (duplicateFrom?.base_url ?? "").trim()
                        ) {
                          setProxy("");
                        }
                      }}
                      autoCapitalize="none"
                      autoCorrect="off"
                      spellCheck={false}
                    />
                  </div>
                )}

                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="grid gap-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <Label htmlFor="p-cw">{t("Context window (tokens)")}</Label>
                      <Badge variant="secondary" className="px-1.5 py-0 font-mono text-[10px]">
                        {Number(cw) > 0 ? formatTokensShort(Number(cw)) : t("Auto (200K)")}
                      </Badge>
                    </div>
                    <Input
                      id="p-cw"
                      type="number"
                      min={0}
                      max={2_000_000}
                      step={1000}
                      className="font-mono"
                      value={cw}
                      onChange={(e) => setCw(e.target.value)}
                      placeholder="200000"
                    />
                    <div className="flex flex-wrap gap-1">
                      {CONTEXT_TOKEN_PRESETS.map((tokens) => (
                        <button
                          key={tokens}
                          type="button"
                          onClick={() => setCw(String(tokens))}
                          className={cn(
                            "rounded px-1.5 py-0.5 font-mono text-[10px] transition-colors",
                            Number(cw) === tokens
                              ? "bg-primary text-primary-foreground"
                              : "bg-muted text-muted-foreground hover:bg-accent hover:text-foreground",
                          )}
                        >
                          {formatTokensShort(tokens)}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="grid gap-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <Label htmlFor="p-max-tokens">{t("Output cap (max tokens)")}</Label>
                      <Badge variant="secondary" className="px-1.5 py-0 font-mono text-[10px]">
                        {Number(maxTokens) > 0 ? formatTokensShort(Number(maxTokens)) : t("Provider default")}
                      </Badge>
                    </div>
                    <Input
                      id="p-max-tokens"
                      type="number"
                      min={0}
                      step={1024}
                      className="font-mono"
                      value={maxTokens}
                      onChange={(e) => setMaxTokens(e.target.value)}
                      placeholder="0"
                    />
                    <div className="flex flex-wrap gap-1">
                      {OUTPUT_TOKEN_PRESETS.map((tokens) => (
                        <button
                          key={tokens}
                          type="button"
                          onClick={() => setMaxTokens(String(tokens))}
                          className={cn(
                            "rounded px-1.5 py-0.5 font-mono text-[10px] transition-colors",
                            Number(maxTokens) === tokens
                              ? "bg-primary text-primary-foreground"
                              : "bg-muted text-muted-foreground hover:bg-accent hover:text-foreground",
                          )}
                        >
                          {tokens === 0 ? t("Auto") : formatTokensShort(tokens)}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>

                {format === "openai" && (
                  <div className="flex items-center justify-between gap-4 rounded-lg border bg-muted/25 p-3">
                    <div className="grid gap-0.5">
                      <Label className="text-xs font-medium">{t("Cap field name")}</Label>
                      <p className="text-muted-foreground text-xs">{getMaxTokensFieldHint("openai")}</p>
                    </div>
                    <Select value={maxTokensField} onValueChange={setMaxTokensField}>
                      <SelectTrigger className="w-52 shrink-0">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {maxTokensFields.map((o) => (
                          <SelectItem key={o.value} value={o.value}>
                            {o.label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                )}
              </CollapsibleContent>
            </Collapsible>
          </section>

          {/* Step 3: Simplified Reasoning Bar + Collapsible Fine-Tuning */}
          <section className="grid gap-3 border-t pt-4">
            <StepBadge step={3} title={t("Reasoning level")} />

            <fieldset className="grid gap-2 border-0 p-0">
              <legend className="sr-only">{t("Reasoning level")}</legend>
              <div className="grid grid-cols-3 gap-1.5 rounded-lg bg-muted/60 p-1 sm:grid-cols-6">
                {simpleReasoningOptions.map((o) => {
                  const active = activeSimpleReasoning === o.value;
                  const supported = supportedReasoningSet.has(o.value);
                  return (
                    <button
                      key={o.value}
                      type="button"
                      disabled={!supported}
                      aria-pressed={active}
                      title={!supported ? t("Not supported by this model") : undefined}
                      onClick={() => selectSimpleReasoning(o.value)}
                      className={cn(
                        "rounded-md px-2 py-1.5 text-xs font-medium transition-all duration-150",
                        active
                          ? "bg-background text-foreground shadow-xs ring-1 ring-primary/25"
                          : supported
                            ? "text-muted-foreground hover:text-foreground"
                            : "cursor-not-allowed text-muted-foreground/40",
                      )}
                    >
                      {o.label}
                    </button>
                  );
                })}
              </div>
              <p className="text-muted-foreground text-xs">
                {t(
                  "Higher levels think deeper before answering (better for complex findings, slightly slower). Unsupported levels for this model are disabled automatically.",
                )}
              </p>
            </fieldset>

            <Collapsible open={fineTuneOpen} onOpenChange={setFineTuneOpen}>
              <CollapsibleTrigger asChild>
                <button
                  type="button"
                  aria-expanded={fineTuneOpen}
                  className="inline-flex items-center gap-1 text-muted-foreground text-xs hover:text-foreground"
                >
                  <ChevronDownIcon
                    className={cn("size-3.5 transition-transform duration-150", fineTuneOpen && "rotate-180")}
                  />
                  {t("Fine-tune thinking parameters")}
                </button>
              </CollapsibleTrigger>
              <CollapsibleContent className="grid gap-3.5 rounded-lg border bg-muted/20 p-3 mt-2">
                <div className="grid gap-2">
                  <Label className="text-xs font-medium text-muted-foreground">
                    {t("Thinking switch · thinking.type")}
                  </Label>
                  <div className="grid grid-cols-2 gap-1.5 rounded-lg bg-muted/60 p-1 sm:grid-cols-4">
                    {thinkingTypes.map((o) => {
                      const active = thinkingType === o.value;
                      return (
                        <button
                          key={o.value}
                          type="button"
                          aria-pressed={active}
                          onClick={() => setThinkingType(o.value)}
                          className={cn(
                            "rounded-md px-2 py-1.5 text-xs font-medium transition-all duration-150",
                            active
                              ? "bg-background text-foreground shadow-xs"
                              : "text-muted-foreground hover:text-foreground",
                          )}
                        >
                          {o.label}
                        </button>
                      );
                    })}
                  </div>
                </div>

                {thinkingType === "enabled" && (
                  <div className="grid gap-1.5">
                    <Label htmlFor="llm-thinking-budget" className="text-xs font-medium text-muted-foreground">
                      {t("Thinking budget · budget_tokens")}
                    </Label>
                    <Input
                      id="llm-thinking-budget"
                      type="number"
                      min={0}
                      step={1024}
                      value={thinkingBudget}
                      onChange={(e) => setThinkingBudget(e.target.value)}
                      placeholder="10000"
                      className="h-8 font-mono text-xs"
                    />
                  </div>
                )}

                <div className="grid gap-2">
                  <Label className="text-xs font-medium text-muted-foreground">{t("Thinking display")}</Label>
                  <div className="grid grid-cols-3 gap-1.5 rounded-lg bg-muted/60 p-1">
                    {thinkingDisplayOptions.map((o) => {
                      const active = thinkingDisplay === o.value;
                      return (
                        <button
                          key={o.value}
                          type="button"
                          aria-pressed={active}
                          onClick={() => setThinkingDisplay(o.value)}
                          className={cn(
                            "rounded-md px-2 py-1.5 text-xs font-medium transition-all duration-150",
                            active
                              ? "bg-background text-foreground shadow-xs"
                              : "text-muted-foreground hover:text-foreground",
                          )}
                        >
                          {o.label}
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className="grid gap-2">
                  <Label className="text-xs font-medium text-muted-foreground">
                    {t("Thinking effort · reasoning_effort")}
                  </Label>
                  <div className="grid grid-cols-3 gap-1.5 rounded-lg bg-muted/60 p-1 sm:grid-cols-6">
                    {effortLevels.map((o) => {
                      const active = effort === o.value;
                      return (
                        <button
                          key={o.value}
                          type="button"
                          aria-pressed={active}
                          onClick={() => setEffort(o.value)}
                          className={cn(
                            "rounded-md px-2 py-1.5 text-xs font-medium transition-all duration-150",
                            active
                              ? "bg-background text-foreground shadow-xs"
                              : "text-muted-foreground hover:text-foreground",
                          )}
                        >
                          {o.label}
                        </button>
                      );
                    })}
                  </div>
                </div>
              </CollapsibleContent>
            </Collapsible>
          </section>

          {/* Collapsible Advanced Section */}
          <Collapsible open={advancedOpen} onOpenChange={setAdvancedOpen} className="border-t pt-4">
            <CollapsibleTrigger asChild>
              <button
                type="button"
                aria-expanded={advancedOpen}
                className="flex w-full items-center justify-between rounded-lg border bg-muted/25 px-3.5 py-2.5 text-left transition-colors hover:bg-muted/50"
              >
                <span className="flex items-center gap-2 font-medium text-sm">
                  <SlidersHorizontalIcon className="size-4 text-muted-foreground" />
                  {t("Pool, network & retry overrides")}
                </span>
                <ChevronDownIcon
                  className={cn(
                    "size-4 text-muted-foreground transition-transform duration-200",
                    advancedOpen && "rotate-180",
                  )}
                />
              </button>
            </CollapsibleTrigger>
            <CollapsibleContent className="pt-3">
              <div className="grid gap-4">
                <div className="grid gap-3 rounded-lg border p-3">
                  <div className="flex items-center justify-between gap-4">
                    <div className="grid gap-0.5">
                      <Label htmlFor="p-priority" className="text-sm">
                        {t("Pool priority")}
                      </Label>
                      <p className="text-muted-foreground text-xs">
                        {t(
                          "Higher numbers are picked first; the active profile is always first regardless of this value. Profiles with equal priority take turns leading, spreading quota naturally.",
                        )}
                      </p>
                    </div>
                    <Input
                      id="p-priority"
                      type="number"
                      className="w-24 shrink-0"
                      value={priority}
                      onChange={(e) => setPriority(e.target.value)}
                    />
                  </div>
                  <div className="flex items-center justify-between gap-4 border-t pt-3">
                    <div className="grid gap-0.5">
                      <Label className="text-sm">{t("Exclude from failover pool")}</Label>
                      <p className="text-muted-foreground text-xs">
                        {t(
                          "Never use this model as an automatic backup when another model fails. You can still assign it manually to a specific role or task — useful for expensive models.",
                        )}
                      </p>
                    </div>
                    <Switch
                      checked={poolExclude}
                      onCheckedChange={setPoolExclude}
                      aria-label={t("Exclude from failover pool")}
                    />
                  </div>
                  <div className="flex items-center justify-between gap-4 border-t pt-3">
                    <div className="grid gap-0.5">
                      <Label className="text-sm">{t("Streaming output")}</Label>
                      <p className="text-muted-foreground text-xs">
                        {t(
                          "On by default: shows output live as the model generates it. Turn off to wait for the full response at once — useful if a custom gateway breaks streaming or drops reasoning output.",
                        )}
                      </p>
                    </div>
                    <Switch checked={streaming} onCheckedChange={setStreaming} aria-label={t("Streaming output")} />
                  </div>
                </div>

                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="grid gap-1.5">
                    <Label htmlFor="p-rps">{t("Rate limit per second")}</Label>
                    <Input id="p-rps" type="number" min={0} value={rps} onChange={(e) => setRps(e.target.value)} />
                  </div>
                  <div className="grid gap-1.5">
                    <Label htmlFor="p-rpm">{t("Rate limit per minute")}</Label>
                    <Input id="p-rpm" type="number" min={0} value={rpm} onChange={(e) => setRpm(e.target.value)} />
                  </div>
                </div>

                <div className="grid gap-1.5">
                  <Label htmlFor="p-proxy">{t("Proxy (optional)")}</Label>
                  <Input
                    id="p-proxy"
                    className="font-mono text-xs"
                    placeholder="socks5://user:pass@127.0.0.1:1080 · http://127.0.0.1:8080"
                    value={proxy}
                    onChange={(e) => {
                      clearFetchedModels();
                      setProxy(e.target.value);
                    }}
                  />
                  <p className="text-muted-foreground text-xs">
                    {t(
                      "Only outbound LLM requests go through this proxy; http/https/socks5 are supported, optionally with credentials (e.g. socks5://user:pass@host:port — URL-encode the password if it contains special characters). Leave empty for no proxy (direct connection).",
                    )}
                  </p>
                </div>

                <div className="grid gap-1.5">
                  <Label htmlFor="p-session-header">{t("Custom session header (optional)")}</Label>
                  <Input
                    id="p-session-header"
                    className="font-mono text-xs"
                    placeholder={t("e.g. x-session-id (empty = not sent)")}
                    value={sessionHeaderKey}
                    onChange={(e) => setSessionHeaderKey(e.target.value)}
                  />
                  <p className="text-muted-foreground text-xs">
                    {rich(
                      t(
                        "Once a header name is set, every request carries this HTTP header, with the value filled in automatically as the <b>current session's session id</b> (chat sessions like conv-12, workers like exp3-worker-i87). Meant for gateways that do prompt caching / sticky routing on a session-id header; stable across turns of one session, distinct across sessions. Leave empty to not send it.",
                      ),
                    )}
                  </p>
                </div>

                <div className="grid gap-1.5">
                  <Label htmlFor="p-user-agent">{t("Custom User-Agent (optional)")}</Label>
                  <Input
                    id="p-user-agent"
                    className="font-mono text-xs"
                    placeholder={t("e.g. my-app/1.0 (empty = default UA)")}
                    value={userAgent}
                    onChange={(e) => setUserAgent(e.target.value)}
                  />
                  <p className="text-muted-foreground text-xs">
                    {rich(
                      t(
                        "Overrides the <b>User-Agent</b> header on every outbound LLM request. Useful for gateways that route or allow-list by User-Agent. Leave empty to keep the default User-Agent unchanged.",
                      ),
                    )}
                  </p>
                </div>

                <ProfileRetryFields value={retry} onChange={setRetry} />
              </div>
            </CollapsibleContent>
          </Collapsible>
        </div>

        {/* Persistent inline connection test banner */}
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
                <p className="font-medium">
                  {t("Connected · {latency}ms · {model}", {
                    latency: testState.latencyMs ?? "?",
                    model: testState.model,
                  })}
                </p>
                {testState.reply && (
                  <p className="mt-0.5 truncate opacity-85">{t("Reply: {reply}", { reply: testState.reply })}</p>
                )}
              </div>
            </div>
          )}
          {testState.status === "error" && (
            <LLMErrorDiagnostic
              key={testState.rawError}
              raw={testState.rawError}
              provider={format}
              className="mb-2"
              extraActions={
                testState.suggestedField !== undefined ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    className="h-6 px-2 text-[11px]"
                    onClick={() => {
                      const nextField =
                        testState.suggestedField === "max_completion_tokens" ? "max_completion_tokens" : NONE;
                      const label =
                        testState.suggestedField === "max_completion_tokens"
                          ? "max_completion_tokens"
                          : "max_tokens";
                      setMaxTokensField(nextField);
                      setLimitsOpen(true);
                      toast.success(t("Cap field switched to {field}; test again.", { field: label }));
                    }}
                  >
                    {t("Use {field}", {
                      field:
                        testState.suggestedField === "max_completion_tokens"
                          ? "max_completion_tokens"
                          : "max_tokens",
                    })}
                  </Button>
                ) : undefined
              }
            />
          )}
        </div>

        {/* Sticky Footer */}
        <div className="flex flex-wrap items-center gap-2 border-t bg-background/95 px-5 py-3">
          <Button
            type="button"
            variant="outline"
            onClick={() => void testConnection()}
            disabled={testState.status === "testing"}
          >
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
              <Button
                type="button"
                variant="secondary"
                onClick={() => void save({ activateAfter: false })}
                disabled={saving}
              >
                {saving ? <Loader2Icon className="animate-spin" /> : <PlusIcon />}
                {t("Create")}
              </Button>
              <Button
                type="button"
                onClick={() => void save({ activateAfter: true })}
                disabled={saving}
                className="flex-1"
              >
                {saving ? <Loader2Icon className="animate-spin" /> : <StarIcon />}
                {t("Create & activate")}
              </Button>
            </>
          ) : (
            <Button
              type="button"
              onClick={() => void save({ activateAfter: isNew })}
              disabled={saving}
              className="flex-1"
            >
              {saving ? <Loader2Icon className="animate-spin" /> : isNew ? <StarIcon /> : <SaveIcon />}
              {isNew ? t("Create & activate") : t("Save")}
            </Button>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}
