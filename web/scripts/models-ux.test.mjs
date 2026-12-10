import {
  applySimpleReasoningLevel,
  buildTestConfigSig,
  chainRoleKind,
  classifyConnectionError,
  computeReorderedPriorities,
  deriveSimpleReasoningLevel,
  findReusableSiblingProfile,
  isMaskedSecretValue,
  normalizeBaseUrlForScope,
  resolveDuplicateSourceReuse,
  sameApiKeyScope,
  supportedSimpleReasoningLevels,
} from "../src/app/(main)/models/_components/models-ux-helpers.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("supportedSimpleReasoningLevels restricts options for authoritative specs", () => {
  const claudeAdaptive = supportedSimpleReasoningLevels("anthropic-oauth", {
    thinking_type: "adaptive",
    reasoning_levels: ["low", "medium", "high"],
    source: "known",
  });
  assert.equal(claudeAdaptive.has("auto"), true);
  assert.equal(claudeAdaptive.has("off"), true);
  assert.equal(claudeAdaptive.has("high"), true);
  assert.equal(claudeAdaptive.has("max"), false);

  const nonReasoning = supportedSimpleReasoningLevels("openai", {
    source: "models.dev",
  });
  assert.equal(nonReasoning.has("auto"), true);
  assert.equal(nonReasoning.has("off"), true);
  assert.equal(nonReasoning.has("low"), false);
  assert.equal(nonReasoning.has("max"), false);

  const withXHigh = supportedSimpleReasoningLevels("openai-responses", {
    reasoning_levels: ["low", "medium", "high", "xhigh"],
    source: "known",
  });
  assert.equal(withXHigh.has("max"), true);
});

test("applySimpleReasoningLevel maps cleanly to Claude adaptive, Claude fixed budget, and OpenAI", () => {
  // Claude 4.6 adaptive
  const adaptiveSpec = {
    thinking_type: "adaptive",
    reasoning_levels: ["low", "medium", "high", "max"],
    source: "known",
  };
  assert.deepEqual(applySimpleReasoningLevel("high", "anthropic-oauth", adaptiveSpec), {
    thinkingType: "adaptive",
    effort: "high",
    thinkingBudget: "",
  });
  assert.equal(deriveSimpleReasoningLevel("adaptive", "high", ""), "high");

  // Claude 4.5 fixed budget (never sends reasoning_effort)
  const fixedSpec = {
    thinking_type: "enabled",
    source: "known",
  };
  const highFixed = applySimpleReasoningLevel("high", "anthropic", fixedSpec);
  assert.equal(highFixed.thinkingType, "enabled");
  assert.equal(highFixed.effort, "none");
  assert.equal(highFixed.thinkingBudget, "20000");
  assert.equal(deriveSimpleReasoningLevel(highFixed.thinkingType, highFixed.effort, highFixed.thinkingBudget), "high");

  // OpenAI with xhigh maps "max" -> "xhigh"
  const xhighSpec = {
    reasoning_levels: ["low", "medium", "high", "xhigh"],
    source: "known",
  };
  assert.deepEqual(applySimpleReasoningLevel("max", "openai-responses", xhighSpec), {
    thinkingType: "none",
    effort: "xhigh",
    thinkingBudget: "",
  });
  assert.equal(deriveSimpleReasoningLevel("none", "xhigh", ""), "max");

  // Off disables thinking everywhere
  assert.deepEqual(applySimpleReasoningLevel("off", "anthropic-oauth", adaptiveSpec), {
    thinkingType: "disabled",
    effort: "none",
    thinkingBudget: "",
  });
  assert.equal(deriveSimpleReasoningLevel("disabled", "none", ""), "off");

  // Claude Code (CLI) adaptive effort mapping
  const claudeCLISpec = {
    thinking_type: "adaptive",
    reasoning_levels: ["low", "medium", "high", "xhigh", "max"],
    source: "api",
  };
  assert.equal(supportedSimpleReasoningLevels("claude-cli", claudeCLISpec).has("max"), true);
  assert.deepEqual(applySimpleReasoningLevel("max", "claude-cli", claudeCLISpec), {
    thinkingType: "adaptive",
    effort: "max",
    thinkingBudget: "",
  });

  // Claude Code (CLI) model without effort support (e.g. claude-haiku-4-5-20251001)
  const claudeCLINoEffort = supportedSimpleReasoningLevels("claude-cli", {
    source: "api",
  });
  assert.equal(claudeCLINoEffort.has("auto"), true);
  assert.equal(claudeCLINoEffort.has("off"), true);
  assert.equal(claudeCLINoEffort.has("low"), false);
  assert.equal(claudeCLINoEffort.has("high"), false);
  assert.equal(claudeCLINoEffort.has("max"), false);

  // Qoder CLI (ACP) reasoning model vs non-reasoning auto model
  const qoderReasoning = supportedSimpleReasoningLevels("qoder-cli", {
    reasoning_levels: ["low", "medium", "high", "xhigh"],
    source: "api",
  });
  assert.equal(qoderReasoning.has("low"), true);
  assert.equal(qoderReasoning.has("high"), true);
  assert.equal(qoderReasoning.has("max"), true);
  assert.deepEqual(
    applySimpleReasoningLevel("max", "qoder-cli", {
      reasoning_levels: ["low", "medium", "high", "xhigh"],
      source: "api",
    }),
    { thinkingType: "none", effort: "xhigh", thinkingBudget: "" },
  );
  const qoderNoReasoning = supportedSimpleReasoningLevels("qoder-cli", {
    source: "api",
  });
  assert.equal(qoderNoReasoning.has("auto"), true);
  assert.equal(qoderNoReasoning.has("off"), true);
  assert.equal(qoderNoReasoning.has("low"), false);
  assert.equal(qoderNoReasoning.has("high"), false);
});

test("computeReorderedPriorities swaps cleanly for 4+ equal-priority fallback profiles", () => {
  const nonActive = [
    { id: "2", priority: 0 },
    { id: "3", priority: 0 },
    { id: "4", priority: 0 },
    { id: "5", priority: 0 },
  ];
  // Dragging 4th backup (#5) into 2nd backup slot (index 1)
  const updates = computeReorderedPriorities(nonActive, 3, 1);
  assert.deepEqual(updates, [
    { id: "2", priority: 4 },
    { id: "5", priority: 3 },
    { id: "3", priority: 2 },
    { id: "4", priority: 1 },
  ]);

  // No-op when indices match or out of bounds
  assert.deepEqual(computeReorderedPriorities(nonActive, 1, 1), []);
  assert.deepEqual(computeReorderedPriorities(nonActive, -1, 2), []);
});

test("classifyConnectionError identifies common failure categories", () => {
  assert.equal(classifyConnectionError("anthropic: status 401: invalid_api_key"), "auth");
  assert.equal(classifyConnectionError("openai: status 402: insufficient_quota"), "quota");
  assert.equal(classifyConnectionError("openai: status 404: model does not exist"), "not_found");
  assert.equal(classifyConnectionError("devin: status 429: rate limit reached"), "rate_limit");
  assert.equal(classifyConnectionError("dial tcp: connection refused"), "network");
  assert.equal(classifyConnectionError("openai: status 400: unsupported_parameter max_tokens"), "bad_request");
  assert.equal(classifyConnectionError("unexpected mystery"), "unknown");
});

test("chainRoleKind distinguishes primary vs numbered backups", () => {
  assert.deepEqual(chainRoleKind(0), { isPrimary: true, reserveRank: 0 });
  assert.deepEqual(chainRoleKind(1), { isPrimary: false, reserveRank: 1 });
  assert.deepEqual(chainRoleKind(4), { isPrimary: false, reserveRank: 4 });
});

test("resolveDuplicateSourceReuse tracks masked proxy independently of API key reuse", () => {
  assert.equal(isMaskedSecretValue("__masked__"), true);
  assert.equal(isMaskedSecretValue("  __masked__:...1234  "), true);
  assert.equal(isMaskedSecretValue("http://127.0.0.1:8080"), false);
  assert.equal(isMaskedSecretValue(""), false);

  // OAuth duplicate with masked proxy sends source_profile_id and effectiveProfileId
  assert.deepEqual(
    resolveDuplicateSourceReuse({
      duplicateFrom: { id: "42", format: "chatgpt", base_url: "" },
      format: "chatgpt",
      effectiveBaseUrl: "",
      effectiveApiKey: "",
      proxy: "__masked__",
      keyHint: "",
      isOAuth: true,
    }),
    {
      canReuseSourceKey: false,
      reusingSourceProxy: true,
      effectiveProfileId: 42,
      sourceProfileId: 42,
    },
  );

  // Ollama keyless duplicate with masked proxy on same base_url
  assert.deepEqual(
    resolveDuplicateSourceReuse({
      duplicateFrom: { id: "7", format: "ollama", base_url: "http://10.0.0.2:11434/v1" },
      format: "ollama",
      effectiveBaseUrl: "http://10.0.0.2:11434/v1",
      effectiveApiKey: "",
      proxy: "__masked__",
      keyHint: "",
      isOAuth: false,
    }),
    {
      canReuseSourceKey: false,
      reusingSourceProxy: true,
      effectiveProfileId: 7,
      sourceProfileId: 7,
    },
  );

  // API-key duplicate where user enters a new API key but keeps masked proxy
  assert.deepEqual(
    resolveDuplicateSourceReuse({
      duplicateFrom: { id: "9", format: "openai", base_url: "https://gw.example/v1" },
      format: "openai",
      effectiveBaseUrl: "https://gw.example/v1",
      effectiveApiKey: "sk-new-key",
      proxy: "__masked__",
      keyHint: "sk-...old",
      isOAuth: false,
    }),
    {
      canReuseSourceKey: true,
      reusingSourceProxy: true,
      effectiveProfileId: 9,
      sourceProfileId: 9,
    },
  );

  // API-key duplicate with new API key and cleared proxy reuses neither
  assert.deepEqual(
    resolveDuplicateSourceReuse({
      duplicateFrom: { id: "9", format: "openai", base_url: "https://gw.example/v1" },
      format: "openai",
      effectiveBaseUrl: "https://gw.example/v1",
      effectiveApiKey: "sk-new-key",
      proxy: "",
      keyHint: "sk-...old",
      isOAuth: false,
    }),
    {
      canReuseSourceKey: true,
      reusingSourceProxy: false,
      effectiveProfileId: undefined,
      sourceProfileId: undefined,
    },
  );

  // Switching provider or base_url disables both key and proxy reuse
  assert.deepEqual(
    resolveDuplicateSourceReuse({
      duplicateFrom: { id: "9", format: "openai", base_url: "https://gw.example/v1" },
      format: "anthropic",
      effectiveBaseUrl: "",
      effectiveApiKey: "",
      proxy: "__masked__",
      keyHint: "sk-...old",
      isOAuth: false,
    }),
    {
      canReuseSourceKey: false,
      reusingSourceProxy: false,
      effectiveProfileId: undefined,
      sourceProfileId: undefined,
    },
  );
  assert.deepEqual(
    resolveDuplicateSourceReuse({
      duplicateFrom: { id: "9", format: "openai", base_url: "https://gw.example/v1" },
      format: "openai",
      effectiveBaseUrl: "https://other.example/v1",
      effectiveApiKey: "",
      proxy: "__masked__",
      keyHint: "sk-...old",
      isOAuth: false,
    }),
    {
      canReuseSourceKey: false,
      reusingSourceProxy: false,
      effectiveProfileId: undefined,
      sourceProfileId: undefined,
    },
  );

  // Editing an existing profile always uses profileId as effectiveProfileId and never sourceProfileId
  assert.deepEqual(
    resolveDuplicateSourceReuse({
      profileId: "12",
      duplicateFrom: { id: "9", format: "openai", base_url: "" },
      format: "openai",
      effectiveBaseUrl: "",
      effectiveApiKey: "",
      proxy: "__masked__",
      keyHint: "sk-...12",
      isOAuth: false,
    }),
    {
      canReuseSourceKey: false,
      reusingSourceProxy: false,
      effectiveProfileId: 12,
      sourceProfileId: undefined,
    },
  );
});

test("buildTestConfigSig reacts to thinkingBudget, thinkingDisplay, sessionHeaderKey, and userAgent (R2-WEB-05)", () => {
  const base = {
    format: "anthropic",
    model: "claude-sonnet-4-5",
    effectiveBaseUrl: "https://api.anthropic.com",
    effectiveApiKey: "sk-ant-1",
    proxy: "",
    thinkingType: "enabled",
    thinkingBudget: "8000",
    thinkingDisplay: "summarized",
    effort: "none",
    maxTokensField: "none",
    streaming: true,
    sessionHeaderKey: "X-Session-Id",
    userAgent: "Artex/2.0",
  };
  const baseSig = buildTestConfigSig(base);
  assert.notEqual(buildTestConfigSig({ ...base, thinkingBudget: "16000" }), baseSig);
  assert.notEqual(buildTestConfigSig({ ...base, thinkingDisplay: "omitted" }), baseSig);
  assert.notEqual(buildTestConfigSig({ ...base, sessionHeaderKey: "X-Custom-Session" }), baseSig);
  assert.notEqual(buildTestConfigSig({ ...base, userAgent: "Artex/2.1" }), baseSig);
  // Pipe characters inside values cannot collide across neighboring fields.
  assert.notEqual(
    buildTestConfigSig({ ...base, sessionHeaderKey: "a|b", userAgent: "c" }),
    buildTestConfigSig({ ...base, sessionHeaderKey: "a", userAgent: "b|c" }),
  );
});

test("applySimpleReasoningLevel returns none/none for authoritative non-thinking Anthropic and OpenAI specs (R3-WEB-01)", () => {
  const nonThinkingSpecs = [
    { format: "anthropic", detail: { source: "known" } },
    { format: "anthropic-oauth", detail: { source: "models.dev", reasoning_levels: [] } },
    { format: "claude-cli", detail: { source: "api" } },
    { format: "openai", detail: { source: "known" } },
    { format: "openai-responses", detail: { source: "models.dev", thinking_type: "", reasoning_levels: [] } },
  ];

  for (const { format, detail } of nonThinkingSpecs) {
    for (const level of ["low", "medium", "high", "max"]) {
      assert.deepEqual(
        applySimpleReasoningLevel(level, format, detail),
        { thinkingType: "none", effort: "none", thinkingBudget: "" },
        `${format} (${detail.source}) at ${level} must not emit thinking/effort`,
      );
    }
    assert.deepEqual(applySimpleReasoningLevel("auto", format, detail), {
      thinkingType: "none",
      effort: "none",
      thinkingBudget: "",
    });
    assert.deepEqual(applySimpleReasoningLevel("off", format, detail), {
      thinkingType: "disabled",
      effort: "none",
      thinkingBudget: "",
    });
  }

  // Non-authoritative / unknown custom models still allow explicit levels
  assert.deepEqual(applySimpleReasoningLevel("high", "anthropic", undefined), {
    thinkingType: "adaptive",
    effort: "high",
    thinkingBudget: "",
  });
  assert.deepEqual(applySimpleReasoningLevel("high", "openai", { source: "custom" }), {
    thinkingType: "none",
    effort: "high",
    thinkingBudget: "",
  });
});

test("sameApiKeyScope and findReusableSiblingProfile share canonical OpenCode keys and normalize URLs", () => {
  assert.equal(normalizeBaseUrlForScope("opencode-go", ""), "https://opencode.ai/zen/go/v1");
  assert.equal(
    normalizeBaseUrlForScope("opencode-go", "https://opencode.ai/zen/go/v1/chat/completions/"),
    "https://opencode.ai/zen/go/v1",
  );
  assert.equal(sameApiKeyScope("opencode-zen", "", "opencode-go", "https://opencode.ai/zen/go/v1/"), true);
  assert.equal(sameApiKeyScope("opencode-go", "https://custom.example/v1", "opencode-zen", ""), false);
  assert.equal(sameApiKeyScope("openai", "https://gw.example/v1/", "openai", "https://gw.example/v1"), true);
  assert.equal(normalizeBaseUrlForScope("opendesign", ""), "https://amr-link.open-design.ai/v1");
  assert.equal(
    normalizeBaseUrlForScope("opendesign", "https://amr-link.open-design.ai/v1/chat/completions/"),
    "https://amr-link.open-design.ai/v1",
  );
  assert.equal(sameApiKeyScope("opendesign", "", "opendesign", "https://amr-link.open-design.ai/v1/"), true);
  assert.equal(sameApiKeyScope("opendesign", "https://custom.example/v1", "opendesign", ""), false);

  const profiles = [
    { id: "12", name: "OC Old", format: "opencode-go", api_key_hint: "…iBgk", is_default: false },
    { id: "13", name: "OC Active", format: "opencode-go", api_key_hint: "…iBgk", is_default: true },
    { id: "14", name: "OC Keyless", format: "opencode-go", api_key_hint: "", is_default: false },
  ];
  assert.equal(
    findReusableSiblingProfile(profiles, {
      format: "opencode-zen",
      effectiveBaseUrl: "",
      proxy: "",
      isOAuth: false,
    })?.id,
    "13",
  );
  assert.equal(
    findReusableSiblingProfile(profiles, {
      format: "opencode-go",
      effectiveBaseUrl: "https://custom.example/v1",
      proxy: "",
      isOAuth: false,
    }),
    null,
  );
  assert.equal(
    findReusableSiblingProfile(profiles, {
      format: "opencode-go",
      effectiveBaseUrl: "",
      proxy: "http://127.0.0.1:8080",
      isOAuth: false,
    }),
    null,
  );

  // Duplicate from opencode-go to opencode-zen (canonical) reuses key, not masked proxy
  assert.deepEqual(
    resolveDuplicateSourceReuse({
      duplicateFrom: { id: "13", format: "opencode-go", base_url: "" },
      format: "opencode-zen",
      effectiveBaseUrl: "https://opencode.ai/zen/v1/",
      effectiveApiKey: "",
      proxy: "",
      keyHint: "…iBgk",
      isOAuth: false,
    }),
    {
      canReuseSourceKey: true,
      reusingSourceProxy: false,
      effectiveProfileId: 13,
      sourceProfileId: 13,
    },
  );
});
