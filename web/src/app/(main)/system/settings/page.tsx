"use client";

import * as React from "react";

import {
  BotIcon,
  CpuIcon,
  FlaskConicalIcon,
  GlobeIcon,
  KeyboardIcon,
  Link2Icon,
  RadioTowerIcon,
  SearchIcon,
  ShieldAlertIcon,
  TerminalIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { CHAT_SEND_MODE_OPTIONS, type ChatSendMode, setChatSendMode, useChatSendMode } from "@/lib/chat-send-mode";
import type { Settings } from "@/lib/types";
import { setCachedUnattendedMode } from "@/lib/unattended-mode";

import { NoiseProfileCard } from "./noise-profile-card";
import { StopLossSettingsCard } from "./stop-loss-card";

// Renders a translated string, turning <b>…</b> and <code>…</code> spans into elements, so a sentence with emphasis stays one key.
function rich(s: string): React.ReactNode[] {
  return s.split(/(<b>.*?<\/b>|<code>.*?<\/code>)/).map((part, i) => {
    const b = /^<b>(.*)<\/b>$/.exec(part);
    if (b) return <b key={i}>{b[1]}</b>;
    const c = /^<code>(.*)<\/code>$/.exec(part);
    if (c) return <code key={i}>{c[1]}</code>;
    return part;
  });
}

export default function SystemSettingsPage() {
  const [trafficCapture, setTrafficCapture] = React.useState(false);
  const [agentTrafficBinding, setAgentTrafficBinding] = React.useState(false);
  const [webSearch, setWebSearch] = React.useState(false);
  const [backend, setBackend] = React.useState("ddgs");
  const [braveKeySet, setBraveKeySet] = React.useState(false);
  const [braveKeyInput, setBraveKeyInput] = React.useState("");
  const [tavilyKeySet, setTavilyKeySet] = React.useState(false);
  const [tavilyKeyInput, setTavilyKeyInput] = React.useState("");
  const [savingTavilyKey, setSavingTavilyKey] = React.useState(false);
  const [keenableKeySet, setKeenableKeySet] = React.useState(false);
  const [keenableKeyInput, setKeenableKeyInput] = React.useState("");
  const [savingKeenableKey, setSavingKeenableKey] = React.useState(false);
  const [proxyInput, setProxyInput] = React.useState("");
  const [savingProxy, setSavingProxy] = React.useState(false);
  const [globalProxyInput, setGlobalProxyInput] = React.useState("");
  const [savingGlobalProxy, setSavingGlobalProxy] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [savingKey, setSavingKey] = React.useState(false);
  const [pyInterp, setPyInterp] = React.useState("");
  const [workers, setWorkers] = React.useState("3");
  const [savingWorkers, setSavingWorkers] = React.useState(false);
  // Operation constraint injection scope (both on by default).
  const [injectPlanner, setInjectPlanner] = React.useState(true);
  const [injectWorker, setInjectWorker] = React.useState(true);
  // Experimental: noa context compaction (off by default).
  const [noaCompaction, setNoaCompaction] = React.useState(false);
  // Zero-intervention autonomous execution mode.
  const [unattendedMode, setUnattendedMode] = React.useState(false);
  const [savingUnattended, setSavingUnattended] = React.useState(false);
  // Pure frontend preference: bypasses /api/settings, reads and writes localStorage directly.
  const sendMode = useChatSendMode();

  const apply = React.useCallback((s: Settings) => {
    setTrafficCapture(!!s.traffic_capture);
    setAgentTrafficBinding(!!s.agent_traffic_binding);
    setWebSearch(!!s.web_search_enabled);
    setBackend(s.web_search_backend || "ddgs");
    setBraveKeySet(!!s.brave_key_set);
    setTavilyKeySet(!!s.tavily_key_set);
    setKeenableKeySet(!!s.keenable_key_set);
    setProxyInput(s.web_search_proxy ?? "");
    setGlobalProxyInput(s.global_proxy ?? "");
    setPyInterp(s.python_interpreter ?? "");
    setWorkers(String(s.workers ?? 3));
    setInjectPlanner(s.constraints_inject_planner !== false);
    setInjectWorker(s.constraints_inject_worker !== false);
    setNoaCompaction(!!s.noa_compaction);
    const um = !!s.unattended_mode;
    setUnattendedMode(um);
    setCachedUnattendedMode(um);
  }, []);

  const saveWorkers = () => {
    const n = Number(workers);
    if (!Number.isInteger(n) || n <= 0) {
      toast.error(t("Concurrency must be an integer greater than 0"));
      return;
    }
    setSavingWorkers(true);
    api
      .setSettings({ workers: n })
      .then((s) => {
        setWorkers(String(s.workers ?? n));
        toast.success(t("Saved the concurrent worker agent count (applies to tasks started afterwards)"));
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSavingWorkers(false));
  };

  const savePython = () => {
    setSaving(true);
    api
      .setSettings({ python_interpreter: pyInterp.trim() })
      .then((s) => {
        setPyInterp(s.python_interpreter ?? "");
        toast.success(t("Saved Python interpreter config"));
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSaving(false));
  };
  const detectPython = () => {
    setSaving(true);
    api
      .detectPython()
      .then((r) => setPyInterp(r.python_interpreter))
      .catch(() => undefined)
      .finally(() => setSaving(false));
  };

  React.useEffect(() => {
    let alive = true;
    api
      .settings()
      .then((s) => {
        if (alive) apply(s);
      })
      .catch(() => undefined)
      .finally(() => {
        if (alive) setLoaded(true);
      });
    return () => {
      alive = false;
    };
  }, [apply]);

  const toggleTraffic = (v: boolean) => {
    setTrafficCapture(v); // optimistic
    setSaving(true);
    api
      .setSettings({ traffic_capture: v })
      .then((s) => setTrafficCapture(!!s.traffic_capture))
      .catch(() => setTrafficCapture(!v)) // revert on failure
      .finally(() => setSaving(false));
  };

  const toggleInjectPlanner = (v: boolean) => {
    setInjectPlanner(v); // optimistic
    api
      .setSettings({ constraints_inject_planner: v })
      .then((s) => setInjectPlanner(s.constraints_inject_planner !== false))
      .catch(() => setInjectPlanner(!v)); // revert on failure
  };

  const toggleAgentTrafficBinding = (v: boolean) => {
    setAgentTrafficBinding(v);
    setSaving(true);
    api
      .setSettings({ agent_traffic_binding: v })
      .then((s) => {
        setAgentTrafficBinding(!!s.agent_traffic_binding);
        toast.success(v ? t("Auto-attach HTTP traffic enabled") : t("Auto-attach HTTP traffic disabled"));
      })
      .catch((e) => {
        setAgentTrafficBinding(!v);
        toast.error(t("Save failed: {error}", { error: (e as Error).message }));
      })
      .finally(() => setSaving(false));
  };

  const toggleInjectWorker = (v: boolean) => {
    setInjectWorker(v); // optimistic
    api
      .setSettings({ constraints_inject_worker: v })
      .then((s) => setInjectWorker(s.constraints_inject_worker !== false))
      .catch(() => setInjectWorker(!v)); // revert on failure
  };

  const toggleNoaCompaction = (v: boolean) => {
    setNoaCompaction(v); // optimistic
    api
      .setSettings({ noa_compaction: v })
      .then((s) => {
        setNoaCompaction(!!s.noa_compaction);
        toast.success(
          v
            ? t("Smart context compaction enabled (applies to new runs)")
            : t("Smart context compaction disabled (built-in compaction restored)"),
        );
      })
      .catch((e) => {
        setNoaCompaction(!v); // revert on failure
        toast.error(t("Save failed: {error}", { error: (e as Error).message }));
      });
  };

  const toggleUnattendedMode = (v: boolean) => {
    if (savingUnattended) return;
    setSavingUnattended(true);
    setUnattendedMode(v); // optimistic
    setCachedUnattendedMode(v);
    api
      .setSettings({ unattended_mode: v })
      .then((s) => {
        const next = !!s.unattended_mode;
        setUnattendedMode(next);
        setCachedUnattendedMode(next);
        toast.success(
          next
            ? t("Autonomous mode enabled (tasks run without manual approval prompts)")
            : t("Supervised mode enabled (tasks pause when manual approval is needed)"),
        );
      })
      .catch((e) => {
        setUnattendedMode(!v); // revert on failure
        setCachedUnattendedMode(!v);
        toast.error(t("Save failed: {error}", { error: (e as Error).message }));
      })
      .finally(() => setSavingUnattended(false));
  };

  const applyWebSearchPatch = React.useCallback((s: Settings, patch: Partial<Settings>) => {
    if ("web_search_enabled" in patch) setWebSearch(!!s.web_search_enabled);
    if ("web_search_backend" in patch) setBackend(s.web_search_backend || "ddgs");
  }, []);

  // Persist a web-search patch (enable and/or backend). Optimistic with scoped refetch.
  const saveWebSearch = (patch: Partial<Settings>) => {
    setSaving(true);
    api
      .setSettings(patch)
      .then((s) => {
        applyWebSearchPatch(s, patch);
        toast.success(t("Saved web search config"));
      })
      .catch((e) => {
        toast.error(t("Save failed: {error}", { error: (e as Error).message }));
        api
          .settings()
          .then((s) => applyWebSearchPatch(s, patch))
          .catch(() => undefined);
      })
      .finally(() => setSaving(false));
  };

  const saveBraveKey = () => {
    setSavingKey(true);
    api
      .setSettings({ brave_search_api_key: braveKeyInput })
      .then((s) => {
        setBraveKeySet(!!s.brave_key_set);
        setBraveKeyInput("");
        toast.success(t("Saved Brave API Key"));
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSavingKey(false));
  };

  const saveTavilyKey = () => {
    setSavingTavilyKey(true);
    api
      .setSettings({ tavily_search_api_key: tavilyKeyInput })
      .then((s) => {
        setTavilyKeySet(!!s.tavily_key_set);
        setTavilyKeyInput("");
        toast.success(t("Saved Tavily API Key"));
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSavingTavilyKey(false));
  };

  const saveKeenableKey = () => {
    setSavingKeenableKey(true);
    api
      .setSettings({ keenable_search_api_key: keenableKeyInput })
      .then((s) => {
        setKeenableKeySet(!!s.keenable_key_set);
        setKeenableKeyInput("");
        toast.success(t("Saved Keenable API Key"));
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSavingKeenableKey(false));
  };

  const saveProxy = () => {
    const trimmed = proxyInput.trim();
    setSavingProxy(true);
    api
      .setSettings({ web_search_proxy: trimmed })
      .then((s) => {
        setProxyInput(s.web_search_proxy ?? "");
        toast.success(trimmed ? t("Saved egress proxy") : t("Cleared egress proxy (direct connection)"));
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSavingProxy(false));
  };

  const saveGlobalProxy = () => {
    const trimmed = globalProxyInput.trim();
    setSavingGlobalProxy(true);
    api
      .setSettings({ global_proxy: trimmed })
      .then((s) => {
        setGlobalProxyInput(s.global_proxy ?? "");
        toast.success(trimmed ? t("Saved global proxy") : t("Cleared global proxy (direct connection)"));
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSavingGlobalProxy(false));
  };

  // Run a real "test" search ("test") against the CURRENT form values (backend +
  // proxy + entered key), falling back to saved values server-side. Toasts result.
  const runTest = () => {
    setTesting(true);
    api
      .testWebSearch({
        web_search_backend: backend,
        web_search_proxy: proxyInput.trim(),
        brave_search_api_key: braveKeyInput,
        tavily_search_api_key: tavilyKeyInput,
        keenable_search_api_key: keenableKeyInput,
      })
      .then((r) => {
        if (r.ok)
          toast.success(t("Search test succeeded · {backend} returned {count} results", { backend: r.backend ?? "", count: r.count ?? 0 }));
        else toast.error(t("Search test failed: {error}", { error: r.error || t("unknown error") }));
      })
      .catch((e) => toast.error(t("Search test failed: {error}", { error: (e as Error).message })))
      .finally(() => setTesting(false));
  };

  // brave-free selected but no key stored and none being entered → tool stays off.
  const braveNeedsKey = webSearch && backend === "brave-free" && !braveKeySet;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{t("System settings")}</h1>
        <p className="text-muted-foreground text-sm">{t("Global runtime switches")}</p>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-[12.5rem_minmax(0,1fr)]">
        <nav className="hidden lg:sticky lg:top-16 lg:flex lg:flex-col lg:gap-1 lg:self-start" aria-label={t("System settings")}>
          {[
            { id: "network", label: t("Network & traffic") },
            { id: "execution", label: t("Execution") },
            { id: "web-search", label: t("Web search") },
            { id: "preferences", label: t("Preferences") },
          ].map((sec) => (
            <a
              key={sec.id}
              href={`#${sec.id}`}
              className="rounded-md px-2.5 py-1.5 text-sm text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
            >
              {sec.label}
            </a>
          ))}
        </nav>

        <div className="flex max-w-3xl flex-col gap-8">
          <section id="network" className="scroll-mt-16 flex flex-col gap-4">
            <h2 className="text-sm font-semibold text-muted-foreground">{t("Network & traffic")}</h2>
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              {t("Traffic capture")}
            </CardTitle>
            <CardDescription>
              {t(
                "Routes agents' HTTP traffic through the local recording proxy so you can inspect requests and responses, and lets agents search captured traffic.",
              )}
              <details className="mt-2 text-xs">
                <summary className="cursor-pointer select-none font-medium text-foreground/80 hover:text-foreground">
                  {t("Details")}
                </summary>
                <p className="mt-1">
                  {t(
                    "Off by default: agents connect directly without proxy configuration or traffic tools. Switching takes effect immediately by rebuilding active agents.",
                  )}
                </p>
              </details>
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="traffic-capture" className="text-sm font-normal text-muted-foreground">
              {trafficCapture
                ? t("On · capturing HTTP traffic via local proxy")
                : t("Off · direct connections, nothing recorded")}
            </Label>
            <Switch
              id="traffic-capture"
              checked={trafficCapture}
              disabled={!loaded || saving}
              onCheckedChange={toggleTraffic}
            />
          </CardContent>
        </Card>

        <NoiseProfileCard />

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Link2Icon className="size-4" />
              {t("Auto-attach HTTP traffic to findings")}
            </CardTitle>
            <CardDescription id="agent-traffic-binding-description">
              {rich(
                t(
                  "Off by default. When a vulnerability is found, the report agent searches captured HTTP traffic and attaches matching requests as evidence before writing the report. <b>Uses extra tokens.</b>",
                ),
              )}
              <details className="mt-2 text-xs">
                <summary className="cursor-pointer select-none font-medium text-foreground/80 hover:text-foreground">
                  {t("Details")}
                </summary>
                <p className="mt-1">
                  {t(
                    "Reports still generate when no traffic matches or capture is off. Manual attachment and saved evidence are unaffected. Applies on the next agent run; turning it off blocks new auto-attachments immediately.",
                  )}
                </p>
              </details>
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="agent-traffic-binding" className="text-sm font-normal text-muted-foreground">
              {agentTrafficBinding
                ? t("On · report agent auto-attaches traffic (uses extra tokens)")
                : t("Off · attach traffic manually if needed")}
            </Label>
            <Switch
              id="agent-traffic-binding"
              aria-describedby="agent-traffic-binding-description"
              checked={agentTrafficBinding}
              disabled={!loaded || saving}
              onCheckedChange={toggleAgentTrafficBinding}
            />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <GlobeIcon className="size-4" />
              {t("Global proxy")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "All agents' <b>target traffic</b> egresses through this proxy (hide the source IP / use a jump host). Supports <b>http / https / socks5</b>, optionally with <code>user:pass</code> authentication. Empty = direct connection.",
                ),
              )}
              <details className="mt-2 text-xs">
                <summary className="cursor-pointer select-none font-medium text-foreground/80 hover:text-foreground">
                  {t("Details")}
                </summary>
                <p className="mt-1">
                  {rich(
                    t(
                      "With <b>traffic capture</b> on, it acts as the recording proxy's <b>upstream</b> (traffic is still stored in full, then egresses through this proxy); with capture off, it is injected directly into the agent's bash / WebFetch egress. Independent of the web search proxy and the LLM proxy.",
                    ),
                  )}
                </p>
                <p className="mt-1">
                  {rich(
                    t(
                      "<b>Note</b>: with <b>capture off</b>, socks5 relies on each CLI tool honoring <code>ALL_PROXY</code> (curl works; some tools may ignore it). If you mainly use socks5, enable traffic capture — on that path the MITM does the dialing itself, invisible to tools and reliably effective.",
                    ),
                  )}
                </p>
              </details>
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <Label htmlFor="global-proxy" className="text-sm font-normal text-muted-foreground">
              {t("Proxy address")}
            </Label>
            <div className="flex items-center gap-2">
              <Input
                id="global-proxy"
                autoComplete="off"
                placeholder={t("socks5://user:pass@host:1080 or http://host:port (empty = direct)")}
                value={globalProxyInput}
                disabled={!loaded || savingGlobalProxy}
                onChange={(e) => setGlobalProxyInput(e.target.value)}
              />
              <Button type="button" onClick={saveGlobalProxy} disabled={!loaded || savingGlobalProxy}>
                {t("Save")}
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">
              {globalProxyInput.trim()
                ? t("Configured · all target traffic egresses through this proxy")
                : t("Not configured · target traffic egresses directly")}
            </p>
          </CardContent>
        </Card>
          </section>

          <section id="execution" className="scroll-mt-16 flex flex-col gap-4">
            <h2 className="text-sm font-semibold text-muted-foreground">{t("Execution")}</h2>
        <Card id="autonomous-mode" className="scroll-mt-16">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <BotIcon className="size-4" />
              {t("Autonomous mode (zero intervention)")}
            </CardTitle>
            <CardDescription>
              {t(
                "When enabled, tasks run end-to-end without pausing for manual approval prompts, using each task's charter and safety guardrails.",
              )}
              <details className="mt-2 text-xs">
                <summary className="cursor-pointer select-none font-medium text-foreground/80 hover:text-foreground">
                  {t("Details")}
                </summary>
                <p className="mt-1">
                  {t("Changes take effect immediately for approval gates and apply to subsequent agent runs.")}
                </p>
              </details>
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="unattended-mode" className="text-sm font-normal text-muted-foreground">
              {unattendedMode
                ? t("Autonomous · runs without manual prompts")
                : t("Supervised · pauses when approval is needed")}
            </Label>
            <Switch
              id="unattended-mode"
              checked={unattendedMode}
              disabled={!loaded || savingUnattended}
              onCheckedChange={toggleUnattendedMode}
            />
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("Apply task operation rules")}
            </CardTitle>
            <CardDescription>
              {t(
                'Sends each task\'s allow/deny rules (set under "Operation constraints" in the task overview) to agents so they stay within scope (e.g. "no brute forcing", "only test this port").',
              )}
              <details className="mt-2 text-xs">
                <summary className="cursor-pointer select-none font-medium text-foreground/80 hover:text-foreground">
                  {t("Details")}
                </summary>
                <p className="mt-1">
                  {t(
                    "Both switches are on by default and work independently. Changes take effect on the next agent turn without restarting. Turning one off hides those rules from that agent.",
                  )}
                </p>
              </details>
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-planner" className="text-sm font-normal text-muted-foreground">
                {injectPlanner ? t("Send rules to Planner · On") : t("Send rules to Planner · Off")}
              </Label>
              <Switch
                id="inject-planner"
                checked={injectPlanner}
                disabled={!loaded}
                onCheckedChange={toggleInjectPlanner}
              />
            </div>
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-worker" className="text-sm font-normal text-muted-foreground">
                {injectWorker ? t("Send rules to Workers · On") : t("Send rules to Workers · Off")}
              </Label>
              <Switch
                id="inject-worker"
                checked={injectWorker}
                disabled={!loaded}
                onCheckedChange={toggleInjectWorker}
              />
            </div>
          </CardContent>
        </Card>

        <StopLossSettingsCard />

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <FlaskConicalIcon className="size-4" />
              {t("Experimental features")}
            </CardTitle>
            <CardDescription>
              {t(
                "Off by default. Lets the model summarize and trim long conversations instead of using built-in truncation, while archiving the original messages in the task folder.",
              )}
              <details className="mt-2 text-xs">
                <summary className="cursor-pointer select-none font-medium text-foreground/80 hover:text-foreground">
                  {t("Details")}
                </summary>
                <p className="mt-1">
                  {t(
                    "Applies to Planner, Workers, Main agent, and Chat on runs started after switching. Turning it off restores built-in compaction immediately. Still experimental and may change agent behavior.",
                  )}
                </p>
              </details>
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="noa-compaction" className="text-sm font-normal text-muted-foreground">
              {noaCompaction ? t("Smart context compaction (noa) · On") : t("Smart context compaction (noa) · Off")}
            </Label>
            <Switch
              id="noa-compaction"
              checked={noaCompaction}
              disabled={!loaded}
              onCheckedChange={toggleNoaCompaction}
            />
          </CardContent>
        </Card>
          </section>

          <section id="web-search" className="scroll-mt-16 flex flex-col gap-4">
            <h2 className="text-sm font-semibold text-muted-foreground">{t("Web search")}</h2>
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <SearchIcon className="size-4" />
              {t("Web search")}
            </CardTitle>
            <CardDescription>
              {t(
                "Allows agents to search the web using the provider chosen below. After turning this on, enable web search per agent in Agents settings.",
              )}
              <details className="mt-2 text-xs">
                <summary className="cursor-pointer select-none font-medium text-foreground/80 hover:text-foreground">
                  {t("Details")}
                </summary>
                <p className="mt-1">
                  {t(
                    "Search returns titles, links, and snippets only (pages are fetched separately via WebFetch). Search requests bypass the recording proxy. When off, per-agent web search toggles are disabled.",
                  )}
                </p>
              </details>
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="web-search" className="text-sm font-normal text-muted-foreground">
                {webSearch
                  ? t("On · available to enable per agent")
                  : t("Off · web search disabled for all agents")}
              </Label>
              <Switch
                id="web-search"
                checked={webSearch}
                disabled={!loaded || saving}
                onCheckedChange={(v) => {
                  setWebSearch(v); // optimistic
                  saveWebSearch({ web_search_enabled: v });
                }}
              />
            </div>

            {webSearch && (
              <div className="flex items-center justify-between gap-4">
                <Label className="text-sm font-normal text-muted-foreground">{t("Search source")}</Label>
                <Select
                  value={backend}
                  disabled={!loaded || saving}
                  onValueChange={(v) => {
                    setBackend(v); // optimistic
                    saveWebSearch({ web_search_backend: v });
                  }}
                >
                  <SelectTrigger className="w-48 shrink-0">
                    <SelectValue placeholder={t("Choose a source")} />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ddgs">{t("DuckDuckGo (ddgs · free, no key)")}</SelectItem>
                    <SelectItem value="brave-free">{t("Brave (free tier · requires key)")}</SelectItem>
                    <SelectItem value="tavily">{t("Tavily (requires key)")}</SelectItem>
                    <SelectItem value="keenable">{t("Keenable (keyless, optional key)")}</SelectItem>
                    <SelectItem value="deepseek">{t("DeepSeek (official)")}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}

            {webSearch && backend === "deepseek" && (
              <div className="border-border/60 bg-muted/30 flex flex-col gap-2 rounded-md border p-3">
                <p className="text-sm font-medium">{t("DeepSeek official web search")}</p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  {rich(
                    t(
                      "This source directly reuses the <b>currently active LLM config</b>. It therefore supports <b>official DeepSeek models only</b>, and that config <b>must use the anthropic protocol</b> — DeepSeek's OpenAI-protocol endpoint does not support server-side search. This source may stop working after switching LLM configs.",
                    ),
                  )}
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  {rich(
                    t(
                      "Unlike other sources, the search runs <b>server-side on DeepSeek</b>: each search consumes an extra model call (incurring token costs), search requests <b>do not go through the egress proxy above</b> and are <b>not recorded as traffic</b>; results contain <b>titles and links only</b> (no snippets); use WebFetch when you need the page body.",
                    ),
                  )}
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  {t(
                    'Verify these conditions yourself; the system does not block on them. Use the "Test search" button below to run a real search and check.',
                  )}
                </p>
              </div>
            )}

            {webSearch && backend === "brave-free" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="brave-key" className="text-sm font-normal text-muted-foreground">
                  Brave Search API Key
                  {braveKeySet && <span className="ml-2 text-xs text-emerald-500">{t("Configured")}</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="brave-key"
                    type="password"
                    autoComplete="off"
                    placeholder={braveKeySet ? t("Configured (leave empty to keep)") : t("Enter Brave API Key")}
                    value={braveKeyInput}
                    disabled={!loaded || savingKey}
                    onChange={(e) => setBraveKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveBraveKey}
                    disabled={!loaded || savingKey || braveKeyInput.trim() === ""}
                  >
                    {t("Save")}
                  </Button>
                </div>
                {braveNeedsKey && (
                  <p className="text-xs text-amber-500">
                    {t("Brave is selected but no key is configured — the search tool stays disabled until you save one.")}
                  </p>
                )}
                <p className="text-muted-foreground text-xs">
                  {t("The free tier allows about 2,000 queries/month. Get a key at https://brave.com/search/api/.")}
                </p>
              </div>
            )}

            {webSearch && backend === "tavily" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="tavily-key" className="text-sm font-normal text-muted-foreground">
                  Tavily Search API Key
                  {tavilyKeySet && <span className="ml-2 text-xs text-emerald-500">{t("Configured")}</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="tavily-key"
                    type="password"
                    autoComplete="off"
                    placeholder={tavilyKeySet ? t("Configured (leave empty to keep)") : t("Enter Tavily API Key (tvly-…)")}
                    value={tavilyKeyInput}
                    disabled={!loaded || savingTavilyKey}
                    onChange={(e) => setTavilyKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveTavilyKey}
                    disabled={!loaded || savingTavilyKey || tavilyKeyInput.trim() === ""}
                  >
                    {t("Save")}
                  </Button>
                </div>
                {webSearch && backend === "tavily" && !tavilyKeySet && (
                  <p className="text-xs text-amber-500">
                    {t("Tavily is selected but no key is configured — the search tool stays disabled until you save one.")}
                  </p>
                )}
                <p className="text-muted-foreground text-xs">{t("Register and get an API key at https://tavily.com.")}</p>
              </div>
            )}

            {webSearch && backend === "keenable" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="keenable-key" className="text-sm font-normal text-muted-foreground">
                  {t("Keenable Search API Key (optional)")}
                  {keenableKeySet && <span className="ml-2 text-xs text-emerald-500">{t("Configured")}</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="keenable-key"
                    type="password"
                    autoComplete="off"
                    placeholder={
                      keenableKeySet
                        ? t("Configured (leave empty to keep)")
                        : t("Optional: leave empty for the keyless endpoint")
                    }
                    value={keenableKeyInput}
                    disabled={!loaded || savingKeenableKey}
                    onChange={(e) => setKeenableKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveKeenableKey}
                    disabled={!loaded || savingKeenableKey || keenableKeyInput.trim() === ""}
                  >
                    {t("Save")}
                  </Button>
                </div>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  {rich(
                    t(
                      "Queries leave this instance and go to api.keenable.ai. The request carries <b>X-Keenable-Title: ARTEX</b> so the provider can identify the caller. With no key, the public endpoint is rate-limited per IP; a key raises the limit, but the backend works without one.",
                    ),
                  )}
                </p>
              </div>
            )}

            {webSearch && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="ws-proxy" className="text-sm font-normal text-muted-foreground">
                  {t("Egress proxy (optional)")}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="ws-proxy"
                    autoComplete="off"
                    placeholder={t("http://host:port or socks5://host:port (empty = direct)")}
                    value={proxyInput}
                    disabled={!loaded || savingProxy}
                    onChange={(e) => setProxyInput(e.target.value)}
                  />
                  <Button type="button" onClick={saveProxy} disabled={!loaded || savingProxy}>
                    {t("Save")}
                  </Button>
                </div>
                <p className="text-muted-foreground text-xs">
                  {t(
                    "A dedicated egress proxy used only to reach search endpoints (VPN/SOCKS etc.). Unrelated to the traffic-recording MITM proxy; use it to reach endpoints when the network is blocked.",
                  )}
                </p>
              </div>
            )}

            {webSearch && (
              <div className="flex items-center justify-between gap-4 border-t pt-4">
                <p className="text-muted-foreground text-xs">
                  {t('Run a real "test" search with the current config (source + proxy + key) to verify it works.')}
                </p>
                <Button
                  type="button"
                  variant="outline"
                  onClick={runTest}
                  disabled={!loaded || testing}
                  className="shrink-0"
                >
                  {testing ? t("Testing…") : t("Test search")}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>
          </section>

          <section id="preferences" className="scroll-mt-16 flex flex-col gap-4">
            <h2 className="text-sm font-semibold text-muted-foreground">{t("Preferences")}</h2>
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <TerminalIcon className="size-4" />
              {t("Custom scripts · Python interpreter")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "Custom <b>script</b> tools run Python with it. Auto-detected at startup (python3 first); you can enter an absolute path to a venv / specific version here; leave empty to auto-detect at runtime.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                className="font-mono text-sm"
                placeholder={t("/usr/bin/python3 (empty = auto-detect)")}
                value={pyInterp}
                disabled={!loaded || saving}
                onChange={(e) => setPyInterp(e.target.value)}
              />
              <Button variant="outline" onClick={detectPython} disabled={!loaded || saving}>
                {t("Re-detect")}
              </Button>
              <Button onClick={savePython} disabled={!loaded || saving}>
                {t("Save")}
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <CpuIcon className="size-4" />
              {t("Work concurrency · worker agent count")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "The number of worker agents running concurrently per task (default 3). Higher values mean more parallel probing and higher consumption. Changes <b>apply to tasks started afterwards</b>; running tasks are unaffected.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                type="number"
                min={1}
                className="w-32 font-mono text-sm"
                placeholder="3"
                value={workers}
                disabled={!loaded || savingWorkers}
                onChange={(e) => setWorkers(e.target.value)}
              />
              <Button onClick={saveWorkers} disabled={!loaded || savingWorkers}>
                {t("Save")}
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyboardIcon className="size-4" />
              {t("Chat input send key binding")}
            </CardTitle>
            <CardDescription>
              {t(
                "Shared by the main-agent chat inputs on the chat page and task details; takes effect immediately on selection, no saving needed.",
              )}
              <br />
              {rich(
                t(
                  "This preference <b>lives only in this browser</b>, does not sync with the account, and must be set again after switching browsers or clearing site data.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="chat-send-mode" className="text-sm font-normal text-muted-foreground">
              {t("Send mode")}
            </Label>
            <Select value={sendMode} onValueChange={(v) => setChatSendMode(v as ChatSendMode)}>
              <SelectTrigger id="chat-send-mode" className="w-72">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {CHAT_SEND_MODE_OPTIONS.map((option) => (
                  <SelectItem key={option.value} value={option.value}>
                    {option.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </CardContent>
        </Card>
          </section>
        </div>
      </div>
    </div>
  );
}
