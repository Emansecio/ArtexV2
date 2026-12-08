package agent

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Intent capability profiles. Modes are advisory capability profiles that keep
// static/offline analysis and reporting intents free of active scanner/PTY tool
// clutter while preserving full active verification capability by default.
const (
	IntentModeActiveVerification = "active_verification"
	IntentModePassiveDiscovery   = "passive_discovery"
	IntentModeStaticAnalysis     = "static_analysis"
	IntentModeReporting          = "reporting"
)

// NormalizeIntentMode returns the canonical intent mode name or "" when unset/invalid.
func NormalizeIntentMode(raw string) string {
	switch m := strings.ToLower(strings.TrimSpace(raw)); m {
	case IntentModeActiveVerification, IntentModePassiveDiscovery, IntentModeStaticAnalysis, IntentModeReporting:
		return m
	default:
		return ""
	}
}

// IntentModeUsesActiveToolbox reports whether a worker mode gets active scanner/PTY tools (fails open).
func IntentModeUsesActiveToolbox(mode string) bool {
	m := NormalizeIntentMode(mode)
	return m != IntentModeStaticAnalysis && m != IntentModeReporting
}

var activeIntentSignals = []string{
	"curl", "probe", "probing", "fuzz", "fuzzing", "scan", "scanning", "inject", "injection",
	"sqli", "sql injection", "xss", "ssrf", "idor", "bola", "bfla",
	"csrf", "rce", "lfi", "rfi", "xxe", "ssti", "csti", "deserialize", "deserialization",
	"auth bypass", "bypass auth", "privilege escalation", "exploit", "exploitation",
	"nuclei", "ffuf", "dalfox", "naabu", "sqlmap", "gobuster", "feroxbuster",
	"hydra", "brute", "brute force", "spray", "enumerate endpoint", "endpoint test",
	"active test", "verify live", "live target", "send request", "replay request",
}

var staticIntentSignals = []string{
	"static analysis", "static code", "source code review", "code review", "code audit",
	"whitebox review", "white-box review", "decompile", "disassemble",
	"parse ipa", "ipa analysis", "apk analysis", "analyze ipa", "analyze apk",
	"javascript bundle", "js bundle", "source map", "sourcemap",
	"review captured traffic", "analyze captured traffic", "offline analysis",
	"review config", "manifest analysis", "plist analysis", "binary analysis",
}

var reportingIntentSignals = []string{
	"write report", "draft report", "generate report", "triage finding",
	"triage findings", "deduplicate finding", "deduplicate findings",
	"consolidate evidence", "draft advisory", "summarize findings",
	"compile report", "report preparation",
}

// ResolveIntentMode returns the declared mode or classifies the summary (failing open to active verification).
func ResolveIntentMode(intent *db.Node) string {
	if intent == nil {
		return IntentModeActiveVerification
	}
	var p struct {
		Mode    string `json:"mode"`
		Summary string `json:"summary"`
	}
	if json.Unmarshal(intent.Payload, &p) == nil {
		if m := NormalizeIntentMode(p.Mode); m != "" {
			return m
		}
	}
	low := strings.ToLower(strings.TrimSpace(p.Summary))
	if low == "" {
		return IntentModeActiveVerification
	}
	for _, group := range []struct {
		signals []string
		mode    string
	}{
		{activeIntentSignals, IntentModeActiveVerification},
		{staticIntentSignals, IntentModeStaticAnalysis},
		{reportingIntentSignals, IntentModeReporting},
	} {
		for _, sig := range group.signals {
			if containsWordPhrase(low, sig) {
				return group.mode
			}
		}
	}
	return IntentModeActiveVerification
}

func isASCIIWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func containsWordPhrase(s, phrase string) bool {
	if phrase == "" {
		return false
	}
	for offset := 0; ; {
		idx := strings.Index(s[offset:], phrase)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(phrase)
		if (start == 0 || !isASCIIWordByte(s[start-1])) && (end == len(s) || !isASCIIWordByte(s[end])) {
			return true
		}
		offset = start + 1
	}
}

func workerModeGuidance(mode string) string {
	switch NormalizeIntentMode(mode) {
	case IntentModeStaticAnalysis:
		return "\n\n[Intent profile: static_analysis] Focus on offline inspection of local files, source code, bundles, manifests, or already-captured traffic. When a library version or framework sink appears and the local KB is available, pair kb_check_package with kb_search(focus=\"whitebox\"). Record concrete, evidence-backed observations with file paths/line numbers or traffic IDs."
	case IntentModeReporting:
		return "\n\n[Intent profile: reporting] Focus on triaging, deduplicating, and consolidating verified evidence already recorded in the graph and traffic store without launching new active target scans."
	default:
		return ""
	}
}

func workerCacheKey(taskID int64, mode string) string {
	m := NormalizeIntentMode(mode)
	id := strconv.FormatInt(taskID, 10)
	if m == "" || m == IntentModeActiveVerification {
		return "artex-task-" + id + "-worker"
	}
	return "artex-task-" + id + "-worker-" + m
}
