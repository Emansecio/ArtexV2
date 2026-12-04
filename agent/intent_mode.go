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
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case IntentModeActiveVerification:
		return IntentModeActiveVerification
	case IntentModePassiveDiscovery:
		return IntentModePassiveDiscovery
	case IntentModeStaticAnalysis:
		return IntentModeStaticAnalysis
	case IntentModeReporting:
		return IntentModeReporting
	default:
		return ""
	}
}

// IntentModeUsesActiveToolbox reports whether a worker running this mode should
// receive active scanner/wordlist Bash notes and persistent PTY shell_* tools.
// Unknown or empty modes fail open (true) so active verification is never crippled.
func IntentModeUsesActiveToolbox(mode string) bool {
	switch NormalizeIntentMode(mode) {
	case IntentModeStaticAnalysis, IntentModeReporting:
		return false
	default:
		return true
	}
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

// ResolveIntentMode returns the intent's declared mode when valid, or falls back
// to a conservative classifier on the summary text. Any signal of active testing
// fails open to IntentModeActiveVerification.
func ResolveIntentMode(intent *db.Node) string {
	if intent == nil {
		return IntentModeActiveVerification
	}
	var p struct {
		Mode    string `json:"mode"`
		Summary string `json:"summary"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err == nil {
		if m := NormalizeIntentMode(p.Mode); m != "" {
			return m
		}
	}
	low := strings.ToLower(strings.TrimSpace(p.Summary))
	if low == "" {
		return IntentModeActiveVerification
	}
	for _, sig := range activeIntentSignals {
		if containsWordPhrase(low, sig) {
			return IntentModeActiveVerification
		}
	}
	for _, sig := range staticIntentSignals {
		if containsWordPhrase(low, sig) {
			return IntentModeStaticAnalysis
		}
	}
	for _, sig := range reportingIntentSignals {
		if containsWordPhrase(low, sig) {
			return IntentModeReporting
		}
	}
	return IntentModeActiveVerification
}

func isASCIIWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// containsWordPhrase reports whether phrase appears in s bounded by non-word
// ASCII characters on both sides, preventing short acronyms like "rce" or "rfi"
// from matching inside unrelated words such as "source" or "verify".
func containsWordPhrase(s, phrase string) bool {
	if phrase == "" {
		return false
	}
	offset := 0
	for {
		idx := strings.Index(s[offset:], phrase)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(phrase)
		leftOK := start == 0 || !isASCIIWordByte(s[start-1])
		rightOK := end == len(s) || !isASCIIWordByte(s[end])
		if leftOK && rightOK {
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
