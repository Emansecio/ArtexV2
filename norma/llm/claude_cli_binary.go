package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	// ClaudeCLIDefaultBaseURL is the canonical sentinel base URL for Claude Code CLI profiles.
	ClaudeCLIDefaultBaseURL = "cli://claude"
	// ClaudeCLIDefaultModel is the default model alias passed to `claude --model`.
	ClaudeCLIDefaultModel = "opus"

	claudeCLIAuthProbeTimeout = 10 * time.Second
)

// ErrClaudeCLINotInstalled indicates the local `claude` binary could not be located.
var ErrClaudeCLINotInstalled = errors.New("Claude Code CLI (claude) was not found on PATH; install Claude Code from https://code.claude.com")

// ClaudeCLIAuthStatus represents the structured output of `claude auth status --json`.
type ClaudeCLIAuthStatus struct {
	Installed        bool   `json:"installed"`
	BinaryPath       string `json:"binary_path,omitempty"`
	LoggedIn         bool   `json:"loggedIn"`
	AuthMethod       string `json:"authMethod"`
	APIProvider      string `json:"apiProvider"`
	Email            string `json:"email"`
	OrgName          string `json:"orgName"`
	SubscriptionType string `json:"subscriptionType"`
	PlanTier         string `json:"planTier"`
}

// AccountHint returns a concise human-readable identity for the signed-in Claude CLI session.
func (s ClaudeCLIAuthStatus) AccountHint() string {
	plan := formatClaudeCLIPlan(s.SubscriptionType, s.PlanTier)
	email := strings.TrimSpace(s.Email)
	org := strings.TrimSpace(s.OrgName)
	switch {
	case email != "" && plan != "":
		return fmt.Sprintf("%s (%s)", email, plan)
	case email != "":
		return email
	case org != "" && plan != "":
		return fmt.Sprintf("%s (%s)", org, plan)
	case org != "":
		return org
	case plan != "":
		return plan
	default:
		return "Claude Code"
	}
}

func formatClaudeCLIPlan(subType, planTier string) string {
	raw := strings.TrimSpace(subType)
	if raw == "" {
		raw = strings.TrimSpace(planTier)
	}
	if raw == "" {
		return ""
	}
	low := strings.ToLower(raw)
	switch {
	case low == "max" || strings.HasPrefix(low, "max_"):
		return "Claude Max"
	case low == "pro" || strings.HasPrefix(low, "pro_"):
		return "Claude Pro"
	case low == "team":
		return "Claude Team"
	case low == "enterprise":
		return "Claude Enterprise"
	default:
		return raw
	}
}

// ClaudeCLIEnvOptions configures environment sanitization for child `claude` processes.
type ClaudeCLIEnvOptions struct {
	PipeMode     bool
	CatalogProbe bool // omit CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC so `initialize` fetches the full account model catalog
	CacheTTL     string
	Proxy        string
}

// ResolveClaudeCLIBinary locates the local unmodified `claude` executable.
// Honors ARTEX_CLAUDE_CLI_PATH first, then PATH, then common user/Homebrew locations.
func ResolveClaudeCLIBinary() (string, error) {
	if override := strings.TrimSpace(os.Getenv("ARTEX_CLAUDE_CLI_PATH")); override != "" {
		if isClaudeCLIExecutable(override) {
			return override, nil
		}
		return "", fmt.Errorf("%w: ARTEX_CLAUDE_CLI_PATH %q is not an executable file", ErrClaudeCLINotInstalled, override)
	}
	if found, err := exec.LookPath("claude"); err == nil && isClaudeCLIExecutable(found) {
		return found, nil
	}
	home, _ := os.UserHomeDir()
	var candidates []string
	if home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".local", "bin", "claude"),
			filepath.Join(home, ".claude", "local", "claude"),
		)
	}
	candidates = append(candidates,
		"/opt/homebrew/bin/claude",
		"/usr/local/bin/claude",
	)
	for _, c := range candidates {
		if isClaudeCLIExecutable(c) {
			return c, nil
		}
	}
	return "", ErrClaudeCLINotInstalled
}

func isClaudeCLIExecutable(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir() && st.Mode()&0o111 != 0
}

// SanitizeClaudeCLIEnv prepares a clean environment for `claude` subprocesses:
//   - strips ANTHROPIC_*, AWS_BEARER_TOKEN_BEDROCK, CLAUDECODE, CLAUDE_CODE_*,
//     and CLAUDE_AGENT_SDK_* so shell API keys or enclosing Claude Code sessions
//     never hijack subscription auth or nest-check guards;
//   - in PipeMode disables Claude Code's own auto-compaction and non-essential
//     background traffic so ArtexV2's harness remains in full control;
//   - keeps loopback (127.0.0.1,localhost) in NO_PROXY so the in-process MCP
//     bridge is never sent through a configured HTTP proxy.
func SanitizeClaudeCLIEnv(base []string, opts ClaudeCLIEnvOptions) []string {
	proxy := strings.TrimSpace(opts.Proxy)
	out := make([]string, 0, len(base)+12)
	var existingPath string
	var existingNoProxy string
	hasAmbientProxy := false

	for _, entry := range base {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		upper := strings.ToUpper(k)
		if shouldStripClaudeCLIEnvKey(upper) {
			continue
		}
		if opts.PipeMode && isClaudeCLIPipeManagedKey(upper) {
			continue
		}
		if upper == "PATH" {
			existingPath = v
			continue
		}
		if upper == "NO_PROXY" {
			if existingNoProxy == "" {
				existingNoProxy = v
			}
			continue
		}
		if upper == "HTTP_PROXY" || upper == "HTTPS_PROXY" || upper == "ALL_PROXY" {
			if proxy != "" {
				continue
			}
			if strings.TrimSpace(v) != "" {
				hasAmbientProxy = true
			}
		}
		out = append(out, entry)
	}

	out = append(out, "PATH="+augmentClaudeCLIPath(existingPath))

	if opts.PipeMode {
		out = append(out,
			"DISABLE_AUTO_COMPACT=1",
			"DISABLE_NON_ESSENTIAL_MODEL_CALLS=1",
			"MAX_MCP_OUTPUT_TOKENS=200000",
			"MCP_TOOL_TIMEOUT=3600000",
		)
		if !opts.CatalogProbe {
			out = append(out, "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1")
		}
		if strings.EqualFold(strings.TrimSpace(opts.CacheTTL), "1h") {
			out = append(out, "ENABLE_PROMPT_CACHING_1H=1")
		}
	}

	if proxy != "" {
		out = append(out,
			"HTTP_PROXY="+proxy,
			"HTTPS_PROXY="+proxy,
			"ALL_PROXY="+proxy,
			"http_proxy="+proxy,
			"https_proxy="+proxy,
			"all_proxy="+proxy,
		)
	}
	if proxy != "" || hasAmbientProxy || existingNoProxy != "" {
		noProxy := ensureLoopbackInNoProxy(existingNoProxy)
		out = append(out, "NO_PROXY="+noProxy, "no_proxy="+noProxy)
	}
	return out
}

// ApplyProxyEnv injects proxy environment variables while preserving loopback
// addresses in NO_PROXY so in-process bridges are never routed via proxy.
func ApplyProxyEnv(base []string, proxy string) []string {
	proxy = strings.TrimSpace(proxy)
	out := make([]string, 0, len(base)+8)
	var existingNoProxy string
	hasAmbientProxy := false
	for _, entry := range base {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		upper := strings.ToUpper(k)
		if upper == "NO_PROXY" {
			if existingNoProxy == "" {
				existingNoProxy = v
			}
			continue
		}
		if upper == "HTTP_PROXY" || upper == "HTTPS_PROXY" || upper == "ALL_PROXY" {
			if proxy != "" {
				continue
			}
			if strings.TrimSpace(v) != "" {
				hasAmbientProxy = true
			}
		}
		out = append(out, entry)
	}
	if proxy != "" {
		out = append(out,
			"HTTP_PROXY="+proxy,
			"HTTPS_PROXY="+proxy,
			"ALL_PROXY="+proxy,
			"http_proxy="+proxy,
			"https_proxy="+proxy,
			"all_proxy="+proxy,
		)
	}
	if proxy != "" || hasAmbientProxy || existingNoProxy != "" {
		noProxy := ensureLoopbackInNoProxy(existingNoProxy)
		out = append(out, "NO_PROXY="+noProxy, "no_proxy="+noProxy)
	}
	return out
}

func shouldStripClaudeCLIEnvKey(upper string) bool {
	return upper == "CLAUDECODE" ||
		upper == "AWS_BEARER_TOKEN_BEDROCK" ||
		strings.HasPrefix(upper, "ANTHROPIC_") ||
		strings.HasPrefix(upper, "CLAUDE_CODE_") ||
		strings.HasPrefix(upper, "CLAUDE_AGENT_SDK_")
}

func isClaudeCLIPipeManagedKey(upper string) bool {
	switch upper {
	case "DISABLE_AUTO_COMPACT",
		"DISABLE_NON_ESSENTIAL_MODEL_CALLS",
		"MAX_MCP_OUTPUT_TOKENS",
		"MCP_TOOL_TIMEOUT",
		"ENABLE_PROMPT_CACHING_1H":
		return true
	}
	return false
}

func augmentClaudeCLIPath(existing string) string {
	home, _ := os.UserHomeDir()
	var extras []string
	if home != "" {
		extras = append(extras, filepath.Join(home, ".local", "bin"))
	}
	extras = append(extras, "/opt/homebrew/bin", "/usr/local/bin")

	parts := strings.Split(existing, string(os.PathListSeparator))
	seen := make(map[string]struct{}, len(parts)+len(extras))
	clean := make([]string, 0, len(parts)+len(extras))
	for _, p := range parts {
		if p == "" {
			continue
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			clean = append(clean, p)
		}
	}
	for _, e := range extras {
		if _, ok := seen[e]; !ok {
			seen[e] = struct{}{}
			clean = append(clean, e)
		}
	}
	return strings.Join(clean, string(os.PathListSeparator))
}

func ensureLoopbackInNoProxy(existing string) string {
	var items []string
	seen := map[string]struct{}{}
	for _, raw := range strings.Split(existing, ",") {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		low := strings.ToLower(s)
		if _, ok := seen[low]; !ok {
			seen[low] = struct{}{}
			items = append(items, s)
		}
	}
	for _, host := range []string{"127.0.0.1", "localhost", "::1"} {
		if _, ok := seen[host]; !ok {
			seen[host] = struct{}{}
			items = append(items, host)
		}
	}
	return strings.Join(items, ",")
}

// ProbeClaudeCLIAuthStatus queries `claude auth status --json` using the local binary.
// Never reads Keychain or credential files directly.
func ProbeClaudeCLIAuthStatus(ctx context.Context) (ClaudeCLIAuthStatus, error) {
	bin, err := ResolveClaudeCLIBinary()
	if err != nil {
		return ClaudeCLIAuthStatus{Installed: false}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	pctx, cancel := context.WithTimeout(ctx, claudeCLIAuthProbeTimeout)
	defer cancel()

	cmd := exec.CommandContext(pctx, bin, "auth", "status", "--json")
	cmd.Dir = os.TempDir()
	cmd.Env = SanitizeClaudeCLIEnv(os.Environ(), ClaudeCLIEnvOptions{})
	cmd.WaitDelay = 2 * time.Second

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	// `claude auth status --json` may exit non-zero when logged out while still
	// printing valid JSON on stdout; parse stdout first.
	raw := bytes.TrimSpace(stdout.Bytes())
	if len(raw) > 0 {
		var st ClaudeCLIAuthStatus
		if jerr := json.Unmarshal(raw, &st); jerr == nil {
			st.Installed = true
			st.BinaryPath = bin
			return st, nil
		}
	}
	if runErr != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = strings.TrimSpace(stdout.String())
		}
		if detail != "" {
			return ClaudeCLIAuthStatus{Installed: true, BinaryPath: bin}, fmt.Errorf("claude auth status failed: %s", detail)
		}
		return ClaudeCLIAuthStatus{Installed: true, BinaryPath: bin}, fmt.Errorf("claude auth status failed: %w", runErr)
	}
	return ClaudeCLIAuthStatus{Installed: true, BinaryPath: bin}, errors.New("claude auth status returned empty output")
}
