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
)

const (
	QoderCLIDefaultBaseURL = "acp://qoder-cli"
	QoderCLIDefaultModel   = "auto"
)

// ErrQoderCLINotInstalled is returned when the local `qodercli` (or `qoder`) binary cannot be found.
var ErrQoderCLINotInstalled = errors.New("Qoder CLI (`qodercli`) is not installed or not on PATH; install Qoder CLI or set ARTEX_QODER_CLI_PATH")

// QoderCLIAuthStatus mirrors the JSON output of `qodercli status -o json`.
type QoderCLIAuthStatus struct {
	LoggedIn    bool   `json:"logged_in"`
	Version     string `json:"version"`
	AuthSource  string `json:"auth_source"`
	AccountType string `json:"account_type"`
	LoginMethod string `json:"login_method"`
	Username    string `json:"username"`
	Email       string `json:"email"`
	UserType    string `json:"user_type"`
}

// AccountHint returns a short user-facing label describing the signed-in Qoder account.
func (s QoderCLIAuthStatus) AccountHint() string {
	who := strings.TrimSpace(s.Email)
	if who == "" {
		who = strings.TrimSpace(s.Username)
	}
	plan := strings.TrimSpace(s.UserType)
	switch {
	case who != "" && plan != "":
		return fmt.Sprintf("%s (%s)", who, plan)
	case who != "":
		return who
	case plan != "":
		return plan
	default:
		return "Qoder CLI"
	}
}

// ResolveQoderCLIBinary locates the local `qodercli` binary.
func ResolveQoderCLIBinary() (string, error) {
	if env := strings.TrimSpace(os.Getenv("ARTEX_QODER_CLI_PATH")); env != "" {
		if info, err := os.Stat(env); err == nil && !info.IsDir() {
			return env, nil
		}
		return "", fmt.Errorf("ARTEX_QODER_CLI_PATH=%q does not exist: %w", env, ErrQoderCLINotInstalled)
	}
	for _, name := range []string{"qodercli", "qoder"} {
		if p, err := exec.LookPath(name); err == nil && p != "" {
			return p, nil
		}
	}
	home, _ := os.UserHomeDir()
	candidates := []string{
		"/opt/homebrew/bin/qodercli",
		"/usr/local/bin/qodercli",
		"/opt/homebrew/bin/qoder",
		"/usr/local/bin/qoder",
	}
	if home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".local", "bin", "qodercli"),
			filepath.Join(home, ".qoder", "bin", "qodercli"),
		)
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c, nil
		}
	}
	return "", ErrQoderCLINotInstalled
}

// SanitizeQoderCLIEnv prepares the subprocess environment for `qodercli`, applying
// any configured proxy while ensuring loopback MCP traffic bypasses the proxy.
func SanitizeQoderCLIEnv(base []string, proxy string) []string {
	env := ApplyProxyEnv(base, proxy)
	return ensureLoopbackNoProxy(env)
}

func ensureLoopbackNoProxy(env []string) []string {
	required := []string{"127.0.0.1", "localhost", "::1"}
	merge := func(cur string) string {
		parts := strings.Split(cur, ",")
		seen := make(map[string]bool, len(parts)+len(required))
		out := make([]string, 0, len(parts)+len(required))
		for _, p := range parts {
			if p = strings.TrimSpace(p); p != "" && !seen[strings.ToLower(p)] {
				seen[strings.ToLower(p)] = true
				out = append(out, p)
			}
		}
		for _, r := range required {
			if !seen[r] {
				seen[r] = true
				out = append(out, r)
			}
		}
		return strings.Join(out, ",")
	}
	out := make([]string, 0, len(env)+2)
	sawUpper, sawLower := false, false
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch k {
		case "NO_PROXY":
			sawUpper = true
			out = append(out, "NO_PROXY="+merge(v))
		case "no_proxy":
			sawLower = true
			out = append(out, "no_proxy="+merge(v))
		default:
			out = append(out, kv)
		}
	}
	if !sawUpper {
		out = append(out, "NO_PROXY="+strings.Join(required, ","))
	}
	if !sawLower {
		out = append(out, "no_proxy="+strings.Join(required, ","))
	}
	return out
}

// ProbeQoderCLIAuthStatus runs `qodercli status -o json` and parses the login state.
func ProbeQoderCLIAuthStatus(ctx context.Context) (QoderCLIAuthStatus, error) {
	bin, err := ResolveQoderCLIBinary()
	if err != nil {
		return QoderCLIAuthStatus{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, bin, "status", "-o", "json")
	cmd.Dir = os.TempDir()
	cmd.Env = SanitizeQoderCLIEnv(os.Environ(), "")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	raw := bytes.TrimSpace(stdout.Bytes())
	if len(raw) > 0 {
		// Find first JSON object in case CLI emits any preamble line.
		if idx := bytes.IndexByte(raw, '{'); idx >= 0 {
			var st QoderCLIAuthStatus
			if jerr := json.Unmarshal(raw[idx:], &st); jerr == nil {
				return st, nil
			}
		}
	}
	if runErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg != "" {
			return QoderCLIAuthStatus{}, fmt.Errorf("qodercli status: %s", msg)
		}
		return QoderCLIAuthStatus{}, fmt.Errorf("qodercli status: %w", runErr)
	}
	return QoderCLIAuthStatus{}, errors.New("qodercli status returned non-JSON output")
}
