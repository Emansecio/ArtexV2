package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

const (
	// EnvBashSandbox controls OS-level sandboxing of agent shell commands:
	// "auto" (default), "strict", or "off".
	EnvBashSandbox = "ARTEX_BASH_SANDBOX"

	sandboxShimArg = "__artex-sandbox-exec"
)

// SandboxConfig describes filesystem and network boundaries for an agent's shell
// subprocesses (Bash, Monitor, and interactive PTY sessions).
type SandboxConfig struct {
	DataDir       string
	TaskDir       string
	RunDir        string
	ReferenceDirs []string
	DenyFiles     []string
	DenyNetwork   bool
}

var strippedProxyEnvKeys = map[string]bool{
	"HTTP_PROXY":         true,
	"HTTPS_PROXY":        true,
	"ALL_PROXY":          true,
	"NO_PROXY":           true,
	"NODE_USE_ENV_PROXY": true,
}

// StripProxyEnv removes HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, NODE_USE_ENV_PROXY,
// and NO_PROXY entries from env and appends NO_PROXY=* / no_proxy=* for zero-egress execution.
func StripProxyEnv(env []string) []string {
	out := make([]string, 0, len(env)+2)
	for _, kv := range env {
		if idx := strings.IndexByte(kv, '='); idx > 0 {
			if strippedProxyEnvKeys[strings.ToUpper(kv[:idx])] {
				continue
			}
		}
		out = append(out, kv)
	}
	return append(out, "NO_PROXY=*", "no_proxy=*")
}

// ZeroEgressBashEnv returns BashEnv overrides that blank inherited proxy
// variables and set NO_PROXY=* in subprocesses spawned via norma/tool.
func ZeroEgressBashEnv() []string {
	return []string{
		"HTTP_PROXY=",
		"http_proxy=",
		"HTTPS_PROXY=",
		"https_proxy=",
		"ALL_PROXY=",
		"all_proxy=",
		"NODE_USE_ENV_PROXY=",
		"NO_PROXY=*",
		"no_proxy=*",
	}
}

// resolveSandboxMode returns "auto", "strict", or "off".
func resolveSandboxMode() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(EnvBashSandbox))) {
	case "off", "0", "false", "no":
		return "off"
	case "strict":
		return "strict"
	default:
		return "auto"
	}
}

// NewBashSandboxWrapper builds a norma/tool.ShellCommandWrapper enforcing cfg
// on the current OS, honoring ARTEX_BASH_SANDBOX=auto|strict|off.
func NewBashSandboxWrapper(cfg SandboxConfig) actool.ShellCommandWrapper {
	mode := resolveSandboxMode()
	if mode == "off" {
		return nil
	}
	return newPlatformSandboxWrapper(cfg, mode == "strict")
}

// landlockPolicy is the JSON-serializable allowlist passed to the Linux
// __artex-sandbox-exec shim. Defined cross-platform so unit tests can verify
// path construction on any host.
type landlockPolicy struct {
	ReadOnlyDirs  []string `json:"ro_dirs"`
	ReadWriteDirs []string `json:"rw_dirs"`
	ReadWriteDev  []string `json:"rw_dev"`
	DenyNetwork   bool     `json:"deny_network,omitempty"`
}

func buildLandlockPolicy(cfg SandboxConfig, workDir string) landlockPolicy {
	rwBase := strings.TrimSpace(cfg.RunDir)
	if rwBase == "" {
		rwBase = strings.TrimSpace(workDir)
	}

	var roDirs []string
	var rwDirs []string
	var rwDev []string

	// Standard system & toolchain directories (read-only).
	roDirs = append(roDirs,
		"/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32",
		"/etc", "/proc", "/sys", "/dev", "/opt", "/run",
	)

	// Allow safe PATH entries (system bins + user-local toolchains, never ~/.ssh etc.).
	home, _ := os.UserHomeDir()
	for _, entry := range filepath.SplitList(os.Getenv("PATH")) {
		entry = strings.TrimSpace(entry)
		if entry == "" || !filepath.IsAbs(entry) {
			continue
		}
		clean := filepath.Clean(entry)
		if home != "" && clean == filepath.Clean(home) {
			continue
		}
		if isSensitiveUserSubpath(home, clean) {
			continue
		}
		roDirs = append(roDirs, clean)
	}
	if home != "" {
		for _, sub := range []string{".local", ".cargo", "go", ".nvm", ".npm-global", ".pyenv", ".rbenv"} {
			roDirs = append(roDirs, filepath.Join(home, sub))
		}
	}

	if cfg.DataDir != "" {
		roDirs = append(roDirs, filepath.Join(cfg.DataDir, "toolbox"))
	}
	if cfg.TaskDir != "" {
		roDirs = append(roDirs, cfg.TaskDir)
	}
	for _, rd := range cfg.ReferenceDirs {
		if strings.TrimSpace(rd) != "" {
			roDirs = append(roDirs, rd)
		}
	}

	if rwBase != "" {
		rwDirs = append(rwDirs, rwBase)
	}
	tmpDir := os.TempDir()
	if tmpDir != "" {
		rwDirs = append(rwDirs, tmpDir)
	}
	rwDirs = append(rwDirs, "/tmp/norma")
	rwDev = append(rwDev, "/dev/null", "/dev/ptmx", "/dev/tty", "/dev/pts")

	return landlockPolicy{
		ReadOnlyDirs:  dedupCleanSandboxPaths(roDirs),
		ReadWriteDirs: dedupCleanSandboxPaths(rwDirs),
		ReadWriteDev:  dedupCleanSandboxPaths(rwDev),
		DenyNetwork:   cfg.DenyNetwork,
	}
}

// findOverlappingDenyFiles returns any DenyFiles paths that fall inside a
// Landlock allowlisted directory (ReadOnlyDirs or ReadWriteDirs). Landlock is
// purely allowlist-based and cannot carve out subpaths of an allowed directory,
// whereas paths outside all allowed directories are already denied implicitly.
func findOverlappingDenyFiles(pol landlockPolicy, denyFiles []string) []string {
	if len(denyFiles) == 0 {
		return nil
	}
	allowed := make([]string, 0, len(pol.ReadOnlyDirs)+len(pol.ReadWriteDirs))
	for _, d := range append(append([]string(nil), pol.ReadOnlyDirs...), pol.ReadWriteDirs...) {
		clean := filepath.Clean(strings.TrimSpace(d))
		if clean == "" {
			continue
		}
		allowed = append(allowed, clean)
		if resolved, err := filepath.EvalSymlinks(clean); err == nil && resolved != "" && resolved != clean {
			allowed = append(allowed, filepath.Clean(resolved))
		}
	}
	var overlaps []string
	seen := map[string]bool{}
	for _, f := range denyFiles {
		cleanF := filepath.Clean(strings.TrimSpace(f))
		if cleanF == "" || seen[cleanF] {
			continue
		}
		candidates := []string{cleanF}
		if resolved, err := filepath.EvalSymlinks(cleanF); err == nil && resolved != "" && resolved != cleanF {
			candidates = append(candidates, filepath.Clean(resolved))
		}
		matched := false
		for _, cand := range candidates {
			for _, dir := range allowed {
				if cand == dir || strings.HasPrefix(cand, dir+string(filepath.Separator)) || (dir == string(filepath.Separator) && strings.HasPrefix(cand, dir)) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if matched {
			seen[cleanF] = true
			overlaps = append(overlaps, cleanF)
		}
	}
	return overlaps
}

func isSensitiveUserSubpath(home, candidate string) bool {
	if home == "" {
		return false
	}
	cleanHome := filepath.Clean(home)
	cleanCand := filepath.Clean(candidate)
	for _, sub := range sensitiveHomeSubdirs {
		s := filepath.Join(cleanHome, sub)
		if cleanCand == s || strings.HasPrefix(cleanCand, s+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

var sensitiveHomeSubdirs = []string{
	".ssh",
	".aws",
	".gnupg",
	".kube",
	".docker",
	filepath.Join(".config", "gcloud"),
	".azure",
	filepath.Join("Library", "Keychains"),
}

func dedupCleanSandboxPaths(paths []string) []string {
	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" || strings.ContainsRune(p, 0) {
			continue
		}
		clean := filepath.Clean(p)
		if !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
		if real, err := filepath.EvalSymlinks(clean); err == nil && real != "" && !seen[real] {
			seen[real] = true
			out = append(out, real)
		}
	}
	return out
}

func buildSeatbeltProfile(cfg SandboxConfig, workDir string) (string, error) {
	rwBase := strings.TrimSpace(cfg.RunDir)
	if rwBase == "" {
		rwBase = strings.TrimSpace(workDir)
	}
	if rwBase == "" {
		return "", fmt.Errorf("sandbox requires a working directory")
	}

	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(allow default)\n")
	if cfg.DenyNetwork {
		b.WriteString("(deny network-outbound)\n")
	}
	b.WriteString("(deny file-write*)\n")

	writeSubpaths := dedupCleanSandboxPaths([]string{
		rwBase,
		os.TempDir(),
		"/tmp/norma",
		"/private/tmp/norma",
	})
	b.WriteString("(allow file-write*\n")
	for _, p := range writeSubpaths {
		quoted, err := sbplQuote(p)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "    (subpath %s)\n", quoted)
	}
	for _, dev := range []string{"/dev/null", "/dev/tty", "/dev/ptmx", "/dev/dtracehelper"} {
		fmt.Fprintf(&b, "    (literal %q)\n", dev)
	}
	b.WriteString("    (regex #\"^/dev/ttys[0-9]+$\"))\n")

	// Explicitly deny writes to reference_dirs even if they sit under $TMPDIR or /tmp.
	if refWriteDeny := dedupCleanSandboxPaths(cfg.ReferenceDirs); len(refWriteDeny) > 0 {
		b.WriteString("(deny file-write*\n")
		for _, p := range refWriteDeny {
			quoted, err := sbplQuote(p)
			if err != nil {
				return "", err
			}
			fmt.Fprintf(&b, "    (subpath %s)\n", quoted)
		}
		b.WriteString(")\n")
	}

	var denySubpaths []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		for _, sub := range sensitiveHomeSubdirs {
			denySubpaths = append(denySubpaths, filepath.Join(home, sub))
		}
		if realHome, err := filepath.EvalSymlinks(home); err == nil && realHome != "" && realHome != filepath.Clean(home) {
			for _, sub := range sensitiveHomeSubdirs {
				denySubpaths = append(denySubpaths, filepath.Join(realHome, sub))
			}
		}
	}
	if cfg.DataDir != "" {
		denySubpaths = append(denySubpaths,
			filepath.Join(cfg.DataDir, "traffic", "_ca"),
			filepath.Join(cfg.DataDir, "traffic", "_index"),
		)
	}
	denySubpaths = dedupCleanSandboxPaths(denySubpaths)
	denyLiterals := dedupDenyFileLiterals(cfg.DenyFiles)

	if len(denySubpaths) > 0 || len(denyLiterals) > 0 {
		b.WriteString("(deny file-read*\n")
		for _, p := range denySubpaths {
			quoted, err := sbplQuote(p)
			if err != nil {
				return "", err
			}
			fmt.Fprintf(&b, "    (subpath %s)\n", quoted)
		}
		for _, f := range denyLiterals {
			quoted, err := sbplQuote(f)
			if err != nil {
				return "", err
			}
			fmt.Fprintf(&b, "    (literal %s)\n", quoted)
		}
		b.WriteString(")\n")
	}

	return b.String(), nil
}

func dedupDenyFileLiterals(files []string) []string {
	seen := make(map[string]bool, len(files)*2)
	out := make([]string, 0, len(files)*2)
	add := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, f := range files {
		f = strings.TrimSpace(f)
		if f == "" || strings.ContainsRune(f, 0) {
			continue
		}
		clean := filepath.Clean(f)
		if abs, err := filepath.Abs(clean); err == nil {
			clean = abs
		}
		add(clean)
		if real, err := filepath.EvalSymlinks(clean); err == nil {
			add(real)
		} else if dirReal, err := filepath.EvalSymlinks(filepath.Dir(clean)); err == nil {
			add(filepath.Join(dirReal, filepath.Base(clean)))
		}
	}
	return out
}

func sbplQuote(s string) (string, error) {
	if strings.ContainsRune(s, 0) {
		return "", fmt.Errorf("sandbox path contains NUL byte")
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteByte(s[i])
		}
	}
	b.WriteByte('"')
	return b.String(), nil
}
