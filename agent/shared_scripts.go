package agent

import (
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const maxSharedScriptsListed = 20

// ensureAndListSharedScripts creates <taskDir>/shared_scripts (using the
// configured runDirMaker when base is set so -exec-uid workers have group
// read/write access) and returns a compact prompt note listing existing
// reusable scripts (up to 20).
func ensureAndListSharedScripts(base, taskDir string) string {
	taskDir = strings.TrimSpace(taskDir)
	if taskDir == "" {
		return ""
	}
	dir := filepath.Join(filepath.Clean(taskDir), "shared_scripts")
	if strings.TrimSpace(base) != "" {
		makeRunDir(base, dir)
	} else if err := os.MkdirAll(dir, 0o775); err != nil {
		return ""
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	names := make([]string, 0, min(len(entries), maxSharedScriptsListed))
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	if len(names) > maxSharedScriptsListed {
		names = names[:maxSharedScriptsListed]
	}
	if len(names) == 0 {
		return "Reusable helpers for this task live in `" + dir + "` (access via Bash, since Read/Write/Edit/LS are scoped to this intent's run directory): save validated reusable scripts there instead of rewriting duplicates across intents."
	}
	return "Reusable helpers for this task live in `" + dir + "` (existing: " + strings.Join(names, ", ") + "; access via Bash, since Read/Write/Edit/LS are scoped to this intent's run directory): reuse existing scripts before writing duplicates, and save validated helpers there."
}

// resolveBashProxyOnlyPort returns the local loopback proxy port when the Bash
// sandbox should enforce proxy-only outbound TCP egress (macOS Seatbelt limits
// TCP egress to localhost:<port>; Linux Landlock ABI v4 restricts outbound TCP
// to that port number). Multi-protocol internal engagements
// (charter.AllowInternalPivoting or charter.AllowedSubnets) keep direct
// non-HTTP protocol access unless ARTEX_BASH_PROXY_ONLY_EGRESS=1 is forced.
func resolveBashProxyOnlyPort(proxyAddr string, charter db.EngagementCharter) uint16 {
	env := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_BASH_PROXY_ONLY_EGRESS")))
	switch env {
	case "0", "false", "no", "off":
		return 0
	}
	forced := env == "1" || env == "true" || env == "yes" || env == "on"
	if !forced && (charter.AllowInternalPivoting || len(charter.AllowedSubnets) > 0) {
		return 0
	}
	raw := strings.TrimSpace(proxyAddr)
	if raw == "" {
		return 0
	}
	hostPort := raw
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return 0
		}
		hostPort = u.Host
	}
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return 0
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return 0
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return 0
	}
	return uint16(port)
}
