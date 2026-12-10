package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	browserMCPName             = "browser"
	browserMCPCommand          = "patchright-mcp"
	browserMCPDirectBinSetting = "browser_mcp_patchright_v1"
	browserMCPCapsSetting      = "browser_mcp_caps_v1"
)

// browserDefaultAgents are the built-in agent roles that receive default
// visibility to the browser MCP server (preserving explicit operator opt-outs).
var browserDefaultAgents = []string{"worker", "pentest", "retester"}

// browserMCPSeedArgs is the JSON args array for a fresh browser MCP row.
// --headless: works cleanly in both headless and desktop environments.
// --browser chromium: uses Patchright's patched Chromium engine.
// --caps storage,network: exposes storageState/localStorage/network inspection.
const browserMCPSeedArgs = `["--headless","--browser","chromium","--caps","storage,network"]`

// npxMetaFlags are npx switches that do not take a value and that still leave
// the following argument as the package spec. `-y` is the form the UI mock
// used; `--` is a common separator. Flags that take a value (`-p`, `--package`)
// are treated as a custom invocation and left alone.
var npxMetaFlags = map[string]bool{
	"-y":      true,
	"--yes":   true,
	"--":      true,
	"-q":      true,
	"--quiet": true,
}

func playwrightMCPPackageIndex(args []string) (int, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if npxMetaFlags[a] {
			continue
		}
		if a == "@playwright/mcp" || strings.HasPrefix(a, "@playwright/mcp@") {
			return i, true
		}
		return 0, false
	}
	return 0, false
}

// rewriteStockNpxBrowserMCP converts `npx [@meta...] @playwright/mcp [...]` to
// the image's global playwright-mcp binary. ok is false when the row is not
// that invocation (the operator changed the command or the package).
func rewriteStockNpxBrowserMCP(command string, args []string) (string, []string, bool) {
	if command != "npx" {
		return command, args, false
	}
	idx, ok := playwrightMCPPackageIndex(args)
	if !ok {
		return command, args, false
	}
	rest := append([]string{}, args[idx+1:]...)
	if !hasCLIFlag(rest, "--headless") {
		rest = append(rest, "--headless")
	}
	if !hasCLIFlag(rest, "--browser") {
		rest = append(rest, "--browser", "chromium")
	}
	return browserMCPCommand, rest, true
}

// rewriteBrowserMCPRow is the one-time row rewrite: stock `npx @playwright/mcp`
// or legacy `playwright-mcp` becomes `patchright-mcp` with `--browser chromium`.
// Any other custom command or package is left alone.
func rewriteBrowserMCPRow(command string, args []string) (string, []string, bool) {
	cmd, out, ok := rewriteStockNpxBrowserMCP(command, args)
	if !ok {
		cmd, out = command, append([]string{}, args...)
	}
	if cmd == "playwright-mcp" {
		cmd = browserMCPCommand
		ok = true
	}
	if cmd == browserMCPCommand && !hasCLIFlag(out, "--browser") {
		out = append(out, "--browser", "chromium")
		ok = true
	}
	return cmd, out, ok
}

func hasCLIFlag(args []string, flag string) bool {
	eq := flag + "="
	for _, a := range args {
		if a == flag || strings.HasPrefix(a, eq) {
			return true
		}
	}
	return false
}

// migrateStockBrowserMCP rewrites a leftover stock `npx @playwright/mcp` browser
// MCP row once, and adds `--browser chromium` to a playwright-mcp row that
// still has none. Gated by a settings flag so an operator who later puts npx
// back is not rewritten on the next start. Any other command or package is
// left as-is.
func (d *DB) migrateStockBrowserMCP() error {
	if v, _, _ := d.GetSetting(browserMCPDirectBinSetting); v == "done" {
		return nil
	}
	var command string
	var argsRaw []byte
	err := d.QueryRow(`SELECT COALESCE(command,''), args FROM mcp_servers WHERE name=$1`, browserMCPName).Scan(&command, &argsRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return d.SetSetting(browserMCPDirectBinSetting, "done")
	}
	if err != nil {
		return fmt.Errorf("read browser mcp: %w", err)
	}
	var args []string
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return d.SetSetting(browserMCPDirectBinSetting, "done")
		}
	}
	newCommand, newArgs, ok := rewriteBrowserMCPRow(command, args)
	if ok {
		raw, err := json.Marshal(newArgs)
		if err != nil {
			return fmt.Errorf("encode browser mcp args: %w", err)
		}
		if _, err := d.Exec(`UPDATE mcp_servers SET command=$1, args=$2 WHERE name=$3`, newCommand, string(raw), browserMCPName); err != nil {
			return fmt.Errorf("update browser mcp: %w", err)
		}
		d.InvalidateMCPCache()
	}
	return d.SetSetting(browserMCPDirectBinSetting, "done")
}

// migrateBrowserMCPCapsAndVisibility adds --caps storage,network to an existing
// stock patchright-mcp row once and grants default visibility to core browser
// roles (ON CONFLICT DO NOTHING preserves any explicit operator opt-out).
func (d *DB) migrateBrowserMCPCapsAndVisibility() error {
	if v, _, _ := d.GetSetting(browserMCPCapsSetting); v == "done" {
		return nil
	}
	var mcpID int64
	var command string
	var argsRaw []byte
	err := d.QueryRow(`SELECT id, COALESCE(command,''), args FROM mcp_servers WHERE name=$1`, browserMCPName).Scan(&mcpID, &command, &argsRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return d.SetSetting(browserMCPCapsSetting, "done")
	}
	if err != nil {
		return fmt.Errorf("read browser mcp for caps: %w", err)
	}
	var args []string
	argsValid := true
	if len(argsRaw) > 0 {
		if uerr := json.Unmarshal(argsRaw, &args); uerr != nil {
			argsValid = false
		}
	}
	changed := false
	if argsValid && command == browserMCPCommand && !hasCLIFlag(args, "--caps") {
		args = append(args, "--caps", "storage,network")
		raw, err := json.Marshal(args)
		if err != nil {
			return fmt.Errorf("encode browser mcp caps args: %w", err)
		}
		if _, err := d.Exec(`UPDATE mcp_servers SET args=$1 WHERE id=$2`, string(raw), mcpID); err != nil {
			return fmt.Errorf("update browser mcp caps: %w", err)
		}
		changed = true
	}
	for _, key := range browserDefaultAgents {
		if _, err := d.Exec(`
INSERT INTO agent_visibility(agent_id, resource_kind, resource_id, mcp_tool_name, enabled)
SELECT id, 'mcp', $2, '', true FROM agents WHERE key=$1
ON CONFLICT (agent_id, resource_kind, resource_id, mcp_tool_name) DO NOTHING`, key, mcpID); err != nil {
			return fmt.Errorf("browser visibility agent %s: %w", key, err)
		}
		changed = true
	}
	if changed {
		d.InvalidateMCPCache()
	}
	return d.SetSetting(browserMCPCapsSetting, "done")
}
