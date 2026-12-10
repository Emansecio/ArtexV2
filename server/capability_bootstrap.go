package server

import (
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	settingAutoCapSecrag  = "auto_cap_secrag_v1"
	settingAutoCapBrowser = "auto_cap_browser_v1"
)

// bootstrapAutoCapabilities performs a one-shot, zero-config activation of
// built-in local capabilities (SecRAG MCP and Patchright Browser MCP) when
// their runtime binaries/artifacts are present on the host. Each capability is
// gated by a persistent setting written once upon activation so any subsequent
// manual toggle-off by the operator in the UI is permanently respected.
func (m *Manager) bootstrapAutoCapabilities() {
	if m == nil || m.pg == nil {
		return
	}
	hasSecrag := secragBinaryPresent() && secragKBPresent(m.dir)
	hasBrowser := browserBinaryPresent()
	m.bootstrapAutoCapabilitiesWith(hasSecrag, hasBrowser)
}

func (m *Manager) bootstrapAutoCapabilitiesWith(hasSecrag, hasBrowser bool) {
	if m == nil || m.pg == nil {
		return
	}
	if hasSecrag {
		if v, _, _ := m.pg.GetSetting(settingAutoCapSecrag); v != "done" {
			var enabled bool
			if err := m.pg.QueryRow(`SELECT enabled FROM mcp_servers WHERE name='secrag'`).Scan(&enabled); err == nil {
				ok := true
				if !enabled {
					if _, uerr := m.pg.Exec(`UPDATE mcp_servers SET enabled=true, updated_at=now() WHERE name='secrag'`); uerr == nil {
						m.pg.InvalidateMCPCache()
						log.Printf("[bootstrap] auto-enabled secrag MCP (secrag-mcp binary and kb.sqlite detected)")
					} else {
						ok = false
					}
				}
				if ok {
					_ = m.pg.SetSetting(settingAutoCapSecrag, "done")
				}
			}
		}
	}
	if hasBrowser {
		if v, _, _ := m.pg.GetSetting(settingAutoCapBrowser); v != "done" {
			var mcpID int64
			var enabled bool
			if err := m.pg.QueryRow(`SELECT id, enabled FROM mcp_servers WHERE name='browser'`).Scan(&mcpID, &enabled); err == nil {
				ok := true
				if !enabled {
					if _, uerr := m.pg.Exec(`UPDATE mcp_servers SET enabled=true, updated_at=now() WHERE name='browser'`); uerr == nil {
						m.pg.InvalidateMCPCache()
						log.Printf("[bootstrap] auto-enabled browser MCP (patchright-mcp binary detected)")
					} else {
						ok = false
					}
				}
				visAdded := false
				for _, key := range []string{"worker", "pentest", "retester"} {
					if res, ierr := m.pg.Exec(`
INSERT INTO agent_visibility(agent_id, resource_kind, resource_id, mcp_tool_name, enabled)
SELECT id, 'mcp', $2, '', true FROM agents WHERE key=$1
ON CONFLICT (agent_id, resource_kind, resource_id, mcp_tool_name) DO NOTHING`, key, mcpID); ierr == nil {
						if n, _ := res.RowsAffected(); n > 0 {
							visAdded = true
						}
					}
				}
				if visAdded {
					m.pg.InvalidateMCPCache()
				}
				if ok {
					_ = m.pg.SetSetting(settingAutoCapBrowser, "done")
				}
			}
		}
	}
}

func secragBinaryPresent() bool {
	if _, err := exec.LookPath("secrag-mcp"); err == nil {
		return true
	}
	cands := []string{
		filepath.Join("tools", "secrag-mcp", ".venv", "bin", "secrag-mcp"),
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		cands = append(cands,
			filepath.Join(dir, "secrag-mcp"),
			filepath.Join(dir, "tools", "secrag-mcp", ".venv", "bin", "secrag-mcp"),
		)
	}
	for _, p := range cands {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return true
		}
	}
	return false
}

func secragKBPresent(dataDir string) bool {
	var cands []string
	if envDir := strings.TrimSpace(os.Getenv("SECRAG_DATA_DIR")); envDir != "" {
		cands = append(cands, filepath.Join(envDir, "kb.sqlite"))
	}
	if d := strings.TrimSpace(dataDir); d != "" {
		cands = append(cands, filepath.Join(d, "secrag", "kb.sqlite"))
	}
	cands = append(cands, filepath.Join("data", "secrag", "kb.sqlite"))
	for _, p := range cands {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Size() > 0 {
			return true
		}
	}
	return false
}

func browserBinaryPresent() bool {
	if _, err := exec.LookPath("patchright-mcp"); err == nil {
		return true
	}
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), "patchright-mcp")
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return true
		}
	}
	return false
}
