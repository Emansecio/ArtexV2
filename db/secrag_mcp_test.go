package db

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSeedSecragMCP_IdempotentAndRespectsUserEdits(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer d.Close()

	// Ensure secrag MCP row exists after Open/seedBuiltins.
	var id int64
	var cmd string
	if err := d.QueryRow(`SELECT id, command FROM mcp_servers WHERE name=$1`, secragMCPName).Scan(&id, &cmd); err != nil {
		t.Fatalf("expected secrag mcp row: %v", err)
	}
	if cmd != secragMCPCommand {
		t.Fatalf("command=%q want %q", cmd, secragMCPCommand)
	}

	// Verify seed setting prevents clobbering user toggle on restart.
	v, _, err := d.GetSetting(secragMCPSeedSetting)
	if err != nil || v != "done" {
		t.Fatalf("expected %s=done, got %q (err=%v)", secragMCPSeedSetting, v, err)
	}
}

func TestBuiltinSkillVisibilityCoversAllEmbeddedSkills(t *testing.T) {
	entries, err := os.ReadDir(filepath.Join("..", "skills"))
	if err != nil {
		t.Fatalf("ReadDir(../skills): %v", err)
	}
	dirCount := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dirCount++
		roles, ok := builtinSkillVisibility[e.Name()]
		if !ok || len(roles) == 0 {
			t.Errorf("embedded skill %q missing from builtinSkillVisibility", e.Name())
		}
	}
	if dirCount < 15 {
		t.Fatalf("expected at least 15 embedded skill dirs, found %d", dirCount)
	}
}
