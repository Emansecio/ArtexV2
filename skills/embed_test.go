package skills

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSeedDefaults(t *testing.T) {
	dst := t.TempDir()

	added, err := SeedDefaults(dst)
	if err != nil {
		t.Fatalf("SeedDefaults: %v", err)
	}
	if len(added) < 10 {
		t.Fatalf("expected at least 10 built-in skills, got %d (%v)", len(added), added)
	}
	for _, name := range added {
		if _, err := os.Stat(filepath.Join(dst, name, "SKILL.md")); err != nil {
			t.Fatalf("missing SKILL.md for seeded skill %s: %v", name, err)
		}
	}

	// User edits must survive subsequent restarts.
	editedPath := filepath.Join(dst, added[0], "SKILL.md")
	const customContent = "---\nname: custom\ndescription: user edit\n---\nkeep me\n"
	if err := os.WriteFile(editedPath, []byte(customContent), 0o644); err != nil {
		t.Fatalf("write edit: %v", err)
	}

	added2, err := SeedDefaults(dst)
	if err != nil {
		t.Fatalf("second SeedDefaults: %v", err)
	}
	if len(added2) != 0 {
		t.Fatalf("expected 0 newly seeded skills on second run, got %v", added2)
	}
	got, err := os.ReadFile(editedPath)
	if err != nil || string(got) != customContent {
		t.Fatalf("user edit was overwritten: err=%v content=%q", err, got)
	}
}

func TestSeedDefaultsRefreshesUnmodifiedCybersecKBAndPreservesUserEdit(t *testing.T) {
	for _, legacyHash := range []string{
		"c0c65f36d7b59aba6e814fa54910aa38d657be30ba5065b0884acaf6f2b632b3",
		"052449ef58156a3dd41a28953c02627ccefed907427867f92ef7d353928f7a3c",
		"35e8db913c180f5bfd80ababab85becca4519af213d0b41d6f1a388a5d635a25",
		"c6118cdef5508d5ecb52ca5ca80cc46eff9987cf897fa301ac38fd7fad73e6db",
		"8261b5922a7d6761f97a4e1afb305786ffaf2a403067d42db12691797fc03ca6",
	} {
		if !refreshableBuiltinSkillFiles["cybersec-kb/SKILL.md"][legacyHash] {
			t.Fatalf("expected legacy cybersec-kb hash %s to be registered", legacyHash)
		}
	}

	dst := t.TempDir()
	if _, err := SeedDefaults(dst); err != nil {
		t.Fatalf("SeedDefaults: %v", err)
	}

	skillPath := filepath.Join(dst, "cybersec-kb", "SKILL.md")
	const simulatedLegacy = "---\nname: cybersec-kb\ndescription: legacy\n---\nold body\n"
	sum := sha256.Sum256([]byte(simulatedLegacy))
	simHash := hex.EncodeToString(sum[:])

	refreshableBuiltinSkillFiles["cybersec-kb/SKILL.md"][simHash] = true
	t.Cleanup(func() {
		delete(refreshableBuiltinSkillFiles["cybersec-kb/SKILL.md"], simHash)
	})

	if err := os.WriteFile(skillPath, []byte(simulatedLegacy), 0o644); err != nil {
		t.Fatalf("write legacy simulation: %v", err)
	}
	if _, err := SeedDefaults(dst); err != nil {
		t.Fatalf("SeedDefaults refresh: %v", err)
	}
	upgraded, err := os.ReadFile(skillPath)
	if err != nil {
		t.Fatalf("read upgraded SKILL.md: %v", err)
	}
	if !strings.Contains(string(upgraded), "Advanced Query Playbook") {
		t.Fatalf("expected unmodified legacy SKILL.md to upgrade, got:\n%s", upgraded)
	}

	// Custom user modification must NOT be overwritten.
	const userCustom = "---\nname: cybersec-kb\n---\noperator customized\n"
	if err := os.WriteFile(skillPath, []byte(userCustom), 0o644); err != nil {
		t.Fatalf("write user edit: %v", err)
	}
	if _, err := SeedDefaults(dst); err != nil {
		t.Fatalf("SeedDefaults preserve edit: %v", err)
	}
	kept, err := os.ReadFile(skillPath)
	if err != nil || string(kept) != userCustom {
		t.Fatalf("user-modified SKILL.md was overwritten: err=%v content=%q", err, kept)
	}
}
