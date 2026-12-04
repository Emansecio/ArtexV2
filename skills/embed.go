// Package skills embeds ARTEX's built-in default skills inside the compiled
// binary and seeds missing skill folders into the runtime skill directory on
// startup without ever overwriting user-modified skills.
package skills

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

//go:embed */*
var embeddedSkills embed.FS

// refreshableBuiltinSkillFiles maps embedded "<skill>/<relpath>" to known prior
// built-in SHA-256 hashes that SeedDefaults may safely upgrade in place while
// leaving any user-modified file untouched.
var refreshableBuiltinSkillFiles = map[string]map[string]bool{
	"cybersec-kb/SKILL.md": {
		"c0c65f36d7b59aba6e814fa54910aa38d657be30ba5065b0884acaf6f2b632b3": true,
		"052449ef58156a3dd41a28953c02627ccefed907427867f92ef7d353928f7a3c": true,
		"35e8db913c180f5bfd80ababab85becca4519af213d0b41d6f1a388a5d635a25": true,
		"c6118cdef5508d5ecb52ca5ca80cc46eff9987cf897fa301ac38fd7fad73e6db": true,
		"8261b5922a7d6761f97a4e1afb305786ffaf2a403067d42db12691797fc03ca6": true,
	},
}

// SeedDefaults copies each built-in skill directory into dstDir if a directory
// with that name does not already exist there. Existing skill directories are
// left untouched so user edits always survive restarts and upgrades.
func SeedDefaults(dstDir string) ([]string, error) {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir skill dir: %w", err)
	}
	entries, err := embeddedSkills.ReadDir(".")
	if err != nil {
		return nil, fmt.Errorf("read embedded skills: %w", err)
	}
	var added []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		target := filepath.Join(dstDir, name)
		if _, err := os.Stat(target); err == nil {
			if err := refreshUnmodifiedSkillFiles(name, target); err != nil {
				return added, fmt.Errorf("refresh skill %s: %w", name, err)
			}
			continue
		} else if !os.IsNotExist(err) {
			return added, fmt.Errorf("stat skill %s: %w", name, err)
		}
		if err := extractSkillDir(name, dstDir, target); err != nil {
			return added, fmt.Errorf("seed skill %s: %w", name, err)
		}
		added = append(added, name)
	}
	sort.Strings(added)
	return added, nil
}

func extractSkillDir(name, dstDir, target string) error {
	tmpDir, err := os.MkdirTemp(dstDir, ".seed-"+name+"-*")
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(tmpDir)
		}
	}()
	if err := os.Chmod(tmpDir, 0o755); err != nil {
		return err
	}
	err = fs.WalkDir(embeddedSkills, name, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(name, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		dst := filepath.Join(tmpDir, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		data, err := embeddedSkills.ReadFile(p)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		return os.WriteFile(dst, data, 0o644)
	})
	if err != nil {
		return err
	}
	if err := os.Rename(tmpDir, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func refreshUnmodifiedSkillFiles(skillName, skillDir string) error {
	prefix := skillName + "/"
	for rel, knownHashes := range refreshableBuiltinSkillFiles {
		if !strings.HasPrefix(rel, prefix) || len(knownHashes) == 0 {
			continue
		}
		subRel := strings.TrimPrefix(rel, prefix)
		dstPath := filepath.Join(skillDir, filepath.FromSlash(subRel))
		curBytes, err := os.ReadFile(dstPath)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		sum := sha256.Sum256(curBytes)
		if !knownHashes[hex.EncodeToString(sum[:])] {
			continue
		}
		newBytes, err := embeddedSkills.ReadFile(rel)
		if err != nil || bytes.Equal(curBytes, newBytes) {
			if err != nil {
				return err
			}
			continue
		}
		if err := writeFileAtomic(dstPath, newBytes); err != nil {
			return err
		}
	}
	return nil
}

func writeFileAtomic(dstPath string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(dstPath), ".refresh-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
