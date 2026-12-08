package server

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Autumn-27/norma/skill"
)

var errPathEscape = errors.New("invalid path")

// confinedPath holds canonicalized resolution results inside a root directory.
type confinedPath struct {
	realRoot, realPath, entryPath string
	exists                        bool
}

func isWithinRoot(realRoot, target string) bool {
	realRoot, target = filepath.Clean(realRoot), filepath.Clean(target)
	if target == realRoot {
		return true
	}
	rel, err := filepath.Rel(realRoot, target)
	return err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)))
}

func resolveRealRoot(root string) (string, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", err
	}
	return filepath.Clean(realRoot), nil
}

// splitRelSegments rejects NUL bytes, volume prefixes, "..", and disallowed leading slashes.
func splitRelSegments(rel string, trimLeadingSlash bool) ([]string, error) {
	if strings.ContainsRune(rel, 0) {
		return nil, errPathEscape
	}
	if rel = strings.TrimSpace(rel); filepath.VolumeName(rel) != "" {
		return nil, errPathEscape
	}
	slashed := strings.ReplaceAll(rel, "\\", "/")
	if trimLeadingSlash {
		slashed = strings.TrimLeft(slashed, "/")
	} else if strings.HasPrefix(slashed, "/") {
		return nil, errPathEscape
	}
	if slashed == "" || slashed == "." {
		return nil, nil
	}
	rawSegs := strings.Split(slashed, "/")
	segs := make([]string, 0, len(rawSegs))
	for _, seg := range rawSegs {
		if seg == ".." {
			return nil, errPathEscape
		}
		if seg != "" && seg != "." {
			segs = append(segs, seg)
		}
	}
	return segs, nil
}

func isNotDirErr(err error) bool { return errors.Is(err, syscall.ENOTDIR) }

// resolveWithinRoot walks rel component-by-component, rejecting broken/looping/escaping symlinks.
func resolveWithinRoot(root, rel string, trimLeadingSlash bool) (confinedPath, error) {
	realRoot, err := resolveRealRoot(root)
	if err != nil {
		return confinedPath{}, err
	}
	segs, err := splitRelSegments(rel, trimLeadingSlash)
	if err != nil {
		return confinedPath{}, err
	}
	if len(segs) == 0 {
		return confinedPath{realRoot, realRoot, realRoot, true}, nil
	}
	cur := realRoot
	for i, seg := range segs {
		candidate := filepath.Join(cur, seg)
		fi, err := os.Lstat(candidate)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || isNotDirErr(err) {
				full := filepath.Clean(filepath.Join(append([]string{cur}, segs[i:]...)...))
				if !isWithinRoot(realRoot, full) {
					return confinedPath{}, errPathEscape
				}
				return confinedPath{realRoot, full, full, false}, nil
			}
			return confinedPath{}, errPathEscape
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			target, evalErr := filepath.EvalSymlinks(candidate)
			if evalErr != nil || !isWithinRoot(realRoot, filepath.Clean(target)) {
				return confinedPath{}, errPathEscape
			}
			target = filepath.Clean(target)
			if i == len(segs)-1 {
				return confinedPath{realRoot, target, candidate, true}, nil
			}
			cur = target
			continue
		}
		cur = candidate
	}
	if !isWithinRoot(realRoot, cur) {
		return confinedPath{}, errPathEscape
	}
	return confinedPath{realRoot, cur, cur, true}, nil
}

// resolveSkillDir resolves <skillDir>/<name>; missing skillDir returns exists=false (404) not 400.
func resolveSkillDir(skillDir, name string) (confinedPath, error) {
	cp, err := resolveWithinRoot(skillDir, name, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return confinedPath{exists: false}, nil
		}
		return confinedPath{}, errPathEscape
	}
	return cp, nil
}

func resolveSkillFile(skillDir, name, relFile string) (skillExists bool, cp confinedPath, err error) {
	dirCP, err := resolveSkillDir(skillDir, name)
	if err != nil || !dirCP.exists {
		return false, confinedPath{}, err
	}
	if fi, statErr := os.Stat(dirCP.realPath); statErr != nil || !fi.IsDir() {
		return false, confinedPath{}, nil
	}
	if fileCP, err := resolveWithinRoot(dirCP.realPath, relFile, false); err != nil {
		return true, confinedPath{}, errPathEscape
	} else {
		return true, fileCP, nil
	}
}

// loadSkillsConfined loads skills from dir while refusing escaping/broken/looping symlinks.
func loadSkillsConfined(dir string) (*skill.Registry, error) {
	realRoot, err := resolveRealRoot(dir)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(realRoot)
	if err != nil {
		return nil, err
	}
	type safeEntry struct {
		isDir                 bool
		entryName, sourcePath string
	}
	hasUnsafe := false
	var safe []safeEntry
	for _, e := range entries {
		name, isDir := e.Name(), e.IsDir()
		if !isDir && !strings.HasSuffix(name, ".md") {
			continue
		}
		base, rel := realRoot, name
		if isDir {
			base, rel = filepath.Join(realRoot, name), "SKILL.md"
		}
		cp, rerr := resolveWithinRoot(base, rel, false)
		if rerr != nil {
			hasUnsafe = true
			continue
		}
		if fi, serr := os.Stat(cp.realPath); cp.exists && serr == nil && !fi.IsDir() {
			safe = append(safe, safeEntry{isDir, name, cp.realPath})
		}
	}
	if !hasUnsafe {
		return skill.LoadDir(dir)
	}
	if len(safe) == 0 {
		return skill.NewRegistry(), nil
	}
	tmp, err := os.MkdirTemp("", "artex-skills-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	for _, item := range safe {
		data, rerr := os.ReadFile(item.sourcePath)
		if rerr != nil {
			continue
		}
		if item.isDir {
			if sub := filepath.Join(tmp, item.entryName); os.MkdirAll(sub, 0o755) == nil {
				_ = os.WriteFile(filepath.Join(sub, "SKILL.md"), data, 0o600)
			}
		} else {
			_ = os.WriteFile(filepath.Join(tmp, item.entryName), data, 0o600)
		}
	}
	loaded, err := skill.LoadDir(tmp)
	if err != nil {
		return nil, err
	}
	out := skill.NewRegistry()
	for _, sk := range loaded.List() {
		if sk.Dir == tmp {
			sk.Dir = dir
		} else if rel, relErr := filepath.Rel(tmp, sk.Dir); relErr == nil && rel != "." {
			sk.Dir = filepath.Join(dir, rel)
		}
		out.Add(sk)
	}
	return out, nil
}

// safeFSErr formats filesystem errors without leaking absolute paths.
func safeFSErr(err error) string {
	if err == nil {
		return ""
	}
	fmtOp := func(op string, inner error) string {
		if op != "" {
			return op + ": " + inner.Error()
		}
		return inner.Error()
	}
	var pe *os.PathError
	if errors.As(err, &pe) && pe.Err != nil {
		return fmtOp(pe.Op, pe.Err)
	}
	var le *os.LinkError
	if errors.As(err, &le) && le.Err != nil {
		return fmtOp(le.Op, le.Err)
	}
	var se *os.SyscallError
	if errors.As(err, &se) && se.Err != nil {
		return se.Err.Error()
	}
	return "filesystem error"
}
