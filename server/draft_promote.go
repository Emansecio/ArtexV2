package server

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Moves referenced regular non-symlink files under abs(workDir)/drafts/<safeChatID>/uploads/ into tasks/<taskID>/uploads/.
func promoteDraftUploads(workDir string, taskID int64, texts ...string) ([]string, bool, error) {
	out := append([]string(nil), texts...)
	if strings.TrimSpace(workDir) == "" || taskID <= 0 {
		return out, false, nil
	}
	absBase, err := filepath.Abs(workDir)
	if err != nil {
		return out, false, fmt.Errorf("resolve workdir: %w", err)
	}
	absBase = filepath.Clean(absBase)
	realBase := absBase
	if resolved, err := filepath.EvalSymlinks(absBase); err == nil {
		realBase = filepath.Clean(resolved)
	}
	type draftBase struct {
		base, draftsRoot, prefix string
		canonical                bool
	}
	canonDraftsRoot := filepath.Join(realBase, "drafts")
	bases := []draftBase{{realBase, canonDraftsRoot, canonDraftsRoot + string(filepath.Separator), true}}
	if absBase != realBase {
		rawDraftsRoot := filepath.Join(absBase, "drafts")
		bases = append(bases, draftBase{absBase, rawDraftsRoot, rawDraftsRoot + string(filepath.Separator), false})
	}
	sort.Slice(bases, func(i, j int) bool {
		if len(bases[i].prefix) != len(bases[j].prefix) {
			return len(bases[i].prefix) > len(bases[j].prefix)
		}
		return bases[i].canonical && !bases[j].canonical
	})
	var draftIDs []string
	seenDraft := map[string]bool{}
	for _, b := range bases {
		var re *regexp.Regexp
		for _, txt := range out {
			if !strings.Contains(txt, b.prefix) {
				continue
			}
			if re == nil {
				re = regexp.MustCompile(regexp.QuoteMeta(b.prefix) + `([A-Za-z0-9_-]+)/uploads/`)
			}
			for _, m := range re.FindAllStringSubmatch(txt, -1) {
				if id := m[1]; !seenDraft[id] && safeChatID.MatchString(id) {
					seenDraft[id], draftIDs = true, append(draftIDs, id)
				}
			}
		}
	}
	if len(draftIDs) == 0 {
		return out, false, nil
	}
	if rfi, err := os.Lstat(canonDraftsRoot); err != nil || !rfi.IsDir() {
		return out, false, nil
	}
	destRel, canonDestDir, changed := filepath.Join("tasks", strconv.FormatInt(taskID, 10), "uploads"), "", false
	for _, draftID := range draftIDs {
		draftDir := filepath.Join(canonDraftsRoot, draftID)
		srcUploadsDir := filepath.Join(draftDir, "uploads")
		if dfi, err := os.Lstat(draftDir); err != nil || !dfi.IsDir() {
			continue
		}
		if fi, err := os.Lstat(srcUploadsDir); err != nil || !fi.IsDir() {
			continue
		}
		entries, err := os.ReadDir(srcUploadsDir)
		if err != nil {
			continue
		}
		sort.Slice(entries, func(i, j int) bool {
			if li, lj := len(entries[i].Name()), len(entries[j].Name()); li != lj {
				return li > lj
			}
			return entries[i].Name() < entries[j].Name()
		})
		for _, entry := range entries {
			name := entry.Name()
			if name == "" || name == "." || name == ".." || filepath.Base(name) != name ||
				!slices.ContainsFunc(out, func(txt string) bool {
					return slices.ContainsFunc(bases, func(b draftBase) bool {
						return strings.Contains(txt, filepath.Join(b.draftsRoot, draftID, "uploads", name))
					})
				}) {
				continue
			}
			canonSrcPath := filepath.Join(srcUploadsDir, name)
			if lfi, err := os.Lstat(canonSrcPath); err != nil || !lfi.Mode().IsRegular() {
				continue
			}
			if canonDestDir == "" {
				destCP, err := resolveWithinRoot(realBase, destRel, false)
				if err != nil || destCP.realPath == destCP.realRoot {
					return out, changed, fmt.Errorf("create task uploads dir: invalid destination path")
				}
				if err := os.MkdirAll(destCP.realPath, 0o775); err != nil {
					return out, changed, fmt.Errorf("create task uploads dir: %w", err)
				}
				if destCP, err = resolveWithinRoot(realBase, destRel, false); err != nil || destCP.realPath == destCP.realRoot {
					return out, changed, fmt.Errorf("create task uploads dir: invalid destination path")
				}
				canonDestDir = destCP.realPath
			}
			canonDstPath := uniqueUploadPath(canonDestDir, name)
			if !isWithinRoot(canonDestDir, canonDstPath) {
				return out, changed, fmt.Errorf("promote %s: invalid destination path", name)
			}
			if err := moveOrCopyUpload(canonSrcPath, canonDstPath); err != nil {
				return out, changed, fmt.Errorf("promote %s: %w", name, err)
			}
			dstName := filepath.Base(canonDstPath)
			for _, b := range bases {
				srcMatch, dstRepl := filepath.Join(b.draftsRoot, draftID, "uploads", name), canonDstPath
				if !b.canonical {
					dstRepl = filepath.Join(b.base, destRel, dstName)
				}
				for i := range out {
					if strings.Contains(out[i], srcMatch) {
						out[i], changed = strings.ReplaceAll(out[i], srcMatch, dstRepl), true
					}
				}
			}
		}
		removeDirIfEmpty(srcUploadsDir)
		removeDirIfEmpty(draftDir)
	}
	return out, changed, nil
}

func moveOrCopyUpload(src, dst string) error {
	if os.Rename(src, dst) == nil {
		_ = os.Chmod(dst, 0o664)
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o664)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	if err := firstErr(copyErr, out.Close()); err != nil {
		_ = os.Remove(dst)
		return err
	}
	_ = os.Remove(src)
	return nil
}

func removeDirIfEmpty(dir string) {
	if entries, err := os.ReadDir(dir); err == nil && len(entries) == 0 {
		_ = os.Remove(dir)
	}
}
