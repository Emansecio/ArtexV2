package server

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// promoteDraftUploads moves any pre-task staging files referenced in texts
// (<workDir>/drafts/<draftID>/uploads/<file>) into <workDir>/tasks/<taskID>/uploads/
// and rewrites every occurrence of their paths across texts.
//
// Security: only paths strictly under abs(workDir)/drafts/<safeChatID>/uploads/
// pointing to existing regular non-symlink files are promoted, so neither a
// crafted goal nor a test TempDir pointing at a shared DB can touch unrelated
// directories.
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
		base       string
		draftsRoot string
		prefix     string
		canonical  bool
	}
	canonDraftsRoot := filepath.Join(realBase, "drafts")
	bases := []draftBase{{
		base:       realBase,
		draftsRoot: canonDraftsRoot,
		prefix:     canonDraftsRoot + string(filepath.Separator),
		canonical:  true,
	}}
	if absBase != realBase {
		rawDraftsRoot := filepath.Join(absBase, "drafts")
		bases = append(bases, draftBase{
			base:       absBase,
			draftsRoot: rawDraftsRoot,
			prefix:     rawDraftsRoot + string(filepath.Separator),
			canonical:  false,
		})
	}
	// Match/rewrite longer prefixes first so one prefix being a suffix of the
	// other (e.g. /var/... inside /private/var/...) cannot partially rewrite it.
	sort.Slice(bases, func(i, j int) bool {
		if len(bases[i].prefix) != len(bases[j].prefix) {
			return len(bases[i].prefix) > len(bases[j].prefix)
		}
		return bases[i].canonical && !bases[j].canonical
	})

	// Fast path: skip all regex/disk work when no text references drafts/.
	hasDraftRef := false
	for _, txt := range out {
		for _, b := range bases {
			if strings.Contains(txt, b.prefix) {
				hasDraftRef = true
				break
			}
		}
		if hasDraftRef {
			break
		}
	}
	if !hasDraftRef {
		return out, false, nil
	}

	draftIDs := make([]string, 0, 2)
	seenDraft := map[string]bool{}
	for _, b := range bases {
		re := regexp.MustCompile(regexp.QuoteMeta(b.prefix) + `([A-Za-z0-9_-]+)/uploads/`)
		for _, txt := range out {
			for _, m := range re.FindAllStringSubmatch(txt, -1) {
				id := m[1]
				if !seenDraft[id] && safeChatID.MatchString(id) {
					seenDraft[id] = true
					draftIDs = append(draftIDs, id)
				}
			}
		}
	}
	if len(draftIDs) == 0 {
		return out, false, nil
	}
	// Refuse symlinked drafts/ root inside workDir.
	if rfi, err := os.Lstat(canonDraftsRoot); err != nil || !rfi.IsDir() {
		return out, false, nil
	}

	destRel := filepath.Join("tasks", strconv.FormatInt(taskID, 10), "uploads")
	var canonDestDir string
	destReady := false
	changed := false

	for _, draftID := range draftIDs {
		draftDir := filepath.Join(canonDraftsRoot, draftID)
		if dfi, err := os.Lstat(draftDir); err != nil || !dfi.IsDir() {
			continue
		}
		srcUploadsDir := filepath.Join(draftDir, "uploads")
		if fi, err := os.Lstat(srcUploadsDir); err != nil || !fi.IsDir() {
			continue
		}
		entries, err := os.ReadDir(srcUploadsDir)
		if err != nil {
			continue
		}
		// Match longer filenames first so "file-10.md" is rewritten before "file-1.md".
		sort.Slice(entries, func(i, j int) bool {
			li, lj := len(entries[i].Name()), len(entries[j].Name())
			if li != lj {
				return li > lj
			}
			return entries[i].Name() < entries[j].Name()
		})
		for _, entry := range entries {
			name := entry.Name()
			if name == "" || name == "." || name == ".." || filepath.Base(name) != name {
				continue
			}
			referenced := false
			for _, txt := range out {
				for _, b := range bases {
					if strings.Contains(txt, filepath.Join(b.draftsRoot, draftID, "uploads", name)) {
						referenced = true
						break
					}
				}
				if referenced {
					break
				}
			}
			if !referenced {
				continue
			}
			canonSrcPath := filepath.Join(srcUploadsDir, name)
			lfi, err := os.Lstat(canonSrcPath)
			if err != nil || !lfi.Mode().IsRegular() {
				continue
			}
			if !destReady {
				destCP, err := resolveWithinRoot(realBase, destRel, false)
				if err != nil || destCP.realPath == destCP.realRoot {
					return out, changed, fmt.Errorf("create task uploads dir: invalid destination path")
				}
				if err := os.MkdirAll(destCP.realPath, 0o775); err != nil {
					return out, changed, fmt.Errorf("create task uploads dir: %w", err)
				}
				destCP, err = resolveWithinRoot(realBase, destRel, false)
				if err != nil || destCP.realPath == destCP.realRoot {
					return out, changed, fmt.Errorf("create task uploads dir: invalid destination path")
				}
				canonDestDir = destCP.realPath
				destReady = true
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
				srcMatch := filepath.Join(b.draftsRoot, draftID, "uploads", name)
				dstRepl := canonDstPath
				if !b.canonical {
					dstRepl = filepath.Join(b.base, destRel, dstName)
				}
				for i := range out {
					if strings.Contains(out[i], srcMatch) {
						out[i] = strings.ReplaceAll(out[i], srcMatch, dstRepl)
						changed = true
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
	if err := os.Rename(src, dst); err == nil {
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
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}
	_ = os.Remove(src)
	return nil
}

func removeDirIfEmpty(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) > 0 {
		return
	}
	_ = os.Remove(dir)
}
