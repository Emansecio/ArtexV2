package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	cloneRefDirToolName = "clone_reference_dir"
	cloneRefDirMaxFiles = 50_000
	cloneRefDirMaxBytes = int64(2) << 30 // 2 GiB
)

var cloneHeavyDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"dist":         true,
	"build":        true,
	"target":       true,
	".venv":        true,
	"__pycache__":  true,
	".next":        true,
}

func (t *ToolSet) cloneReferenceDir() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        cloneRefDirToolName,
		Description: "Creates an isolated Copy-on-Write (or safe confined copy) writable clone of a mounted read-only reference directory (or one of its subdirectories) under <runDir>/refs-work/<dest_name> so builds, dependency installs, or tests can run without modifying the operator's original directory.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"alias":          map[string]any{"type": "string", "description": "Alias (e.g. 'repo' or '@ref/repo') or path of a mounted reference directory."},
				"subdir":         map[string]any{"type": "string", "description": "Optional relative subdirectory within the reference directory to clone."},
				"dest_name":      map[string]any{"type": "string", "description": "Optional destination directory name under <runDir>/refs-work/<dest_name> (defaults to alias)."},
				"reuse_existing": map[string]any{"type": "boolean", "description": "If true and the destination already exists, return the existing clone path."},
				"exclude_heavy":  map[string]any{"type": "boolean", "description": "If true, skip heavy build/dependency directories (node_modules, .git, target, dist, build, .venv) via pure-Go confined copy."},
			},
			"required": []any{"alias"},
		},
		Permissions: func(_ context.Context, _ json.RawMessage, _ acperm.Context) acperm.Decision {
			return acperm.Allowed()
		},
		Run: t.runCloneReferenceDir,
	})
}

func (t *ToolSet) runCloneReferenceDir(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if ctx != nil && ctx.Err() != nil {
		return actool.Result{}, ctx.Err()
	}
	var req struct {
		Alias         string `json:"alias"`
		Subdir        string `json:"subdir"`
		DestName      string `json:"dest_name"`
		ReuseExisting bool   `json:"reuse_existing"`
		ExcludeHeavy  bool   `json:"exclude_heavy"`
	}
	if err := json.Unmarshal(in, &req); err != nil {
		return actool.Errorf("invalid arguments: " + err.Error()), nil
	}
	if strings.TrimSpace(req.Alias) == "" {
		return actool.Errorf("alias is required"), nil
	}
	if tc == nil || strings.TrimSpace(tc.WorkingDir) == "" {
		return actool.Errorf("working directory is required"), nil
	}
	mounts, denyFiles := referenceMountsFromContext(ctx)
	if len(mounts) == 0 {
		return actool.Errorf("no reference directories are mounted for this task"), nil
	}
	mount, ok := findReferenceMount(mounts, req.Alias)
	if !ok {
		return actool.Errorf(fmt.Sprintf("reference directory %q is not mounted on this task", req.Alias)), nil
	}
	if err := validateReferenceMountRoot(mount); err != nil {
		return actool.Errorf(fmt.Sprintf("reference directory %q is unavailable: %v", req.Alias, err)), nil
	}

	refRoot, err := os.OpenRoot(mount.RealPath)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("open reference directory: %v", err)), nil
	}
	defer refRoot.Close()

	relSub, srcPath, err := resolveCloneSubdir(refRoot, mount.RealPath, req.Subdir)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}

	rawDestName := strings.TrimSpace(req.DestName)
	if rawDestName == "" {
		rawDestName = mount.Alias
		if rawDestName == "" {
			rawDestName = filepath.Base(mount.RealPath)
		}
	}
	destName, err := validateCloneDestName(rawDestName)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}

	refsWorkDir := filepath.Join(tc.WorkingDir, "refs-work")
	destDir := filepath.Join(refsWorkDir, destName)
	if fi, err := os.Lstat(destDir); err == nil {
		if req.ReuseExisting && fi.IsDir() && fi.Mode()&os.ModeSymlink == 0 {
			return jsonResult(map[string]any{
				"path":         destDir,
				"method":       "existing",
				"files_copied": 0,
				"bytes":        0,
			})
		}
		return actool.Errorf(fmt.Sprintf("destination %s already exists (set reuse_existing: true or choose a different dest_name)", destDir)), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return actool.Errorf(fmt.Sprintf("check destination %s: %v", destDir, err)), nil
	}

	filesCount, totalBytes, err := measureRefDir(ctx, refRoot, relSub, req.ExcludeHeavy)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}

	if err := os.MkdirAll(refsWorkDir, 0o775); err != nil {
		return actool.Errorf(fmt.Sprintf("create refs-work directory: %v", err)), nil
	}

	method := "copy"
	if !req.ExcludeHeavy {
		if m, ok := tryCloneCoW(ctx, srcPath, destDir, denyFiles); ok {
			method = m
			return jsonResult(map[string]any{
				"path":         destDir,
				"method":       method,
				"files_copied": filesCount,
				"bytes":        totalBytes,
			})
		}
	}

	copiedFiles, copiedBytes, err := copyRefDirPureGo(ctx, refRoot, mount.RealPath, relSub, destDir, req.ExcludeHeavy, denyFiles)
	if err != nil {
		_ = os.RemoveAll(destDir)
		return actool.Errorf(fmt.Sprintf("clone failed: %v", err)), nil
	}
	return jsonResult(map[string]any{
		"path":         destDir,
		"method":       method,
		"files_copied": copiedFiles,
		"bytes":        copiedBytes,
	})
}

func findReferenceMount(mounts []ReferenceMount, aliasOrPath string) (ReferenceMount, bool) {
	q := strings.TrimSpace(aliasOrPath)
	qNoPrefix := strings.TrimPrefix(q, "@ref/")
	qClean := filepath.Clean(q)
	for _, m := range mounts {
		if m.Alias != "" && (q == m.Alias || qNoPrefix == m.Alias) {
			return m, true
		}
		if m.RealPath != "" && filepath.Clean(m.RealPath) == qClean {
			return m, true
		}
		if m.HostPath != "" && filepath.Clean(m.HostPath) == qClean {
			return m, true
		}
	}
	return ReferenceMount{}, false
}

func resolveCloneSubdir(refRoot *os.Root, rootReal, subdir string) (string, string, error) {
	sub := strings.TrimSpace(subdir)
	if sub == "" || sub == "." {
		return ".", rootReal, nil
	}
	if strings.ContainsRune(sub, 0) {
		return "", "", errors.New("subdir contains NUL byte")
	}
	sub = filepath.FromSlash(sub)
	if filepath.IsAbs(sub) {
		return "", "", fmt.Errorf("subdir %q must be relative", subdir)
	}
	cleanSub := filepath.Clean(sub)
	if !filepath.IsLocal(cleanSub) {
		return "", "", fmt.Errorf("subdir %q escapes reference directory", subdir)
	}
	fi, err := refRoot.Stat(cleanSub)
	if err != nil {
		return "", "", fmt.Errorf("subdir %q: %w", subdir, err)
	}
	if !fi.IsDir() {
		return "", "", fmt.Errorf("subdir %q is not a directory", subdir)
	}
	joined := filepath.Join(rootReal, cleanSub)
	realSub, err := filepath.EvalSymlinks(joined)
	if err != nil {
		return "", "", fmt.Errorf("subdir %q cannot be resolved: %w", subdir, err)
	}
	relReal, err := filepath.Rel(rootReal, realSub)
	if err != nil || !filepath.IsLocal(relReal) {
		return "", "", fmt.Errorf("subdir %q resolves outside reference directory", subdir)
	}
	return cleanSub, realSub, nil
}

func validateCloneDestName(name string) (string, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("invalid dest_name %q", name)
	}
	if strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") {
		return "", fmt.Errorf("invalid dest_name %q: must be a single folder name", name)
	}
	var b strings.Builder
	b.Grow(len(name))
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), ".-")
	if out == "" || out == "." || out == ".." {
		return "", fmt.Errorf("invalid dest_name %q", name)
	}
	return out, nil
}

func measureRefDir(ctx context.Context, refRoot *os.Root, relSub string, excludeHeavy bool) (int, int64, error) {
	base := filepath.ToSlash(relSub)
	var files int
	var totalBytes int64
	err := fs.WalkDir(refRoot.FS(), base, func(p string, d fs.DirEntry, err error) error {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if excludeHeavy && p != base && cloneHeavyDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		files++
		if files > cloneRefDirMaxFiles {
			return fmt.Errorf("reference directory exceeds limit of %d files (use subdir or exclude_heavy: true)", cloneRefDirMaxFiles)
		}
		if d.Type().IsRegular() {
			if info, e := d.Info(); e == nil {
				totalBytes += info.Size()
				if totalBytes > cloneRefDirMaxBytes {
					return fmt.Errorf("reference directory exceeds size limit of %d bytes (use subdir or exclude_heavy: true)", cloneRefDirMaxBytes)
				}
			}
		}
		return nil
	})
	return files, totalBytes, err
}

func tryCloneCoW(ctx context.Context, srcPath, destDir string, denyFiles []string) (string, bool) {
	var cmd *exec.Cmd
	var method string
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(ctx, "cp", "-cRp", srcPath, destDir)
		method = "apfs_cow"
	case "linux":
		cmd = exec.CommandContext(ctx, "cp", "-a", "--reflink=auto", srcPath, destDir)
		method = "reflink"
	default:
		return "", false
	}
	if err := cmd.Run(); err != nil {
		removeAllWritable(destDir)
		return "", false
	}
	if err := sanitizeClonedDir(srcPath, destDir, denyFiles); err != nil {
		removeAllWritable(destDir)
		return "", false
	}
	return method, true
}

func removeAllWritable(dir string) {
	if os.RemoveAll(dir) == nil {
		return
	}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			_ = os.Chmod(p, 0o755)
		}
		return nil
	})
	_ = os.RemoveAll(dir)
}

func buildDenySet(denyFiles []string) map[string]bool {
	if len(denyFiles) == 0 {
		return nil
	}
	norm := normalizeDenyFiles(denyFiles)
	denySet := make(map[string]bool, len(norm))
	for _, f := range norm {
		denySet[f] = true
	}
	return denySet
}

func isDeniedSourcePath(srcPath string, denySet map[string]bool) bool {
	if len(denySet) == 0 {
		return false
	}
	clean := filepath.Clean(srcPath)
	if denySet[clean] {
		return true
	}
	if realP, err := filepath.EvalSymlinks(clean); err == nil && denySet[realP] {
		return true
	}
	return false
}

func sanitizeClonedDir(srcPath, destDir string, denyFiles []string) error {
	destReal, err := filepath.EvalSymlinks(destDir)
	if err != nil {
		return err
	}
	srcReal := filepath.Clean(srcPath)
	if r, err := filepath.EvalSymlinks(srcReal); err == nil {
		srcReal = r
	}
	denySet := buildDenySet(denyFiles)
	var toRemove []string
	err = filepath.WalkDir(destDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			target, err := filepath.EvalSymlinks(p)
			if err != nil {
				toRemove = append(toRemove, p)
				return nil
			}
			rel, err := filepath.Rel(destReal, target)
			if err != nil || !filepath.IsLocal(rel) {
				toRemove = append(toRemove, p)
			}
			return nil
		}
		if len(denySet) > 0 && d.Type().IsRegular() {
			rel, relErr := filepath.Rel(destDir, p)
			if relErr != nil {
				return relErr
			}
			if isDeniedSourcePath(filepath.Join(srcReal, rel), denySet) {
				toRemove = append(toRemove, p)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, p := range toRemove {
		if err := os.Remove(p); err != nil {
			return err
		}
	}
	return nil
}

func copyRefDirPureGo(ctx context.Context, refRoot *os.Root, rootReal, relSub, destDir string, excludeHeavy bool, denyFiles []string) (int, int64, error) {
	if err := os.MkdirAll(destDir, 0o775); err != nil {
		return 0, 0, err
	}
	denySet := buildDenySet(denyFiles)

	base := filepath.ToSlash(relSub)
	var files int
	var totalBytes int64
	err := fs.WalkDir(refRoot.FS(), base, func(p string, d fs.DirEntry, walkErr error) error {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if walkErr != nil {
			return walkErr
		}
		rel := relUnder(base, p)
		dst := destDir
		if rel != "." {
			dst = filepath.Join(destDir, filepath.FromSlash(rel))
		}
		if d.IsDir() {
			if excludeHeavy && p != base && cloneHeavyDirs[d.Name()] {
				return fs.SkipDir
			}
			return os.MkdirAll(dst, 0o775)
		}
		// Never copy symlinks, FIFOs, sockets, or device nodes in fallback copier.
		if !d.Type().IsRegular() {
			return nil
		}
		if isDeniedSourcePath(filepath.Join(rootReal, filepath.FromSlash(p)), denySet) {
			return nil
		}
		files++
		if files > cloneRefDirMaxFiles {
			return fmt.Errorf("exceeded max files (%d)", cloneRefDirMaxFiles)
		}
		n, err := copyOneRootFile(refRoot, filepath.FromSlash(p), dst, &totalBytes)
		if err != nil {
			return err
		}
		_ = n
		return nil
	})
	return files, totalBytes, err
}

func copyOneRootFile(refRoot *os.Root, relSrc, dstPath string, totalBytes *int64) (int64, error) {
	fi, err := refRoot.Lstat(relSrc)
	if err != nil {
		return 0, err
	}
	if !fi.Mode().IsRegular() {
		return 0, nil
	}
	if *totalBytes+fi.Size() > cloneRefDirMaxBytes {
		return 0, fmt.Errorf("exceeded max bytes (%d)", cloneRefDirMaxBytes)
	}
	src, err := refRoot.OpenFile(relSrc, os.O_RDONLY|openNonBlockFlag, 0)
	if err != nil {
		return 0, err
	}
	defer src.Close()
	if sfi, err := checkOpenedStatMode(src, os.Geteuid() != 0); err != nil {
		return 0, err
	} else if *totalBytes+sfi.Size() > cloneRefDirMaxBytes {
		return 0, fmt.Errorf("exceeded max bytes (%d)", cloneRefDirMaxBytes)
	}

	perm := os.FileMode(0o664)
	if fi.Mode().Perm()&0o111 != 0 {
		perm = 0o775
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o775); err != nil {
		return 0, err
	}
	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return 0, err
	}
	n, copyErr := io.Copy(dst, io.LimitReader(src, cloneRefDirMaxBytes-*totalBytes+1))
	closeErr := dst.Close()
	if copyErr != nil {
		return 0, copyErr
	}
	if closeErr != nil {
		return 0, closeErr
	}
	*totalBytes += n
	if *totalBytes > cloneRefDirMaxBytes {
		return 0, fmt.Errorf("exceeded max bytes (%d)", cloneRefDirMaxBytes)
	}
	return n, nil
}
