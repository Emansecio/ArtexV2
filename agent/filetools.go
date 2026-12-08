package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// ReferenceMount describes a read-only local directory mounted into confined
// read-only file tools (Read/LS/Glob/Grep).
type ReferenceMount struct {
	Alias    string
	HostPath string
	RealPath string
}

type refMountsCtxKey struct{}

type refMountsCtxVal struct {
	mounts    []ReferenceMount
	denyFiles []string
}

// WithReferenceMounts attaches read-only reference directory mounts and
// protected file paths that confined file tools must refuse to read.
func WithReferenceMounts(ctx context.Context, mounts []ReferenceMount, denyFiles []string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(mounts) == 0 && len(denyFiles) == 0 {
		return ctx
	}
	cpMounts := make([]ReferenceMount, len(mounts))
	copy(cpMounts, mounts)
	cpDeny := normalizeDenyFiles(denyFiles)
	return context.WithValue(ctx, refMountsCtxKey{}, refMountsCtxVal{
		mounts:    cpMounts,
		denyFiles: cpDeny,
	})
}

func referenceMountsFromContext(ctx context.Context) ([]ReferenceMount, []string) {
	if ctx == nil {
		return nil, nil
	}
	v, _ := ctx.Value(refMountsCtxKey{}).(refMountsCtxVal)
	return v.mounts, v.denyFiles
}

// ToReferenceMounts converts persisted db.ReferenceDir metadata into filetools mounts.
func ToReferenceMounts(dirs []db.ReferenceDir) []ReferenceMount {
	if len(dirs) == 0 {
		return nil
	}
	out := make([]ReferenceMount, 0, len(dirs))
	for _, d := range dirs {
		if strings.TrimSpace(d.RealPath) == "" {
			continue
		}
		out = append(out, ReferenceMount{
			Alias:    d.Alias,
			HostPath: d.HostPath,
			RealPath: d.RealPath,
		})
	}
	return out
}

func normalizeDenyFiles(files []string) []string {
	if len(files) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(files)*2)
	out := make([]string, 0, len(files)*2)
	add := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, f := range files {
		f = strings.TrimSpace(f)
		if f == "" || strings.ContainsRune(f, 0) {
			continue
		}
		clean := filepath.Clean(f)
		if abs, err := filepath.Abs(clean); err == nil {
			clean = abs
		}
		add(clean)
		if real, err := filepath.EvalSymlinks(clean); err == nil {
			add(real)
		} else if dirReal, err := filepath.EvalSymlinks(filepath.Dir(clean)); err == nil {
			add(filepath.Join(dirReal, filepath.Base(clean)))
		}
	}
	return out
}

// Confined file tools. The SDK's Read/Write/Edit/MultiEdit/LS/Glob/Grep run inside
// the server process, which is root in the Docker image, and accept any absolute or
// relative path: they would read /app/keys or the config file, and write a skill or
// the config, while the agent's shell runs as the unprivileged executor. These
// replacements keep the SDK tools' names, descriptions and input schemas (the model
// sees no change) and open every path through an os.Root on the run's working
// directory. os.Root resolves each path component inside the root at the syscall
// level, so an absolute path outside, "..", or a symlink leading out of the working
// directory is refused, including a symlink the agent's shell swaps in while a call
// runs. Grep does not start ripgrep: that would read the files with root's rights by
// path.

// confinedFileSpec pairs a confined file tool handler with whether it is read-only.
// Read-only tools (Read/LS/Glob/Grep) may lazily widen to the owning task root
// (<base>/tasks/<taskID>) so agents can read task uploads and sibling worker
// artifacts, while mutating tools (Write/Edit/MultiEdit) remain strictly
// confined to the current run directory.
type confinedFileSpec struct {
	run      func(context.Context, *workRoot, json.RawMessage, *actool.ToolContext) (actool.Result, error)
	readOnly bool
}

// confinedFileToolNames are the SDK default tools replaced by defaultTools.
var confinedFileToolNames = map[string]confinedFileSpec{
	"Read":      {run: runConfinedRead, readOnly: true},
	"Write":     {run: runConfinedWrite, readOnly: false},
	"Edit":      {run: runConfinedEdit, readOnly: false},
	"MultiEdit": {run: runConfinedMultiEdit, readOnly: false},
	"LS":        {run: runConfinedLS, readOnly: true},
	"Glob":      {run: runConfinedGlob, readOnly: true},
	"Grep":      {run: runConfinedGrep, readOnly: true},
}

// defaultTools is actool.DefaultTools() with the file tools confined to the run's
// working directory under base (the data directory the agent's run directories
// live in). Every agent kind builds its tool set from it.
func defaultTools(base string) []actool.CoreTool {
	all := actool.DefaultTools()
	out := make([]actool.CoreTool, 0, len(all))
	for _, t := range all {
		if spec, ok := confinedFileToolNames[t.Name()]; ok {
			t = &confinedFileTool{CoreTool: t, base: base, run: spec.run, readOnly: spec.readOnly}
		}
		out = append(out, t)
	}
	return out
}

// confinedFileTool keeps the SDK tool's metadata and permission self-check and
// replaces only Call.
type confinedFileTool struct {
	actool.CoreTool
	base     string
	run      func(context.Context, *workRoot, json.RawMessage, *actool.ToolContext) (actool.Result, error)
	readOnly bool
}

func (t *confinedFileTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if ctx != nil && ctx.Err() != nil {
		return actool.Result{}, ctx.Err()
	}
	dir := ""
	if tc != nil {
		dir = tc.WorkingDir
	}
	mounts, denyFiles := referenceMountsFromContext(ctx)
	w, err := openWorkRoot(t.base, dir)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error: %s cannot run: %v", t.Name(), err)), nil
	}
	w.base = t.base
	w.readOnly = t.readOnly
	w.refMounts = mounts
	w.denyFiles = denyFiles
	defer w.Close()
	return t.run(ctx, w, in, tc)
}

// workRoot is the run's working directory opened as an os.Root. dir is the path the
// model knows it by: absolute paths inside it are accepted and outputs use it.
type workRoot struct {
	*os.Root
	dir              string
	base             string
	readOnly         bool
	isReferenceMount bool
	refMounts        []ReferenceMount
	denyFiles        []string
}

var (
	errOutsideWorkDir   = errors.New("outside the working directory")
	errNotRegular       = errors.New("not a regular file")
	errHardLinked       = errors.New("the file has other hard links, which can lead outside the working directory")
	errFileTooLarge     = errors.New("file exceeds maximum readable size")
	errDeniedSecretFile = errors.New("access to protected secret file denied")
	errWalkLimitReached = errors.New("walk limit reached")
)

// confinedMaxReadBytes caps the size of a file read into memory by the confined
// Read and Grep tools so a large scan dump or capture cannot OOM the server.
const confinedMaxReadBytes = 32 << 20

// openWorkRoot opens dir, which must lie strictly below base. base is set by the
// server and resolved as is; below it every component is opened inside its parent
// (os.Root.OpenRoot), so a run directory the agent's shell replaced with a symlink
// cannot move the root out of the parent workspace tree (to / or to the data
// directory, for instance). Fails closed on any error.
func openWorkRoot(base, dir string) (*workRoot, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("no working directory for this run")
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		return nil, err
	}
	rel, err := filepath.Rel(absBase, absDir)
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		return nil, errors.New("the working directory is not inside the data directory")
	}
	realBase, err := filepath.EvalSymlinks(absBase)
	if err != nil {
		return nil, fmt.Errorf("data directory: %w", err)
	}
	// A relative symlink inside the data directory passes os.Root (it stays in the
	// root), so the path is also required to be free of symlinks: the agent's shell
	// can replace a run directory with a link to another run's tree or to a
	// root-only file such as the MITM CA key.
	want := filepath.Join(realBase, rel)
	if got, err := filepath.EvalSymlinks(want); err != nil || got != want {
		return nil, errors.New("the working directory path contains a symlink")
	}
	r, err := os.OpenRoot(realBase)
	if err != nil {
		return nil, fmt.Errorf("data directory: %w", err)
	}
	for _, c := range strings.Split(rel, string(filepath.Separator)) {
		next, err := r.OpenRoot(c)
		r.Close()
		if err != nil {
			return nil, fmt.Errorf("open the working directory: %w", err)
		}
		r = next
	}
	return &workRoot{Root: r, dir: absDir}, nil
}

// rel maps a model-supplied path to a path relative to the root. Empty means the
// working directory itself. An absolute path must lie inside the working directory;
// ".." leading out of it is refused here, and os.Root refuses any symlink that does.
func (w *workRoot) rel(p string) (string, error) {
	if strings.ContainsRune(p, 0) {
		return "", errOutsideWorkDir
	}
	if p == "" {
		return ".", nil
	}
	if p == "@ref" || strings.HasPrefix(p, "@ref/") {
		return "", errOutsideWorkDir
	}
	if filepath.IsAbs(p) {
		r, err := filepath.Rel(w.dir, filepath.Clean(p))
		if err != nil {
			return "", errOutsideWorkDir
		}
		p = r
	}
	p = filepath.Clean(p)
	if !filepath.IsLocal(p) {
		return "", errOutsideWorkDir
	}
	return p, nil
}

// taskRootDir returns <absBase>/tasks/<taskID> when w.dir is a task run
// directory (<absBase>/tasks/<taskID>/<leaf> with numeric positive taskID and
// valid run leaf "main" or "i<N>"). Returns "" for chat sessions or other paths
// so chat sessions can never traverse into sibling sessions.
func (w *workRoot) taskRootDir() string {
	if w == nil || w.base == "" || w.dir == "" {
		return ""
	}
	absBase, err := filepath.Abs(w.base)
	if err != nil {
		return ""
	}
	rel, err := filepath.Rel(absBase, w.dir)
	if err != nil || !filepath.IsLocal(rel) {
		return ""
	}
	parts := strings.Split(rel, string(filepath.Separator))
	if len(parts) != 3 || parts[0] != "tasks" || !IsRunDirName(parts[2]) {
		return ""
	}
	if id, err := strconv.ParseInt(parts[1], 10, 64); err != nil || id <= 0 {
		return ""
	}
	return filepath.Join(absBase, parts[0], parts[1])
}

// resolveRead resolves p against w first (zero extra syscalls on the common path
// inside the run directory, and keeps empty/relative paths scoped to w.dir). Only
// when p falls outside w.dir AND w is read-only inside a task run dir does it
// lazily open a confined os.Root on <base>/tasks/<taskID> for read-only access
// to task uploads and sibling intent directories.
func (w *workRoot) resolveRead(p string) (*workRoot, string, func(), error) {
	if r, err := w.rel(p); err == nil {
		return w, r, func() {}, nil
	}
	if !w.readOnly || strings.ContainsRune(p, 0) {
		return nil, "", func() {}, errOutsideWorkDir
	}
	if p == "@ref" || strings.HasPrefix(p, "@ref/") {
		if len(w.refMounts) == 0 {
			return nil, "", func() {}, errOutsideWorkDir
		}
		return w.resolveReferenceMount(p)
	}
	if taskDir := w.taskRootDir(); taskDir != "" {
		target := p
		if !filepath.IsAbs(target) {
			target = filepath.Join(w.dir, target)
		}
		target = filepath.Clean(target)
		if relToTask, err := filepath.Rel(taskDir, target); err == nil && filepath.IsLocal(relToTask) {
			if tr, err := openWorkRoot(w.base, taskDir); err == nil {
				tr.base = w.base
				tr.readOnly = true
				tr.refMounts = w.refMounts
				tr.denyFiles = w.denyFiles
				return tr, filepath.Clean(relToTask), func() { _ = tr.Close() }, nil
			}
		}
	}
	if len(w.refMounts) > 0 {
		return w.resolveReferenceMount(p)
	}
	return nil, "", func() {}, errOutsideWorkDir
}

func (w *workRoot) resolveReferenceMount(p string) (*workRoot, string, func(), error) {
	for _, m := range w.refMounts {
		rel, matched := matchReferenceMountPath(m, p)
		if !matched {
			continue
		}
		if err := validateReferenceMountRoot(m); err != nil {
			return nil, "", func() {}, errOutsideWorkDir
		}
		r, err := os.OpenRoot(m.RealPath)
		if err != nil {
			return nil, "", func() {}, errOutsideWorkDir
		}
		rw := &workRoot{
			Root:             r,
			dir:              m.RealPath,
			base:             w.base,
			readOnly:         true,
			isReferenceMount: true,
			refMounts:        w.refMounts,
			denyFiles:        w.denyFiles,
		}
		return rw, rel, func() { _ = rw.Close() }, nil
	}
	return nil, "", func() {}, errOutsideWorkDir
}

func matchReferenceMountPath(m ReferenceMount, p string) (string, bool) {
	if strings.HasPrefix(p, "@ref/") {
		if m.Alias == "" {
			return "", false
		}
		prefix := "@ref/" + m.Alias
		if p == prefix {
			return ".", true
		}
		if !strings.HasPrefix(p, prefix+"/") {
			return "", false
		}
		sub := strings.TrimPrefix(p, prefix+"/")
		if sub == "" {
			return ".", true
		}
		sub = filepath.FromSlash(sub)
		if filepath.IsAbs(sub) {
			return "", false
		}
		cleanSub := filepath.Clean(sub)
		if !filepath.IsLocal(cleanSub) {
			return "", false
		}
		return cleanSub, true
	}
	if !filepath.IsAbs(p) {
		return "", false
	}
	cleanP := filepath.Clean(p)
	if m.RealPath != "" {
		if rel, err := filepath.Rel(filepath.Clean(m.RealPath), cleanP); err == nil && filepath.IsLocal(rel) {
			return filepath.Clean(rel), true
		}
	}
	if m.HostPath != "" && m.HostPath != m.RealPath {
		if rel, err := filepath.Rel(filepath.Clean(m.HostPath), cleanP); err == nil && filepath.IsLocal(rel) {
			return filepath.Clean(rel), true
		}
	}
	return "", false
}

func validateReferenceMountRoot(m ReferenceMount) error {
	if strings.TrimSpace(m.RealPath) == "" {
		return errOutsideWorkDir
	}
	fi, err := os.Lstat(m.RealPath)
	if err != nil || !fi.IsDir() {
		return errOutsideWorkDir
	}
	cleanReal := filepath.Clean(m.RealPath)
	if m.HostPath != "" && filepath.Clean(m.HostPath) != cleanReal {
		realHost, err := filepath.EvalSymlinks(m.HostPath)
		if err != nil {
			return errOutsideWorkDir
		}
		evalReal, _ := filepath.EvalSymlinks(cleanReal)
		if realHost != cleanReal && (evalReal == "" || realHost != evalReal) {
			return errOutsideWorkDir
		}
	}
	return nil
}

// refuse answers a path outside the allowed directory.
func (w *workRoot) refuse(p string) actool.Result {
	if w.readOnly {
		refSuffix := ""
		if len(w.refMounts) > 0 {
			parts := make([]string, 0, len(w.refMounts))
			for _, m := range w.refMounts {
				if m.Alias != "" {
					parts = append(parts, fmt.Sprintf("@ref/%s (%s)", m.Alias, m.RealPath))
				} else {
					parts = append(parts, m.RealPath)
				}
			}
			refSuffix = " Mounted read-only reference directories: " + strings.Join(parts, ", ") + "."
		}
		if taskDir := w.taskRootDir(); taskDir != "" {
			return actool.Errorf(fmt.Sprintf("Error: %s is outside the task directory %s. Read-only file tools only reach paths inside this task (including uploads/, sibling intent folders, and any mounted reference directories; symlinks leaving them are refused too).%s", p, taskDir, refSuffix))
		}
		return actool.Errorf(fmt.Sprintf("Error: %s is outside the working directory %s. Read-only file tools only reach paths inside it and any mounted reference directories (symlinks leaving them are refused too).%s", p, w.dir, refSuffix))
	}
	return actool.Errorf(fmt.Sprintf("Error: %s is outside the working directory %s. File tools only write inside the run working directory (symlinks leaving it are refused too).", p, w.dir))
}

// readFile reads a regular file inside the root. A file with more than one hard
// link is refused: a link made in the working directory to a file outside it would
// otherwise be read with the server's rights. Opening with O_NONBLOCK on Unix
// prevents a swapped-in FIFO (TOCTOU between Stat and Open) from blocking the
// goroutine before checkOpened rejects the non-regular file descriptor.
func (w *workRoot) isDeniedFile(rel string) bool {
	if len(w.denyFiles) == 0 {
		return false
	}
	clean := filepath.Clean(filepath.Join(w.dir, rel))
	realPath := clean
	if r, err := filepath.EvalSymlinks(clean); err == nil {
		realPath = r
	} else if dirReal, err := filepath.EvalSymlinks(filepath.Dir(clean)); err == nil {
		realPath = filepath.Join(dirReal, filepath.Base(clean))
	}
	for _, d := range w.denyFiles {
		if clean == d || realPath == d {
			return true
		}
	}
	return false
}

func (w *workRoot) readFile(rel string) ([]byte, error) {
	if w.isDeniedFile(rel) {
		return nil, errDeniedSecretFile
	}
	if fi, err := w.Stat(rel); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, errNotRegular
	} else if fi.Size() > confinedMaxReadBytes {
		return nil, fmt.Errorf("%w (%d bytes, max %d)", errFileTooLarge, fi.Size(), confinedMaxReadBytes)
	}
	f, err := w.OpenFile(rel, os.O_RDONLY|openNonBlockFlag, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	allowMultiLink := w.isReferenceMount && os.Geteuid() != 0
	fi, err := checkOpenedStatMode(f, allowMultiLink)
	if err != nil {
		return nil, err
	}
	if fi.Size() > confinedMaxReadBytes {
		return nil, fmt.Errorf("%w (%d bytes, max %d)", errFileTooLarge, fi.Size(), confinedMaxReadBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, confinedMaxReadBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > confinedMaxReadBytes {
		return nil, fmt.Errorf("%w (max %d bytes)", errFileTooLarge, confinedMaxReadBytes)
	}
	return data, nil
}

// openRegularNoFollow opens a regular, non-symlink, single-link file bounded by
// maxBytes without blocking if a FIFO is swapped into place between Lstat and Open.
func (w *workRoot) openRegularNoFollow(rel string, maxBytes int64) (*os.File, error) {
	if w.isDeniedFile(rel) {
		return nil, errDeniedSecretFile
	}
	if fi, err := w.Lstat(rel); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, errNotRegular
	} else if fi.Size() > maxBytes {
		return nil, fmt.Errorf("file is %d bytes, over the %d byte cap", fi.Size(), maxBytes)
	}
	f, err := w.OpenFile(rel, os.O_RDONLY|openNoFollowFlag|openNonBlockFlag, 0)
	if err != nil {
		return nil, err
	}
	st, err := checkOpenedStat(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	if st.Size() > maxBytes {
		f.Close()
		return nil, fmt.Errorf("file is %d bytes, over the %d byte cap", st.Size(), maxBytes)
	}
	return f, nil
}

// writeFile replaces the contents of rel, creating it when missing. The checks run
// on the opened file before it is truncated. O_NONBLOCK prevents blocking if a
// FIFO is swapped in between Stat and OpenFile.
func (w *workRoot) writeFile(rel string, data []byte) error {
	if fi, err := w.Stat(rel); err == nil && !fi.Mode().IsRegular() {
		return errNotRegular
	}
	// 0664: the executor group shares the workspace tree (server/execpriv.go).
	f, err := w.OpenFile(rel, os.O_WRONLY|os.O_CREATE|openNonBlockFlag, 0o664)
	if err != nil {
		return err
	}
	if err := checkOpened(f); err != nil {
		f.Close()
		return err
	}
	if err := f.Truncate(0); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func checkOpenedStat(f *os.File) (fs.FileInfo, error) {
	return checkOpenedStatMode(f, false)
}

func checkOpenedStatMode(f *os.File, allowMultiLink bool) (fs.FileInfo, error) {
	fi, err := f.Stat()
	switch {
	case err != nil:
		return nil, err
	case !fi.Mode().IsRegular():
		return nil, errNotRegular
	case !allowMultiLink && extraHardLinks(fi):
		return nil, errHardLinked
	}
	return fi, nil
}

func checkOpened(f *os.File) error {
	_, err := checkOpenedStat(f)
	return err
}

// ---------- Read ----------

const confinedMaxLineLen = 2000

// confinedReadOutputBonus mirrors the SDK Read tool's extra output budget.
const confinedReadOutputBonus = 1000

func runConfinedRead(_ context.Context, w *workRoot, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		FilePath string `json:"file_path"`
		Offset   int    `json:"offset"`
		Limit    int    `json:"limit"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	rw, rel, closeRoot, err := w.resolveRead(in.FilePath)
	if err != nil {
		return w.refuse(in.FilePath), nil
	}
	defer closeRoot()
	info, err := rw.Stat(rel)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
	}
	if info.IsDir() {
		return actool.Errorf(fmt.Sprintf("Error: %s is a directory, not a file. Use LS or Glob to list its contents.", in.FilePath)), nil
	}
	data, err := rw.readFile(rel)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
	}
	if isBinaryData(data) {
		return actool.Text(fmt.Sprintf("[binary file %s not shown — %d bytes]", in.FilePath, len(data))), nil
	}
	lines := strings.Split(string(data), "\n")
	start := 0
	if in.Offset > 0 {
		start = in.Offset - 1
	}
	if start > len(lines) {
		start = len(lines)
	}
	limit := in.Limit
	if limit <= 0 {
		limit = 2000
	}
	end := min(start+limit, len(lines))
	var b strings.Builder
	for i := start; i < end; i++ {
		line := lines[i]
		if len(line) > confinedMaxLineLen {
			line = line[:confinedMaxLineLen] + "… [line truncated]"
		}
		fmt.Fprintf(&b, "%6d\t%s\n", i+1, line)
	}
	if b.Len() == 0 {
		if len(data) == 0 {
			return actool.Text("(file is empty)"), nil
		}
		return actool.Text("(no lines in the requested range)"), nil
	}
	return actool.Text(confinedReadCapture(tc, b.String(), start)), nil
}

// confinedReadCapture bounds Read's output like the SDK tool: it cuts at a line
// boundary and tells the model the offset to continue from.
func confinedReadCapture(tc *actool.ToolContext, s string, start int) string {
	limit := actool.MaxOutput(tc) + confinedReadOutputBonus
	if len(s) <= limit {
		return actool.SanitizeToolOutput(s)
	}
	head := s[:limit]
	if cut := strings.LastIndexByte(head, '\n'); cut >= 0 {
		head = s[:cut+1]
	}
	next := start + strings.Count(head, "\n") + 1
	return actool.SanitizeToolOutput(head) + fmt.Sprintf(
		"\n... [Read truncated to fit the output limit. Continue reading the file with Read offset=%d (and an optional limit), or narrow with Grep/`sed -n`.] ...", next)
}

// isBinaryData reports a NUL byte in the first chunk, the SDK's heuristic.
func isBinaryData(data []byte) bool {
	return bytes.IndexByte(data[:min(len(data), 8000)], 0) >= 0
}

// ---------- Write / Edit / MultiEdit ----------

func runConfinedWrite(_ context.Context, w *workRoot, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
	var in struct {
		FilePath string `json:"file_path"`
		Content  string `json:"content"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	rel, err := w.rel(in.FilePath)
	if err != nil {
		return w.refuse(in.FilePath), nil
	}
	existed := false
	if info, err := w.Stat(rel); err == nil {
		if info.IsDir() {
			return actool.Errorf(fmt.Sprintf("Error: %s is an existing directory, not a file.", in.FilePath)), nil
		}
		existed = true
	}
	if dir := filepath.Dir(rel); dir != "." {
		// 0775: the executor group shares the workspace tree (server/execpriv.go).
		if err := w.MkdirAll(dir, 0o775); err != nil {
			return actool.Errorf(fmt.Sprintf("Error creating directory: %v", err)), nil
		}
	}
	if err := w.writeFile(rel, []byte(in.Content)); err != nil {
		return actool.Errorf(fmt.Sprintf("Error writing %s: %v", in.FilePath, err)), nil
	}
	verb := "Created"
	if existed {
		verb = "Overwrote"
	}
	return actool.Text(fmt.Sprintf("%s %s (%d bytes)", verb, in.FilePath, len(in.Content))), nil
}

func runConfinedEdit(_ context.Context, w *workRoot, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
	var in struct {
		FilePath   string `json:"file_path"`
		OldString  string `json:"old_string"`
		NewString  string `json:"new_string"`
		ReplaceAll bool   `json:"replace_all"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	if in.OldString == in.NewString {
		return actool.Errorf("Error: old_string and new_string are identical"), nil
	}
	rel, err := w.rel(in.FilePath)
	if err != nil {
		return w.refuse(in.FilePath), nil
	}
	data, err := w.readFile(rel)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
	}
	content := string(data)
	count := strings.Count(content, in.OldString)
	if count == 0 {
		return actool.Errorf(fmt.Sprintf("Error: old_string not found in %s", in.FilePath)), nil
	}
	if count > 1 && !in.ReplaceAll {
		return actool.Errorf(fmt.Sprintf("Error: old_string is not unique in %s (%d matches); add context or set replace_all", in.FilePath, count)), nil
	}
	var updated string
	if in.ReplaceAll {
		updated = strings.ReplaceAll(content, in.OldString, in.NewString)
	} else {
		updated = strings.Replace(content, in.OldString, in.NewString, 1)
	}
	if err := w.writeFile(rel, []byte(updated)); err != nil {
		return actool.Errorf(fmt.Sprintf("Error writing %s: %v", in.FilePath, err)), nil
	}
	return actool.Text(fmt.Sprintf("Edited %s (%d replacement(s))", in.FilePath, count)), nil
}

func runConfinedMultiEdit(_ context.Context, w *workRoot, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
	var in struct {
		FilePath string `json:"file_path"`
		Edits    []struct {
			OldString  string `json:"old_string"`
			NewString  string `json:"new_string"`
			ReplaceAll bool   `json:"replace_all"`
		} `json:"edits"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	if len(in.Edits) == 0 {
		return actool.Errorf("Error: no edits provided"), nil
	}
	rel, err := w.rel(in.FilePath)
	if err != nil {
		return w.refuse(in.FilePath), nil
	}
	data, err := w.readFile(rel)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
	}
	content := string(data)
	total := 0
	for i, e := range in.Edits {
		if e.OldString == e.NewString {
			return actool.Errorf(fmt.Sprintf("Error in edit %d: old_string and new_string are identical", i+1)), nil
		}
		count := strings.Count(content, e.OldString)
		if count == 0 {
			return actool.Errorf(fmt.Sprintf("Error in edit %d: old_string not found", i+1)), nil
		}
		if count > 1 && !e.ReplaceAll {
			return actool.Errorf(fmt.Sprintf("Error in edit %d: old_string is not unique (%d matches); add context or set replace_all", i+1, count)), nil
		}
		if e.ReplaceAll {
			content = strings.ReplaceAll(content, e.OldString, e.NewString)
		} else {
			content = strings.Replace(content, e.OldString, e.NewString, 1)
		}
		total += count
	}
	if err := w.writeFile(rel, []byte(content)); err != nil {
		return actool.Errorf(fmt.Sprintf("Error writing %s: %v", in.FilePath, err)), nil
	}
	return actool.Text(fmt.Sprintf("Applied %d edits to %s (%d replacement(s))", len(in.Edits), in.FilePath, total)), nil
}

// ---------- LS ----------

func runConfinedLS(_ context.Context, w *workRoot, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	rw, rel, closeRoot, err := w.resolveRead(in.Path)
	if err != nil {
		return w.refuse(in.Path), nil
	}
	defer closeRoot()
	// Stat first: opening a FIFO to list it would block.
	if info, err := rw.Stat(rel); err == nil && !info.IsDir() {
		return actool.Errorf(fmt.Sprintf("Error listing %s: not a directory", in.Path)), nil
	}
	entries, err := fs.ReadDir(rw.FS(), filepath.ToSlash(rel))
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error listing %s: %v", in.Path, err)), nil
	}
	if len(entries) == 0 {
		return actool.Text("(empty directory)"), nil
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir() != entries[j].IsDir() {
			return entries[i].IsDir() // directories first
		}
		return entries[i].Name() < entries[j].Name()
	})
	var b strings.Builder
	for _, e := range entries {
		if e.IsDir() {
			fmt.Fprintf(&b, "%s/\n", e.Name())
			continue
		}
		var size int64
		if info, err := rw.Lstat(filepath.Join(rel, e.Name())); err == nil {
			size = info.Size()
		}
		fmt.Fprintf(&b, "%s\t%d bytes\n", e.Name(), size)
	}
	return actool.Text(actool.Capture(tc, b.String())), nil
}

// ---------- Glob ----------

const confinedMaxGrepBytes = 128 << 20

var confinedMaxWalkEntries = 10_000

var confinedSkipDirs = map[string]bool{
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

// relUnder returns p relative to the walk base (both slash paths from fs.WalkDir).
func relUnder(base, p string) string {
	if base == "." {
		return p
	}
	if p == base {
		return "."
	}
	return strings.TrimPrefix(p, base+"/")
}

func runConfinedGlob(ctx context.Context, w *workRoot, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if ctx != nil && ctx.Err() != nil {
		return actool.Result{}, ctx.Err()
	}
	var in struct {
		Pattern string `json:"pattern"`
		Path    string `json:"path"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	rw, rel, closeRoot, err := w.resolveRead(in.Path)
	if err != nil {
		return w.refuse(in.Path), nil
	}
	defer closeRoot()
	base := filepath.ToSlash(rel)
	type match struct {
		path string
		mod  int64
	}
	var matches []match
	walked := 0
	truncated := false
	walkErr := fs.WalkDir(rw.FS(), base, func(p string, d fs.DirEntry, err error) error {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if confinedSkipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		walked++
		if walked > confinedMaxWalkEntries {
			truncated = true
			return errWalkLimitReached
		}
		if globMatch(in.Pattern, relUnder(base, p)) {
			var mod int64
			if info, e := rw.Lstat(filepath.FromSlash(p)); e == nil {
				mod = info.ModTime().UnixNano()
			}
			matches = append(matches, match{filepath.Join(rw.dir, filepath.FromSlash(p)), mod})
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, errWalkLimitReached) {
		return actool.Result{}, walkErr
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].mod > matches[j].mod })
	if len(matches) == 0 {
		if truncated {
			return actool.Text(fmt.Sprintf("No files found (search truncated after scanning %d entries; narrow the path or pattern)", confinedMaxWalkEntries)), nil
		}
		return actool.Text("No files found"), nil
	}
	var b strings.Builder
	for _, m := range matches {
		b.WriteString(m.path)
		b.WriteByte('\n')
	}
	if truncated {
		fmt.Fprintf(&b, "... [Glob truncated after scanning %d entries; narrow the path or pattern.]\n", confinedMaxWalkEntries)
	}
	return actool.Text(actool.Capture(tc, b.String())), nil
}

// globMatch is the SDK Glob matcher: a pattern without "/" matches the base name,
// "**" matches any number of segments.
func globMatch(pattern, p string) bool {
	pattern = filepath.ToSlash(pattern)
	p = filepath.ToSlash(p)
	if !strings.Contains(pattern, "/") {
		if ok, _ := path.Match(pattern, path.Base(p)); ok {
			return true
		}
	}
	return globSegs(strings.Split(pattern, "/"), strings.Split(p, "/"))
}

// globSegs matches slash-split pattern and path segments in O(len(pat)*len(name))
// time and O(len(name)) space using iterative DP, preventing exponential
// backtracking on repeated "**" segments.
func globSegs(pat, name []string) bool {
	m := len(name)
	var stackDP [64]bool
	var dp []bool
	if m+1 <= len(stackDP) {
		dp = stackDP[:m+1]
	} else {
		dp = make([]bool, m+1)
	}
	dp[0] = true
	prevStar := false
	for _, p := range pat {
		if p == "**" {
			if prevStar {
				continue
			}
			prevStar = true
			for j := 1; j <= m; j++ {
				if dp[j-1] {
					dp[j] = true
				}
			}
			continue
		}
		prevStar = false
		any := false
		for j := m; j >= 1; j-- {
			if dp[j-1] {
				ok, _ := path.Match(p, name[j-1])
				dp[j] = ok
				if ok {
					any = true
				}
			} else {
				dp[j] = false
			}
		}
		dp[0] = false
		if !any {
			return false
		}
	}
	return dp[m]
}

// ---------- Grep ----------

func runConfinedGrep(ctx context.Context, w *workRoot, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if ctx != nil && ctx.Err() != nil {
		return actool.Result{}, ctx.Err()
	}
	var in struct {
		Pattern    string `json:"pattern"`
		Path       string `json:"path"`
		Glob       string `json:"glob"`
		Type       string `json:"type"`
		OutputMode string `json:"output_mode"`
		IgnoreCase bool   `json:"-i"`
		LineNums   *bool  `json:"-n"`
		After      int    `json:"-A"`
		Before     int    `json:"-B"`
		Context    int    `json:"-C"`
		Multiline  bool   `json:"multiline"`
		HeadLimit  *int   `json:"head_limit"`
		Offset     int    `json:"offset"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	before, after := in.Before, in.After
	if in.Context > 0 {
		before, after = in.Context, in.Context
	}
	flags := ""
	if in.IgnoreCase {
		flags += "i"
	}
	if in.Multiline {
		flags += "s"
	}
	pat := in.Pattern
	if flags != "" {
		pat = "(?" + flags + ")" + pat
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error: invalid regex: %v", err)), nil
	}
	rw, rel, closeRoot, err := w.resolveRead(in.Path)
	if err != nil {
		return w.refuse(in.Path), nil
	}
	defer closeRoot()
	mode := in.OutputMode
	if mode == "" {
		mode = "files_with_matches"
	}
	showLines := true
	if in.LineNums != nil {
		showLines = *in.LineNums
	}
	typeGlobs := grepTypeGlobs(in.Type)
	var results []grepFileHit
	var bytesScanned int64
	var limitNote string
	scan := func(p, shown string) error {
		data, err := rw.readFile(filepath.FromSlash(p))
		if err != nil {
			return nil
		}
		bytesScanned += int64(len(data))
		if !isBinaryData(data) {
			if h := grepScan(data, filepath.FromSlash(shown), re, mode, showLines, in.Multiline, before, after); h != nil {
				results = append(results, *h)
			}
		}
		if bytesScanned >= confinedMaxGrepBytes {
			limitNote = fmt.Sprintf("... [Grep truncated after scanning %d MiB; narrow the path or glob.]", confinedMaxGrepBytes>>20)
			return errWalkLimitReached
		}
		return nil
	}
	base := filepath.ToSlash(rel)
	info, err := rw.Stat(rel)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error: %v", err)), nil
	}
	if info.IsDir() {
		walked := 0
		walkErr := fs.WalkDir(rw.FS(), base, func(p string, d fs.DirEntry, err error) error {
			if ctx != nil && ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if confinedSkipDirs[d.Name()] {
					return fs.SkipDir
				}
				return nil
			}
			walked++
			if walked > confinedMaxWalkEntries {
				limitNote = fmt.Sprintf("... [Grep truncated after scanning %d entries; narrow the path or glob.]", confinedMaxWalkEntries)
				return errWalkLimitReached
			}
			name := path.Base(p)
			if in.Glob != "" {
				if ok, _ := path.Match(in.Glob, name); !ok {
					return nil
				}
			}
			if len(typeGlobs) > 0 && !grepMatchAny(typeGlobs, name) {
				return nil
			}
			return scan(p, relUnder(base, p))
		})
		if walkErr != nil && !errors.Is(walkErr, errWalkLimitReached) {
			return actool.Result{}, walkErr
		}
	} else {
		if ctx != nil && ctx.Err() != nil {
			return actool.Result{}, ctx.Err()
		}
		_ = scan(base, path.Base(base))
	}
	if len(results) == 0 {
		if limitNote != "" {
			return actool.Text("No matches found\n" + limitNote), nil
		}
		return actool.Text("No matches found"), nil
	}
	sort.Slice(results, func(i, j int) bool { return results[i].path < results[j].path })

	var lines []string
	switch mode {
	case "content":
		for _, r := range results {
			lines = append(lines, r.lines...)
		}
	case "count":
		for _, r := range results {
			lines = append(lines, fmt.Sprintf("%s: %d", r.path, r.count))
		}
	default: // files_with_matches
		for _, r := range results {
			lines = append(lines, r.path)
		}
	}
	headLimit := 250
	if in.HeadLimit != nil {
		headLimit = *in.HeadLimit
	}
	kept, more := grepPage(lines, headLimit, in.Offset)
	out := strings.Join(kept, "\n")
	if len(kept) > 0 {
		out += "\n"
	}
	if more > 0 {
		out += fmt.Sprintf("... [%d more result(s) — page with offset=%d, or head_limit=0 for all] ...\n", more, in.Offset+len(kept))
	}
	if limitNote != "" {
		out += limitNote + "\n"
	}
	return actool.Text(actool.Capture(tc, out)), nil
}

// grepFileTypes maps a ripgrep-style file type to its globs (the SDK's subset).
var grepFileTypes = map[string][]string{
	"go":       {"*.go"},
	"py":       {"*.py", "*.pyi"},
	"python":   {"*.py", "*.pyi"},
	"js":       {"*.js", "*.jsx", "*.mjs", "*.cjs", "*.vue"},
	"ts":       {"*.ts", "*.tsx", "*.mts", "*.cts"},
	"rust":     {"*.rs"},
	"java":     {"*.java"},
	"kotlin":   {"*.kt", "*.kts"},
	"c":        {"*.c", "*.h"},
	"cpp":      {"*.cpp", "*.cc", "*.cxx", "*.hpp", "*.hh", "*.hxx", "*.h"},
	"cs":       {"*.cs"},
	"rb":       {"*.rb"},
	"ruby":     {"*.rb"},
	"php":      {"*.php"},
	"swift":    {"*.swift"},
	"sh":       {"*.sh", "*.bash", "*.zsh"},
	"html":     {"*.html", "*.htm"},
	"css":      {"*.css", "*.scss", "*.sass", "*.less"},
	"json":     {"*.json"},
	"yaml":     {"*.yaml", "*.yml"},
	"toml":     {"*.toml"},
	"xml":      {"*.xml"},
	"md":       {"*.md", "*.markdown"},
	"markdown": {"*.md", "*.markdown"},
	"sql":      {"*.sql"},
	"proto":    {"*.proto"},
}

// grepTypeGlobs resolves a type name to its globs; an unknown type is treated as a
// bare extension (type:foo → *.foo). Empty type → nil.
func grepTypeGlobs(t string) []string {
	if t == "" {
		return nil
	}
	if g, ok := grepFileTypes[strings.ToLower(t)]; ok {
		return g
	}
	return []string{"*." + t}
}

func grepMatchAny(globs []string, name string) bool {
	for _, g := range globs {
		if ok, _ := path.Match(g, name); ok {
			return true
		}
	}
	return false
}

// grepPage skips the first offset entries then keeps at most limit (0 = unlimited).
func grepPage(lines []string, limit, offset int) (kept []string, more int) {
	if offset > 0 {
		if offset >= len(lines) {
			return nil, 0
		}
		lines = lines[offset:]
	}
	if limit > 0 && len(lines) > limit {
		return lines[:limit], len(lines) - limit
	}
	return lines, 0
}

type grepFileHit struct {
	path  string
	lines []string
	count int
}

// grepScan is the SDK Grep's per-file scan over data already read; shown is the
// path printed for the file.
func grepScan(data []byte, shown string, re *regexp.Regexp, mode string, showLines, multiline bool, before, after int) *grepFileHit {
	lines := strings.Split(string(data), "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1] // drop the empty element from a trailing newline
	}
	var matches []int
	if multiline {
		lineStart := make([]int, len(lines))
		off := 0
		for i, ln := range lines {
			lineStart[i] = off
			off += len(ln) + 1
		}
		hit := make([]bool, len(lines))
		lineIdx := 0
		for _, loc := range re.FindAllIndex(data, -1) {
			s, e := loc[0], loc[1]
			for lineIdx < len(lines) && lineStart[lineIdx]+len(lines[lineIdx]) < s {
				lineIdx++
			}
			for i := lineIdx; i < len(lines) && lineStart[i] < e; i++ {
				hit[i] = true
			}
		}
		for i, h := range hit {
			if h {
				matches = append(matches, i)
			}
		}
	} else {
		for i, ln := range lines {
			if re.MatchString(ln) {
				matches = append(matches, i)
			}
		}
	}
	if len(matches) == 0 {
		return nil
	}
	res := &grepFileHit{path: shown, count: len(matches)}
	if mode != "content" {
		return res
	}
	isMatch := make(map[int]bool, len(matches))
	for _, m := range matches {
		isMatch[m] = true
	}
	var order []int
	seen := map[int]bool{}
	for _, m := range matches {
		lo, hi := max(m-before, 0), min(m+after, len(lines)-1)
		for j := lo; j <= hi; j++ {
			if !seen[j] {
				seen[j] = true
				order = append(order, j)
			}
		}
	}
	sort.Ints(order)
	hasContext := before > 0 || after > 0
	prev := -2
	for _, j := range order {
		if hasContext && prev >= 0 && j != prev+1 {
			res.lines = append(res.lines, "--")
		}
		sep := "-"
		if isMatch[j] {
			sep = ":"
		}
		if showLines {
			res.lines = append(res.lines, fmt.Sprintf("%s%s%d%s%s", shown, sep, j+1, sep, lines[j]))
		} else {
			res.lines = append(res.lines, fmt.Sprintf("%s%s%s", shown, sep, lines[j]))
		}
		prev = j
	}
	return res
}
