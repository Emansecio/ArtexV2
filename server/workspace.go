package server

import (
	"bytes"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"
)

// Workspace file manager confined to s.m.dir (behind requireAuth).
const (
	maxWorkspaceRead   = 2 << 20   // 2 MiB inline view/edit limit
	maxWorkspaceUpload = 512 << 20 // 512 MiB per upload request
)

// Platform-internal subtrees (CA private key, traffic SQLite index, task archives) denied to the workspace manager.
var (
	workspaceDeniedPrefixes = []string{"traffic/_ca", "traffic/_index", "archives"}
	filenameSanitizer       = strings.NewReplacer("\"", "", "\\", "", "\n", "", "\r", "")
)

func (s *Server) wsResolveConfined(rel string) (confinedPath, bool) {
	cp, err := resolveWithinRoot(s.m.dir, rel, true)
	if err != nil || workspacePathDenied(cp.realRoot, cp.realPath) {
		return confinedPath{}, false
	}
	return cp, true
}

func workspaceNormRel(realRoot, realPath string) (string, bool) {
	rel, err := filepath.Rel(realRoot, realPath)
	if err != nil {
		return "", false
	}
	if rel = filepath.ToSlash(rel); rel == ".." || strings.HasPrefix(rel, "../") || strings.HasPrefix(rel, "/") {
		return "", false
	}
	segs := strings.Split(rel, "/")
	for i, seg := range segs {
		segs[i] = strings.ToLower(strings.TrimRight(seg, ". "))
	}
	return strings.Join(segs, "/"), true
}

func workspacePathDenied(realRoot, realPath string) bool {
	rel, ok := workspaceNormRel(realRoot, realPath)
	return !ok || slices.ContainsFunc(workspaceDeniedPrefixes, func(p string) bool { return rel == p || strings.HasPrefix(rel, p+"/") })
}

func workspacePathContainsDenied(realRoot, realPath string) bool {
	rel, ok := workspaceNormRel(realRoot, realPath)
	return !ok || rel == "." || rel == "" || slices.ContainsFunc(workspaceDeniedPrefixes, func(p string) bool { return strings.HasPrefix(p, rel+"/") })
}

func (s *Server) wsRel(abs string) string {
	base, err := resolveRealRoot(s.m.dir)
	if err != nil {
		base = filepath.Clean(s.m.dir)
	}
	if rel, err := filepath.Rel(base, abs); err == nil && rel != "." {
		return filepath.ToSlash(rel)
	}
	return ""
}

func (s *Server) wsResolveQuery(w http.ResponseWriter, r *http.Request) (confinedPath, bool) {
	cp, ok := s.wsResolveConfined(r.URL.Query().Get("path"))
	checkCond(w, 400, !ok, "invalid path")
	return cp, ok
}

func (s *Server) wsResolveTarget(w http.ResponseWriter, rel string) (confinedPath, bool) {
	cp, ok := s.wsResolveConfined(rel)
	ok = ok && cp.realPath != cp.realRoot
	checkCond(w, 400, !ok, "invalid path")
	return cp, ok
}

func wsRootRel(realRoot, target string) (string, error) {
	rel, err := filepath.Rel(realRoot, target)
	if err != nil {
		return "", err
	}
	slash := filepath.ToSlash(rel)
	if slash == ".." || strings.HasPrefix(slash, "../") || strings.HasPrefix(slash, "/") {
		return "", errPathEscape
	}
	return slash, nil
}

func isRootEscapeErr(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, errPathEscape) ||
		errors.Is(err, syscall.ELOOP) ||
		strings.Contains(err.Error(), "path escapes from parent")
}

func mkdirAllInRoot(root *os.Root, relDir string, perm os.FileMode) error {
	clean := path.Clean(filepath.ToSlash(relDir))
	if clean == "." || clean == "" {
		return nil
	}
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return errPathEscape
	}
	var cur string
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur += "/" + seg
		}
		if err := root.Mkdir(cur, perm); err != nil {
			if !errors.Is(err, os.ErrExist) {
				return err
			}
			fi, statErr := root.Lstat(cur)
			if statErr != nil {
				return statErr
			}
			if !fi.IsDir() {
				if fi.Mode()&os.ModeSymlink != 0 {
					return errPathEscape
				}
				return syscall.ENOTDIR
			}
		}
	}
	return nil
}

func checkFSErr(w http.ResponseWriter, err error) bool {
	if err != nil {
		if isRootEscapeErr(err) {
			writeErr(w, 400, "invalid path")
			return true
		}
		writeErr(w, 500, safeFSErr(err))
		return true
	}
	return false
}

type wsEntry struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Dir   bool   `json:"dir"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"`
}

func (s *Server) wsList(w http.ResponseWriter, r *http.Request) {
	cp, ok := s.wsResolveQuery(w, r)
	if !ok {
		return
	}
	root, err := os.OpenRoot(cp.realRoot)
	if checkFSErr(w, err) {
		return
	}
	defer root.Close()
	relKey, err := wsRootRel(cp.realRoot, cp.realPath)
	if checkCond(w, 400, err != nil, "invalid path") {
		return
	}
	f, err := root.Open(relKey)
	if err != nil {
		if isRootEscapeErr(err) {
			writeErr(w, 400, "invalid path")
		} else if errors.Is(err, os.ErrNotExist) || isNotDirErr(err) {
			writeErr(w, 404, "path does not exist")
		} else {
			checkFSErr(w, err)
		}
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if checkFSErr(w, err) || checkCond(w, 400, !fi.IsDir(), "not a directory") {
		return
	}
	ents, err := f.ReadDir(-1)
	if checkFSErr(w, err) {
		return
	}
	abs := cp.realPath
	out := make([]wsEntry, 0, len(ents))
	for _, e := range ents {
		entryAbs := filepath.Join(abs, e.Name())
		if workspacePathDenied(cp.realRoot, entryAbs) {
			continue
		}
		if resolved, err := filepath.EvalSymlinks(entryAbs); err == nil && workspacePathDenied(cp.realRoot, resolved) {
			continue
		}
		if info, err := e.Info(); err == nil {
			out = append(out, wsEntry{e.Name(), s.wsRel(entryAbs), e.IsDir(), info.Size(), info.ModTime().UnixMilli()})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dir != out[j].Dir {
			return out[i].Dir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "entries": out})
}

func (s *Server) wsRead(w http.ResponseWriter, r *http.Request) {
	cp, ok := s.wsResolveQuery(w, r)
	if !ok {
		return
	}
	root, err := os.OpenRoot(cp.realRoot)
	if checkFSErr(w, err) {
		return
	}
	defer root.Close()
	relKey, err := wsRootRel(cp.realRoot, cp.realPath)
	if checkCond(w, 400, err != nil, "invalid path") {
		return
	}
	f, err := root.Open(relKey)
	if err != nil {
		if isRootEscapeErr(err) {
			writeErr(w, 400, "invalid path")
		} else if errors.Is(err, os.ErrNotExist) || isNotDirErr(err) {
			writeErr(w, 404, "file does not exist")
		} else {
			checkFSErr(w, err)
		}
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if checkFSErr(w, err) || checkCond(w, 400, fi.IsDir(), "is a directory, cannot be read as a file") {
		return
	}
	rel := s.wsRel(cp.realPath)
	if fi.Size() > maxWorkspaceRead {
		writeJSON(w, 200, map[string]any{"path": rel, "size": fi.Size(), "too_large": true, "binary": true})
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, maxWorkspaceRead+1))
	if checkFSErr(w, err) {
		return
	}
	if int64(len(data)) > maxWorkspaceRead {
		writeJSON(w, 200, map[string]any{"path": rel, "size": int64(len(data)), "too_large": true, "binary": true})
		return
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		writeJSON(w, 200, map[string]any{"path": rel, "size": fi.Size(), "binary": true})
		return
	}
	writeJSON(w, 200, map[string]any{"path": rel, "size": fi.Size(), "binary": false, "content": string(data)})
}

func (s *Server) wsWrite(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSON[struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}](w, r, 0)
	if !ok {
		return
	}
	cp, ok := s.wsResolveTarget(w, req.Path)
	if !ok {
		return
	}
	root, err := os.OpenRoot(cp.realRoot)
	if checkFSErr(w, err) {
		return
	}
	defer root.Close()
	relKey, err := wsRootRel(cp.realRoot, cp.realPath)
	if checkCond(w, 400, err != nil || relKey == "." || relKey == "", "invalid path") {
		return
	}
	if fi, err := root.Stat(relKey); checkCond(w, 400, err == nil && fi.IsDir(), "target is a directory") {
		return
	}
	if checkFSErr(w, mkdirAllInRoot(root, path.Dir(relKey), 0o755)) {
		return
	}
	f, err := root.OpenFile(relKey, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if checkFSErr(w, err) {
		return
	}
	_, writeErr := io.WriteString(f, req.Content)
	if checkFSErr(w, firstErr(writeErr, f.Close())) {
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": s.wsRel(cp.realPath)})
}

func (s *Server) wsMkdir(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSON[struct {
		Path string `json:"path"`
	}](w, r, 0)
	if !ok {
		return
	}
	cp, ok := s.wsResolveTarget(w, req.Path)
	if !ok {
		return
	}
	root, err := os.OpenRoot(cp.realRoot)
	if checkFSErr(w, err) {
		return
	}
	defer root.Close()
	relKey, err := wsRootRel(cp.realRoot, cp.realPath)
	if checkCond(w, 400, err != nil || relKey == "." || relKey == "", "invalid path") {
		return
	}
	if !checkFSErr(w, mkdirAllInRoot(root, relKey, 0o755)) {
		writeJSON(w, 200, map[string]any{"ok": true, "path": s.wsRel(cp.realPath)})
	}
}

func (s *Server) wsDelete(w http.ResponseWriter, r *http.Request) {
	cp, ok := s.wsResolveQuery(w, r)
	if !ok ||
		checkCond(w, 400, cp.realPath == cp.realRoot, "cannot delete the workspace root directory") ||
		checkCond(w, 400, workspacePathContainsDenied(cp.realRoot, cp.realPath), "cannot delete directory containing protected internal paths") ||
		checkCond(w, 404, !cp.exists, "path does not exist") {
		return
	}
	root, err := os.OpenRoot(cp.realRoot)
	if checkFSErr(w, err) {
		return
	}
	defer root.Close()
	entryRel, err := wsRootRel(cp.realRoot, cp.entryPath)
	if checkCond(w, 400, err != nil || entryRel == "." || entryRel == "", "invalid path") {
		return
	}
	if !checkFSErr(w, root.RemoveAll(entryRel)) {
		writeOK(w)
	}
}

func (s *Server) wsDownload(w http.ResponseWriter, r *http.Request) {
	cp, ok := s.wsResolveQuery(w, r)
	if !ok {
		return
	}
	root, err := os.OpenRoot(cp.realRoot)
	if checkFSErr(w, err) {
		return
	}
	defer root.Close()
	relKey, err := wsRootRel(cp.realRoot, cp.realPath)
	if checkCond(w, 400, err != nil, "invalid path") {
		return
	}
	f, err := root.Open(relKey)
	if err != nil {
		if isRootEscapeErr(err) {
			writeErr(w, 400, "invalid path")
		} else {
			writeErr(w, 404, "file does not exist")
		}
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if checkCond(w, 404, err != nil || fi.IsDir(), "file does not exist") {
		return
	}
	name := filepath.Base(cp.entryPath)
	w.Header().Set("Content-Disposition", "attachment; filename=\""+sanitizeFilename(name)+"\"; filename*=UTF-8''"+url.PathEscape(name))
	http.ServeContent(w, r, name, fi.ModTime(), f)
}

func (s *Server) wsUpload(w http.ResponseWriter, r *http.Request) {
	dir, ok := s.wsResolveQuery(w, r)
	if !ok {
		return
	}
	root, err := os.OpenRoot(dir.realRoot)
	if checkFSErr(w, err) {
		return
	}
	defer root.Close()
	dirRelKey, err := wsRootRel(dir.realRoot, dir.realPath)
	if checkCond(w, 400, err != nil, "invalid path") {
		return
	}
	if fi, err := root.Stat(dirRelKey); checkCond(w, 400, err != nil || !fi.IsDir(), "target directory does not exist") {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWorkspaceUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "failed to parse upload or size limit exceeded: "+err.Error())
		return
	}
	defer r.MultipartForm.RemoveAll()
	files := r.MultipartForm.File["file"]
	if checkCond(w, 400, len(files) == 0, "missing upload file (form field file)") {
		return
	}
	dirRel, saved := s.wsRel(dir.realPath), 0
	for _, hdr := range files {
		name := filepath.Base(hdr.Filename)
		if name == "" || name == "." || name == ".." {
			continue
		}
		if checkCond(w, 400, strings.ContainsAny(name, `/\`), "invalid path") {
			return
		}
		destRel := name
		if dirRel != "" {
			destRel = dirRel + "/" + name
		}
		dest, okd := s.wsResolveTarget(w, destRel)
		if !okd {
			return
		}
		destRelKey, err := wsRootRel(dest.realRoot, dest.realPath)
		if checkCond(w, 400, err != nil || destRelKey == "." || destRelKey == "", "invalid path") || checkFSErr(w, saveUploadInRoot(root, destRelKey, hdr)) {
			return
		}
		saved++
	}
	writeJSON(w, 200, map[string]any{"uploaded": saved})
}

func saveUploadInRoot(root *os.Root, rel string, hdr *multipart.FileHeader) error {
	src, err := hdr.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, src)
	return firstErr(copyErr, out.Close())
}

func sanitizeFilename(name string) string { return filenameSanitizer.Replace(name) }
