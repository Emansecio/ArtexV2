package server

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

// Workspace file manager confined to s.m.dir (behind requireAuth).
const (
	maxWorkspaceRead   = 2 << 20   // 2 MiB inline view/edit limit
	maxWorkspaceUpload = 512 << 20 // 512 MiB per upload request
)

// Platform-internal subtrees (CA private key, traffic SQLite index) denied to the workspace manager.
var (
	workspaceDeniedPrefixes = []string{"traffic/_ca", "traffic/_index"}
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

func checkFSErr(w http.ResponseWriter, err error) bool {
	if err != nil {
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
	abs := cp.realPath
	fi, err := os.Stat(abs)
	if checkCond(w, 404, err != nil, "path does not exist") || checkCond(w, 400, !fi.IsDir(), "not a directory") {
		return
	}
	ents, err := os.ReadDir(abs)
	if checkFSErr(w, err) {
		return
	}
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
	abs := cp.realPath
	fi, err := os.Stat(abs)
	if checkCond(w, 404, err != nil, "file does not exist") || checkCond(w, 400, fi.IsDir(), "is a directory, cannot be read as a file") {
		return
	}
	rel := s.wsRel(abs)
	if fi.Size() > maxWorkspaceRead {
		writeJSON(w, 200, map[string]any{"path": rel, "size": fi.Size(), "too_large": true, "binary": true})
		return
	}
	data, err := os.ReadFile(abs)
	if checkFSErr(w, err) {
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
	if cp, ok := s.wsResolveTarget(w, req.Path); ok {
		abs := cp.realPath
		fi, err := os.Stat(abs)
		if !checkCond(w, 400, err == nil && fi.IsDir(), "target is a directory") && !checkFSErr(w, os.MkdirAll(filepath.Dir(abs), 0o755)) && !checkFSErr(w, os.WriteFile(abs, []byte(req.Content), 0o644)) {
			writeJSON(w, 200, map[string]any{"ok": true, "path": s.wsRel(abs)})
		}
	}
}

func (s *Server) wsMkdir(w http.ResponseWriter, r *http.Request) {
	if req, ok := decodeJSON[struct {
		Path string `json:"path"`
	}](w, r, 0); ok {
		if cp, ok := s.wsResolveTarget(w, req.Path); ok && !checkFSErr(w, os.MkdirAll(cp.realPath, 0o755)) {
			writeJSON(w, 200, map[string]any{"ok": true, "path": s.wsRel(cp.realPath)})
		}
	}
}

func (s *Server) wsDelete(w http.ResponseWriter, r *http.Request) {
	if cp, ok := s.wsResolveQuery(w, r); ok &&
		!checkCond(w, 400, cp.realPath == cp.realRoot, "cannot delete the workspace root directory") &&
		!checkCond(w, 400, workspacePathContainsDenied(cp.realRoot, cp.realPath), "cannot delete directory containing protected internal paths") &&
		!checkCond(w, 404, !cp.exists, "path does not exist") &&
		!checkFSErr(w, os.RemoveAll(cp.entryPath)) {
		writeOK(w)
	}
}

func (s *Server) wsDownload(w http.ResponseWriter, r *http.Request) {
	if cp, ok := s.wsResolveQuery(w, r); ok {
		if fi, err := os.Stat(cp.realPath); !checkCond(w, 404, err != nil || fi.IsDir(), "file does not exist") {
			name := filepath.Base(cp.entryPath)
			w.Header().Set("Content-Disposition", "attachment; filename=\""+sanitizeFilename(name)+"\"; filename*=UTF-8''"+url.PathEscape(name))
			http.ServeFile(w, r, cp.realPath)
		}
	}
}

func (s *Server) wsUpload(w http.ResponseWriter, r *http.Request) {
	dir, ok := s.wsResolveQuery(w, r)
	if !ok {
		return
	}
	if fi, err := os.Stat(dir.realPath); checkCond(w, 400, err != nil || !fi.IsDir(), "target directory does not exist") {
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
		destRel := name
		if dirRel != "" {
			destRel = dirRel + "/" + name
		}
		dest, okd := s.wsResolveTarget(w, destRel)
		if !okd || checkFSErr(w, saveUpload(hdr, dest.realPath)) {
			return
		}
		saved++
	}
	writeJSON(w, 200, map[string]any{"uploaded": saved})
}

func saveUpload(hdr *multipart.FileHeader, dest string) error {
	src, err := hdr.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, src)
	return err
}

func sanitizeFilename(name string) string { return filenameSanitizer.Replace(name) }
