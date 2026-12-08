package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

var (
	maxChatUpload               int64 = 512 << 20 // 512 MiB combined file data cap
	chatUploadMultipartOverhead int64 = 1 << 20   // 1 MiB multipart framing overhead
	safeChatID                        = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

const chatUploadLimitMessage = "files exceed the 512 MiB upload limit"

type chatAttachment struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Size int64  `json:"size"`
	Abs  string `json:"abs,omitempty"`
}

func (s *Server) chatUpload(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	sub := map[string]string{"task": "tasks", "session": "sessions", "staging": "drafts"}[q.Get("scope")]
	id := q.Get("id")
	if checkCond(w, 400, sub == "", "scope must be task / session / staging") || checkCond(w, 400, !safeChatID.MatchString(id), "invalid id") {
		return
	}
	base := filepath.Join(s.m.dir, sub, id)
	if sub == "tasks" {
		t := s.m.ResolveTask(id)
		if checkCond(w, 404, t == nil, "task not found") || checkCond(w, http.StatusConflict, !s.engine.beginTaskOperation(t.ID), "Task is being deleted; cannot upload attachments") {
			return
		}
		defer s.engine.decInflight(t.ID)
		taskID, _ := strconv.ParseInt(t.ID, 10, 64)
		base = agent.EnsureRunDir(s.m.dir, taskID, 0)
	} else if sub == "sessions" {
		base = agent.EnsureSessionDir(s.m.dir, id)
	}
	dirRel, err := filepath.Rel(s.m.dir, filepath.Join(base, "uploads"))
	dirCP, ok := s.wsResolveConfined(dirRel)
	if checkCond(w, 400, err != nil || !ok || dirCP.realPath == dirCP.realRoot, "invalid upload path") {
		return
	}
	if err := os.MkdirAll(dirCP.realPath, 0o755); err != nil {
		writeErr(w, 500, "failed to create directory: "+err.Error())
		return
	}
	dirCP, ok = s.wsResolveConfined(dirRel)
	dir := dirCP.realPath
	dirRel = s.wsRel(dir)
	if checkCond(w, 400, !ok || dir == dirCP.realRoot || dirRel == "", "invalid upload path") {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxChatUpload+chatUploadMultipartOverhead)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		var sizeErr *http.MaxBytesError
		if errors.As(err, &sizeErr) {
			writeErr(w, http.StatusRequestEntityTooLarge, chatUploadLimitMessage)
		} else {
			writeErr(w, 400, "failed to parse the upload: "+err.Error())
		}
		return
	}
	defer r.MultipartForm.RemoveAll()
	files := r.MultipartForm.File["file"]
	if checkCond(w, 400, len(files) == 0, "missing upload file (form field file)") {
		return
	}
	var totalSize int64
	for _, hdr := range files {
		totalSize += hdr.Size
	}
	if checkCond(w, http.StatusRequestEntityTooLarge, totalSize > maxChatUpload, chatUploadLimitMessage) {
		return
	}
	out := make([]chatAttachment, 0, len(files))
	for _, hdr := range files {
		name := filepath.Base(hdr.Filename)
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
			continue
		}
		dest, err := s.saveChatUploadFile(dir, dirRel, name, hdr)
		if err != nil {
			if errors.Is(err, errPathEscape) {
				writeErr(w, 400, "invalid upload path")
			} else {
				writeErr(w, 500, "Save failed: "+err.Error())
			}
			return
		}
		baseName := filepath.Base(dest)
		out = append(out, chatAttachment{baseName, "uploads/" + baseName, hdr.Size, dest})
	}
	writeJSON(w, 200, map[string]any{"attachments": out})
}

func (s *Server) saveChatUploadFile(dir, dirRel, name string, hdr *multipart.FileHeader) (string, error) {
	for range 64 {
		cand := uniqueUploadPath(dir, name)
		destCP, ok := s.wsResolveConfined(dirRel + "/" + filepath.Base(cand))
		if !ok || destCP.realPath == destCP.realRoot {
			return "", errPathEscape
		}
		if err := saveUploadExclusive(hdr, destCP.realPath); err == nil {
			return destCP.realPath, nil
		} else if !errors.Is(err, os.ErrExist) {
			return "", err
		}
	}
	return "", errors.New("could not allocate unique upload filename")
}

func saveUploadExclusive(hdr *multipart.FileHeader, dest string) error {
	src, err := hdr.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := openUploadFileExcl(dest)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, src)
	if err := firstErr(copyErr, out.Close()); err != nil {
		_ = os.Remove(dest)
		return err
	}
	return nil
}

// uniqueUploadPath avoids clobbering existing files or dangling symlinks (Lstat).
func uniqueUploadPath(dir, name string) string {
	dest := filepath.Join(dir, name)
	if _, err := os.Lstat(dest); os.IsNotExist(err) {
		return dest
	}
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 1; ; i++ {
		if cand := filepath.Join(dir, fmt.Sprintf("%s-%d%s", stem, i, ext)); true {
			if _, err := os.Lstat(cand); os.IsNotExist(err) {
				return cand
			}
		}
	}
}

func composeAgentMessage(msg string, atts []chatAttachment, baseDir string) string {
	if len(atts) == 0 {
		return msg
	}
	var b strings.Builder
	b.WriteString(msg + "\n\n[User-uploaded attachments] (absolute paths; use Read/Bash to view them):")
	for _, a := range atts {
		fmt.Fprintf(&b, "\n- %s (%s)", filepath.Join(baseDir, a.Path), humanBytes(a.Size))
	}
	return b.String()
}

func userActivityWithAttachments(worker, text string, atts []chatAttachment) db.Activity {
	a := db.Activity{Worker: worker, Kind: "user", Summary: text}
	if len(atts) > 0 {
		blob, _ := json.Marshal(map[string]any{"text": text, "attachments": atts})
		a.Detail = string(blob)
	}
	return a
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
