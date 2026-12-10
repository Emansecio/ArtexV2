package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path"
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
	baseSlash := path.Join(sub, id)
	var taskID int64
	if sub == "tasks" {
		t := s.m.ResolveTask(id)
		if checkCond(w, 404, t == nil, "task not found") || checkCond(w, http.StatusConflict, !s.engine.beginTaskOperation(t.ID), "Task is being deleted; cannot upload attachments") {
			return
		}
		defer s.engine.decInflight(t.ID)
		taskID, _ = strconv.ParseInt(t.ID, 10, 64)
		baseSlash = path.Join("tasks", strconv.FormatInt(taskID, 10), "main")
	}
	realWorkDir, err := resolveRealRoot(s.m.dir)
	if checkCond(w, 400, err != nil, "invalid upload path") {
		return
	}
	workRoot, err := os.OpenRoot(realWorkDir)
	if err != nil {
		writeErr(w, 500, "failed to open workspace root: "+safeFSErr(err))
		return
	}
	defer workRoot.Close()
	if checkCond(w, 400, baseSlash == "." || baseSlash == ".." || strings.HasPrefix(baseSlash, "../") || strings.HasPrefix(baseSlash, "/"), "invalid upload path") {
		return
	}
	if err := mkdirAllInRoot(workRoot, baseSlash, 0o755); err != nil {
		if errors.Is(err, errPathEscape) || isRootEscapeErr(err) {
			writeErr(w, 400, "invalid upload path")
		} else {
			writeErr(w, 500, "failed to create directory: "+safeFSErr(err))
		}
		return
	}
	if sub == "tasks" {
		agent.EnsureRunDir(realWorkDir, taskID, 0)
	} else if sub == "sessions" {
		agent.EnsureSessionDir(realWorkDir, id)
	}
	realBase := filepath.Join(realWorkDir, filepath.FromSlash(baseSlash))
	baseRoot, err := workRoot.OpenRoot(baseSlash)
	if err != nil {
		if isRootEscapeErr(err) {
			writeErr(w, 400, "invalid upload path")
		} else {
			writeErr(w, 500, "failed to open upload base: "+safeFSErr(err))
		}
		return
	}
	defer baseRoot.Close()
	if err := mkdirAllInRoot(baseRoot, "uploads", 0o755); err != nil {
		if errors.Is(err, errPathEscape) || isRootEscapeErr(err) {
			writeErr(w, 400, "invalid upload path")
		} else {
			writeErr(w, 500, "failed to create directory: "+safeFSErr(err))
		}
		return
	}
	uploadsRoot, err := baseRoot.OpenRoot("uploads")
	if err != nil {
		if isRootEscapeErr(err) {
			writeErr(w, 400, "invalid upload path")
		} else {
			writeErr(w, 500, "failed to open uploads directory: "+safeFSErr(err))
		}
		return
	}
	defer uploadsRoot.Close()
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
	uploadsDirAbs := filepath.Join(realBase, "uploads")
	for _, hdr := range files {
		name := filepath.Base(hdr.Filename)
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
			continue
		}
		baseName, err := saveChatUploadFile(uploadsRoot, name, hdr)
		if err != nil {
			if errors.Is(err, errPathEscape) || isRootEscapeErr(err) {
				writeErr(w, 400, "invalid upload path")
			} else {
				writeErr(w, 500, "Save failed: "+safeFSErr(err))
			}
			return
		}
		dest := filepath.Join(uploadsDirAbs, baseName)
		out = append(out, chatAttachment{baseName, "uploads/" + baseName, hdr.Size, dest})
	}
	writeJSON(w, 200, map[string]any{"attachments": out})
}

func saveChatUploadFile(uploadsRoot *os.Root, name string, hdr *multipart.FileHeader) (string, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return "", errPathEscape
	}
	for range 64 {
		cand := uniqueUploadNameInRoot(uploadsRoot, name)
		if err := saveUploadExclusiveInRoot(uploadsRoot, cand, hdr); err == nil {
			return cand, nil
		} else if errors.Is(err, os.ErrExist) {
			// If a symlink appeared at cand between Lstat and OpenFile, reject immediately.
			if fi, lerr := uploadsRoot.Lstat(cand); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
				return "", errPathEscape
			}
		} else {
			return "", err
		}
	}
	return "", errors.New("could not allocate unique upload filename")
}

func saveUploadExclusiveInRoot(uploadsRoot *os.Root, baseName string, hdr *multipart.FileHeader) error {
	src, err := hdr.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := uploadsRoot.OpenFile(baseName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, src)
	if err := firstErr(copyErr, out.Close()); err != nil {
		_ = uploadsRoot.Remove(baseName)
		return err
	}
	return nil
}

func uniqueUploadNameInRoot(uploadsRoot *os.Root, name string) string {
	return uniqueUploadName(name, func(cand string) bool {
		_, err := uploadsRoot.Lstat(cand)
		return os.IsNotExist(err)
	})
}

// uniqueUploadPath avoids clobbering existing files or dangling symlinks (Lstat).
func uniqueUploadPath(dir, name string) string {
	chosen := uniqueUploadName(name, func(cand string) bool {
		_, err := os.Lstat(filepath.Join(dir, cand))
		return os.IsNotExist(err)
	})
	return filepath.Join(dir, chosen)
}

func uniqueUploadName(name string, available func(string) bool) string {
	if available(name) {
		return name
	}
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 1; ; i++ {
		if cand := fmt.Sprintf("%s-%d%s", stem, i, ext); available(cand) {
			return cand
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
