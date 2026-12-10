package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) evidenceStore() *evidence.Store {
	return evidence.New(s.m.pg, s.m.traffic, filepath.Join(s.m.dir, "evidence"))
}

// One-time upgrade adding optional evidence properties while preserving user edits and bindings.
func (s *Server) seedFindingTrafficTools() {
	const flag = "finding_traffic_tools_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	for _, spec := range [][2]string{{"report_finding", "traffic_refs"}, {"update_finding_report", "evidence_version"}} {
		var schema any
		if spec[0] == "update_finding_report" {
			schema = s.toolUpdateFindingReport().InputSchema()
		} else {
			for _, seed := range agent.BuiltinToolSeeds() {
				if seed.Key == spec[0] {
					schema = seed.Schema
					break
				}
			}
		}
		raw, err := json.Marshal(schema)
		if err != nil {
			log.Printf("[evidence] tool schema: %v", err)
			return
		}
		var obj, props map[string]json.RawMessage
		if json.Unmarshal(raw, &obj) != nil || json.Unmarshal(obj["properties"], &props) != nil || len(props[spec[1]]) == 0 {
			return
		}
		if _, err = s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties',$2::text],$3::jsonb,true),updated_at=now() WHERE key=$1 AND system AND NOT(COALESCE(schema->'properties','{}'::jsonb) ? $2)`, spec[0], spec[1], string(props[spec[1]])); err != nil {
			log.Printf("[evidence] upgrade tool %s: %v", spec[0], err)
			return
		}
	}
	if reporter, _ := s.m.pg.GetAgentByKey("reporter"); reporter != nil && s.m.pg.AddAgentToToolBinding("reporter", []string{"get_finding_traffic"}) != nil {
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
	s.m.pg.InvalidateToolCache()
}

func (s *Server) registerFindingTraffic(mux *http.ServeMux) {
	base := "/api/exploration/findings/{id}/traffic"
	for pattern, h := range map[string]http.HandlerFunc{
		"GET " + base: s.getFindingTraffic, "POST " + base: s.bindFindingTraffic, "PUT " + base + "/order": s.editFindingTraffic,
		"PATCH " + base + "/{binding_id}": s.editFindingTraffic, "DELETE " + base + "/{binding_id}": s.editFindingTraffic,
		"GET " + base + "/{binding_id}": s.getFindingTrafficDetail, "GET " + base + "/{binding_id}/body": s.getFindingTrafficBody,
		"GET /api/exploration/findings/{id}/screenshots":                    s.listFindingScreenshots,
		"POST /api/exploration/findings/{id}/screenshots":                   s.attachFindingScreenshot,
		"GET /api/exploration/findings/{id}/screenshots/{binding_id}/image": s.getFindingScreenshotImage,
		"DELETE /api/exploration/findings/{id}/screenshots/{binding_id}":    s.deleteFindingScreenshot,
	} {
		mux.HandleFunc(pattern, h)
	}
}
func evidenceError(w http.ResponseWriter, err error) {
	writeMappedErr(w, err, http.StatusUnprocessableEntity, errRule{db.ErrFindingNotFound, 404, ""}, errRule{db.ErrEvidenceNotFound, 404, ""}, errRule{db.ErrEvidenceConflict, 409, ""}, errRule{db.ErrTaskArchiveState, 409, ""})
}
func writeEvidenceOrErr(w http.ResponseWriter, v any, err error) {
	if err != nil {
		evidenceError(w, err)
	} else {
		writeJSON(w, 200, v)
	}
}

func (s *Server) findingTrafficAccess(w http.ResponseWriter, r *http.Request, write bool) (int64, bool) {
	id, ok := pathInt(r, "id")
	if checkCond(w, 400, !ok || id <= 0, "invalid finding id") {
		return 0, false
	}
	f, err := s.m.pg.GetFinding(id)
	if !checkFound(w, f, err, "finding not found") {
		return 0, false
	}
	if taskID := r.URL.Query().Get("context_task"); taskID != "" {
		task := s.m.ResolveTask(taskID)
		if checkCond(w, 404, task == nil, "context task not found") {
			return 0, false
		}
		_, inherited, allowed := findingProvenanceInTask(task, f.TaskID)
		if checkCond(w, 404, !allowed, "finding not available in task context") || checkCond(w, 403, write && inherited, "inherited findings are read-only; modify them in the source task") {
			return 0, false
		}
	}
	return id, true
}
func (s *Server) findingTrafficBinding(w http.ResponseWriter, r *http.Request) (*evidence.Store, *db.FindingTrafficBinding, int64, bool) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return nil, nil, 0, false
	}
	bid, ok := pathInt(r, "binding_id")
	if checkCond(w, 400, !ok || bid <= 0, "invalid binding id") {
		return nil, nil, 0, false
	}
	store := s.evidenceStore()
	b, err := store.Binding(r.Context(), id, bid)
	if err != nil {
		evidenceError(w, err)
		return nil, nil, 0, false
	}
	return store, &b, bid, true
}
func trafficSummary(in *db.FindingTraffic) *db.FindingTraffic {
	out := *in
	out.Bindings = append([]db.FindingTrafficBinding{}, in.Bindings...)
	for i := range out.Bindings {
		out.Bindings[i].Snapshot.ReqHead, out.Bindings[i].Snapshot.RespHead = "", ""
	}
	return &out
}

type findingTrafficHTTPResponse struct {
	*db.FindingTraffic
	Reproducers []DeterministicReproducer `json:"reproducers,omitempty"`
}

func (s *Server) findingTrafficResponse(out *db.FindingTraffic) findingTrafficHTTPResponse {
	var repros []DeterministicReproducer
	if out != nil && len(out.Bindings) > 0 {
		repros = RenderFindingReproducers(s.evidenceStore(), out.Bindings, 3)
	}
	return findingTrafficHTTPResponse{
		FindingTraffic: trafficSummary(out),
		Reproducers:    repros,
	}
}

func (s *Server) getFindingTraffic(w http.ResponseWriter, r *http.Request) {
	if id, ok := s.findingTrafficAccess(w, r, false); ok {
		if out, err := s.m.pg.GetFindingTraffic(r.Context(), id); err != nil {
			evidenceError(w, err)
		} else {
			writeJSON(w, 200, s.findingTrafficResponse(out))
		}
	}
}
func hasProofOrVerificationRef(refs []db.TrafficRef) bool {
	for _, r := range refs {
		role := strings.ToLower(strings.TrimSpace(r.Role))
		if role == "proof" || role == "verification" {
			return true
		}
	}
	return false
}

func (s *Server) bindFindingTraffic(w http.ResponseWriter, r *http.Request) {
	if id, ok := s.findingTrafficAccess(w, r, true); ok {
		var body struct {
			Refs []db.TrafficRef `json:"traffic_refs"`
		}
		if checkCond(w, 400, json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body) != nil, "invalid body") || checkCond(w, 400, len(body.Refs) == 0, "no traffic selected") {
			return
		}
		var beforeVer int64 = -1
		if cur, gErr := s.m.pg.GetFinding(id); gErr == nil && cur != nil {
			beforeVer = cur.EvidenceVersion
		}
		if out, err := s.evidenceStore().Bind(r.Context(), id, body.Refs); err != nil {
			evidenceError(w, err)
		} else {
			if hasProofOrVerificationRef(body.Refs) && (beforeVer < 0 || out.Version > beforeVer) {
				s.enqueueFindingReverificationOnBind(id)
			}
			writeJSON(w, 200, s.findingTrafficResponse(out))
		}
	}
}
func (s *Server) editFindingTraffic(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Version *int64   `json:"version"`
		Role    *string  `json:"role"`
		Note    *string  `json:"note"`
		Order   []string `json:"binding_ids"`
	}
	if checkCond(w, 400, json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body) != nil || body.Version == nil, "version and a valid request body are required") {
		return
	}
	var order []int64
	var bindingID int64
	if r.Method == http.MethodPut {
		if checkCond(w, 400, body.Order == nil, "binding_ids is required") {
			return
		}
		order = make([]int64, 0, len(body.Order))
		for _, raw := range body.Order {
			v, err := strconv.ParseInt(raw, 10, 64)
			if checkCond(w, 400, err != nil || v <= 0, "invalid binding id") {
				return
			}
			order = append(order, v)
		}
	} else if bindingID, ok = pathInt(r, "binding_id"); checkCond(w, 400, !ok || bindingID <= 0, "invalid binding id") {
		return
	}
	if err := s.m.pg.EditFindingTraffic(r.Context(), id, bindingID, *body.Version, body.Role, body.Note, r.Method == http.MethodDelete, order); err != nil {
		evidenceError(w, err)
		return
	}
	if r.Method == http.MethodPatch && body.Role != nil {
		role := strings.ToLower(strings.TrimSpace(*body.Role))
		if role == "proof" || role == "verification" {
			s.enqueueFindingReverificationOnBind(id)
		}
	}
	s.getFindingTraffic(w, r)
}

type evidencePreview struct {
	Content    string `json:"content"`
	Offset     int64  `json:"offset"`
	Total      int64  `json:"total"`
	NextOffset int64  `json:"next_offset"`
	Truncated  bool   `json:"truncated"`
	Binary     bool   `json:"binary"`
}

func readEvidencePreview(store *evidence.Store, snapshot db.TrafficEvidenceSnapshot, side string, offset, length int64) (out evidencePreview, err error) {
	if offset < 0 || length < 0 {
		return out, errors.New("offset / length must not be negative")
	}
	if length == 0 || length > 8192 {
		length = 8192
	}
	f, total, err := store.OpenBody(snapshot, side)
	if err != nil {
		return out, err
	}
	defer f.Close()
	if offset > total {
		return out, errors.New("offset exceeds the body length")
	}
	if _, err = f.Seek(offset, io.SeekStart); err != nil {
		return out, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, length))
	if err != nil {
		return out, err
	}
	if offset+int64(len(raw)) < total && len(raw) >= utf8.UTFMax {
		start := len(raw) - 1
		for start > 0 && raw[start]&0xc0 == 0x80 {
			start--
		}
		if !utf8.FullRune(raw[start:]) {
			raw = raw[:start]
		}
	}
	out = evidencePreview{Offset: offset, Total: total, NextOffset: offset + int64(len(raw)), Truncated: offset+int64(len(raw)) < total, Binary: bytes.IndexByte(raw, 0) >= 0 || (offset == 0 && !utf8.Valid(raw))}
	if out.Binary {
		out.Content = fmt.Sprintf("[binary body, %d bytes; download to view]", total)
	} else {
		out.Content = string(bytes.ToValidUTF8(raw, []byte("")))
	}
	return out, nil
}

func (s *Server) getFindingTrafficDetail(w http.ResponseWriter, r *http.Request) {
	if store, b, _, ok := s.findingTrafficBinding(w, r); ok {
		req, err := readEvidencePreview(store, b.Snapshot, "request", 0, 8192)
		if err != nil {
			evidenceError(w, err)
			return
		}
		resp, err := readEvidencePreview(store, b.Snapshot, "response", 0, 8192)
		repro := RenderDeterministicReproducer(store, *b)
		writeEvidenceOrErr(w, map[string]any{"binding": b, "request": req, "response": resp, "reproducer": repro}, err)
	}
}
func (s *Server) getFindingTrafficBody(w http.ResponseWriter, r *http.Request) {
	store, b, bid, ok := s.findingTrafficBinding(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	side := q.Get("side")
	if q.Get("download") == "1" {
		f, length, err := store.OpenBody(b.Snapshot, side)
		if err != nil {
			evidenceError(w, err)
			return
		}
		defer f.Close()
		h := w.Header()
		h.Set("Content-Type", "application/octet-stream")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"evidence-%d-%s.bin\"", bid, side))
		h.Set("Content-Length", strconv.FormatInt(length, 10))
		_, _ = io.Copy(w, f)
		return
	}
	offset, length := int64(0), int64(8192)
	for name, dst := range map[string]*int64{"offset": &offset, "length": &length} {
		if raw := q.Get(name); raw != "" {
			v, err := strconv.ParseInt(raw, 10, 64)
			if err != nil {
				evidenceError(w, err)
				return
			}
			*dst = v
		}
	}
	preview, err := readEvidencePreview(store, b.Snapshot, side, offset, length)
	writeEvidenceOrErr(w, preview, err)
}

func (s *Server) toolGetFindingTraffic() actool.CoreTool {
	return roTool("get_finding_traffic", "Read the real traffic evidence already bound to a finding; does not depend on the capture switch. finding_id is the standalone finding record ID returned by report_finding JSON (not the exploration node ID on the first line). First call without binding_id to get the list, its version, and sanitized deterministic `reproducers` (up to 3 prioritized curl + RawHTTP reproductions); an empty list is normal — for non-HTTP findings such as TCP, or when nothing was captured, reports can still be written from text/command evidence and binding is not mandatory. When bindings exist, read the body in segments by binding_id, side (request/response), and offset (also returns a single `reproducer`). When writing the report, pass the version you read as evidence_version to update_finding_report, whose finding_id is still the exploration node ID.",
		objSchema(map[string]any{"finding_id": strParam("standalone finding record ID"), "binding_id": strParam("binding ID from the list; omit to return the list"), "side": strParam("request or response, default response"), "offset": map[string]any{"type": "integer"}, "length": map[string]any{"type": "integer"}}, "finding_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID      json.RawMessage `json:"finding_id"`
				BindingID      json.RawMessage `json:"binding_id"`
				Side           string          `json:"side"`
				Offset, Length int64
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			id, bid := parseProfileID(a.FindingID), parseProfileID(a.BindingID)
			if err := s.agentFindingTrafficAccess(ctx, id, false); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(a.BindingID) == 0 {
				list, err := s.m.pg.GetFindingTraffic(ctx, id)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				repros := RenderFindingReproducers(s.evidenceStore(), list.Bindings, 3)
				summary := trafficSummary(list)
				return jsonResult(map[string]any{
					"finding_id":     strconv.FormatInt(summary.FindingID, 10),
					"version":        summary.Version,
					"report_version": summary.ReportVersion,
					"bindings":       summary.Bindings,
					"reproducers":    repros,
				})
			}
			side, store := firstNonEmpty(a.Side, "response"), s.evidenceStore()
			b, err := store.Binding(ctx, id, bid)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			preview, err := readEvidencePreview(store, b.Snapshot, side, a.Offset, a.Length)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			head := b.Snapshot.ReqHead
			if side == "response" {
				head = b.Snapshot.RespHead
			}
			repro := RenderDeterministicReproducer(store, b)
			return jsonResult(map[string]any{"binding_id": strconv.FormatInt(bid, 10), "head": head, "body": preview, "reproducer": repro})
		})
}

func (s *Server) resolveTaskScreenshotFile(ctx context.Context, findingID int64, rawPath string) ([]byte, error) {
	if s == nil || s.m == nil || s.m.dir == "" {
		return nil, errors.New("data directory not configured")
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil {
		return nil, err
	}
	if f == nil {
		return nil, db.ErrFindingNotFound
	}
	var allowedRoots []string
	dataRoot, err := filepath.Abs(s.m.dir)
	if err != nil {
		return nil, err
	}
	if realData, err := filepath.EvalSymlinks(dataRoot); err == nil {
		dataRoot = realData
	}
	if f.TaskID != nil && *f.TaskID > 0 {
		taskRoot := filepath.Join(dataRoot, "tasks", strconv.FormatInt(*f.TaskID, 10))
		allowedRoots = append(allowedRoots,
			filepath.Join(taskRoot, "browser-out"),
			filepath.Join(taskRoot, "artifacts"),
			filepath.Join(taskRoot, "evidence"),
			filepath.Join(taskRoot, "uploads"),
		)
	}
	if ri := agent.RunInfoFrom(ctx); ri.TaskID > 0 {
		taskRoot := filepath.Join(dataRoot, "tasks", strconv.FormatInt(ri.TaskID, 10))
		allowedRoots = append(allowedRoots,
			filepath.Join(taskRoot, "browser-out"),
			filepath.Join(taskRoot, "artifacts"),
			filepath.Join(taskRoot, "evidence"),
			filepath.Join(taskRoot, "uploads"),
		)
	}
	if len(allowedRoots) == 0 {
		return nil, errors.New("image_path requires a task-scoped finding")
	}
	cleaned := filepath.Clean(strings.TrimSpace(rawPath))
	if cleaned == "" || cleaned == "." {
		return nil, errors.New("image_path is empty")
	}
	var candPaths []string
	if filepath.IsAbs(cleaned) {
		candPaths = []string{cleaned}
	} else {
		for _, root := range allowedRoots {
			candPaths = append(candPaths, filepath.Join(root, cleaned))
		}
		if f.TaskID != nil && *f.TaskID > 0 {
			candPaths = append(candPaths, filepath.Join(dataRoot, "tasks", strconv.FormatInt(*f.TaskID, 10), cleaned))
		}
	}
	for _, cand := range candPaths {
		abs, err := filepath.Abs(cand)
		if err != nil {
			continue
		}
		realPath, err := filepath.EvalSymlinks(abs)
		if err != nil {
			continue
		}
		withinRoot := false
		for _, root := range allowedRoots {
			rel, rerr := filepath.Rel(root, realPath)
			if rerr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				withinRoot = true
				break
			}
		}
		if !withinRoot {
			continue
		}
		st, err := os.Stat(realPath)
		if err != nil || st.IsDir() {
			continue
		}
		if st.Size() > evidence.MaxScreenshotBytes {
			return nil, evidence.ErrScreenshotTooBig
		}
		return os.ReadFile(realPath)
	}
	return nil, errors.New("image_path not found inside task browser-out/artifacts/evidence/uploads directory")
}

func (s *Server) toolBindFindingScreenshot() actool.CoreTool {
	return wrTool("bind_finding_screenshot",
		"Attach a PNG, JPEG, or WEBP screenshot as complementary visual evidence to a finding (finding_id is the standalone finding record ID). Screenshots are strictly untrusted visual context and never substitute for S1 HTTP/traffic proof. Supply either image_path (relative or absolute path inside the task browser-out/artifacts/evidence/uploads directory) or image_base64.",
		objSchema(map[string]any{
			"finding_id":   strParam("standalone finding record ID"),
			"image_path":   strParam("screenshot file path under the task's browser-out, artifacts, evidence, or uploads directory"),
			"image_base64": strParam("base64-encoded PNG/JPEG/WEBP image bytes (alternative to image_path)"),
			"mime_type":    strParam("optional image MIME type: image/png, image/jpeg, or image/webp"),
			"caption":      strParam("short description of what the screenshot shows"),
			"metadata":     map[string]any{"type": "object", "description": "optional metadata (url, viewport, etc.)"},
		}, "finding_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID   json.RawMessage `json:"finding_id"`
				ImagePath   string          `json:"image_path"`
				ImageBase64 string          `json:"image_base64"`
				MimeType    string          `json:"mime_type"`
				Caption     string          `json:"caption"`
				Metadata    map[string]any  `json:"metadata"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			id := parseProfileID(a.FindingID)
			if err := s.agentFindingTrafficAccess(ctx, id, true); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var imgBytes []byte
			switch {
			case strings.TrimSpace(a.ImageBase64) != "":
				rawB64 := strings.TrimSpace(a.ImageBase64)
				if idx := strings.Index(rawB64, ","); strings.HasPrefix(rawB64, "data:") && idx > 0 {
					rawB64 = rawB64[idx+1:]
				}
				dec, err := base64.StdEncoding.DecodeString(rawB64)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("invalid image_base64: %v", err)), nil
				}
				imgBytes = dec
			case strings.TrimSpace(a.ImagePath) != "":
				dec, err := s.resolveTaskScreenshotFile(ctx, id, a.ImagePath)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				imgBytes = dec
			default:
				return actool.Errorf("provide image_path or image_base64"), nil
			}
			binding, err := s.evidenceStore().AttachScreenshot(ctx, id, bytes.NewReader(imgBytes), a.MimeType, a.Caption, a.Metadata)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"binding":           binding,
				"trust_level":       ScreenshotTrustLevel,
				"replaces_s1_proof": false,
			})
		})
}

func (s *Server) listFindingScreenshots(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	list, err := s.m.pg.FindingScreenshots(r.Context(), id)
	if err != nil {
		evidenceError(w, err)
		return
	}
	writeJSON(w, 200, BuildFindingScreenshotManifest(id, list))
}

func (s *Server) attachFindingScreenshot(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	var imgBytes []byte
	var mimeType, caption string
	var metadata map[string]any
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(evidence.MaxScreenshotBytes + (1 << 20)); err != nil {
			writeErr(w, 400, "invalid multipart upload")
			return
		}
		file, hdr, err := r.FormFile("file")
		if err != nil {
			writeErr(w, 400, "file field is required")
			return
		}
		defer file.Close()
		raw, err := io.ReadAll(io.LimitReader(file, evidence.MaxScreenshotBytes+1))
		if err != nil {
			writeErr(w, 400, "failed to read screenshot upload")
			return
		}
		imgBytes = raw
		mimeType = strings.TrimSpace(r.FormValue("mime_type"))
		if mimeType == "" && hdr != nil {
			mimeType = strings.TrimSpace(hdr.Header.Get("Content-Type"))
		}
		caption = r.FormValue("caption")
		if rawMeta := strings.TrimSpace(r.FormValue("metadata")); rawMeta != "" {
			_ = json.Unmarshal([]byte(rawMeta), &metadata)
		}
	} else {
		var body struct {
			ImageBase64 string         `json:"image_base64"`
			MimeType    string         `json:"mime_type"`
			Caption     string         `json:"caption"`
			Metadata    map[string]any `json:"metadata"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, evidence.MaxScreenshotBytes*2)).Decode(&body) != nil {
			writeErr(w, 400, "invalid body")
			return
		}
		rawB64 := strings.TrimSpace(body.ImageBase64)
		if rawB64 == "" {
			writeErr(w, 400, "image_base64 is required")
			return
		}
		if idx := strings.Index(rawB64, ","); strings.HasPrefix(rawB64, "data:") && idx > 0 {
			rawB64 = rawB64[idx+1:]
		}
		dec, err := base64.StdEncoding.DecodeString(rawB64)
		if err != nil {
			writeErr(w, 400, "invalid image_base64")
			return
		}
		imgBytes, mimeType, caption, metadata = dec, body.MimeType, body.Caption, body.Metadata
	}
	binding, err := s.evidenceStore().AttachScreenshot(r.Context(), id, bytes.NewReader(imgBytes), mimeType, caption, metadata)
	if err != nil {
		evidenceError(w, err)
		return
	}
	writeJSON(w, 201, map[string]any{
		"binding":           binding,
		"trust_level":       ScreenshotTrustLevel,
		"replaces_s1_proof": false,
	})
}

func (s *Server) getFindingScreenshotImage(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	bid, ok := pathInt(r, "binding_id")
	if checkCond(w, 400, !ok || bid <= 0, "invalid binding id") {
		return
	}
	list, err := s.m.pg.FindingScreenshots(r.Context(), id)
	if err != nil {
		evidenceError(w, err)
		return
	}
	var target *db.FindingScreenshotBinding
	for i := range list {
		if list[i].ID == bid {
			target = &list[i]
			break
		}
	}
	if target == nil {
		evidenceError(w, db.ErrScreenshotNotFound)
		return
	}
	f, length, err := s.evidenceStore().OpenScreenshot(*target)
	if err != nil {
		evidenceError(w, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", target.MimeType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
	_, _ = io.Copy(w, f)
}

func (s *Server) deleteFindingScreenshot(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	bid, ok := pathInt(r, "binding_id")
	if checkCond(w, 400, !ok || bid <= 0, "invalid binding id") {
		return
	}
	if err := s.m.pg.DeleteFindingScreenshot(r.Context(), id, bid); err != nil {
		evidenceError(w, err)
		return
	}
	writeOK(w)
}
