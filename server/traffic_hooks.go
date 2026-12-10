package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/traffic/rewrite"
)

// Capture-proxy constrained Go tampering hooks (admin only, opt-in via ARTEX_TAMPER_HOOKS_ENABLED=1).

type tamperHookReq struct {
	Name     string           `json:"name"`
	Enabled  bool             `json:"enabled"`
	Phase    rewrite.Phase    `json:"phase"`
	Priority int              `json:"priority"`
	Matchers rewrite.Matchers `json:"matchers"`
	Source   string           `json:"source"`
	Note     string           `json:"note"`
}
type tamperHookMeta struct {
	Name         string           `json:"name"`
	Phase        string           `json:"phase"`
	Priority     int              `json:"priority"`
	Matchers     rewrite.Matchers `json:"matchers"`
	Source       string           `json:"source"`
	SourceSHA256 string           `json:"source_sha256"`
	Version      int              `json:"version"`
	Note         string           `json:"note"`
	CreatedAt    time.Time        `json:"created_at"`
}
type tamperHookDTO struct {
	ID      int64 `json:"id"`
	Enabled bool  `json:"enabled"`
	tamperHookMeta
	UpdatedAt time.Time          `json:"updated_at"`
	LoadError string             `json:"load_error,omitempty"`
	LastError *rewrite.LastError `json:"last_error,omitempty"`
}
type tamperHookVersionDTO struct {
	ID     int64 `json:"id"`
	HookID int64 `json:"hook_id"`
	tamperHookMeta
}
type tamperDryRunReq struct {
	HookID   int64            `json:"hook_id,omitempty"`
	Name     string           `json:"name,omitempty"`
	Phase    rewrite.Phase    `json:"phase,omitempty"`
	Matchers rewrite.Matchers `json:"matchers"`
	Source   string           `json:"source,omitempty"`
	Request  struct {
		Method  string              `json:"method"`
		URL     string              `json:"url"`
		Headers map[string][]string `json:"headers"`
		Body    string              `json:"body"`
	} `json:"request"`
	Response struct {
		Status  int                 `json:"status"`
		Headers map[string][]string `json:"headers"`
		Body    string              `json:"body"`
	} `json:"response"`
}

var errTamperHookInvalid = errors.New("invalid tampering hook")

func tamperHookInvalid(err error) error { return fmt.Errorf("%w: %v", errTamperHookInvalid, err) }
func tamperHookWriteErr(w http.ResponseWriter, err error) {
	writeMappedErr(w, err, 500, errRule{sql.ErrNoRows, 404, "tampering hook not found"}, errRule{db.ErrTaskScopedRule, 400, ""}, errRule{errTamperHookInvalid, 400, ""}, errRule{db.ErrTrafficTamperHookLimit, 400, ""}, errRule{db.ErrTrafficTamperHookEnabledLimit, 400, ""})
}
func decodeTamperHookRow(row db.TrafficTamperHook) (traffic.HookDef, error) {
	var m rewrite.Matchers
	if len(row.Matchers) > 0 {
		if err := json.Unmarshal(row.Matchers, &m); err != nil {
			return traffic.HookDef{}, err
		}
	}
	return traffic.HookDef{ID: row.ID, Name: row.Name, Enabled: row.Enabled, Phase: rewrite.Phase(row.Phase), Priority: row.Priority, Matchers: m, Source: row.Source, SourceSHA256: row.SourceSHA256, Version: row.Version, Note: row.Note}, nil
}
func (m *Manager) tamperHookDTO(row db.TrafficTamperHook) tamperHookDTO {
	var matchers rewrite.Matchers
	_ = json.Unmarshal(row.Matchers, &matchers)
	out := tamperHookDTO{
		ID: row.ID, Enabled: row.Enabled, UpdatedAt: row.UpdatedAt,
		tamperHookMeta: tamperHookMeta{Name: row.Name, Phase: row.Phase, Priority: row.Priority, Matchers: matchers, Source: row.Source, SourceSHA256: row.SourceSHA256, Version: row.Version, Note: row.Note, CreatedAt: row.CreatedAt},
	}
	m.hookMu.Lock()
	out.LoadError = m.hookLoadErrs[row.ID]
	m.hookMu.Unlock()
	if hs := m.hookSet.Load(); hs != nil {
		out.LastError = hs.LastError(row.ID)
	}
	return out
}

func (m *Manager) reloadTamperHooks() {
	m.hookMu.Lock()
	defer m.hookMu.Unlock()
	if !traffic.TamperHooksEnabledFromEnv() {
		m.hookLoadErrs = nil
		m.hookSet.Store(nil)
		if m.traffic != nil {
			m.traffic.SetTamperHooks(nil)
		}
		return
	}
	rows, err := m.pg.ListTrafficTamperHooks()
	if err != nil {
		log.Printf("[traffic] tampering hooks not reloaded: %v", err)
		return
	}
	defs, decodeErrs := make([]traffic.HookDef, 0, len(rows)), map[int64]string{}
	for _, row := range rows {
		if d, err := decodeTamperHookRow(row); err != nil {
			if row.Enabled {
				decodeErrs[row.ID] = "the stored hook cannot be decoded"
			}
		} else {
			defs = append(defs, d)
		}
	}
	hs, loadErrs := traffic.CompileHooks(defs, db.TrafficTraceKey())
	if hs != nil {
		hs.OnCircuitTrip(func(notice traffic.HookTripNotice) {
			log.Printf("[traffic] global %s", notice.Message)
		})
	}
	for id, msg := range decodeErrs {
		loadErrs[id] = msg
	}
	for id, msg := range loadErrs {
		log.Printf("[traffic] tampering hook %d not loaded: %s", id, msg)
	}
	m.hookLoadErrs = loadErrs
	m.hookSet.Store(hs)
	if m.traffic != nil {
		m.traffic.SetTamperHooks(hs)
	}
}

func (req tamperHookReq) toDBRow(enabled bool) db.TrafficTamperHook {
	matchersJSON, _ := json.Marshal(req.Matchers)
	return db.TrafficTamperHook{Name: req.Name, Enabled: enabled, Phase: string(req.Phase), Priority: req.Priority, Matchers: matchersJSON, Source: req.Source, Note: req.Note}
}
func (req tamperHookReq) validate(w http.ResponseWriter, id int64, enabled bool) bool {
	if err := traffic.ValidateHookDef(traffic.HookDef{ID: id, Name: req.Name, Enabled: enabled, Phase: req.Phase, Priority: req.Priority, Matchers: req.Matchers, Source: req.Source, Note: req.Note}); err != nil {
		tamperHookWriteErr(w, tamperHookInvalid(err))
		return false
	}
	return true
}
func (s *Server) finishTamperHookWrite(w http.ResponseWriter, row db.TrafficTamperHook, err error) {
	if err != nil {
		tamperHookWriteErr(w, err)
		return
	}
	s.m.reloadTamperHooks()
	writeJSON(w, 200, s.m.tamperHookDTO(row))
}

func (s *Server) tamperListHooks(w http.ResponseWriter, _ *http.Request) {
	if pg := s.pg(w); pg != nil {
		if rows, err := pg.ListTrafficTamperHooks(); !checkErr(w, err) {
			writeJSON(w, 200, map[string]any{"hooks": mapSlice(rows, s.m.tamperHookDTO), "enabled_by_env": traffic.TamperHooksEnabledFromEnv()})
		}
	}
}
func (s *Server) tamperCreateHook(w http.ResponseWriter, r *http.Request) {
	if pg, req, ok := pgDecode[tamperHookReq](s, w, r, 0); ok && req.validate(w, 0, false) {
		row, err := pg.CreateTrafficTamperHook(req.toDBRow(false))
		s.finishTamperHookWrite(w, row, err)
	}
}
func (s *Server) tamperUpdateHook(w http.ResponseWriter, r *http.Request) {
	if pg, id, req, ok := pgIDDecode[tamperHookReq](s, w, r, "id", "invalid hook id", true, 0); ok && req.validate(w, id, req.Enabled) {
		row, err := pg.UpdateTrafficTamperHook(id, func(db.TrafficTamperHook) (db.TrafficTamperHook, error) { return req.toDBRow(req.Enabled), nil })
		s.finishTamperHookWrite(w, row, err)
	}
}
func (s *Server) tamperDeleteHook(w http.ResponseWriter, r *http.Request) {
	if pg, id, ok := s.pgAndID(w, r, "id", "invalid hook id", true); ok {
		if err := pg.DeleteTrafficTamperHook(id); err != nil {
			tamperHookWriteErr(w, err)
		} else {
			s.m.reloadTamperHooks()
			writeJSON(w, 200, map[string]any{"deleted": true})
		}
	}
}
func (s *Server) tamperToggleHook(w http.ResponseWriter, r *http.Request) {
	if pg, id, body, ok := pgIDDecode[toggleEnabledReq](s, w, r, "id", "invalid hook id", true, 0); ok {
		if err := pg.ToggleTrafficTamperHook(id, body.Enabled); err != nil {
			tamperHookWriteErr(w, err)
			return
		}
		row, err := pg.GetTrafficTamperHook(id)
		s.finishTamperHookWrite(w, row, err)
	}
}
func (s *Server) tamperListHookVersions(w http.ResponseWriter, r *http.Request) {
	if pg, id, ok := s.pgAndID(w, r, "id", "invalid hook id", true); ok {
		if _, err := pg.GetTrafficTamperHook(id); err != nil {
			tamperHookWriteErr(w, err)
			return
		}
		if vers, err := pg.ListTrafficTamperHookVersions(id); !checkErr(w, err) {
			writeJSON(w, 200, map[string]any{"versions": mapSlice(vers, func(v db.TrafficTamperHookVersion) tamperHookVersionDTO {
				var m rewrite.Matchers
				_ = json.Unmarshal(v.Matchers, &m)
				return tamperHookVersionDTO{ID: v.ID, HookID: v.HookID, tamperHookMeta: tamperHookMeta{Name: v.Name, Phase: v.Phase, Priority: v.Priority, Matchers: m, Source: v.Source, SourceSHA256: v.SourceSHA256, Version: v.Version, Note: v.Note, CreatedAt: v.CreatedAt}}
			})})
		}
	}
}
func (s *Server) tamperRollbackHook(w http.ResponseWriter, r *http.Request) {
	if pg, id, body, ok := pgIDDecode[struct {
		Version int `json:"version"`
	}](s, w, r, "id", "invalid hook id", true, 0); ok && !checkCond(w, 400, body.Version <= 0, "version must be > 0") {
		row, err := pg.RollbackTrafficTamperHook(id, body.Version)
		s.finishTamperHookWrite(w, row, err)
	}
}

func canonicalHeaders(src map[string][]string) http.Header {
	h := http.Header{}
	for k, vs := range src {
		h[http.CanonicalHeaderKey(k)] = append([]string(nil), vs...)
	}
	return h
}

func (s *Server) tamperDryRunHook(w http.ResponseWriter, r *http.Request) {
	pg, req, ok := pgDecode[tamperDryRunReq](s, w, r, 0)
	if !ok {
		return
	}
	var def traffic.HookDef
	if req.HookID > 0 {
		row, err := pg.GetTrafficTamperHook(req.HookID)
		if err != nil {
			tamperHookWriteErr(w, err)
			return
		}
		if def, err = decodeTamperHookRow(row); checkCond(w, 400, err != nil, "stored hook cannot be decoded") {
			return
		}
	} else {
		def = traffic.HookDef{Name: firstNonEmpty(req.Name, "dry-run"), Phase: req.Phase, Matchers: req.Matchers, Source: req.Source, Version: 1}
	}
	u, err := url.Parse(firstNonEmpty(req.Request.URL, "https://example.test/"))
	if err != nil {
		writeErr(w, 400, "invalid request.url: "+err.Error())
		return
	}
	status := req.Response.Status
	if status == 0 {
		status = http.StatusOK
	}
	res, err := traffic.DryRunHook(def, rewrite.Input{
		Request:  rewrite.Request{Method: firstNonEmpty(req.Request.Method, http.MethodGet), URL: u, Header: canonicalHeaders(req.Request.Headers), Body: []byte(req.Request.Body)},
		Response: rewrite.Response{Status: status, Header: canonicalHeaders(req.Response.Headers), Body: []byte(req.Response.Body)},
	}, db.TrafficTraceKey())
	if err != nil {
		tamperHookWriteErr(w, tamperHookInvalid(err))
		return
	}
	writeJSON(w, 200, map[string]any{
		"changed": res.Changed, "lines": res.Lines,
		"request":  map[string]any{"method": res.Request.Method, "url": res.Request.URL.String(), "headers": res.Request.Header, "body": string(res.Request.Body)},
		"response": map[string]any{"status": res.Response.Status, "headers": res.Response.Header, "body": string(res.Response.Body)},
	})
}
