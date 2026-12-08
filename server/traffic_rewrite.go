package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic/rewrite"
)

// Capture-proxy rewrite rules (admin only); sensitive action values are masked on read.

type rewriteActionDTO struct {
	Type      string  `json:"type"`
	Name      string  `json:"name,omitempty"`
	Regex     string  `json:"regex,omitempty"`
	Value     *string `json:"value,omitempty"`
	Sensitive bool    `json:"sensitive,omitempty"`
	ValueSet  bool    `json:"value_set,omitempty"`
}

type rewriteRuleReq struct {
	Name     string             `json:"name"`
	Enabled  bool               `json:"enabled"`
	Phase    rewrite.Phase      `json:"phase"`
	Priority int                `json:"priority"`
	Matchers rewrite.Matchers   `json:"matchers"`
	Actions  []rewriteActionDTO `json:"actions"`
	Note     string             `json:"note"`
}

type rewriteRuleDTO struct {
	ID        int64              `json:"id"`
	Name      string             `json:"name"`
	Enabled   bool               `json:"enabled"`
	Phase     string             `json:"phase"`
	Priority  int                `json:"priority"`
	Matchers  rewrite.Matchers   `json:"matchers"`
	Actions   []rewriteActionDTO `json:"actions"`
	Note      string             `json:"note"`
	CreatedAt time.Time          `json:"created_at"`
	UpdatedAt time.Time          `json:"updated_at"`
	LoadError string             `json:"load_error,omitempty"`
	LastError *rewrite.LastError `json:"last_error,omitempty"`
}

var errRewriteInvalid = errors.New("invalid rewrite rule")

const rewriteUndecodable = "the stored rule cannot be decoded"

func decodeRewriteRule(row db.TrafficRewriteRule) (rewrite.Rule, error) {
	r := rewrite.Rule{ID: row.ID, Name: row.Name, Enabled: row.Enabled, Phase: rewrite.Phase(row.Phase), Priority: row.Priority, Note: row.Note}
	if err := json.Unmarshal(row.Matchers, &r.Matchers); err != nil {
		return r, err
	}
	return r, json.Unmarshal(row.Actions, &r.Actions)
}

func encodeRewriteRule(r rewrite.Rule) db.TrafficRewriteRule {
	matchers, _ := json.Marshal(r.Matchers)
	actions, _ := json.Marshal(r.Actions)
	return db.TrafficRewriteRule{Name: r.Name, Enabled: r.Enabled, Phase: string(r.Phase), Priority: r.Priority, Matchers: matchers, Actions: actions, Note: r.Note}
}

// Builds a rule from a request; refuses keeping a stored secret if the host matcher changes.
func (req rewriteRuleReq) rule(stored *rewrite.Rule) (rewrite.Rule, error) {
	r := rewrite.Rule{Name: req.Name, Enabled: req.Enabled, Phase: req.Phase, Priority: req.Priority, Matchers: req.Matchers, Note: req.Note}
	kept := false
	for i, a := range req.Actions {
		out := rewrite.Action{Type: a.Type, Name: a.Name, Regex: a.Regex, Sensitive: a.Sensitive}
		switch {
		case a.Value != nil:
			out.Value = *a.Value
		case a.Sensitive && a.Type != rewrite.ActionDeleteHeader:
			if stored == nil {
				return r, fmt.Errorf("action %d (%s): a sensitive action needs a value", i+1, a.Type)
			}
			var match []rewrite.Action
			for _, old := range stored.Actions {
				if old.Sensitive && old.Type == a.Type && http.CanonicalHeaderKey(old.Name) == http.CanonicalHeaderKey(a.Name) && old.Regex == a.Regex {
					match = append(match, old)
				}
			}
			if len(match) != 1 {
				return r, fmt.Errorf("action %d (%s): %d stored sensitive actions match its type, header name and regex, exactly one is needed to keep a value: send the value", i+1, a.Type, len(match))
			}
			out.Value, kept = match[0].Value, true
		}
		r.Actions = append(r.Actions, out)
	}
	if kept && !strings.EqualFold(stored.Matchers.Host, req.Matchers.Host) {
		return r, errors.New("destination changed (host matcher) while a stored sensitive value was kept: send the value again or clear it; stored secrets are not written to a new destination")
	}
	return r, nil
}

func (m *Manager) rewriteRuleDTO(row db.TrafficRewriteRule) rewriteRuleDTO {
	out := rewriteRuleDTO{ID: row.ID, Name: row.Name, Enabled: row.Enabled, Phase: row.Phase, Priority: row.Priority,
		Actions: []rewriteActionDTO{}, Note: row.Note, CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt}
	r, err := decodeRewriteRule(row)
	if err != nil {
		out.LoadError = rewriteUndecodable
		return out
	}
	out.Matchers = r.Matchers
	for _, a := range r.Actions {
		d := rewriteActionDTO{Type: a.Type, Name: a.Name, Regex: a.Regex, Sensitive: a.Sensitive}
		if a.Sensitive {
			d.ValueSet = a.Type != rewrite.ActionDeleteHeader
		} else {
			v := a.Value
			d.Value = &v
		}
		out.Actions = append(out.Actions, d)
	}
	out.LoadError = m.rewriteSet.Load().LoadErrors()[row.ID]
	if e, ok := m.rewriteErrors.Get(row.ID); ok {
		out.LastError = &e
	}
	return out
}

func (m *Manager) reloadRewriteRules() {
	m.rewriteMu.Lock()
	defer m.rewriteMu.Unlock()
	rows, err := m.pg.ListTrafficRewriteRules()
	if err != nil {
		log.Printf("[traffic] rewrite rules not reloaded: %v", err)
		return
	}
	rules := make([]rewrite.Rule, 0, len(rows))
	for _, row := range rows {
		if r, err := decodeRewriteRule(row); err != nil {
			log.Printf("[traffic] rewrite rule %d not loaded: %s", row.ID, rewriteUndecodable)
		} else {
			rules = append(rules, r)
		}
	}
	set := rewrite.Compile(rules, rewrite.Options{TraceKey: db.TrafficTraceKey(), Errors: &m.rewriteErrors})
	for id, reason := range set.LoadErrors() {
		log.Printf("[traffic] rewrite rule %d not loaded: %s", id, reason)
	}
	m.rewriteSet.Store(set)
	if m.traffic != nil {
		m.traffic.SetRewriteRules(set)
	}
}

func rewriteWriteErr(w http.ResponseWriter, err error) {
	writeMappedErr(w, err, 500,
		errRule{sql.ErrNoRows, 404, "rewrite rule not found"},
		errRule{db.ErrTaskScopedRule, 400, ""},
		errRule{errRewriteInvalid, 400, ""},
		errRule{db.ErrTrafficRewriteRuleLimit, 400, ""},
		errRule{db.ErrTrafficRewriteEnabledLimit, 400, ""},
	)
}

func rewriteInvalid(err error) error { return fmt.Errorf("%w: %v", errRewriteInvalid, err) }

func (s *Server) finishRewriteWrite(w http.ResponseWriter, row db.TrafficRewriteRule, err error, forgetID int64) {
	if err != nil {
		rewriteWriteErr(w, err)
		return
	}
	if forgetID > 0 {
		s.m.rewriteErrors.Forget(forgetID)
	}
	s.m.reloadRewriteRules()
	writeJSON(w, 200, s.m.rewriteRuleDTO(row))
}

func (s *Server) rewriteListRules(w http.ResponseWriter, _ *http.Request) {
	if pg := s.pg(w); pg != nil {
		if rows, err := pg.ListTrafficRewriteRules(); !checkErr(w, err) {
			writeJSON(w, 200, map[string]any{"rules": mapSlice(rows, s.m.rewriteRuleDTO)})
		}
	}
}

func (s *Server) rewriteCreateRule(w http.ResponseWriter, r *http.Request) {
	if pg, req, ok := pgDecode[rewriteRuleReq](s, w, r, 0); ok {
		rule, err := req.rule(nil)
		if err == nil {
			rule.Enabled = false
			err = rewrite.Validate(rule)
		}
		if err != nil {
			rewriteWriteErr(w, rewriteInvalid(err))
			return
		}
		row, err := pg.CreateTrafficRewriteRule(encodeRewriteRule(rule))
		s.finishRewriteWrite(w, row, err, 0)
	}
}

func (s *Server) rewriteUpdateRule(w http.ResponseWriter, r *http.Request) {
	if pg, id, req, ok := pgIDDecode[rewriteRuleReq](s, w, r, "id", "bad rule id", false, 0); ok {
		row, err := pg.UpdateTrafficRewriteRule(id, func(stored db.TrafficRewriteRule) (db.TrafficRewriteRule, error) {
			var keep *rewrite.Rule
			if old, err := decodeRewriteRule(stored); err == nil {
				keep = &old
			}
			rule, err := req.rule(keep)
			if err == nil {
				err = rewrite.Validate(rule)
			}
			if err != nil {
				return stored, rewriteInvalid(err)
			}
			return encodeRewriteRule(rule), nil
		})
		s.finishRewriteWrite(w, row, err, id)
	}
}

func (s *Server) rewriteDeleteRule(w http.ResponseWriter, r *http.Request) {
	if pg, id, ok := s.pgAndID(w, r, "id", "bad rule id", false); ok {
		if err := pg.DeleteTrafficRewriteRule(id); err != nil {
			rewriteWriteErr(w, err)
		} else {
			s.m.rewriteErrors.Forget(id)
			s.m.reloadRewriteRules()
			writeJSON(w, 200, map[string]any{"deleted": id})
		}
	}
}

func (s *Server) rewriteToggleRule(w http.ResponseWriter, r *http.Request) {
	pg, id, req, ok := pgIDDecode[toggleEnabledReq](s, w, r, "id", "bad rule id", false, 0)
	if !ok {
		return
	}
	if req.Enabled {
		stored, err := pg.GetTrafficRewriteRule(id)
		if err != nil {
			rewriteWriteErr(w, err)
			return
		}
		rule, err := decodeRewriteRule(stored)
		if err == nil {
			err = rewrite.Validate(rule)
		}
		if err != nil {
			rewriteWriteErr(w, rewriteInvalid(err))
			return
		}
	}
	if err := pg.ToggleTrafficRewriteRule(id, req.Enabled); err != nil {
		rewriteWriteErr(w, err)
		return
	}
	s.m.reloadRewriteRules()
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": req.Enabled})
}
