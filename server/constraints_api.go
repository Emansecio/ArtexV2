package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const (
	settingConstraintsInjectPlanner = "constraints_inject_planner"
	settingConstraintsInjectWorker  = "constraints_inject_worker"
)

func (s *Server) constraintInjectPlanner() bool {
	return s.m.pg.GetBool(settingConstraintsInjectPlanner, true)
}
func (s *Server) constraintInjectWorker() bool {
	return s.m.pg.GetBool(settingConstraintsInjectWorker, true)
}

func decodeConstraintInput(w http.ResponseWriter, r *http.Request) (kind, text string, ok bool) {
	body, ok := decodeJSON[struct {
		Text string `json:"text"`
		Kind string `json:"kind"`
	}](w, r, 0)
	if !ok {
		return "", "", false
	}
	text, kind = strings.TrimSpace(body.Text), normalizeConstraintKind(body.Kind)
	if checkCond(w, 400, text == "", "Constraint text cannot be empty") || checkCond(w, 400, kind == "", "kind must be allow or deny") {
		return "", "", false
	}
	return kind, text, true
}

func (s *Server) listConstraints(w http.ResponseWriter, r *http.Request) {
	if t, ok := s.requireTask(w, r); ok {
		rows, err := t.Store.ListConstraints()
		writeJSONOrErr(w, 200, map[string]any{"constraints": constraintDTOs(rows)}, err)
	}
}

func (s *Server) addConstraint(w http.ResponseWriter, r *http.Request) {
	if t, done, ok := s.withTaskOp(w, r, "add constraint"); ok {
		defer done()
		if kind, text, ok := decodeConstraintInput(w, r); ok {
			id, err := t.Store.AddConstraint(kind, text, "human")
			writeJSONOrErr(w, 200, ConstraintDTO{ID: strconv.FormatInt(id, 10), Kind: kind, Text: text, Origin: "human"}, err)
		}
	}
}

func (s *Server) editConstraint(w http.ResponseWriter, r *http.Request) {
	if t, done, ok := s.withTaskOp(w, r, "edit constraint"); ok {
		defer done()
		if cid, ok := requirePathID(w, r, "cid", "constraint id"); ok {
			if kind, text, ok := decodeConstraintInput(w, r); ok {
				writeJSONOrErr(w, 200, ConstraintDTO{ID: strconv.FormatInt(cid, 10), Kind: kind, Text: text}, t.Store.UpdateConstraint(cid, kind, text))
			}
		}
	}
}

func (s *Server) deleteConstraint(w http.ResponseWriter, r *http.Request) {
	if t, done, ok := s.withTaskOp(w, r, "delete constraint"); ok {
		defer done()
		if cid, ok := requirePathID(w, r, "cid", "constraint id"); ok {
			writeOKOrErr(w, t.Store.DeleteConstraint(cid))
		}
	}
}

func normalizeConstraintKind(k string) string {
	if k = strings.TrimSpace(strings.ToLower(k)); k == "allow" || k == "deny" {
		return k
	}
	return ""
}

func constraintDTOs(in []db.Constraint) []ConstraintDTO {
	return mapSlice(in, func(c db.Constraint) ConstraintDTO {
		return ConstraintDTO{ID: strconv.FormatInt(c.ID, 10), Kind: c.Kind, Text: c.Text, Origin: c.Origin, TS: rfc3339(c.CreatedAt)}
	})
}
