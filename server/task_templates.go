package server

import (
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

const maxTaskTemplateRequestBytes = 512 << 10

type taskTemplateRequest struct {
	Name           *string                `json:"name"`
	Description    *string                `json:"description"`
	Goal           *string                `json:"goal"`
	CategoryID     *int64                 `json:"category_id"`
	InterceptRules []taskInterceptRuleReq `json:"intercept_rules"`
}

func validateTaskTemplateRequest(req taskTemplateRequest) error {
	for _, c := range []struct {
		name  string
		value *string
		limit int
	}{{"name", req.Name, db.MaxTaskTemplateNameRunes}, {"description", req.Description, db.MaxTaskTemplateTextRunes}, {"goal", req.Goal, db.MaxTaskTemplateTextRunes}} {
		if c.value == nil {
			continue
		}
		v := strings.TrimSpace(*c.value)
		if c.name == "name" {
			v = strings.Join(strings.Fields(v), " ")
		}
		if utf8.RuneCountInString(v) > c.limit {
			return fmt.Errorf("%s must be at most %d characters", c.name, c.limit)
		}
	}
	return nil
}

func writeTaskTemplateErr(w http.ResponseWriter, err error) {
	writeMappedErr(w, err, 500,
		errRule{db.ErrTaskTemplateInvalid, 400, ""},
		errRule{db.ErrTaskTemplateNameConflict, 409, "template name already exists"},
		errRule{db.ErrTaskTemplateNotFound, 404, "task template not found"},
	)
}

func (s *Server) pgListTaskTemplates(w http.ResponseWriter, _ *http.Request) {
	if pg := s.pg(w); pg != nil {
		templates, err := pg.ListTaskTemplates()
		writeJSONOrErr(w, 200, map[string]any{"templates": templates}, err)
	}
}

func (s *Server) pgCreateTaskTemplate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	req, _, ok := decodeJSONWithKeys[taskTemplateRequest](w, r, maxTaskTemplateRequestBytes)
	if !ok || checkStatusErr(w, 400, validateTaskTemplateRequest(req)) {
		return
	}
	rules, err := buildTaskInterceptRules(req.InterceptRules)
	if err != nil {
		writeErr(w, 400, "invalid intercept/allow rule: "+err.Error())
		return
	}
	if tpl, err := pg.CreateTaskTemplate(db.TaskTemplateInput{
		Name: stringValue(req.Name), Description: stringValue(req.Description),
		Goal: stringValue(req.Goal), CategoryID: req.CategoryID, InterceptRules: rules,
	}); err != nil {
		writeTaskTemplateErr(w, err)
	} else {
		writeJSON(w, http.StatusCreated, tpl)
	}
}

func (s *Server) pgUpdateTaskTemplate(w http.ResponseWriter, r *http.Request) {
	pg, id, ok := s.pgAndID(w, r, "id", "bad task template id", true)
	if !ok {
		return
	}
	req, present, ok := decodeJSONWithKeys[taskTemplateRequest](w, r, maxTaskTemplateRequestBytes)
	if !ok || checkStatusErr(w, 400, validateTaskTemplateRequest(req)) {
		return
	}
	_, catPresent := present["category_id"]
	_, rulesPresent := present["intercept_rules"]
	if checkCond(w, 400, req.Name == nil && req.Description == nil && req.Goal == nil && !catPresent && !rulesPresent, "at least one of name, description, goal, category_id, or intercept_rules is required") {
		return
	}
	patch := db.TaskTemplatePatch{Name: req.Name, Description: req.Description, Goal: req.Goal, SetCategoryID: catPresent, CategoryID: req.CategoryID}
	if rulesPresent {
		rules, err := buildTaskInterceptRules(req.InterceptRules)
		if err != nil {
			writeErr(w, 400, "invalid intercept/allow rules: "+err.Error())
			return
		}
		patch.SetInterceptRules, patch.InterceptRules = true, rules
	}
	if tpl, err := pg.PatchTaskTemplate(id, patch); err != nil {
		writeTaskTemplateErr(w, err)
	} else {
		writeJSON(w, 200, tpl)
	}
}

func (s *Server) pgDeleteTaskTemplate(w http.ResponseWriter, r *http.Request) {
	if pg, id, ok := s.pgAndID(w, r, "id", "bad task template id", true); ok {
		if deleted, err := pg.DeleteTaskTemplate(id); !checkErr(w, err) && !checkCond(w, 404, !deleted, "task template not found") {
			writeJSON(w, 200, map[string]any{"deleted": id})
		}
	}
}

func stringValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
