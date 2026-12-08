package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	MaxTaskTemplateNameRunes = 120
	MaxTaskTemplateTextRunes = 16000
)

var (
	ErrTaskTemplateInvalid      = errors.New("invalid task template")
	ErrTaskTemplateNameConflict = errors.New("task template name already exists")
	ErrTaskTemplateNotFound     = errors.New("task template not found")
)

// TaskTemplate is a reusable task preset.
type TaskTemplate struct {
	ID             int64                    `json:"id"`
	Name           string                   `json:"name"`
	NKey           string                   `json:"-"`
	Description    string                   `json:"description"`
	Goal           string                   `json:"goal"`
	CategoryID     *int64                   `json:"category_id"`
	InterceptRules []TaskInterceptRuleInput `json:"intercept_rules"`
	CreatedAt      time.Time                `json:"created_at"`
	UpdatedAt      time.Time                `json:"updated_at"`
}

// TaskTemplateInput is the create/update payload after normalization.
type TaskTemplateInput struct {
	Name           string
	Description    string
	Goal           string
	CategoryID     *int64
	InterceptRules []TaskInterceptRuleInput
}

// TaskTemplatePatch changes only fields flagged as set.
type TaskTemplatePatch struct {
	Name              *string
	Description       *string
	Goal              *string
	CategoryID        *int64
	SetCategoryID     bool
	InterceptRules    []TaskInterceptRuleInput
	SetInterceptRules bool
}

const taskTemplateCols = `id, name, nkey, description, goal, category_id, intercept_rules, created_at, updated_at`

func scanTaskTemplate(row rowScanner) (TaskTemplate, error) {
	var t TaskTemplate
	var rulesRaw []byte
	if err := row.Scan(&t.ID, &t.Name, &t.NKey, &t.Description, &t.Goal, &t.CategoryID, &rulesRaw, &t.CreatedAt, &t.UpdatedAt); err != nil {
		return t, err
	}
	if len(rulesRaw) > 0 {
		if err := json.Unmarshal(rulesRaw, &t.InterceptRules); err != nil {
			return t, err
		}
	}
	t.InterceptRules = nonNil(t.InterceptRules)
	return t, nil
}

func scanTaskTemplatePtr(row rowScanner) (*TaskTemplate, error) {
	t, err := scanTaskTemplate(row)
	return &t, err
}

func marshalTemplateRules(rules []TaskInterceptRuleInput) ([]byte, error) {
	return json.Marshal(nonNil(rules))
}

func taskTemplateName(name string) string { return strings.Join(strings.Fields(name), " ") }
func taskTemplateNKey(name string) string { return strings.ToLower(taskTemplateName(name)) }

func validateTemplateField(field, val string, maxRunes int, normalize func(string) string) (string, error) {
	val = normalize(val)
	if val == "" {
		return "", fmt.Errorf("%w: %s is required", ErrTaskTemplateInvalid, field)
	}
	if utf8.RuneCountInString(val) > maxRunes {
		return "", fmt.Errorf("%w: %s exceeds %d characters", ErrTaskTemplateInvalid, field, maxRunes)
	}
	return val, nil
}

func normalizeTaskTemplateInput(in TaskTemplateInput) (TaskTemplateInput, string, error) {
	var err error
	if in.Name, err = validateTemplateField("name", in.Name, MaxTaskTemplateNameRunes, taskTemplateName); err != nil {
		return in, "", err
	}
	if in.Description, err = validateTemplateField("description", in.Description, MaxTaskTemplateTextRunes, strings.TrimSpace); err != nil {
		return in, "", err
	}
	if in.Goal, err = validateTemplateField("goal", in.Goal, MaxTaskTemplateTextRunes, strings.TrimSpace); err != nil {
		return in, "", err
	}
	return in, taskTemplateNKey(in.Name), nil
}

func normalizeTaskTemplatePatch(patch TaskTemplatePatch) (TaskTemplatePatch, *string, error) {
	if patch.Name == nil && patch.Description == nil && patch.Goal == nil && !patch.SetCategoryID && !patch.SetInterceptRules {
		return patch, nil, fmt.Errorf("%w: no fields supplied", ErrTaskTemplateInvalid)
	}
	var nkey *string
	if patch.Name != nil {
		name, err := validateTemplateField("name", *patch.Name, MaxTaskTemplateNameRunes, taskTemplateName)
		if err != nil {
			return patch, nil, err
		}
		key := taskTemplateNKey(name)
		patch.Name, nkey = &name, &key
	}
	if patch.Description != nil {
		desc, err := validateTemplateField("description", *patch.Description, MaxTaskTemplateTextRunes, strings.TrimSpace)
		if err != nil {
			return patch, nil, err
		}
		patch.Description = &desc
	}
	if patch.Goal != nil {
		goal, err := validateTemplateField("goal", *patch.Goal, MaxTaskTemplateTextRunes, strings.TrimSpace)
		if err != nil {
			return patch, nil, err
		}
		patch.Goal = &goal
	}
	return patch, nkey, nil
}

// CreateTaskTemplate inserts one globally reusable preset.
func (d *DB) CreateTaskTemplate(in TaskTemplateInput) (*TaskTemplate, error) {
	in, nkey, err := normalizeTaskTemplateInput(in)
	if err != nil {
		return nil, err
	}
	rulesJSON, err := marshalTemplateRules(in.InterceptRules)
	if err != nil {
		return nil, err
	}
	t, err := scanTaskTemplate(d.QueryRow(`
INSERT INTO task_templates(name, nkey, description, goal, category_id, intercept_rules)
VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (nkey) DO NOTHING RETURNING `+taskTemplateCols,
		in.Name, nkey, in.Description, in.Goal, in.CategoryID, rulesJSON))
	if err == sql.ErrNoRows {
		return nil, ErrTaskTemplateNameConflict
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// ListTaskTemplates returns the most recently maintained templates first.
func (d *DB) ListTaskTemplates() ([]*TaskTemplate, error) {
	out, err := querySlice(d, scanTaskTemplatePtr, `SELECT `+taskTemplateCols+` FROM task_templates ORDER BY updated_at DESC, id DESC`)
	return nonNil(out), err
}

// GetTaskTemplate returns nil when id does not exist.
func (d *DB) GetTaskTemplate(id int64) (*TaskTemplate, error) {
	return queryOne(d, scanTaskTemplate, `SELECT `+taskTemplateCols+` FROM task_templates WHERE id=$1`, id)
}

// UpdateTaskTemplate replaces the editable fields of one preset.
func (d *DB) UpdateTaskTemplate(id int64, in TaskTemplateInput) (*TaskTemplate, error) {
	in, _, err := normalizeTaskTemplateInput(in)
	if err != nil {
		return nil, err
	}
	return d.PatchTaskTemplate(id, TaskTemplatePatch{Name: &in.Name, Description: &in.Description, Goal: &in.Goal})
}

// PatchTaskTemplate atomically changes only the supplied fields.
func (d *DB) PatchTaskTemplate(id int64, patch TaskTemplatePatch) (*TaskTemplate, error) {
	patch, nkey, err := normalizeTaskTemplatePatch(patch)
	if err != nil {
		return nil, err
	}
	rulesJSON, err := marshalTemplateRules(patch.InterceptRules)
	if err != nil {
		return nil, err
	}
	t, err := scanTaskTemplate(d.QueryRow(`UPDATE task_templates
SET name=CASE WHEN $2 THEN $3::text ELSE name END,
    nkey=CASE WHEN $2 THEN $4::text ELSE nkey END,
    description=CASE WHEN $5 THEN $6::text ELSE description END,
    goal=CASE WHEN $7 THEN $8::text ELSE goal END,
    category_id=CASE WHEN $9 THEN $10::bigint ELSE category_id END,
    intercept_rules=CASE WHEN $11 THEN $12::jsonb ELSE intercept_rules END
WHERE id=$1 RETURNING `+taskTemplateCols,
		id, patch.Name != nil, patch.Name, nkey, patch.Description != nil, patch.Description,
		patch.Goal != nil, patch.Goal, patch.SetCategoryID, patch.CategoryID, patch.SetInterceptRules, rulesJSON))
	if err == sql.ErrNoRows {
		return nil, ErrTaskTemplateNotFound
	}
	if taskCategoryUniqueViolation(err) {
		return nil, ErrTaskTemplateNameConflict
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// DeleteTaskTemplate deletes one preset and reports whether it existed.
func (d *DB) DeleteTaskTemplate(id int64) (bool, error) {
	n, err := execAffected(d, `DELETE FROM task_templates WHERE id=$1`, id)
	return n > 0, err
}
