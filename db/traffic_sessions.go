package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrTaskAuthProfileInvalid = errors.New("auth profile task_id and name are required")
)

var validAuthProfileRoles = map[string]bool{
	"unauth":  true,
	"user":    true,
	"staff":   true,
	"admin":   true,
	"service": true,
}

var validAuthProfileStatuses = map[string]bool{
	"unverified": true,
	"valid":      true,
	"stale":      true,
	"refreshing": true,
	"failed":     true,
}

// TaskAuthProfile is one row of task_auth_profiles. Cookies, Headers, and
// RefreshRecipe are sealed at rest via db/secrets.go.
type TaskAuthProfile struct {
	ID             int64             `json:"id"`
	TaskID         int64             `json:"task_id"`
	Name           string            `json:"name"`
	Role           string            `json:"role"` // unauth | user | staff | admin | service
	Domain         string            `json:"domain"`
	Cookies        map[string]string `json:"cookies,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	ValidityOracle json.RawMessage   `json:"validity_oracle,omitempty"`
	RefreshRecipe  json.RawMessage   `json:"refresh_recipe,omitempty"`
	Status         string            `json:"status"` // unverified | valid | stale | refreshing | failed
	LastVerifiedAt *time.Time        `json:"last_verified_at,omitempty"`
	ExpiresAt      *time.Time        `json:"expires_at,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
}

// TaskAuthProfileSummary is the secret-free projection of a TaskAuthProfile
// safe for LLM prompts, graphOverview, and list tools. It never carries raw
// cookies, headers, or refresh recipes.
type TaskAuthProfileSummary struct {
	ID               int64      `json:"id"`
	TaskID           int64      `json:"task_id"`
	Name             string     `json:"name"`
	Role             string     `json:"role"`
	Domain           string     `json:"domain,omitempty"`
	Status           string     `json:"status"`
	HasRefreshRecipe bool       `json:"has_refresh_recipe"`
	LastVerifiedAt   *time.Time `json:"last_verified_at,omitempty"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

const taskAuthProfileCols = `id, task_id, name, role, domain, cookies_enc, headers_enc, validity_oracle::text, refresh_recipe_enc, status, last_verified_at, expires_at, created_at, updated_at`

func normalizeAuthProfileRole(role string) (string, error) {
	r := strings.ToLower(strings.TrimSpace(role))
	if r == "" {
		return "user", nil
	}
	if !validAuthProfileRoles[r] {
		return "", fmt.Errorf("invalid auth profile role %q", role)
	}
	return r, nil
}

func normalizeAuthProfileStatus(status string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(status))
	if s == "" {
		return "unverified", nil
	}
	if !validAuthProfileStatuses[s] {
		return "", fmt.Errorf("invalid auth profile status %q", status)
	}
	return s, nil
}

func sealStringMap(col secretColumn, m map[string]string) (string, error) {
	if len(m) == 0 {
		return "", nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return sealSecret(col, string(raw))
}

func openStringMap(col secretColumn, enc string) (map[string]string, error) {
	plain, err := openSecret(col, enc)
	if err != nil || strings.TrimSpace(plain) == "" {
		return nil, err
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(plain), &out); err != nil {
		return nil, fmt.Errorf("decode %s: %w", col.aad(), err)
	}
	return out, nil
}

func sealOptionalJSONSecret(col secretColumn, raw json.RawMessage) (string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return "", nil
	}
	if !json.Valid([]byte(trimmed)) {
		return "", fmt.Errorf("%s: invalid JSON", col.aad())
	}
	return sealSecret(col, trimmed)
}

func openOptionalJSONSecret(col secretColumn, enc string) (json.RawMessage, error) {
	plain, err := openSecret(col, enc)
	if err != nil || strings.TrimSpace(plain) == "" {
		return nil, err
	}
	return json.RawMessage(plain), nil
}

func scanTaskAuthProfile(row rowScanner) (TaskAuthProfile, error) {
	var p TaskAuthProfile
	var cookiesEnc, headersEnc, oracleText, recipeEnc string
	var lastVerified, expiresAt sql.NullTime
	err := row.Scan(
		&p.ID, &p.TaskID, &p.Name, &p.Role, &p.Domain,
		&cookiesEnc, &headersEnc, &oracleText, &recipeEnc,
		&p.Status, &lastVerified, &expiresAt, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return p, err
	}
	if p.Cookies, err = openStringMap(colAuthCookies, cookiesEnc); err != nil {
		return p, err
	}
	if p.Headers, err = openStringMap(colAuthHeaders, headersEnc); err != nil {
		return p, err
	}
	if p.RefreshRecipe, err = openOptionalJSONSecret(colAuthRefreshRecipe, recipeEnc); err != nil {
		return p, err
	}
	if trimmed := strings.TrimSpace(oracleText); trimmed != "" && trimmed != "{}" {
		p.ValidityOracle = json.RawMessage(trimmed)
	}
	if lastVerified.Valid {
		t := lastVerified.Time
		p.LastVerifiedAt = &t
	}
	if expiresAt.Valid {
		t := expiresAt.Time
		p.ExpiresAt = &t
	}
	return p, nil
}

// UpsertTaskAuthProfile creates or replaces a named auth profile for a task.
// Cookies, headers, and refresh_recipe are encrypted at rest via sealSecret.
func (d *DB) UpsertTaskAuthProfile(p TaskAuthProfile) (TaskAuthProfile, error) {
	p.Name = utf8Clean(strings.TrimSpace(p.Name))
	p.Domain = utf8Clean(strings.TrimSpace(p.Domain))
	if p.TaskID <= 0 || p.Name == "" {
		return TaskAuthProfile{}, ErrTaskAuthProfileInvalid
	}
	role, err := normalizeAuthProfileRole(p.Role)
	if err != nil {
		return TaskAuthProfile{}, err
	}
	status, err := normalizeAuthProfileStatus(p.Status)
	if err != nil {
		return TaskAuthProfile{}, err
	}
	cookiesEnc, err := sealStringMap(colAuthCookies, p.Cookies)
	if err != nil {
		return TaskAuthProfile{}, err
	}
	headersEnc, err := sealStringMap(colAuthHeaders, p.Headers)
	if err != nil {
		return TaskAuthProfile{}, err
	}
	recipeEnc, err := sealOptionalJSONSecret(colAuthRefreshRecipe, p.RefreshRecipe)
	if err != nil {
		return TaskAuthProfile{}, err
	}
	oracleRaw := jsonbClean(defaultJSON(p.ValidityOracle, "{}"))
	if !json.Valid(oracleRaw) {
		return TaskAuthProfile{}, errors.New("validity_oracle: invalid JSON")
	}

	out, err := scanTaskAuthProfile(d.QueryRow(`
INSERT INTO task_auth_profiles (
    task_id, name, role, domain, cookies_enc, headers_enc, validity_oracle,
    refresh_recipe_enc, status, last_verified_at, expires_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10, $11)
ON CONFLICT (task_id, name) DO UPDATE SET
    role               = EXCLUDED.role,
    domain             = EXCLUDED.domain,
    cookies_enc        = EXCLUDED.cookies_enc,
    headers_enc        = EXCLUDED.headers_enc,
    validity_oracle    = EXCLUDED.validity_oracle,
    refresh_recipe_enc = EXCLUDED.refresh_recipe_enc,
    status             = EXCLUDED.status,
    last_verified_at   = EXCLUDED.last_verified_at,
    expires_at         = EXCLUDED.expires_at,
    updated_at         = now()
RETURNING `+taskAuthProfileCols,
		p.TaskID, p.Name, role, p.Domain, cookiesEnc, headersEnc, string(oracleRaw),
		recipeEnc, status, p.LastVerifiedAt, p.ExpiresAt))
	if err != nil {
		return TaskAuthProfile{}, err
	}
	d.BumpGraphVersion()
	return out, nil
}

// GetTaskAuthProfile returns one decrypted auth profile, or sql.ErrNoRows when absent.
func (d *DB) GetTaskAuthProfile(taskID int64, name string) (TaskAuthProfile, error) {
	name = strings.TrimSpace(name)
	if taskID <= 0 || name == "" {
		return TaskAuthProfile{}, sql.ErrNoRows
	}
	return scanTaskAuthProfile(d.QueryRow(
		`SELECT `+taskAuthProfileCols+` FROM task_auth_profiles WHERE task_id = $1 AND name = $2`,
		taskID, name))
}

// ListTaskAuthProfiles returns all decrypted auth profiles for a task ordered by id.
// Intended for internal server runtimes (SessionManager, AuthMatrix); never expose
// its output directly to LLM prompts.
func (d *DB) ListTaskAuthProfiles(taskID int64) ([]TaskAuthProfile, error) {
	if taskID <= 0 {
		return nil, nil
	}
	return querySlice(d, scanTaskAuthProfile,
		`SELECT `+taskAuthProfileCols+` FROM task_auth_profiles WHERE task_id = $1 ORDER BY id`, taskID)
}

// ListTaskAuthProfileSummaries returns secret-free metadata for a task's auth
// profiles. It never selects or decrypts cookies_enc, headers_enc, or refresh_recipe_enc.
func (d *DB) ListTaskAuthProfileSummaries(taskID int64) ([]TaskAuthProfileSummary, error) {
	if taskID <= 0 {
		return nil, nil
	}
	return querySlice(d, func(row rowScanner) (TaskAuthProfileSummary, error) {
		var s TaskAuthProfileSummary
		var lastVerified, expiresAt sql.NullTime
		err := row.Scan(
			&s.ID, &s.TaskID, &s.Name, &s.Role, &s.Domain,
			&s.Status, &s.HasRefreshRecipe, &lastVerified, &expiresAt, &s.UpdatedAt,
		)
		if err != nil {
			return s, err
		}
		if lastVerified.Valid {
			t := lastVerified.Time
			s.LastVerifiedAt = &t
		}
		if expiresAt.Valid {
			t := expiresAt.Time
			s.ExpiresAt = &t
		}
		return s, nil
	}, `
SELECT id, task_id, name, role, domain, status,
       (refresh_recipe_enc <> '') AS has_refresh_recipe,
       last_verified_at, expires_at, updated_at
  FROM task_auth_profiles
 WHERE task_id = $1
 ORDER BY id`, taskID)
}

// UpdateTaskAuthProfileStatus updates a profile's lifecycle status and optional timestamps.
func (d *DB) UpdateTaskAuthProfileStatus(taskID int64, name, status string, lastVerifiedAt, expiresAt *time.Time) error {
	name = strings.TrimSpace(name)
	if taskID <= 0 || name == "" {
		return sql.ErrNoRows
	}
	normStatus, err := normalizeAuthProfileStatus(status)
	if err != nil {
		return err
	}
	if err := oneRow(d.Exec(`
UPDATE task_auth_profiles
   SET status           = $3,
       last_verified_at = COALESCE($4, last_verified_at),
       expires_at       = COALESCE($5, expires_at),
       updated_at       = now()
 WHERE task_id = $1 AND name = $2`,
		taskID, name, normStatus, lastVerifiedAt, expiresAt)); err != nil {
		return err
	}
	d.BumpGraphVersion()
	return nil
}

// UpdateTaskAuthProfileCredentials updates a profile's sealed cookies, headers,
// status, and verification timestamps while preserving its role, domain, oracle,
// and refresh recipe.
func (d *DB) UpdateTaskAuthProfileCredentials(
	taskID int64,
	name string,
	cookies, headers map[string]string,
	status string,
	lastVerifiedAt, expiresAt *time.Time,
) (TaskAuthProfile, error) {
	name = strings.TrimSpace(name)
	if taskID <= 0 || name == "" {
		return TaskAuthProfile{}, sql.ErrNoRows
	}
	normStatus, err := normalizeAuthProfileStatus(status)
	if err != nil {
		return TaskAuthProfile{}, err
	}
	cookiesEnc, err := sealStringMap(colAuthCookies, cookies)
	if err != nil {
		return TaskAuthProfile{}, err
	}
	headersEnc, err := sealStringMap(colAuthHeaders, headers)
	if err != nil {
		return TaskAuthProfile{}, err
	}
	out, err := scanTaskAuthProfile(d.QueryRow(`
UPDATE task_auth_profiles
   SET cookies_enc      = $3,
       headers_enc      = $4,
       status           = $5,
       last_verified_at = COALESCE($6, last_verified_at),
       expires_at       = COALESCE($7, expires_at),
       updated_at       = now()
 WHERE task_id = $1 AND name = $2
RETURNING `+taskAuthProfileCols,
		taskID, name, cookiesEnc, headersEnc, normStatus, lastVerifiedAt, expiresAt))
	if err != nil {
		return TaskAuthProfile{}, err
	}
	d.BumpGraphVersion()
	return out, nil
}

// DeleteTaskAuthProfile removes one named auth profile scoped to taskID.
func (d *DB) DeleteTaskAuthProfile(taskID int64, name string) error {
	name = strings.TrimSpace(name)
	if taskID <= 0 || name == "" {
		return sql.ErrNoRows
	}
	if err := oneRow(d.Exec(`DELETE FROM task_auth_profiles WHERE task_id = $1 AND name = $2`, taskID, name)); err != nil {
		return err
	}
	d.BumpGraphVersion()
	return nil
}
