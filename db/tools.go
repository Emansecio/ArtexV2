package db

import "encoding/json"

// Tool is one row of the tool catalog.
type Tool struct {
	Key         string          `json:"key"`
	System      bool            `json:"system"`
	Description string          `json:"description"`
	Schema      json.RawMessage `json:"schema"`
	Agents      []string        `json:"agents"`
	Enabled     bool            `json:"enabled"`
	Kind        string          `json:"kind"`     // builtin | command | script | http
	Exec        json.RawMessage `json:"exec"`     // custom tool execution spec
	Deferred    bool            `json:"deferred"` // deferred schema
	Calls       int             `json:"calls"`    // runtime ledger aggregate
}

const toolCols = `key, system, description, schema, agents, enabled, kind, exec, deferred`

func (d *DB) dropToolCache() { d.cfgRef().drop("tools:list", "tools:custom") }

func defaultJSON(raw json.RawMessage, fallback string) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage(fallback)
	}
	return raw
}

func (d *DB) execToolWrite(query string, args ...any) error {
	err := execIgnore(d, query, args...)
	if err == nil {
		d.dropToolCache()
	}
	return err
}

// SeedTool inserts a built-in tool's defaults once (ON CONFLICT DO NOTHING).
func (d *DB) SeedTool(key, desc string, schema, agents json.RawMessage) error {
	n, err := execAffected(d, `
INSERT INTO tools(key, system, description, schema, agents, enabled)
VALUES ($1, true, $2, $3, $4, true) ON CONFLICT (key) DO NOTHING`,
		key, desc, defaultJSON(schema, "{}"), defaultJSON(agents, "[]"))
	if err != nil {
		return err
	}
	if n > 0 {
		d.dropToolCache()
	}
	return nil
}

// AddAgentToToolBinding idempotently adds an agent key to the given tools' agents arrays.
func (d *DB) AddAgentToToolBinding(agentKey string, keys []string) error {
	for _, k := range keys {
		if err := execIgnore(d, `UPDATE tools SET agents = agents || to_jsonb($1::text) WHERE key=$2 AND NOT (agents ? $1)`, agentKey, k); err != nil {
			return err
		}
	}
	d.dropToolCache()
	return nil
}

// RemoveAgentFromToolBindings strips an agent key from every tool's agents array.
func (d *DB) RemoveAgentFromToolBindings(agentKey string) error {
	return d.execToolWrite(`UPDATE tools SET agents = agents - $1 WHERE agents ? $1`, agentKey)
}

// RemoveAgentFromTool strips one agent key from a single tool's agents array.
func (d *DB) RemoveAgentFromTool(agentKey, toolKey string) error {
	return d.execToolWrite(`UPDATE tools SET agents = agents - $1 WHERE key=$2 AND agents ? $1`, agentKey, toolKey)
}

// UpsertToolForce resets a system tool row to code defaults and re-enables it.
func (d *DB) UpsertToolForce(key, desc string, schema, agents json.RawMessage) error {
	return d.execToolWrite(`
INSERT INTO tools(key, system, description, schema, agents, enabled)
VALUES ($1, true, $2, $3, $4, true)
ON CONFLICT (key) DO UPDATE
  SET description = EXCLUDED.description, schema = EXCLUDED.schema, agents = EXCLUDED.agents, enabled = true`,
		key, desc, defaultJSON(schema, "{}"), defaultJSON(agents, "[]"))
}

// RefreshToolDefaults updates a system tool's description and schema while preserving bindings.
func (d *DB) RefreshToolDefaults(key, desc string, schema json.RawMessage) error {
	return d.execToolWrite(`UPDATE tools SET description=$2, schema=$3, updated_at=now() WHERE key=$1 AND system`,
		key, desc, defaultJSON(schema, "{}"))
}

// RefreshToolDefaultsIfUnchanged updates a system tool only when its description matches oldDesc.
func (d *DB) RefreshToolDefaultsIfUnchanged(key, oldDesc, newDesc string, schema json.RawMessage) (bool, error) {
	return d.RefreshToolDefaultsIfMatchesAny(key, []string{oldDesc}, newDesc, schema)
}

// RefreshToolDefaultsIfMatchesAny updates a system tool's description and schema
// when its current description matches any known legacy default (or newDesc
// when schema is stale), preserving operator-customized descriptions.
func (d *DB) RefreshToolDefaultsIfMatchesAny(key string, oldDescs []string, newDesc string, schema json.RawMessage) (bool, error) {
	cands := make([]string, 0, len(oldDescs)+1)
	seen := make(map[string]bool, len(oldDescs)+1)
	for _, od := range oldDescs {
		if od != "" && !seen[od] {
			seen[od] = true
			cands = append(cands, od)
		}
	}
	if newDesc != "" && !seen[newDesc] {
		cands = append(cands, newDesc)
	}
	if len(cands) == 0 {
		return false, nil
	}
	n, err := execAffected(d,
		`UPDATE tools SET description=$3, schema=$4::jsonb, updated_at=now()
		 WHERE key=$1 AND system AND description = ANY($2::text[]) AND (description <> $3 OR schema <> $4::jsonb)`,
		key, cands, newDesc, string(defaultJSON(schema, "{}")))
	if err != nil || n == 0 {
		return false, err
	}
	d.dropToolCache()
	return true, nil
}

func scanTool(rows rowScanner) (*Tool, error) {
	var t Tool
	var agents []byte
	if err := rows.Scan(&t.Key, &t.System, &t.Description, &t.Schema, &agents, &t.Enabled, &t.Kind, &t.Exec, &t.Deferred); err != nil {
		return nil, err
	}
	if !t.System {
		plain, err := openSecret(colToolExec, string(t.Exec))
		if err != nil {
			return nil, err
		}
		t.Exec = json.RawMessage(plain)
	}
	if len(agents) > 0 {
		_ = json.Unmarshal(agents, &t.Agents)
	}
	t.Agents = nonNil(t.Agents)
	return &t, nil
}

func cloneTools(in []*Tool) []*Tool {
	out := make([]*Tool, len(in))
	for i, t := range in {
		cp := *t
		out[i] = &cp
	}
	return out
}

func (d *DB) listToolsCached(cacheKey, where string) ([]*Tool, error) {
	if v, hit, _ := d.cfgRef().get(cacheKey); hit {
		return cloneTools(v.([]*Tool)), nil
	}
	_, _, gen := d.cfgRef().get(cacheKey)
	out, err := querySlice(d, scanTool, `SELECT `+toolCols+` FROM tools `+where+` ORDER BY key`)
	if err != nil {
		return nil, err
	}
	d.cfgRef().putIfGen(cacheKey, out, gen)
	return cloneTools(out), nil
}

// ListTools returns the whole tool catalog, ordered by key (cached).
func (d *DB) ListTools() ([]*Tool, error) { return d.listToolsCached("tools:list", "") }

// GetTool fetches one tool row (nil if absent) via the cached catalog.
func (d *DB) GetTool(key string) (*Tool, error) {
	tools, err := d.ListTools()
	if err != nil {
		return nil, err
	}
	for _, t := range tools {
		if t.Key == key {
			return t, nil
		}
	}
	return nil, nil
}

func prepareCustomToolArgs(t *Tool) (json.RawMessage, string, json.RawMessage, error) {
	exec, err := sealToolExec(t.Exec)
	if err != nil {
		return nil, "", nil, err
	}
	agents, _ := json.Marshal(t.Agents)
	return defaultJSON(t.Schema, "{}"), exec, defaultJSON(agents, "[]"), nil
}

// CreateCustomTool inserts a user-defined tool (system=false).
func (d *DB) CreateCustomTool(t *Tool) error {
	schema, exec, agents, err := prepareCustomToolArgs(t)
	if err != nil {
		return err
	}
	return d.execToolWrite(`
INSERT INTO tools(key, system, description, schema, agents, enabled, kind, exec, deferred)
VALUES ($1, false, $2, $3, $4, $5, $6, $7, $8)`,
		t.Key, t.Description, schema, agents, t.Enabled, t.Kind, exec, t.Deferred)
}

// UpdateCustomTool updates a custom tool's editable fields (system=false only).
func (d *DB) UpdateCustomTool(t *Tool) error {
	schema, exec, agents, err := prepareCustomToolArgs(t)
	if err != nil {
		return err
	}
	return d.execToolWrite(`
UPDATE tools SET description=$2, schema=$3, agents=$4, enabled=$5, kind=$6, exec=$7, deferred=$8
WHERE key=$1 AND system=false`,
		t.Key, t.Description, schema, agents, t.Enabled, t.Kind, exec, t.Deferred)
}

func sealToolExec(exec json.RawMessage) (string, error) {
	return sealSecret(colToolExec, string(defaultJSON(exec, "{}")))
}

// DeleteCustomTool removes a custom tool (system=false only).
func (d *DB) DeleteCustomTool(key string) error {
	return d.execToolWrite(`DELETE FROM tools WHERE key=$1 AND system=false`, key)
}

// ListCustomTools returns only user-defined (system=false) tools (cached).
func (d *DB) ListCustomTools() ([]*Tool, error) {
	return d.listToolsCached("tools:custom", "WHERE system=false")
}

// UpdateTool saves page-editable fields of a tool.
func (d *DB) UpdateTool(key, desc string, schema, agents json.RawMessage, enabled bool) error {
	return d.execToolWrite(`UPDATE tools SET description=$2, schema=$3, agents=$4, enabled=$5 WHERE key=$1`,
		key, desc, defaultJSON(schema, "{}"), defaultJSON(agents, "[]"), enabled)
}
