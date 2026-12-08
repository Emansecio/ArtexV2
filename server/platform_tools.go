package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	maxInstallSkillBytes     = 256 * 1024
	maxInstallSkillRedirects = 10
)

var platformToolKeys = []string{
	"create_skill", "update_skill_file", "install_skill",
	"create_custom_tool", "update_custom_tool", "create_mcp", "update_mcp", "delete_assets_by_host",
}

func (s *Server) platformTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolMCPStatus(), s.toolAskOperator(),
		s.toolCreateSkill(), s.toolUpdateSkillFile(), s.toolInstallSkill(),
		s.toolCreateCustomTool(), s.toolUpdateCustomTool(),
		s.toolCreateMCP(), s.toolUpdateMCP(), s.toolDeleteAssetsByHost(),
	}
}
func typedParam(typ, desc string) map[string]any {
	return map[string]any{"type": typ, "description": desc}
}
func strArrayParam(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
}
func textOrErr(msg string, err error) (actool.Result, error) {
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(msg), nil
}

func (s *Server) toolDeleteAssetsByHost() actool.CoreTool {
	return wrTool("delete_assets_by_host",
		"Delete assets by exact host: removes the host's domains/subdomains plus the services (service) and endpoints (endpoint) under them.\n"+
			"host must match exactly (lowercased, whitespace-trimmed); no fuzzy or wildcard matching.\n"+
			"Passing a root domain (e.g. example.com) also deletes its subdomains and their services/endpoints; passing a subdomain (e.g. a.example.com) or an IP deletes only that host itself and its services/endpoints.\n"+
			"⚠️ Hard delete, applies to the global asset library (shared across tasks), irreversible.",
		objSchema(map[string]any{"host": strParam("The host to delete: domain/subdomain/IP. Exact match, e.g. example.com, a.example.com, or 1.2.3.4")}, "host"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			as := s.assetStore()
			var a struct{ Host string }
			_ = json.Unmarshal(in, &a)
			switch {
			case as == nil:
				return actool.Errorf("asset library not initialized"), nil
			case strings.TrimSpace(a.Host) == "":
				return actool.Errorf("host must not be empty"), nil
			}
			counts, err := as.DeleteByHost(a.Host)
			if err != nil {
				return actool.Errorf("delete failed: " + err.Error()), nil
			}
			var total int64
			for _, n := range counts {
				total += n
			}
			return jsonResult(map[string]any{"host": a.Host, "deleted": total, "deleted_by_type": counts})
		})
}

func (s *Server) toolCreateSkill() actool.CoreTool {
	return wrTool("create_skill",
		"Create a new skill (writes SKILL.md, agentskills.io spec). name is lowercase letters/digits/hyphens.",
		objSchema(map[string]any{
			"name":         strParam("skill name (starts with a lowercase letter; letters/digits/hyphens)"),
			"description":  strParam("skill description (required; what it does / when to use it)"),
			"mcps":         strArrayParam("optional MCP server names this skill unlocks on load"),
			"instructions": strParam("Markdown body instructions (optional)"),
		}, "name", "description"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Name, Description, Instructions string
				MCPs                            []string
			}
			_ = json.Unmarshal(in, &a)
			switch {
			case !validSkillName(a.Name):
				return actool.Errorf("invalid skill name (must start with a lowercase letter, only letters/digits/hyphens, max 64)"), nil
			case strings.TrimSpace(a.Description) == "":
				return actool.Errorf("description is required"), nil
			}
			if dirCP, err := resolveSkillDir(s.skillDir, a.Name); err != nil {
				return actool.Errorf("invalid skill path"), nil
			} else if dirCP.exists {
				return actool.Errorf("skill already exists: " + a.Name), nil
			}
			path := filepath.Join(s.skillDir, a.Name)
			if err := os.MkdirAll(path, 0o755); err != nil {
				return actool.Errorf(safeFSErr(err)), nil
			}
			mcps := cleanStrs(a.MCPs)
			var b strings.Builder
			fmt.Fprintf(&b, "---\nname: %s\ndescription: %s\n", yamlScalar(a.Name), yamlScalar(a.Description))
			if len(mcps) > 0 {
				fmt.Fprintf(&b, "mcps: %s\n", strings.Join(mapSlice(mcps, yamlScalar), ", "))
			}
			b.WriteString("---\n")
			if strings.TrimSpace(a.Instructions) != "" {
				b.WriteString(a.Instructions)
			} else {
				fmt.Fprintf(&b, "## %s\n\n1. \n2. \n3. \n", a.Name)
			}
			if err := os.WriteFile(filepath.Join(path, "SKILL.md"), []byte(b.String()), 0o644); err != nil {
				_ = os.RemoveAll(path)
				return actool.Errorf(safeFSErr(err)), nil
			}
			if err := verifySkillFile(path, a.Name, mcps); err != nil {
				_ = os.RemoveAll(path)
				return actool.Errorf("generated SKILL.md failed parser verification: " + err.Error()), nil
			}
			return actool.Text("skill created: " + a.Name), nil
		})
}

func isBlockedSkillFetchAddr(addr netip.Addr, allowLoopback bool) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap().WithZone("")
	return !(allowLoopback && addr.IsLoopback()) && intercept.IsNonPublicAddr(addr)
}
func validateSkillFetchURL(u *url.URL, allowLoopback bool) error {
	if u == nil || (strings.ToLower(u.Scheme) != "http" && strings.ToLower(u.Scheme) != "https") || u.Host == "" || u.Opaque != "" {
		return errors.New("url must be a valid http:// or https:// URL")
	}
	if _, ok := urlEffectivePort(u); !ok {
		return errors.New("url has an invalid port")
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	if host == "" {
		return errors.New("url host is empty")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if isBlockedSkillFetchAddr(addr, allowLoopback) {
			return errors.New("target address is not allowed")
		}
		return nil
	}
	if !allowLoopback && (host == "localhost" || strings.HasSuffix(host, ".localhost")) {
		return errors.New("target address is not allowed")
	}
	return nil
}
func skillFetchDialControl(allowLoopback bool) func(string, string, syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		if host, _, err := net.SplitHostPort(address); err == nil {
			if addr, err := netip.ParseAddr(host); err == nil && !isBlockedSkillFetchAddr(addr, allowLoopback) {
				return nil
			}
		}
		return errors.New("target address is not allowed")
	}
}

func (s *Server) toolInstallSkill() actool.CoreTool {
	return wrTool("install_skill",
		"Install a skill from an HTTP/HTTPS URL pointing to a SKILL.md file (e.g. a raw GitHub URL). Validates YAML frontmatter before saving; refuses to overwrite an existing skill unless overwrite=true.",
		objSchema(map[string]any{
			"url":       strParam("HTTP or HTTPS URL of the SKILL.md file to install"),
			"name":      strParam("optional skill name override (lowercase letters/digits/hyphens); defaults to the frontmatter name"),
			"overwrite": typedParam("boolean", "replace existing skill SKILL.md if it already exists (default false)"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL, Name string
				Overwrite bool
			}
			_ = json.Unmarshal(in, &a)
			rawURL := strings.TrimSpace(a.URL)
			u, err := url.Parse(rawURL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return actool.Errorf("url must be a valid http:// or https:// URL"), nil
			}
			reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
			if err != nil {
				return actool.Errorf("invalid request URL: " + err.Error()), nil
			}
			base, ok := http.DefaultTransport.(*http.Transport)
			if !ok {
				base = &http.Transport{}
			}
			tr := base.Clone()
			tr.Proxy, tr.DisableKeepAlives = nil, true
			defer tr.CloseIdleConnections()
			client := &http.Client{Timeout: 15 * time.Second, Transport: tr}
			if intercept.GateOn(ctx) {
				tr.DialContext, client.CheckRedirect = intercept.PinnedDialer("install_skill", true), intercept.RedirectCheck("install_skill")
			} else {
				allowLoopback := s != nil && s.allowLoopbackSkillFetch
				if err := validateSkillFetchURL(u, allowLoopback); err != nil {
					return actool.Errorf("fetch skill blocked: " + err.Error()), nil
				}
				tr.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: skillFetchDialControl(allowLoopback)}).DialContext
				client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
					if len(via) >= maxInstallSkillRedirects {
						return errors.New("stopped after 10 redirects")
					}
					return validateSkillFetchURL(req.URL, allowLoopback)
				}
			}
			resp, err := client.Do(req)
			if err != nil {
				return actool.Errorf("fetch skill failed: " + err.Error()), nil
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return actool.Errorf(fmt.Sprintf("fetch skill returned HTTP %d", resp.StatusCode)), nil
			}
			data, err := io.ReadAll(io.LimitReader(resp.Body, maxInstallSkillBytes+1))
			switch {
			case err != nil:
				return actool.Errorf("read skill body failed: " + err.Error()), nil
			case len(data) == 0:
				return actool.Errorf("downloaded SKILL.md is empty"), nil
			case len(data) > maxInstallSkillBytes:
				return actool.Errorf(fmt.Sprintf("SKILL.md exceeds %d bytes limit", maxInstallSkillBytes)), nil
			}
			if err := os.MkdirAll(s.skillDir, 0o755); err != nil {
				return actool.Errorf(safeFSErr(err)), nil
			}
			tmpDir, err := os.MkdirTemp(s.skillDir, ".install-*")
			if err != nil {
				return actool.Errorf(safeFSErr(err)), nil
			}
			cleanup := true
			defer func() {
				if cleanup {
					_ = os.RemoveAll(tmpDir)
				}
			}()
			if err := cmp.Or(os.Chmod(tmpDir, 0o755), os.WriteFile(filepath.Join(tmpDir, "SKILL.md"), data, 0o644)); err != nil {
				return actool.Errorf(safeFSErr(err)), nil
			}
			reg, err := loadSkillsConfined(tmpDir)
			if err != nil {
				return actool.Errorf("parse SKILL.md failed: " + safeFSErr(err)), nil
			}
			var parsedName, parsedDesc string
			for _, sk := range reg.List() {
				if sk.Dir != "" {
					parsedName, parsedDesc = sk.Name, sk.Description
					break
				}
			}
			skillName := cmp.Or(strings.TrimSpace(a.Name), parsedName)
			switch {
			case strings.TrimSpace(parsedDesc) == "":
				return actool.Errorf("invalid SKILL.md: missing required frontmatter description"), nil
			case !validSkillName(skillName):
				return actool.Errorf("invalid skill name (must be 1-64 lowercase letters/digits/hyphens): " + skillName), nil
			case parsedName != skillName:
				return actool.Errorf(fmt.Sprintf("SKILL.md frontmatter name %q does not match target name %q", parsedName, skillName)), nil
			}
			dirCP, err := resolveSkillDir(s.skillDir, skillName)
			if err != nil {
				return actool.Errorf("invalid skill path"), nil
			}
			if dirCP.exists {
				if !a.Overwrite {
					return actool.Errorf("skill already exists: " + skillName + " (set overwrite=true to replace)"), nil
				}
				skillExists, fileCP, err := resolveSkillFile(s.skillDir, skillName, "SKILL.md")
				if err != nil || !skillExists || fileCP.realPath == fileCP.realRoot {
					return actool.Errorf("invalid skill path"), nil
				}
				if err := os.WriteFile(fileCP.realPath, data, 0o644); err != nil {
					return actool.Errorf(safeFSErr(err)), nil
				}
				return actool.Text("skill updated: " + skillName), nil
			}
			if err := os.Rename(tmpDir, filepath.Join(s.skillDir, skillName)); err != nil {
				return actool.Errorf(safeFSErr(err)), nil
			}
			cleanup = false
			return actool.Text("skill installed: " + skillName), nil
		})
}

func (s *Server) toolUpdateSkillFile() actool.CoreTool {
	return wrTool("update_skill_file",
		"Write/overwrite one file inside a skill (SKILL.md by default). Used to modify skill content or add scripts/references.",
		objSchema(map[string]any{
			"name":    strParam("skill name"),
			"file":    strParam("relative path (optional, SKILL.md by default, e.g. scripts/run.py)"),
			"content": strParam("full file content"),
		}, "name", "content"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Name, File, Content string }
			_ = json.Unmarshal(in, &a)
			if !validSkillName(a.Name) {
				return actool.Errorf("invalid skill name"), nil
			}
			clean, msg := skillRelPath(cmp.Or(strings.TrimSpace(a.File), "SKILL.md"))
			if msg != "" {
				return actool.Errorf("illegal path: " + msg), nil
			}
			skillExists, cp, err := resolveSkillFile(s.skillDir, a.Name, clean)
			switch {
			case err != nil || (skillExists && cp.realPath == cp.realRoot):
				return actool.Errorf("illegal path: invalid path"), nil
			case !skillExists:
				return actool.Errorf("skill does not exist: " + a.Name), nil
			}
			if err := cmp.Or(os.MkdirAll(filepath.Dir(cp.realPath), 0o755), os.WriteFile(cp.realPath, []byte(a.Content), 0o644)); err != nil {
				return actool.Errorf(safeFSErr(err)), nil
			}
			return actool.Text("skill file written: " + a.Name + "/" + clean), nil
		})
}

type customToolToolInput struct {
	Key         string          `json:"key"`
	Description string          `json:"description"`
	Kind        string          `json:"kind"`
	Exec        json.RawMessage `json:"exec"`
	Schema      json.RawMessage `json:"schema"`
	Agents      []string        `json:"agents"`
	Deferred    bool            `json:"deferred"`
	Enabled     *bool           `json:"enabled"`
}
type mcpToolInput struct {
	ID             int64           `json:"id"`
	Name           string          `json:"name"`
	Transport      string          `json:"transport"`
	Command        string          `json:"command"`
	Args           json.RawMessage `json:"args"`
	Env            json.RawMessage `json:"env"`
	URL            string          `json:"url"`
	Enabled        *bool           `json:"enabled"`
	Insecure       *bool           `json:"insecure"`
	TimeoutSeconds *int            `json:"timeout_seconds"`
}

func customToolSchema(keyDesc string) map[string]any {
	return objSchema(map[string]any{
		"key":         strParam(keyDesc),
		"description": strParam("description shown to the model"),
		"kind":        strParam("shell | command | script (Python only) | http. shell = a bash environment declaration (merely tells the model this tool can be called directly in bash, no exec/schema needed); the other three require exec"),
		"exec":        typedParam("object", "execution spec (not needed for the shell kind): command→{command}; script→{code}; http→{method,url,headers,body,proxy,use_recording_proxy}"),
		"schema":      typedParam("object", "parameter JSON-Schema (optional for shell/command/script; required for http and must contain properties)"),
		"agents":      strArrayParam("agent keys to bind (optional)"),
		"deferred":    typedParam("boolean", "whether to defer (no effect for the shell kind; enable only for rarely used command/script/http tools)"),
		"enabled":     typedParam("boolean", "whether enabled (default true)"),
	}, "key", "kind")
}
func toDBTool(a customToolToolInput) *db.Tool {
	return &db.Tool{Key: a.Key, Description: a.Description, Schema: a.Schema, Agents: a.Agents, Enabled: a.Enabled == nil || *a.Enabled, Kind: a.Kind, Exec: a.Exec, Deferred: a.Deferred}
}
func (s *Server) savePlatformCustomTool(in json.RawMessage, isUpdate bool) (actool.Result, error) {
	var a customToolToolInput
	_ = json.Unmarshal(in, &a)
	var storedKind string
	var storedExec json.RawMessage
	if isUpdate {
		existing, _ := s.m.pg.GetTool(a.Key)
		if existing == nil || existing.System {
			return actool.Errorf("only custom tools can be modified: " + a.Key), nil
		}
		storedKind, storedExec = existing.Kind, existing.Exec
	} else if a.Key = strings.TrimSpace(a.Key); !reToolKey.MatchString(a.Key) {
		return actool.Errorf("key must start with a lowercase letter and contain only lowercase letters/digits/underscores"), nil
	}
	switch {
	case a.Kind != "shell" && a.Kind != "command" && a.Kind != "script" && a.Kind != "http":
		return actool.Errorf("kind must be shell / command / script / http"), nil
	case a.Kind == "http" && !hasSchemaProps(a.Schema):
		return actool.Errorf("http tools must provide a parameter JSON Schema (cannot be empty)"), nil
	}
	if !isUpdate {
		if exist, _ := s.m.pg.GetTool(a.Key); exist != nil {
			return actool.Errorf("this key already exists: " + a.Key), nil
		}
	}
	var err error
	if a.Exec, err = unmaskToolExec(storedKind, storedExec, a.Kind, a.Exec); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if isUpdate {
		return textOrErr("custom tool updated: "+a.Key, s.m.pg.UpdateCustomTool(toDBTool(a)))
	}
	return textOrErr("custom tool created: "+a.Key, s.m.pg.CreateCustomTool(toDBTool(a)))
}
func (s *Server) toolCreateCustomTool() actool.CoreTool {
	return wrTool("create_custom_tool", "[Important] When installing tools the platform does not have, call this tool to put the installed tool into the platform so the platform can call it! Creates a custom tool (shell/command/script/http). shell = a bash environment declaration, needing only key+description+agents, no exec/schema.",
		customToolSchema("tool key (starts with a lowercase letter; letters/digits/underscores)"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			return s.savePlatformCustomTool(in, false)
		})
}
func (s *Server) toolUpdateCustomTool() actool.CoreTool {
	return wrTool("update_custom_tool", "Update an existing custom tool (by key).",
		customToolSchema("the key of the custom tool to modify"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			return s.savePlatformCustomTool(in, true)
		})
}

func (s *Server) toolMCPStatus() actool.CoreTool {
	return roTool("mcp_status",
		"Report the health of every configured MCP server: name, transport, enabled, cached tool count, and the outcome of the last connect attempt (time, ok/error). Use this when tools you expect are missing or before relying on a skill-gated server.",
		map[string]any{"type": "object", "properties": map[string]any{}},
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			servers, err := s.m.pg.ListMCP()
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			var b strings.Builder
			fmt.Fprintf(&b, "%d MCP server(s):\n", len(servers))
			for _, m := range servers {
				status := "never connected"
				if m.LastConnectOK != nil && *m.LastConnectOK {
					status = "connected ok"
				} else if m.LastConnectOK != nil {
					status = "DOWN: " + strings.TrimSpace(coalesceStr(m.LastConnectErr, "connect failed"))
				}
				fmt.Fprintf(&b, "- %s [%s, %s, %d cached tools]: %s", m.Name, m.Transport, enabledWord(m.Enabled), len(m.Tools), status)
				if m.LastConnectAt != nil {
					fmt.Fprintf(&b, " (last attempt %s)", rfc3339(m.LastConnectAt.UTC()))
				}
				b.WriteByte('\n')
			}
			b.WriteString("If a server you need is DOWN, tell the operator in your final report instead of working around it.")
			return actool.Text(b.String()), nil
		})
}
func coalesceStr(p *string, fallback string) string {
	if p == nil {
		return fallback
	}
	return *p
}
func enabledWord(b bool) string {
	if b {
		return "enabled"
	}
	return "disabled"
}

func mcpSchema(withID bool) map[string]any {
	props := map[string]any{
		"name":            strParam("MCP server name"),
		"transport":       strParam("stdio | http / sse"),
		"command":         strParam("launch command for stdio (e.g. npx)"),
		"args":            strArrayParam("array of command arguments"),
		"env":             typedParam("object", "environment variables {KEY:VALUE}"),
		"url":             strParam("URL for http/sse"),
		"enabled":         typedParam("boolean", "whether enabled (default true)"),
		"insecure":        typedParam("boolean", "http: skip TLS certificate verification (set true for self-signed certificates, default false)"),
		"timeout_seconds": typedParam("integer", "per-call timeout in seconds (optional; preserves existing timeout on update)"),
	}
	required := []string{"name", "transport"}
	if withID {
		props["id"] = typedParam("integer", "id of the MCP server to modify")
		required = []string{"id", "name", "transport"}
	}
	return objSchema(props, required...)
}
func (a mcpToolInput) toDB() *db.MCPServer {
	timeoutSeconds := 0
	if a.TimeoutSeconds != nil {
		timeoutSeconds = *a.TimeoutSeconds
	}
	return &db.MCPServer{
		ID: a.ID, Name: a.Name, Transport: a.Transport, Command: a.Command, Args: a.Args, Env: a.Env, URL: a.URL,
		Enabled: a.Enabled == nil || *a.Enabled, Insecure: a.Insecure != nil && *a.Insecure, TimeoutSeconds: timeoutSeconds,
	}
}
func (s *Server) savePlatformMCP(in json.RawMessage, isUpdate bool) (actool.Result, error) {
	var a mcpToolInput
	_ = json.Unmarshal(in, &a)
	var prev *db.MCPServer
	if isUpdate {
		if a.ID == 0 {
			return actool.Errorf("id is required"), nil
		}
		if all, err := s.m.pg.ListMCP(); err == nil {
			for _, cur := range all {
				if cur.ID == a.ID {
					prev = cur
					break
				}
			}
		}
	} else {
		a.ID = 0
		if strings.TrimSpace(a.Name) == "" || strings.TrimSpace(a.Transport) == "" {
			return actool.Errorf("name / transport are required"), nil
		}
	}
	row := a.toDB()
	if isUpdate && a.TimeoutSeconds == nil && prev != nil {
		row.TimeoutSeconds = prev.TimeoutSeconds
	}
	if err := unmaskMCPEnv(s.m.pg, row); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	configChanged := isUpdate && mcpConfigChanged(prev, row)
	id, err := s.m.pg.SaveMCP(row)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if isUpdate {
		id = a.ID
	}
	if s.mcpPool != nil {
		s.mcpPool.Invalidate(id)
	}
	invalidateMCPHealthCache(id)
	if configChanged {
		_ = s.m.pg.SaveMCPTools(id, nil)
	}
	if isUpdate {
		return actool.Text(fmt.Sprintf("mcp updated: id=%d", id)), nil
	}
	return actool.Text(fmt.Sprintf("mcp created: id=%d name=%s", id, a.Name)), nil
}
func (s *Server) toolCreateMCP() actool.CoreTool {
	return wrTool("create_mcp", "Create an MCP server (stdio/http/sse). Its tools must be authorized per agent visibility after creation.",
		mcpSchema(false), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			return s.savePlatformMCP(in, false)
		})
}
func (s *Server) toolUpdateMCP() actool.CoreTool {
	return wrTool("update_mcp", "Update an existing MCP server (by id).",
		mcpSchema(true), func(_ context.Context, in json.RawMessage) (actool.Result, error) { return s.savePlatformMCP(in, true) })
}
