package server

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type customToolReq struct {
	Key         string          `json:"key"`
	Description string          `json:"description"`
	Schema      json.RawMessage `json:"schema"`
	Agents      []string        `json:"agents"`
	Enabled     bool            `json:"enabled"`
	Kind        string          `json:"kind"`
	Exec        json.RawMessage `json:"exec"`
	Deferred    bool            `json:"deferred"`
}
type testToolReq struct {
	Key    string          `json:"key"`
	Kind   string          `json:"kind"`
	Exec   json.RawMessage `json:"exec"`
	Params map[string]any  `json:"params"`
}
type commandExec struct {
	Command   string `json:"command"`
	TimeoutMs int    `json:"timeout_ms"`
}
type scriptExec struct {
	Code      string `json:"code"`
	TimeoutMs int    `json:"timeout_ms"`
}
type httpExec struct {
	Method            string            `json:"method"`
	URL               string            `json:"url"`
	Headers           map[string]string `json:"headers"`
	Body              string            `json:"body"`
	TimeoutMs         int               `json:"timeout_ms"`
	Proxy             string            `json:"proxy"`
	UseRecordingProxy bool              `json:"use_recording_proxy"`
}

const (
	settingPythonInterp          = "python_interpreter"
	maxCachedHTTPProxyTransports = 64
	errProxyRoutingSecretChanged = "proxy routing changed (proxy or use_recording_proxy) while a stored header/body secret was kept: re-enter the masked header/body or clear it; stored secrets are not sent through a different proxy"
)

var (
	reToolKey     = reAgentKey
	toolExecFlags = []string{"headers_set", "proxy_set", "body_set"}
)

func (r customToolReq) toDBTool(key string) *db.Tool {
	return &db.Tool{Key: key, Description: r.Description, Schema: r.Schema, Agents: r.Agents, Enabled: r.Enabled, Kind: r.Kind, Exec: r.Exec, Deferred: r.Deferred}
}

func (s *Server) saveCustomToolHTTP(w http.ResponseWriter, r *http.Request, updateKey string) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var existing *db.Tool
	if updateKey != "" {
		var err error
		if existing, err = pg.GetTool(updateKey); checkErr(w, err) || rejectIf(w, existing == nil || existing.System, 400, "only custom tools can be edited") {
			return
		}
	}
	req, ok := decodeJSON[customToolReq](w, r, 0)
	if !ok {
		return
	}
	if updateKey == "" {
		req.Key = strings.TrimSpace(req.Key)
		if rejectIf(w, !reToolKey.MatchString(req.Key), 400, "key must start with a lowercase letter and contain only lowercase letters/digits/underscores") {
			return
		}
	}
	if rejectIf(w, req.Kind != "command" && req.Kind != "script" && req.Kind != "http" && req.Kind != "shell", 400, "kind must be command / script / http / shell") ||
		rejectIf(w, req.Kind == "http" && !hasSchemaProps(req.Schema), 400, "http tools must provide a parameter JSON Schema (cannot be left empty)") {
		return
	}
	var storedKind string
	var storedExec json.RawMessage
	if updateKey != "" {
		storedKind, storedExec = existing.Kind, existing.Exec
	} else if exist, _ := pg.GetTool(req.Key); rejectIf(w, exist != nil, 409, "this key already exists (built-in or custom tool)") {
		return
	}
	var err error
	if req.Exec, err = unmaskToolExec(storedKind, storedExec, req.Kind, req.Exec); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if updateKey != "" {
		writeOKOrErr(w, pg.UpdateCustomTool(req.toDBTool(updateKey)))
		return
	}
	writeJSONOrErr(w, 200, map[string]any{"key": req.Key}, pg.CreateCustomTool(req.toDBTool(req.Key)))
}
func (s *Server) pgCreateCustomTool(w http.ResponseWriter, r *http.Request) {
	s.saveCustomToolHTTP(w, r, "")
}
func (s *Server) pgUpdateCustomTool(w http.ResponseWriter, r *http.Request) {
	s.saveCustomToolHTTP(w, r, r.PathValue("key"))
}
func (s *Server) pgDeleteCustomTool(w http.ResponseWriter, r *http.Request) {
	if pg := s.pg(w); pg != nil {
		key := r.PathValue("key")
		writeJSONOrErr(w, 200, map[string]any{"deleted": key}, pg.DeleteCustomTool(key))
	}
}
func (s *Server) dispatchCustomTool(ctx context.Context, key, kind string, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	switch kind {
	case "command":
		return s.runCommandTool(ctx, key, execRaw, params, tc)
	case "script":
		return s.runScriptTool(ctx, key, execRaw, params, tc)
	case "http":
		return s.runHTTPTool(ctx, key, execRaw, params, tc)
	default:
		return actool.Errorf("unknown custom tool kind: " + kind), nil
	}
}
func (s *Server) pgTestCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	var req testToolReq
	if pg == nil || rejectIf(w, json.NewDecoder(r.Body).Decode(&req) != nil, 400, "invalid request body") {
		return
	}
	var storedKind string
	var stored json.RawMessage
	if req.Key != "" {
		t, err := pg.GetTool(req.Key)
		if checkErr(w, err) {
			return
		}
		if t != nil && !t.System {
			storedKind, stored = t.Kind, t.Exec
		}
	}
	var err error
	if req.Exec, err = unmaskToolExec(storedKind, stored, req.Kind, req.Exec); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if rejectIf(w, req.Kind == "shell", 400, "shell-kind tools are bash environment declarations with no executable content") ||
		rejectIf(w, req.Kind != "command" && req.Kind != "script" && req.Kind != "http", 400, "unknown tool kind: "+req.Kind) {
		return
	}
	if req.Params == nil {
		req.Params = map[string]any{}
	}
	toolKey := cmp.Or(strings.TrimSpace(req.Key), "test")
	if dec, evalTool, evalInput, blocked := s.evalCustomToolTestIntercept(toolKey, req.Kind, req.Exec, req.Params); blocked {
		if s.m.interceptor != nil {
			s.m.interceptor.Log(r.Context(), 0, dec, evalTool, evalInput, "denied")
		}
		msg := strings.TrimSpace(dec.Message)
		if msg == "" {
			msg = "blocked by intercept rule"
		}
		if dec.Action == "ask" {
			msg = "requires interactive approval (not allowed in non-interactive custom tool test): " + msg
		}
		writeErr(w, http.StatusForbidden, msg)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	tc := &actool.ToolContext{
		WorkingDir: s.m.dir,
		ShellWrapper: agent.NewBashSandboxWrapper(agent.SandboxConfig{
			DataDir:   s.m.dir,
			RunDir:    s.m.dir,
			DenyFiles: sensitiveArtexSecretFiles(s.keyDir, config.Path()),
		}),
	}
	res, _ := s.dispatchCustomTool(ctx, "test", req.Kind, req.Exec, req.Params, tc)
	writeJSON(w, 200, map[string]any{"output": res.Flatten(), "is_error": res.IsError})
}

func (s *Server) evalCustomToolTestIntercept(toolKey, kind string, execRaw json.RawMessage, params map[string]any) (intercept.Decision, string, []byte, bool) {
	if s == nil || s.m == nil || s.m.interceptor == nil {
		return intercept.Decision{}, "", nil, false
	}
	type evalCandidate struct {
		tool     string
		matchIn  []byte
		logInput []byte
	}
	var candidates []evalCandidate
	switch kind {
	case "command":
		var spec commandExec
		_ = json.Unmarshal(execRaw, &spec)
		renderedCmd := renderTemplate(spec.Command, params, shellQuote)
		cmdInput, _ := json.Marshal(map[string]any{"command": renderedCmd})
		candidates = append(candidates, evalCandidate{tool: "Bash", matchIn: cmdInput, logInput: cmdInput})
		if toolKey != "Bash" {
			candidates = append(candidates, evalCandidate{tool: toolKey, matchIn: cmdInput, logInput: cmdInput})
		}
	case "script":
		var spec scriptExec
		_ = json.Unmarshal(execRaw, &spec)
		rendered := renderTemplate(spec.Code, params, identity)
		scriptInput, _ := json.Marshal(map[string]any{"code": rendered, "params": params})
		candidates = append(candidates,
			evalCandidate{tool: toolKey, matchIn: []byte(rendered), logInput: scriptInput},
			evalCandidate{tool: toolKey, matchIn: scriptInput, logInput: scriptInput},
		)
	case "http":
		var spec httpExec
		_ = json.Unmarshal(execRaw, &spec)
		method := cmp.Or(strings.ToUpper(strings.TrimSpace(spec.Method)), "GET")
		rawURL := renderTemplate(spec.URL, params, identity)
		httpInput, _ := json.Marshal(map[string]any{"method": method, "url": rawURL})
		candidates = append(candidates, evalCandidate{tool: toolKey, matchIn: httpInput, logInput: httpInput})
	}
	ic := s.m.interceptor
	for _, c := range candidates {
		enabled := ic.IsToolEnabled(c.tool)
		dec, matched := ic.Match(c.tool, c.matchIn)
		if !matched {
			continue
		}
		if enabled && (dec.Action == "deny" || dec.Action == "ask") {
			return dec, c.tool, c.logInput, true
		}
		if !enabled && dec.Action == "deny" && strings.HasPrefix(dec.RuleName, "[built-in]") {
			return dec, c.tool, c.logInput, true
		}
	}
	return intercept.Decision{}, "", nil, false
}

func detectPython() string {
	for _, c := range []string{"python3", "python"} {
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return ""
}
func (s *Server) storedPythonInterp() string {
	if s == nil || s.m == nil || s.m.pg == nil {
		return ""
	}
	if v, ok, _ := s.m.pg.GetSetting(settingPythonInterp); ok {
		return strings.TrimSpace(v)
	}
	return ""
}
func (s *Server) pythonInterpreter() string { return cmp.Or(s.storedPythonInterp(), detectPython()) }
func (s *Server) seedPythonInterpreter() {
	if s.storedPythonInterp() == "" {
		if p := detectPython(); p != "" {
			_ = s.m.pg.SetSetting(settingPythonInterp, p)
			log.Printf("[custom-tool] auto-detected python interpreter: %s", p)
		}
	}
}

// maskToolExec redacts headers, proxy, and body to placeholders with *_set flags.
func maskToolExec(raw json.RawMessage) json.RawMessage {
	var e map[string]any
	if json.Unmarshal(raw, &e) != nil || e == nil {
		return raw
	}
	if h, ok := e["headers"].(map[string]any); ok {
		set := false
		for k, v := range h {
			if v != "" {
				h[k], set = notify.MaskedPrefix, true
			}
		}
		e["headers_set"] = set
	}
	for _, k := range []string{"proxy", "body"} {
		if s, ok := e[k].(string); ok {
			e[k], e[k+"_set"] = maskedSecret(s), s != ""
		}
	}
	out, _ := json.Marshal(e)
	return out
}

// unmaskToolExec restores masked secrets from stored exec, refusing URL, kind, or proxy routing changes.
func unmaskToolExec(storedKind string, stored json.RawMessage, kind string, in json.RawMessage) (json.RawMessage, error) {
	var e, old map[string]any
	if json.Unmarshal(in, &e) != nil || e == nil {
		return in, nil
	}
	_ = json.Unmarshal(stored, &old)
	changed, keptPayload, keptProxy := false, false, false
	for _, k := range toolExecFlags {
		if _, ok := e[k]; ok {
			delete(e, k)
			changed = true
		}
	}
	oldHeaders, _ := old["headers"].(map[string]any)
	headers, _ := e["headers"].(map[string]any)
	for k, v := range headers {
		if s, ok := v.(string); ok && isMaskedSecret(s) {
			prev, ok := oldHeaders[k]
			if !ok {
				return nil, fmt.Errorf("header %q: masked value but nothing stored to keep", k)
			}
			headers[k], changed, keptPayload = prev, true, true
		}
	}
	for _, k := range []string{"proxy", "body"} {
		if s, ok := e[k].(string); ok && isMaskedSecret(s) {
			prev, _ := old[k].(string)
			if prev == "" {
				return nil, fmt.Errorf("%s: masked value but nothing stored to keep", k)
			}
			e[k], changed = prev, true
			if k == "proxy" {
				keptProxy = true
			} else {
				keptPayload = true
			}
		}
	}
	oldURL, _ := old["url"].(string)
	newURL, _ := e["url"].(string)
	if (keptPayload || keptProxy) && (oldURL != newURL || storedKind != kind) {
		return nil, fmt.Errorf("destination changed (url or kind) while a stored secret was kept: re-enter the masked header/proxy/body or clear it; stored secrets are not sent to a new destination")
	}
	if keptPayload {
		oldProxy, _ := old["proxy"].(string)
		newProxy, newProxyOK := e["proxy"].(string)
		oldRecProxy, _ := old["use_recording_proxy"].(bool)
		newRecProxy, newRecOK := e["use_recording_proxy"].(bool)
		if (e["proxy"] != nil && !newProxyOK) || (e["use_recording_proxy"] != nil && !newRecOK) ||
			(proxyURLString(newProxy) != "" && proxyURLString(newProxy) != proxyURLString(oldProxy)) ||
			(newRecProxy && !oldRecProxy) {
			return nil, errors.New(errProxyRoutingSecretChanged)
		}
	}
	if !changed {
		return in, nil
	}
	return json.Marshal(e)
}

func timeoutOr(ms, def int) time.Duration {
	if ms <= 0 {
		ms = def
	}
	return time.Duration(ms) * time.Millisecond
}
func (s *Server) customTools() ([]actool.CoreTool, error) {
	tools, _, err := s.customToolsAndRows()
	return tools, err
}
func (s *Server) customToolsAndRows() ([]actool.CoreTool, []*db.Tool, error) {
	rows, err := s.m.pg.ListCustomTools()
	if err != nil {
		return nil, nil, err
	}
	out := make([]actool.CoreTool, 0, len(rows))
	for _, t := range rows {
		if t.Kind != "shell" {
			out = append(out, s.buildCustomTool(t))
		}
	}
	return out, rows, nil
}
func (s *Server) buildCustomTool(t *db.Tool) actool.CoreTool {
	key, kind, execRaw := t.Key, t.Kind, t.Exec
	spec := actool.Spec{
		Name: key, Description: t.Description, Schema: ensureSchema(t.Schema),
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			params := map[string]any{}
			if len(in) > 0 {
				_ = json.Unmarshal(in, &params)
			}
			return s.dispatchCustomTool(ctx, key, kind, execRaw, params, tc)
		},
	}
	if kind == "http" {
		var hx httpExec
		if json.Unmarshal(execRaw, &hx) == nil {
			if m := strings.ToUpper(strings.TrimSpace(hx.Method)); m == "" || m == "GET" || m == "HEAD" {
				ro := func(json.RawMessage) bool { return true }
				spec.ReadOnly, spec.Concurrent = ro, ro
			}
		}
	}
	return actool.Build(spec)
}
func hasSchemaProps(raw json.RawMessage) bool {
	var m map[string]any
	if len(raw) == 0 || json.Unmarshal(raw, &m) != nil {
		return false
	}
	props, _ := m["properties"].(map[string]any)
	return len(props) > 0
}
func ensureSchema(raw json.RawMessage) map[string]any {
	var m map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &m)
	}
	if props, _ := m["properties"].(map[string]any); len(props) > 0 {
		return m
	}
	return map[string]any{"type": "object", "properties": map[string]any{"args": map[string]any{"type": "string", "description": "command/parameters (free text)"}}}
}

func (s *Server) runCommandTool(ctx context.Context, key string, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec commandExec
	_ = json.Unmarshal(execRaw, &spec)
	if strings.TrimSpace(spec.Command) == "" {
		return actool.Errorf("command is empty"), nil
	}
	cmd := renderTemplate(spec.Command, params, shellQuote)
	if res := intercept.GateRenderedCommand(ctx, key, cmd, renderTemplate(spec.Command, params, identity)); res.Code != "" {
		return actool.Errorf(guard.TargetBlockMessage(res)), nil
	}
	bashIn, _ := json.Marshal(map[string]any{"command": cmd})
	if spec.TimeoutMs > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeoutOr(spec.TimeoutMs, 120000))
		defer cancel()
	}
	return actool.NewBash().Call(ctx, bashIn, tc)
}

func (s *Server) runScriptTool(ctx context.Context, key string, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec scriptExec
	_ = json.Unmarshal(execRaw, &spec)
	if strings.TrimSpace(spec.Code) == "" {
		return actool.Errorf("script code is empty"), nil
	}
	rendered := renderTemplate(spec.Code, params, identity)
	if res := intercept.GateRenderedCommand(ctx, key, rendered, rendered); res.Code != "" {
		return actool.Errorf(guard.TargetBlockMessage(res)), nil
	}
	interp := s.pythonInterpreter()
	if interp == "" {
		return actool.Errorf("no python interpreter configured or detected (set it in system settings)"), nil
	}
	workDir := s.m.dir
	var sessionEnv []string
	var wrapper actool.ShellCommandWrapper
	if tc != nil {
		workDir, sessionEnv, wrapper = cmp.Or(tc.WorkingDir, workDir), tc.Env, tc.ShellWrapper
	}
	if wrapper == nil && s != nil && s.m != nil {
		wrapper = agent.NewBashSandboxWrapper(agent.SandboxConfig{
			DataDir:   s.m.dir,
			RunDir:    workDir,
			DenyFiles: sensitiveArtexSecretFiles(s.keyDir, config.Path()),
		})
	}
	body, err := execPythonWrapped(ctx, interp, key, spec.Code, params, workDir, sessionEnv, timeoutOr(spec.TimeoutMs, 120000), s.execPriv, wrapper)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(actool.Capture(tc, body)), nil
}

// execPython stages script in priv.ScriptDir when privileged so workDir symlinks cannot trick root chown.
func execPython(ctx context.Context, interp, key, code string, params map[string]any, workDir string, sessionEnv []string, timeout time.Duration, priv ExecPrivilege) (string, error) {
	return execPythonWrapped(ctx, interp, key, code, params, workDir, sessionEnv, timeout, priv, nil)
}

func execPythonWrapped(ctx context.Context, interp, key, code string, params map[string]any, workDir string, sessionEnv []string, timeout time.Duration, priv ExecPrivilege, wrapper actool.ShellCommandWrapper) (string, error) {
	toolsDir := filepath.Join(workDir, ".tools")
	if priv.Enabled {
		if priv.ScriptDir == "" {
			return "", errors.New("the executor script directory is not prepared")
		}
		toolsDir = priv.ScriptDir
	} else if err := os.MkdirAll(toolsDir, 0o755); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(toolsDir, key+"-*.py")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.WriteString(code); err != nil {
		f.Close()
		return "", err
	}
	f.Close()
	if err := prepareExecScript(priv, tmp); err != nil {
		return "", err
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	execCmd, execArgs := interp, []string{tmp}
	if wrapper != nil {
		wrappedCmd, wrappedArgs, werr := wrapper(execCmd, execArgs, workDir)
		if werr != nil {
			return "", fmt.Errorf("sandbox wrapper: %w", werr)
		}
		execCmd, execArgs = wrappedCmd, wrappedArgs
	}
	c := exec.CommandContext(runCtx, execCmd, execArgs...)
	c.Dir, c.Env = workDir, append(os.Environ(), sessionEnv...)
	for k, v := range params {
		if sv, ok := scalarStr(v); ok {
			c.Env = append(c.Env, "TOOL_"+strings.ToUpper(k)+"="+sv)
		}
	}
	applyExecCredential(c, priv) // after c.Env so executor HOME sticks
	pj, _ := json.Marshal(params)
	c.Stdin = bytes.NewReader(pj)
	out, err := c.CombinedOutput()
	body := string(out)
	if runCtx.Err() == context.DeadlineExceeded {
		body += "\n... [terminated on timeout] ..."
	} else if err != nil {
		body += "\n[exit: " + err.Error() + "]"
	}
	return body, nil
}

func (s *Server) runHTTPTool(ctx context.Context, key string, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec httpExec
	_ = json.Unmarshal(execRaw, &spec)
	method, rawURL := cmp.Or(strings.ToUpper(strings.TrimSpace(spec.Method)), "GET"), renderTemplate(spec.URL, params, identity)
	if strings.TrimSpace(rawURL) == "" {
		return actool.Errorf("http url is empty"), nil
	}
	if res := intercept.GateRenderedURL(ctx, key, rawURL); res.Code != "" {
		return actool.Errorf(guard.TargetBlockMessage(res)), nil
	}
	if intercept.GateOn(ctx) && !spec.UseRecordingProxy && strings.TrimSpace(spec.Proxy) != "" {
		return actool.Errorf(guard.TargetBlockMessage(intercept.TargetResult{
			Code:   intercept.TargetGateUnavailable,
			Reason: "custom external proxy cannot bypass target gate pinning",
		})), nil
	}
	var bodyReader io.Reader
	if spec.Body != "" {
		bodyReader = strings.NewReader(renderTemplate(spec.Body, params, identity))
	}
	timeout := timeoutOr(spec.TimeoutMs, 30000)
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(runCtx, method, rawURL, bodyReader)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	for k, v := range spec.Headers {
		req.Header.Set(k, renderTemplate(v, params, identity))
	}
	var base http.RoundTripper = http.DefaultTransport
	tr, closeIdle := s.httpToolTransportWithCleanup(ctx, key, spec)
	if tr != nil {
		base = tr
	}
	if closeIdle != nil {
		defer closeIdle()
	}
	resp, err := (&http.Client{Timeout: timeout, CheckRedirect: intercept.RedirectCheck(key), Transport: egress.Current().Transport(key, base)}).Do(req)
	if err != nil {
		return actool.Errorf("request failed: " + err.Error()), nil
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	b, _ := json.Marshal(map[string]any{"status": resp.StatusCode, "body": string(respBody)})
	return actool.Text(actool.Capture(tc, string(b))), nil
}

func (s *Server) httpToolTransport(ctx context.Context, key string, spec httpExec) *http.Transport {
	tr, _ := s.httpToolTransportWithCleanup(ctx, key, spec)
	return tr
}
func (s *Server) httpToolTransportWithCleanup(ctx context.Context, key string, spec httpExec) (*http.Transport, func()) {
	taskID := ""
	if ri := agent.RunInfoFrom(ctx); ri.TaskID > 0 {
		taskID = i64s(ri.TaskID)
	} else if sc, ok := intercept.TargetScopeFromContext(ctx); ok && sc.TaskID != "" {
		taskID = sc.TaskID
	}
	gated := intercept.GateOn(ctx)
	if !gated || spec.UseRecordingProxy {
		if tr, cached := s.httpProxyTransportForTaskCached(spec, taskID); tr != nil {
			if !cached {
				return tr, tr.CloseIdleConnections
			}
			return tr, nil
		}
	}
	if !gated {
		return nil, nil
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		base = &http.Transport{}
	}
	tr := base.Clone()
	tr.Proxy, tr.DialContext, tr.DisableKeepAlives = nil, intercept.PinnedDialer(key, true), true
	return tr, tr.CloseIdleConnections
}
func (s *Server) httpProxyTransport(spec httpExec) *http.Transport {
	return s.httpProxyTransportForTask(spec, "")
}
func (s *Server) httpProxyTransportForTask(spec httpExec, taskID string) *http.Transport {
	tr, _ := s.httpProxyTransportForTaskCached(spec, taskID)
	return tr
}
func (s *Server) evictOneHTTPProxyTransport(skipKey any) bool {
	if s == nil {
		return false
	}
	var candidateKey any
	s.httpProxyTr.Range(func(k, _ any) bool {
		if skipKey != nil && k == skipKey {
			return true
		}
		if candidateKey == nil {
			candidateKey = k
		}
		// Prefer evicting per-task transports before shared global proxy transports.
		if ks, ok := k.(string); ok && strings.Contains(ks, "task-") {
			candidateKey = k
			return false
		}
		return true
	})
	if candidateKey == nil {
		return false
	}
	if old, loaded := s.httpProxyTr.LoadAndDelete(candidateKey); loaded {
		s.httpProxyTrCount.Add(-1)
		if oldTr, ok := old.(*http.Transport); ok && oldTr != nil {
			oldTr.CloseIdleConnections()
		}
		return true
	}
	return false
}
func (s *Server) httpProxyTransportForTaskCached(spec httpExec, taskID string) (*http.Transport, bool) {
	proxyStr, caFile := proxyURLString(spec.Proxy), ""
	if spec.UseRecordingProxy {
		proxyStr = ""
		if s != nil && s.m != nil {
			rawAddr := s.m.ProxyAddr()
			if taskID != "" {
				rawAddr = s.m.ProxyAddrForTask(taskID)
			}
			if addr := proxyURLString(rawAddr); addr != "" {
				proxyStr, caFile = addr, s.m.ProxyCACert()
			}
		}
	}
	if proxyStr == "" {
		return nil, false
	}
	cacheKey := proxyStr + "\x00" + caFile
	if s != nil {
		if cached, ok := s.httpProxyTr.Load(cacheKey); ok {
			return cached.(*http.Transport), true
		}
	}
	pu, err := url.Parse(proxyStr)
	if err != nil {
		return nil, false
	}
	tr := &http.Transport{Proxy: http.ProxyURL(pu)}
	if caFile != "" {
		if pem, err := os.ReadFile(caFile); err == nil {
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if pool.AppendCertsFromPEM(pem) {
				tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
			}
		}
	}
	if s != nil {
		actual, loaded := s.httpProxyTr.LoadOrStore(cacheKey, tr)
		if !loaded {
			s.httpProxyTrCount.Add(1)
			for s.httpProxyTrCount.Load() > maxCachedHTTPProxyTransports {
				if !s.evictOneHTTPProxyTransport(cacheKey) {
					break
				}
			}
		}
		return actual.(*http.Transport), true
	}
	tr.DisableKeepAlives = true
	return tr, false
}

func proxyURLString(s string) string {
	if s = strings.TrimSpace(s); s == "" || strings.Contains(s, "://") {
		return s
	}
	return "http://" + s
}
func identity(s string) string   { return s }
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
func renderTemplate(tmpl string, params map[string]any, quote func(string) string) string {
	if len(params) == 0 {
		return tmpl
	}
	oldnew := make([]string, 0, len(params)*2)
	for _, k := range slices.Sorted(maps.Keys(params)) {
		oldnew = append(oldnew, "{"+k+"}", quote(valToStr(params[k])))
	}
	return strings.NewReplacer(oldnew...).Replace(tmpl)
}
func valToStr(v any) string {
	if sv, ok := scalarStr(v); ok {
		return sv
	}
	b, _ := json.Marshal(v)
	return string(b)
}
func scalarStr(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		return fmt.Sprintf("%t", x), true
	case float64:
		if x == float64(int64(x)) {
			return fmt.Sprintf("%d", int64(x)), true
		}
		return fmt.Sprintf("%g", x), true
	case nil:
		return "", true
	default:
		return "", false
	}
}
