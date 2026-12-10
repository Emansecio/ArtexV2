package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/template"
	"text/template/parse"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/oauth"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/skill"
)

// validSkillName enforces 1-64 runes, letter start, no leading/trailing/consecutive hyphens or path chars.
func validSkillName(name string) bool {
	if name == "" || !utf8.ValidString(name) {
		return false
	}
	rs := []rune(name)
	if len(rs) > 64 {
		return false
	}
	isLetter := func(r rune) bool { return (r >= 'a' && r <= 'z') || (r > unicode.MaxASCII && unicode.IsLetter(r)) }
	if !isLetter(rs[0]) || rs[len(rs)-1] == '-' {
		return false
	}
	for _, r := range rs {
		if !isLetter(r) && !(r >= '0' && r <= '9') && r != '-' && !(r > unicode.MaxASCII && unicode.IsDigit(r)) {
			return false
		}
	}
	return !strings.Contains(name, "--")
}

var reAgentKey = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

func (s *Server) pg(w http.ResponseWriter) *db.DB {
	if s.m.pg == nil {
		writeErr(w, 503, "management console data source (PostgreSQL) is not connected")
		return nil
	}
	return s.m.pg
}

func pathInt(r *http.Request, name string) (int64, bool) {
	n, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	return n, err == nil
}

const decodeMaxBytes = 32 << 20

type limitedBody struct {
	io.ReadCloser
	tooLarge bool
}

func (b *limitedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		b.tooLarge = true
	}
	return n, err
}

type bodyLimitWriter struct {
	http.ResponseWriter
	tooLarge func() bool
}

func (b *bodyLimitWriter) WriteHeader(code int) {
	if code == http.StatusBadRequest && b.tooLarge != nil && b.tooLarge() {
		code = http.StatusRequestEntityTooLarge
	}
	b.ResponseWriter.WriteHeader(code)
}

func (b *bodyLimitWriter) Flush() {
	if f, ok := b.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (b *bodyLimitWriter) Unwrap() http.ResponseWriter { return b.ResponseWriter }

func limitRequestBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body == nil || r.Body == http.NoBody || isMultipart(r) {
			next.ServeHTTP(w, r)
			return
		}
		body := &limitedBody{ReadCloser: http.MaxBytesReader(w, r.Body, decodeMaxBytes)}
		r.Body = body
		next.ServeHTTP(&bodyLimitWriter{ResponseWriter: w, tooLarge: func() bool { return body.tooLarge }}, r)
	})
}

func isMultipart(r *http.Request) bool {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && strings.HasPrefix(media, "multipart/")
}

func decode(w http.ResponseWriter, r *http.Request, v any) error {
	if r.Body != nil {
		if _, already := r.Body.(*limitedBody); !already {
			r.Body = &limitedBody{ReadCloser: http.MaxBytesReader(w, r.Body, decodeMaxBytes)}
		}
	}
	err := json.NewDecoder(r.Body).Decode(v)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		if lb, ok := r.Body.(*limitedBody); ok {
			lb.tooLarge = true
		}
		return tooLarge
	}
	return err
}

// ---------- tasks (delete) ----------

const taskDeleteDrainTimeout = 10 * time.Second

func canonicalTaskID(raw string) (string, bool) {
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		return "", false
	}
	return strconv.FormatInt(n, 10), true
}

// beginTaskDelete serializes the delete barrier with pause, resume, admission, and FIFO reconciliation under concMu.
func (s *Server) beginTaskDelete(taskID string) bool {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	return !s.engine.IsDeleting(taskID) && s.engine.BeginDelete(taskID)
}

// abortTaskDelete restores the execution barrier from the committed task row (keeping paused on read failure).
func (s *Server) abortTaskDelete(taskID string) {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	keepPaused := true
	if id, err := strconv.ParseInt(taskID, 10, 64); err == nil && s.m != nil && s.m.pg != nil {
		if persisted, getErr := s.m.pg.GetTask(id); getErr == nil && persisted != nil {
			keepPaused = persisted.Paused || persisted.Queued
		} else if task, ok := s.m.Task(taskID); ok {
			state := task.lifecycleSnapshot()
			keepPaused = state.Paused || state.Queued
			if getErr != nil {
				log.Printf("[task-delete] task %s failed to read persisted state, restoring the barrier from in-memory state: %v", taskID, getErr)
			}
		} else if getErr == nil {
			keepPaused = false
		}
	}
	s.engine.AbortDelete(taskID, keepPaused)
}

func (s *Server) finishTaskDeleteRuntime(id string) {
	s.cancelTaskFindingsWork(id)
	s.engine.StopTask(id)
	clearTaskLLMFailStreaks(id)
	s.taskAgentMu.Lock()
	delete(s.taskAgents, id)
	s.taskAgentMu.Unlock()
}

func (s *Server) pgDeleteTask(w http.ResponseWriter, r *http.Request) {
	id, ok := canonicalTaskID(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	var opts DeleteTaskOptions
	if err := decode(w, r, &opts); err != nil && err != io.EOF {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	if !s.beginTaskDelete(id) {
		writeErr(w, http.StatusConflict, "task is being deleted")
		return
	}
	deleted := false
	defer func() {
		if !deleted {
			s.abortTaskDelete(id)
		}
	}()
	s.cancelTaskChat(id, agent.AbortTaskDeleted)
	s.cancelTaskFindingsWork(id)
	drainCtx, cancelDrain := context.WithTimeout(r.Context(), taskDeleteDrainTimeout)
	defer cancelDrain()
	if err := s.waitTaskQuiescent(drainCtx, id); err != nil {
		writeErr(w, http.StatusConflict, "task still has running agents; deletion cancelled")
		return
	}
	if err := s.drainTaskSideQuestions(drainCtx, id); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	// Flush async usage recorders before cascade removes their FK target.
	s.engine.FlushUsageActivities()
	flushUsageLedger(s.m.pg)
	result, err := s.m.DeleteTask(id, opts)
	if err != nil {
		var committed *taskDeleteCommittedError
		if errors.As(err, &committed) {
			s.finishTaskDeleteRuntime(id)
			deleted = true
			writeCommittedTaskDelete(w, result, err)
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	s.finishTaskDeleteRuntime(id)
	deleted = true
	writeJSON(w, 200, result)
}

func writeCommittedTaskDelete(w http.ResponseWriter, result DeleteTaskResult, err error) {
	result.CleanupWarning = err.Error()
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) waitTaskQuiescent(ctx context.Context, taskID string) error {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		s.chatMu.Lock()
		chatBusy := s.chatBusy[taskID]
		s.chatMu.Unlock()
		if s.engine.inflightCount(taskID) == 0 && !chatBusy && !s.hasTaskFindingsWork(taskID) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// ---------- agents ----------

func (s *Server) pgListAgents(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ags, err := pg.ListAgents()
	if checkErr(w, err) {
		return
	}
	dtos := agentDTOs(ags)
	if mcp, skill, tools, err := pg.AgentBindingCounts(); err == nil {
		for i := range dtos {
			dtos[i].McpCount, dtos[i].SkillCount, dtos[i].ToolCount = mcp[ags[i].ID], skill[ags[i].ID], tools[ags[i].Key]
		}
	}
	writeJSON(w, 200, map[string]any{"agents": dtos})
}

func (s *Server) pgCreateAgent(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	req, ok := decodeJSON[struct{ Key, Name, Description string }](w, r, 0)
	if !ok {
		return
	}
	req.Key, req.Name = strings.TrimSpace(req.Key), strings.TrimSpace(req.Name)
	if !reAgentKey.MatchString(req.Key) {
		writeErr(w, 400, "key must start with a lowercase letter and contain only lowercase letters/digits/underscores")
		return
	}
	if req.Name == "" {
		writeErr(w, 400, "name must not be empty")
		return
	}
	if exist, _ := pg.GetAgentByKey(req.Key); exist != nil {
		writeErr(w, 409, "this key already exists")
		return
	}
	a, err := pg.CreateAgent(req.Key, req.Name, req.Description)
	if checkErr(w, err) {
		return
	}
	if err := pg.SeedPromptIfEmpty(a.ID, agent.DefaultAssistantPrompt); err != nil {
		log.Printf("[agents] failed to seed starter prompt for %s: %v", a.Key, err)
	}
	writeJSON(w, 200, agentDTO(a))
}

func (s *Server) pgUpdateAgent(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	if a.Builtin {
		writeErr(w, 400, "built-in agent name/description cannot be modified")
		return
	}
	req, ok := decodeJSON[struct{ Name, Description string }](w, r, 0)
	if !ok {
		return
	}
	if req.Name = strings.TrimSpace(req.Name); req.Name == "" {
		writeErr(w, 400, "name must not be empty")
		return
	}
	if checkErr(w, pg.UpdateAgentMeta(a.Key, req.Name, req.Description)) {
		return
	}
	s.invalidateAgentCache(a.Key)
	writeOK(w)
}

func (s *Server) pgDeleteAgent(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	if a.Builtin {
		writeErr(w, 400, "built-in agents cannot be deleted")
		return
	}
	if checkErr(w, pg.DeleteAgent(a.Key)) {
		return
	}
	s.invalidateAgentCache(a.Key)
	if err := pg.RemoveAgentFromToolBindings(a.Key); err != nil {
		log.Printf("[agents] failed to clean up tool bindings for %s: %v", a.Key, err)
	}
	if err := pg.DeleteTriggersForAgent(a.Key); err != nil {
		log.Printf("[agents] failed to clean up triggers for %s: %v", a.Key, err)
	}
	writeJSON(w, 200, map[string]any{"deleted": a.Key})
}

func (s *Server) agentByKey(w http.ResponseWriter, r *http.Request) (*db.DB, *db.Agent, bool) {
	pg := s.pg(w)
	if pg == nil {
		return nil, nil, false
	}
	a, err := pg.GetAgentByKey(r.PathValue("key"))
	if checkErr(w, err) {
		return nil, nil, false
	}
	if a == nil {
		writeErr(w, 404, "agent not found")
		return nil, nil, false
	}
	return pg, a, true
}

func (s *Server) pgSaveAgentConfig(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	req, ok := decodeJSON[struct {
		MaxTurns           *int            `json:"max_turns"`
		RunSeconds         *int            `json:"run_seconds"`
		WebSearch          *bool           `json:"web_search"`
		InteractiveShell   *bool           `json:"interactive_shell"`
		LLMProfileID       json.RawMessage `json:"llm_profile_id"`
		TriggerRunMode     *string         `json:"trigger_run_mode"`
		TriggerMergeMode   *string         `json:"trigger_merge_mode"`
		TriggerMaxParallel *int            `json:"trigger_max_parallel"`
	}](w, r, 0)
	if !ok {
		return
	}
	profileChanged := false
	if req.LLMProfileID != nil {
		var id *int64
		if err := json.Unmarshal(req.LLMProfileID, &id); err != nil {
			writeErr(w, 400, "invalid llm_profile_id format")
			return
		}
		if id != nil {
			if _, ok := s.loadProfileConfig(*id); !ok {
				writeErr(w, 400, "the specified LLM profile does not exist or is invalid")
				return
			}
		}
		if checkErr(w, pg.SetAgentLLMProfile(a.Key, id)) {
			return
		}
		profileChanged = true
	}
	if req.MaxTurns != nil && checkErr(w, pg.SetAgentMaxTurns(a.Key, max(0, *req.MaxTurns))) {
		return
	}
	if req.RunSeconds != nil && checkErr(w, pg.SetAgentRunSeconds(a.Key, max(0, *req.RunSeconds))) {
		return
	}
	if req.WebSearch != nil && checkErr(w, pg.SetAgentWebSearch(a.Key, *req.WebSearch)) {
		return
	}
	if req.InteractiveShell != nil && checkErr(w, pg.SetAgentInteractiveShell(a.Key, *req.InteractiveShell)) {
		return
	}
	if req.TriggerRunMode != nil || req.TriggerMergeMode != nil || req.TriggerMaxParallel != nil {
		runMode, mergeMode, maxPar := a.TriggerRunMode, a.TriggerMergeMode, a.TriggerMaxParallel
		if req.TriggerRunMode != nil {
			runMode = *req.TriggerRunMode
		}
		if req.TriggerMergeMode != nil {
			mergeMode = *req.TriggerMergeMode
		}
		if req.TriggerMaxParallel != nil {
			maxPar = *req.TriggerMaxParallel
		}
		if checkErr(w, pg.SetAgentTriggerBehavior(a.Key, runMode, mergeMode, maxPar)) {
			return
		}
	}
	if profileChanged {
		s.invalidateProfileAgents()
	}
	s.invalidateAgentCache(a.Key)
	s.invalidateTaskAgents()
	s.cfgMu.Lock()
	cfg, on := s.llmCfg, s.llmOn
	s.cfgMu.Unlock()
	if on {
		_ = s.applyLLM(cfg)
	} else if profileChanged {
		s.wakeRunnableTasks()
	}
	resp := map[string]any{"ok": true}
	if req.MaxTurns != nil {
		resp["max_turns"] = *req.MaxTurns
	}
	if req.RunSeconds != nil {
		resp["run_seconds"] = *req.RunSeconds
	}
	writeJSON(w, 200, resp)
}

func (s *Server) pgGetAgent(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	cur, _ := pg.CurrentPrompt(a.ID)
	vars, _ := pg.PromptVars(a.ID)
	vers, _ := pg.ListPromptVersions(a.ID)
	if vers == nil {
		vers = []db.PromptVersion{}
	}
	mcp, _ := pg.AgentVisible(a.ID, "mcp")
	sk, _ := pg.AgentSkillNames(a.ID)
	if sk == nil {
		sk = []string{}
	}
	profs, _ := pg.ListProfiles()
	llmProfiles := make([]map[string]any, 0, len(profs))
	for _, p := range profs {
		llmProfiles = append(llmProfiles, map[string]any{"id": p.ID, "name": p.Name, "model": p.Model, "is_default": p.IsDefault})
	}
	writeJSON(w, 200, map[string]any{
		"agent": agentDTO(a), "prompt": cur, "variables": withGlobalVars(vars), "versions": vers,
		"visibility":                            map[string]any{"mcp": mcp, "skill": sk},
		"llm_profiles":                          llmProfiles,
		"wrapup_prompt":                         a.WrapupPrompt,
		"wrapup_default":                        agent.WrapupDefault(a.Key),
		"wrapup_max_turns":                      a.WrapupMaxTurns,
		"wrapup_max_turns_default":              agent.WrapupTurnsDefault(a.Key),
		"task_timeout_wrapup_supported":         agent.TaskTimeoutWrapupDefault(a.Key) != "",
		"task_timeout_wrapup_prompt":            a.TaskTimeoutWrapupPrompt,
		"task_timeout_wrapup_default":           agent.TaskTimeoutWrapupDefault(a.Key),
		"task_timeout_wrapup_max_turns":         a.TaskTimeoutWrapupMaxTurns,
		"task_timeout_wrapup_max_turns_default": agent.WrapupTurnsDefault(a.Key),
	})
}

func (s *Server) pgSavePrompt(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	body, ok := decodeJSON[struct{ Template, Note string }](w, r, 0)
	if !ok {
		return
	}
	vars, _ := pg.PromptVars(a.ID)
	if bad := validateTemplate(body.Template, withGlobalVars(vars)); bad != "" {
		writeErr(w, 400, bad)
		return
	}
	ver, err := pg.SavePrompt(a.ID, body.Template, body.Note, "ui")
	writeJSONOrErr(w, 200, map[string]any{"version": ver}, err)
}

func (s *Server) pgResetPrompt(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	tmpl, has := agent.BuiltinPromptSeeds()[a.Key]
	if !has {
		writeErr(w, 400, "this agent has no built-in default prompt to restore")
		return
	}
	ver, err := pg.ResetPromptToDefault(a.ID, tmpl)
	writeJSONOrErr(w, 200, map[string]any{"version": ver}, err)
}

func (s *Server) rollbackAgentPrompt(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	body, ok := decodeJSON[struct {
		Version int `json:"version"`
	}](w, r, 0)
	if !ok {
		return
	}
	if body.Version <= 0 {
		writeErr(w, http.StatusBadRequest, "version must be > 0")
		return
	}
	ver, err := pg.RollbackPromptVersion(a.ID, body.Version)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.invalidateAgentCache(a.Key)
	writeJSON(w, http.StatusOK, map[string]any{"version": ver})
}

func (s *Server) pgSaveWrapup(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	body, ok := decodeJSON[struct {
		Prompt   string `json:"prompt"`
		MaxTurns *int   `json:"max_turns"`
	}](w, r, 0)
	if !ok {
		return
	}
	if checkErr(w, pg.SetAgentWrapupPrompt(a.Key, body.Prompt)) {
		return
	}
	if body.MaxTurns != nil && checkErr(w, pg.SetAgentWrapupMaxTurns(a.Key, max(0, *body.MaxTurns))) {
		return
	}
	s.invalidateAgentCache(a.Key)
	writeOK(w)
}

func (s *Server) pgResetWrapup(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	if checkErr(w, pg.SetAgentWrapupPrompt(a.Key, "")) || checkErr(w, pg.SetAgentWrapupMaxTurns(a.Key, 0)) {
		return
	}
	s.invalidateAgentCache(a.Key)
	writeJSON(w, 200, map[string]any{
		"ok":                       true,
		"wrapup_default":           agent.WrapupDefault(a.Key),
		"wrapup_max_turns_default": agent.WrapupTurnsDefault(a.Key),
	})
}

func (s *Server) pgSaveTaskTimeoutWrapup(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	body, ok := decodeJSON[struct {
		Prompt   string `json:"prompt"`
		MaxTurns *int   `json:"max_turns"`
	}](w, r, 0)
	if !ok {
		return
	}
	turns := a.TaskTimeoutWrapupMaxTurns
	if body.MaxTurns != nil {
		turns = max(0, *body.MaxTurns)
	}
	if checkErr(w, pg.SetAgentTaskTimeoutWrapup(a.Key, body.Prompt, turns)) {
		return
	}
	s.invalidateAgentCache(a.Key)
	writeOK(w)
}

func (s *Server) pgResetTaskTimeoutWrapup(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	if checkErr(w, pg.SetAgentTaskTimeoutWrapup(a.Key, "", 0)) {
		return
	}
	s.invalidateAgentCache(a.Key)
	writeJSON(w, 200, map[string]any{
		"ok":                                    true,
		"task_timeout_wrapup_default":           agent.TaskTimeoutWrapupDefault(a.Key),
		"task_timeout_wrapup_max_turns_default": agent.WrapupTurnsDefault(a.Key),
	})
}

func (s *Server) pgListPromptVersions(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	vers, err := pg.ListPromptVersions(a.ID)
	writeJSONOrErr(w, 200, map[string]any{"versions": vers}, err)
}

func (s *Server) pgPromptVars(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	vars, err := pg.PromptVars(a.ID)
	writeJSONOrErr(w, 200, map[string]any{"variables": withGlobalVars(vars)}, err)
}

func (s *Server) pgPreviewPrompt(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	var body struct {
		Template string            `json:"template"`
		Sample   map[string]string `json:"sample"`
	}
	_ = decode(w, r, &body)
	vars, _ := pg.PromptVars(a.ID)
	if body.Template == "" {
		body.Template, _ = pg.CurrentPrompt(a.ID)
	}
	rendered, err := renderPrompt(body.Template, withGlobalVars(vars), body.Sample)
	if err != nil {
		writeJSON(w, 200, map[string]any{"rendered": "", "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"rendered": rendered})
}

func (s *Server) pgGetAgentVisibility(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	mcp, _ := pg.AgentVisible(a.ID, "mcp")
	sk, _ := pg.AgentSkillNames(a.ID)
	if sk == nil {
		sk = []string{}
	}
	writeJSON(w, 200, map[string]any{"mcp": mcp, "skill": sk})
}

func (s *Server) pgSetAgentVisibility(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	body, ok := decodeJSON[struct {
		MCP   []int64  `json:"mcp"`
		Skill []string `json:"skill"`
	}](w, r, 0)
	if !ok {
		return
	}
	if checkErr(w, pg.SetAgentVisibilityKind(a.ID, "mcp", body.MCP)) {
		return
	}
	writeOKOrErr(w, pg.SetAgentSkillVisibility(a.ID, body.Skill))
}

// ---------- tools (built-in tool catalog) ----------

func (s *Server) pgListTools(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ts, err := pg.ListTools()
	if checkErr(w, err) {
		return
	}
	if ts == nil {
		ts = []*db.Tool{}
	}
	for _, tool := range ts {
		if !tool.System {
			tool.Exec = maskToolExec(tool.Exec)
		}
	}
	if counts, countErr := pg.ToolUsageCounts(); countErr != nil {
		log.Printf("[tools] failed to read call stats: %v", countErr)
	} else {
		for _, tool := range ts {
			tool.Calls = counts[tool.Key]
		}
	}
	writeJSON(w, 200, map[string]any{"tools": ts})
}

func (s *Server) pgUpdateTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	key := r.PathValue("key")
	cur, err := pg.GetTool(key)
	if checkErr(w, err) {
		return
	}
	if cur == nil {
		writeErr(w, 404, "tool does not exist: "+key)
		return
	}
	body, ok := decodeJSON[struct {
		Description string          `json:"description"`
		Schema      json.RawMessage `json:"schema"`
		Agents      []string        `json:"agents"`
		Enabled     bool            `json:"enabled"`
	}](w, r, 0)
	if !ok {
		return
	}
	agents, _ := json.Marshal(body.Agents)
	writeOKOrErr(w, pg.UpdateTool(key, body.Description, body.Schema, agents, body.Enabled))
}

func (s *Server) pgResetTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	key := r.PathValue("key")
	for _, sd := range agent.BuiltinToolSeeds() {
		if sd.Key == key {
			schema, _ := json.Marshal(sd.Schema)
			agents, _ := json.Marshal(sd.Agents)
			writeOKOrErr(w, pg.UpsertToolForce(sd.Key, sd.Desc, schema, agents))
			return
		}
	}
	autoAgents, _ := json.Marshal([]string{"auto"})
	for _, t := range append(s.orchestrationTools(), s.platformTools()...) {
		if t.Name() == key {
			schema, _ := json.Marshal(t.InputSchema())
			bindings := autoAgents
			if b, ok := orchestrationToolDefaultAgents[t.Name()]; ok {
				bindings = json.RawMessage(b)
			}
			writeOKOrErr(w, pg.UpsertToolForce(t.Name(), t.Description(), schema, bindings))
			return
		}
	}
	for _, t := range append(s.trafficSuiteTools(), traffic.SeedToolMetas()...) {
		if t.Name() == key {
			schema, _ := json.Marshal(t.InputSchema())
			bindings, _ := json.Marshal(trafficToolDefaultAgents(t.Name()))
			writeOKOrErr(w, pg.UpsertToolForce(t.Name(), t.Description(), schema, bindings))
			return
		}
	}
	retestAgents, _ := json.Marshal([]string{db.FindingRetestAgentKey})
	for _, t := range s.findingRetestTools() {
		if t.Name() == key {
			schema, _ := json.Marshal(t.InputSchema())
			writeOKOrErr(w, pg.UpsertToolForce(t.Name(), t.Description(), schema, retestAgents))
			return
		}
	}
	writeErr(w, 404, "not a built-in tool, or does not exist: "+key)
}

// ---------- mcp ----------

type mcpServerWithRuntime struct {
	*db.MCPServer
	Runtime *mcpServerRuntime `json:"runtime,omitempty"`
}

func (s *Server) pgListMCP(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ms, err := pg.ListMCP()
	if checkErr(w, err) {
		return
	}
	out := make([]mcpServerWithRuntime, 0, len(ms))
	for _, m := range ms {
		m.Env = maskMCPEnv(m.Env)
		var rt *mcpServerRuntime
		if s.mcpPool != nil {
			rt = s.mcpPool.RuntimeSnapshot(m.ID)
		}
		out = append(out, mcpServerWithRuntime{MCPServer: m, Runtime: rt})
	}
	writeJSON(w, 200, map[string]any{"servers": out})
}

func maskedSecret(v string) string {
	if v == "" {
		return ""
	}
	return notify.MaskedPrefix
}

func isMaskedSecret(v string) bool { return notify.IsMasked(strings.TrimSpace(v)) }

func keepIfMasked(v *string) *string {
	if v != nil && isMaskedSecret(*v) {
		return nil
	}
	return v
}

func maskMCPEnv(raw json.RawMessage) json.RawMessage {
	var env map[string]any
	if json.Unmarshal(raw, &env) != nil || env == nil {
		return json.RawMessage(`{}`)
	}
	for k, v := range env {
		if v != "" {
			env[k] = notify.MaskedPrefix
		}
	}
	out, _ := json.Marshal(env)
	return out
}

// unmaskMCPEnv restores masked env secrets only when the MCP destination is unchanged.
func unmaskMCPEnv(pg *db.DB, m *db.MCPServer) error {
	var env, storedEnv map[string]any
	if json.Unmarshal(m.Env, &env) != nil {
		return nil
	}
	all, err := pg.ListMCP()
	if err != nil {
		return err
	}
	var stored *db.MCPServer
	for _, cur := range all {
		if m.ID != 0 && cur.ID == m.ID {
			stored = cur
			_ = json.Unmarshal(cur.Env, &storedEnv)
		}
	}
	moved := stored != nil && (stored.Transport != m.Transport || stored.Command != m.Command ||
		stored.URL != m.URL || canonicalMCPJSON(stored.Args, "[]") != canonicalMCPJSON(m.Args, "[]"))
	for k, v := range env {
		if s, ok := v.(string); ok && notify.IsMasked(s) {
			old, ok := storedEnv[k]
			if !ok {
				return fmt.Errorf("env %q: masked value but nothing stored to keep", k)
			}
			if moved {
				return fmt.Errorf("the MCP destination (transport, command, args or url) changed: re-enter the env values (%q is masked) or clear them; stored secrets are not sent to a new destination", k)
			}
			env[k] = old
		}
	}
	m.Env, err = json.Marshal(env)
	return err
}

func canonicalMCPJSON(raw json.RawMessage, empty string) string {
	var v any
	if len(raw) == 0 || string(raw) == "null" {
		return empty
	}
	if json.Unmarshal(raw, &v) != nil {
		return string(raw)
	}
	out, _ := json.Marshal(v)
	return string(out)
}

func canonicalMCPArgs(raw json.RawMessage) string { return canonicalMCPJSON(raw, "[]") }
func canonicalMCPEnv(raw json.RawMessage) string  { return canonicalMCPJSON(raw, "{}") }

func mcpConfigChanged(prev, next *db.MCPServer) bool {
	if prev == nil || next == nil {
		return false
	}
	return prev.Name != next.Name || prev.Transport != next.Transport || prev.Command != next.Command ||
		prev.URL != next.URL || prev.Insecure != next.Insecure ||
		canonicalMCPJSON(prev.Args, "[]") != canonicalMCPJSON(next.Args, "[]") ||
		canonicalMCPJSON(prev.Env, "{}") != canonicalMCPJSON(next.Env, "{}")
}

func (s *Server) pgSaveMCP(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	m, ok := decodeJSON[db.MCPServer](w, r, 0)
	if !ok {
		return
	}
	isNew := m.ID == 0
	var prev *db.MCPServer
	if !isNew {
		prev, _ = s.findMCPByID(pg, m.ID)
	}
	if err := unmaskMCPEnv(pg, &m); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	hadCachedTools := prev != nil && len(prev.Tools) > 0
	prevFailed := prev != nil && prev.LastConnectOK != nil && !*prev.LastConnectOK
	configChanged := mcpConfigChanged(prev, &m)
	id, err := pg.SaveMCP(&m)
	if checkErr(w, err) {
		return
	}
	s.mcpPool.Invalidate(id)
	s.mcpPool.ResetCircuit(id)
	invalidateMCPHealthCache(id)
	if m.Enabled && (isNew || !hadCachedTools || configChanged || prevFailed) {
		m.ID = id
		if configChanged {
			_ = pg.SaveMCPTools(id, nil)
		}
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		if derr := s.discoverAndCacheMCP(ctx, &m); derr != nil {
			log.Printf("[mcp] tool discovery after saving %s failed: %v", m.Name, derr)
		}
		cancel()
	} else if !m.Enabled && configChanged {
		_ = pg.SaveMCPTools(id, nil)
	}
	writeJSON(w, 200, map[string]any{"id": id})
}

func (s *Server) pgDeleteMCP(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, _ := pathInt(r, "id")
	if checkErr(w, pg.DeleteMCP(id)) {
		return
	}
	s.mcpPool.Invalidate(id)
	invalidateMCPHealthCache(id)
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) findMCPByID(pg *db.DB, id int64) (*db.MCPServer, error) {
	all, err := pg.ListMCP()
	if err != nil {
		return nil, err
	}
	for _, m := range all {
		if m.ID == id {
			return m, nil
		}
	}
	return nil, nil
}

func (s *Server) requireMCPByID(w http.ResponseWriter, r *http.Request) (*db.DB, *db.MCPServer, bool) {
	pg := s.pg(w)
	if pg == nil {
		return nil, nil, false
	}
	id, _ := pathInt(r, "id")
	target, err := s.findMCPByID(pg, id)
	if checkErr(w, err) {
		return nil, nil, false
	}
	if target == nil {
		writeErr(w, 404, "MCP does not exist")
		return nil, nil, false
	}
	return pg, target, true
}

func (s *Server) pgRefreshMCP(w http.ResponseWriter, r *http.Request) {
	pg, target, ok := s.requireMCPByID(w, r)
	if !ok {
		return
	}
	s.mcpPool.Invalidate(target.ID)
	s.mcpPool.ResetCircuit(target.ID)
	invalidateMCPHealthCache(target.ID)
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	if err := s.discoverAndCacheMCP(ctx, target); err != nil {
		writeErr(w, 502, "tool discovery failed: "+err.Error())
		return
	}
	tools, _ := pg.MCPToolsDetailed(target.ID)
	writeJSON(w, 200, map[string]any{"tools": tools, "runtime": s.mcpPool.RuntimeSnapshot(target.ID)})
}

func (s *Server) pgTestMCP(w http.ResponseWriter, r *http.Request) {
	pg, target, ok := s.requireMCPByID(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	res := s.mcpPool.TestServer(ctx, target, s.execPriv)
	if res.OK {
		updateMCPHealthImmediate(pg, target.ID, true, "")
		if res.Instructions != "" {
			_ = pg.UpdateMCPInstructions(target.ID, res.Instructions)
		}
		if len(res.Tools) > 0 {
			_ = pg.SaveMCPTools(target.ID, res.Tools)
		}
	} else {
		updateMCPHealthImmediate(pg, target.ID, false, res.Error)
	}
	writeJSON(w, 200, res)
}

func (s *Server) pgResetMCPCircuit(w http.ResponseWriter, r *http.Request) {
	_, target, ok := s.requireMCPByID(w, r)
	if !ok {
		return
	}
	s.mcpPool.Invalidate(target.ID)
	s.mcpPool.ResetCircuit(target.ID)
	invalidateMCPHealthCache(target.ID)
	writeJSON(w, 200, map[string]any{"ok": true, "runtime": s.mcpPool.RuntimeSnapshot(target.ID)})
}

func mcpToolCallTimeout(timeoutSeconds int) time.Duration {
	const (
		defaultTimeout = 60 * time.Second
		maxTimeout     = 600 * time.Second
	)
	if timeoutSeconds > 0 {
		return min(maxTimeout, time.Duration(timeoutSeconds)*time.Second)
	}
	return defaultTimeout
}

func (s *Server) pgCallMCPTool(w http.ResponseWriter, r *http.Request) {
	_, target, ok := s.requireMCPByID(w, r)
	if !ok {
		return
	}
	req, ok := decodeJSON[struct {
		ToolName  string          `json:"tool_name"`
		Arguments json.RawMessage `json:"arguments"`
	}](w, r, 0)
	if !ok {
		return
	}
	if strings.TrimSpace(req.ToolName) == "" {
		writeErr(w, 400, "tool_name is required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), mcpToolCallTimeout(target.TimeoutSeconds))
	defer cancel()
	res, err := s.mcpPool.CallTool(ctx, target, s.execPriv, req.ToolName, req.Arguments)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) pgMCPTools(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, _ := pathInt(r, "id")
	tools, err := pg.MCPToolsDetailed(id)
	if checkErr(w, err) {
		return
	}
	if tools == nil {
		tools = []db.MCPTool{}
	}
	writeJSON(w, 200, map[string]any{"tools": tools})
}

// ---------- skills (filesystem) ----------

type skillFileNode struct {
	Name          string     `json:"name"`
	Description   string     `json:"description,omitempty"`
	License       string     `json:"license,omitempty"`
	Compatibility string     `json:"compatibility,omitempty"`
	MCPs          []string   `json:"mcps,omitempty"`
	Files         []string   `json:"files"`
	Calls         int        `json:"calls"`
	Tasks         int        `json:"tasks"`
	Agents        []string   `json:"usage_agents"`
	LastUsed      *time.Time `json:"last_used,omitempty"`
}

func (s *Server) fsListSkills(w http.ResponseWriter, r *http.Request) {
	_ = os.MkdirAll(s.skillDir, 0o755)
	allReg, _ := loadSkillsConfined(s.skillDir)
	metaByDir := map[string]skill.Skill{}
	if allReg != nil {
		for _, sk := range allReg.List() {
			if sk.Dir != "" {
				metaByDir[filepath.Base(sk.Dir)] = sk
			}
		}
	}
	entries, err := os.ReadDir(s.skillDir)
	if err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	statBySkill := map[string]db.SkillStat{}
	if s.m.pg != nil {
		stats, err := s.m.pg.SkillStats()
		if err != nil {
			log.Printf("[skills] failed to read call stats: %v", err)
		}
		for _, st := range stats {
			statBySkill[st.Skill] = st
		}
	}
	nodes := []skillFileNode{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dirName := e.Name()
		node := skillFileNode{Name: dirName, Agents: []string{}}
		if st, ok := statBySkill[dirName]; ok {
			node.Calls, node.Tasks, node.Agents, node.LastUsed = st.Calls, st.Tasks, st.Agents, st.LastUsed
		}
		if meta, ok := metaByDir[dirName]; ok {
			node.Description, node.License, node.Compatibility, node.MCPs = meta.Description, meta.License, meta.Compatibility, meta.MCPs
		}
		if node.Files, _ = walkSkillFiles(filepath.Join(s.skillDir, dirName)); node.Files == nil {
			node.Files = []string{}
		}
		nodes = append(nodes, node)
	}
	writeJSON(w, 200, map[string]any{"skills": nodes})
}

func (s *Server) fsSkillUsage(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	name := r.PathValue("name")
	if !validSkillName(name) {
		writeErr(w, 400, "illegal skill name")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	calls, err := pg.RecentSkillCalls(name, limit)
	writeJSONOrErr(w, 200, map[string]any{"calls": calls}, err)
}

func (s *Server) fsMissingSkills(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	missing, err := pg.MissingSkillStats(limit)
	writeJSONOrErr(w, 200, map[string]any{"missing": missing}, err)
}

func cleanStrs(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (s *Server) fsCreateSkill(w http.ResponseWriter, r *http.Request) {
	body, ok := decodeJSON[struct {
		Name          string   `json:"name"`
		Description   string   `json:"description"`
		License       string   `json:"license"`
		Compatibility string   `json:"compatibility"`
		MCPs          []string `json:"mcps"`
		Instructions  string   `json:"instructions"`
	}](w, r, 0)
	if !ok {
		return
	}
	if !validSkillName(body.Name) {
		writeErr(w, 400, "skill name must be 1-64 lowercase alphanumeric/hyphen characters, not starting/ending/doubling hyphens")
		return
	}
	if strings.TrimSpace(body.Description) == "" {
		writeErr(w, 400, "description is required")
		return
	}
	dirCP, err := resolveSkillDir(s.skillDir, body.Name)
	if err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	if dirCP.exists {
		writeErr(w, 409, "skill already exists")
		return
	}
	skillPath := filepath.Join(s.skillDir, body.Name)
	if err := os.MkdirAll(skillPath, 0o755); err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	var sb strings.Builder
	sb.WriteString("---\n")
	fmt.Fprintf(&sb, "name: %s\n", yamlScalar(body.Name))
	fmt.Fprintf(&sb, "description: %s\n", yamlScalar(body.Description))
	if body.License != "" {
		fmt.Fprintf(&sb, "license: %s\n", yamlScalar(body.License))
	}
	if body.Compatibility != "" {
		fmt.Fprintf(&sb, "compatibility: %s\n", yamlScalar(body.Compatibility))
	}
	if mcps := cleanStrs(body.MCPs); len(mcps) > 0 {
		quoted := make([]string, len(mcps))
		for i, m := range mcps {
			quoted[i] = yamlScalar(m)
		}
		fmt.Fprintf(&sb, "mcps: %s\n", strings.Join(quoted, ", "))
	}
	sb.WriteString("---\n")
	if strings.TrimSpace(body.Instructions) != "" {
		sb.WriteString(body.Instructions)
	} else {
		fmt.Fprintf(&sb, "## %s\n\n<!-- Describe step-by-step instructions in Markdown. -->\n\n1. \n2. \n3. \n", body.Name)
	}
	if err := os.WriteFile(filepath.Join(skillPath, "SKILL.md"), []byte(sb.String()), 0o644); err != nil {
		_ = os.RemoveAll(skillPath)
		writeErr(w, 500, safeFSErr(err))
		return
	}
	if err := verifySkillFile(skillPath, body.Name, cleanStrs(body.MCPs)); err != nil {
		_ = os.RemoveAll(skillPath)
		writeErr(w, 400, "generated SKILL.md does not round-trip through the skill parser: "+err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"name": body.Name})
}

func (s *Server) fsUpdateSkillMeta(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !validSkillName(name) {
		writeErr(w, 400, "invalid skill name")
		return
	}
	body, ok := decodeJSON[struct {
		MCPs          *[]string `json:"mcps"`
		Description   *string   `json:"description"`
		License       *string   `json:"license"`
		Compatibility *string   `json:"compatibility"`
	}](w, r, 0)
	if !ok {
		return
	}
	skillExists, cp, err := resolveSkillFile(s.skillDir, name, "SKILL.md")
	if err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	if !skillExists || !cp.exists {
		writeErr(w, 404, "skill not found")
		return
	}
	raw, err := os.ReadFile(cp.realPath)
	if err != nil {
		if os.IsNotExist(err) {
			writeErr(w, 404, "skill not found")
			return
		}
		writeErr(w, 500, safeFSErr(err))
		return
	}
	updated, err := rewriteSkillFrontmatter(raw, body.MCPs, body.Description, body.License, body.Compatibility)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := os.WriteFile(cp.realPath, updated, 0o644); err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	writeOK(w)
}

func yamlScalar(s string) string {
	if s != "" && !strings.ContainsAny(s, ":#{}[]&*!|>'\"%@`,\n") && !strings.HasPrefix(s, " ") && !strings.HasSuffix(s, " ") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func verifySkillFile(skillPath, wantName string, wantMCPs []string) error {
	reg, err := loadSkillsConfined(skillPath)
	if err != nil {
		return fmt.Errorf("load: %s", safeFSErr(err))
	}
	for _, s := range reg.List() {
		if s.Dir == "" {
			continue
		}
		if s.Name != wantName {
			return fmt.Errorf("parsed name %q != written %q (frontmatter did not parse; the name fell back to the directory)", s.Name, wantName)
		}
		if len(wantMCPs) > 0 && len(s.MCPs) != len(wantMCPs) {
			return fmt.Errorf("parsed mcps %v != written %v", s.MCPs, wantMCPs)
		}
		return nil
	}
	return fmt.Errorf("no skill loaded from %s", filepath.Base(skillPath))
}

func warnBrokenSkills(dir string) {
	reg, err := loadSkillsConfined(dir)
	if err != nil {
		return
	}
	for _, s := range reg.List() {
		if s.Dir != "" && s.Name != filepath.Base(s.Dir) {
			log.Printf("[skill] %s: frontmatter did not parse (loaded under the directory name; description and mcps are empty) - fix the YAML in %s", s.Name, filepath.Join(s.Dir, "SKILL.md"))
		}
	}
}

func rewriteSkillFrontmatter(content []byte, mcps *[]string, description, license, compatibility *string) ([]byte, error) {
	lines := strings.Split(string(content), "\n")
	if len(lines) < 2 || strings.TrimSpace(lines[0]) != "---" {
		return nil, fmt.Errorf("SKILL.md has no YAML frontmatter")
	}
	fmEnd := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			fmEnd = i
			break
		}
	}
	if fmEnd < 0 {
		return nil, fmt.Errorf("SKILL.md frontmatter is not closed")
	}
	type kv struct{ k, v string }
	var pairs []kv
	for _, l := range lines[1:fmEnd] {
		if idx := strings.IndexByte(l, ':'); idx >= 0 {
			pairs = append(pairs, kv{strings.TrimSpace(l[:idx]), strings.TrimSpace(l[idx+1:])})
		} else if strings.TrimSpace(l) != "" {
			pairs = append(pairs, kv{"", l})
		}
	}
	applyStr := func(key string, val *string) {
		if val == nil {
			return
		}
		for i, p := range pairs {
			if p.k == key {
				pairs[i].v = yamlScalar(strings.TrimSpace(*val))
				return
			}
		}
		pairs = append(pairs, kv{key, yamlScalar(strings.TrimSpace(*val))})
	}
	applyStr("description", description)
	applyStr("license", license)
	applyStr("compatibility", compatibility)
	if mcps != nil {
		cleaned := cleanStrs(*mcps)
		filtered := pairs[:0]
		for _, p := range pairs {
			if p.k != "mcps" {
				filtered = append(filtered, p)
			}
		}
		pairs = filtered
		if len(cleaned) > 0 {
			quoted := make([]string, len(cleaned))
			for i, m := range cleaned {
				quoted[i] = yamlScalar(m)
			}
			pairs = append(pairs, kv{"mcps", strings.Join(quoted, ", ")})
		}
	}
	var sb strings.Builder
	sb.WriteString("---\n")
	for _, p := range pairs {
		if p.k == "" {
			sb.WriteString(p.v)
		} else {
			fmt.Fprintf(&sb, "%s: %s", p.k, p.v)
		}
		sb.WriteByte('\n')
	}
	sb.WriteString("---\n")
	if fmEnd+1 < len(lines) {
		sb.WriteString(strings.Join(lines[fmEnd+1:], "\n"))
	}
	return []byte(sb.String()), nil
}

const (
	maxSkillZipBytes   = 20 << 20
	maxSkillTotalBytes = 100 << 20
	maxSkillFileBytes  = 20 << 20
	maxSkillEntries    = 4000
)

func skillNameFromFrontmatter(md []byte) string {
	inFM := false
	for _, ln := range strings.Split(string(md), "\n") {
		t := strings.TrimSpace(ln)
		if t == "---" {
			if !inFM {
				inFM = true
				continue
			}
			break
		}
		if inFM && strings.HasPrefix(t, "name:") {
			return strings.Trim(strings.TrimSpace(strings.TrimPrefix(t, "name:")), `"'`)
		}
	}
	return ""
}

// fsUploadSkill installs a skill from a .zip with zip-slip (skillRelPath) and zip-bomb caps.
func (s *Server) fsUploadSkill(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxSkillZipBytes)
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "missing upload file (form field file) or size limit exceeded")
		return
	}
	defer file.Close()
	buf, err := io.ReadAll(file)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	zr, err := newSkillZipReader(buf)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	entriesAll := skillZipEntries(zr)
	if err := checkSkillZipMethods(entriesAll); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var skillMD *skillZipEntry
	for i := range entriesAll {
		e := &entriesAll[i]
		if path.Base(e.name) == "SKILL.md" && (skillMD == nil || strings.Count(e.name, "/") < strings.Count(skillMD.name, "/")) {
			skillMD = e
		}
	}
	if skillMD == nil {
		writeErr(w, 400, "SKILL.md not found in the archive")
		return
	}
	prefix := ""
	if root := path.Dir(skillMD.name); root != "." {
		prefix = root + "/"
	}
	md, err := readZipEntry(skillMD.f)
	if err != nil {
		writeErr(w, 400, "failed to read SKILL.md: "+err.Error())
		return
	}
	name := skillNameFromFrontmatter(md)
	if name == "" && prefix != "" {
		name = path.Base(strings.TrimSuffix(prefix, "/"))
	}
	if name == "" {
		base := path.Base(filepath.ToSlash(hdr.Filename))
		name = strings.TrimSuffix(base, path.Ext(base))
	}
	if !validSkillName(name) {
		writeErr(w, 400, "invalid skill name (taken from the name field of SKILL.md): "+name+
			"(max 64 chars, starts with a letter, only lowercase letters/digits/hyphens or non-ASCII letters such as Chinese, no spaces, dots, or path separators)")
		return
	}
	dirCP, err := resolveSkillDir(s.skillDir, name)
	if err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	skillPath := filepath.Join(s.skillDir, name)
	overwrite := r.URL.Query().Get("overwrite") == "true"
	if dirCP.exists && !overwrite {
		writeErr(w, 409, "skill already exists: "+name+" (retry after confirming if you want to overwrite)")
		return
	}
	_ = os.MkdirAll(s.skillDir, 0o755)
	tmp, err := os.MkdirTemp(s.skillDir, ".upload-*")
	if checkErr(w, err) {
		return
	}
	defer os.RemoveAll(tmp)
	if checkErr(w, os.Chmod(tmp, 0o755)) {
		return
	}
	var total int64
	entries := 0
	for _, e := range entriesAll {
		if prefix != "" && !strings.HasPrefix(e.name, prefix) {
			continue
		}
		rel := strings.TrimPrefix(e.name, prefix)
		if rel == "" {
			continue
		}
		clean, msg := skillRelPath(rel)
		if msg != "" {
			writeErr(w, 400, "archive contains an illegal path "+e.name+": "+msg)
			return
		}
		if entries++; entries > maxSkillEntries {
			writeErr(w, 400, "too many files in the archive")
			return
		}
		if e.f.UncompressedSize64 > maxSkillFileBytes {
			writeErr(w, 400, "file too large: "+rel)
			return
		}
		dst := filepath.Join(tmp, clean)
		if checkErr(w, os.MkdirAll(filepath.Dir(dst), 0o755)) {
			return
		}
		rc, err := e.f.Open()
		if checkErr(w, err) {
			return
		}
		out, err := os.Create(dst)
		if err != nil {
			rc.Close()
			writeErr(w, 500, err.Error())
			return
		}
		n, err := io.Copy(out, io.LimitReader(rc, maxSkillFileBytes+1))
		out.Close()
		rc.Close()
		if checkErr(w, err) {
			return
		}
		if n > maxSkillFileBytes {
			writeErr(w, 400, "file too large: "+rel)
			return
		}
		if total += n; total > maxSkillTotalBytes {
			writeErr(w, 400, "archive too large after extraction")
			return
		}
	}
	if _, err := os.Stat(filepath.Join(tmp, "SKILL.md")); err != nil {
		writeErr(w, 400, "SKILL.md missing after extraction")
		return
	}
	if overwrite {
		_ = os.RemoveAll(skillPath)
	}
	if err := os.Rename(tmp, skillPath); err != nil {
		writeErr(w, 500, "installation failed: "+err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"name": name, "files": entries})
}

func readZipEntry(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, maxSkillFileBytes))
}

func (s *Server) fsDeleteSkill(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	name := r.PathValue("name")
	if !validSkillName(name) {
		writeErr(w, 400, "invalid skill name")
		return
	}
	dirCP, err := resolveSkillDir(s.skillDir, name)
	if err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	if checkErr(w, pg.DeleteSkillVisibility(name)) {
		return
	}
	if dirCP.exists {
		if err := os.RemoveAll(dirCP.entryPath); err != nil {
			writeErr(w, 500, safeFSErr(err))
			return
		}
	}
	writeJSON(w, 200, map[string]any{"deleted": name})
}

const (
	skillPathBlocked = `\%#?*:"<>|`
	maxSkillPathLen  = 512
)

func skillPathRune(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f, r == utf8.RuneError, strings.ContainsRune(skillPathBlocked, r):
		return false
	case unicode.Is(unicode.Cf, r), unicode.Is(unicode.Co, r), unicode.Is(unicode.Cs, r):
		return false
	case r != ' ' && unicode.IsSpace(r):
		return false
	}
	return true
}

// skillRelPath validates a client-supplied relative skill path (character checks before Clean).
func skillRelPath(file string) (string, string) {
	if file == "" || len(file) > maxSkillPathLen {
		return "", "invalid path: empty or too long"
	}
	if !utf8.ValidString(file) {
		return "", "invalid path: not valid UTF-8"
	}
	for _, r := range file {
		if !skillPathRune(r) {
			return "", "invalid path: illegal character " + strconv.QuoteRune(r)
		}
	}
	if strings.Contains(file, "..") {
		return "", "invalid path: '..' not allowed"
	}
	if strings.HasPrefix(file, "/") || strings.Contains(file, "//") {
		return "", "invalid path: must be relative with no empty segments"
	}
	clean := filepath.Clean(file)
	if clean == "." || filepath.IsAbs(clean) || strings.HasPrefix(clean, "..") {
		return "", "invalid path"
	}
	return clean, ""
}

func walkSkillFiles(root string) ([]string, error) {
	var entries []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, relErr := filepath.Rel(root, p)
		if relErr != nil || rel == "." {
			return nil
		}
		if d.IsDir() {
			rel += "/"
		}
		entries = append(entries, rel)
		return nil
	})
	return entries, err
}

func (s *Server) fsListFiles(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !validSkillName(name) {
		writeErr(w, 400, "invalid skill name")
		return
	}
	dirCP, err := resolveSkillDir(s.skillDir, name)
	if err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	if !dirCP.exists {
		writeErr(w, 404, "skill not found")
		return
	}
	if fi, err := os.Stat(dirCP.realPath); err != nil || !fi.IsDir() {
		writeErr(w, 404, "skill not found")
		return
	}
	files, err := walkSkillFiles(dirCP.realPath)
	if err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	if files == nil {
		files = []string{}
	}
	writeJSON(w, 200, map[string]any{"files": files})
}

func (s *Server) resolveValidatedSkillFile(w http.ResponseWriter, name, rawFile string, needFileExist bool, notFoundMsg string) (string, confinedPath, bool) {
	if !validSkillName(name) {
		writeErr(w, 400, "invalid skill name")
		return "", confinedPath{}, false
	}
	file, errMsg := skillRelPath(rawFile)
	if errMsg != "" {
		writeErr(w, 400, errMsg)
		return "", confinedPath{}, false
	}
	skillExists, cp, err := resolveSkillFile(s.skillDir, name, file)
	if err != nil {
		writeErr(w, 400, "invalid path")
		return "", confinedPath{}, false
	}
	if !skillExists || (needFileExist && !cp.exists) {
		writeErr(w, 404, notFoundMsg)
		return "", confinedPath{}, false
	}
	if cp.realPath == cp.realRoot {
		writeErr(w, 400, "invalid path")
		return "", confinedPath{}, false
	}
	return file, cp, true
}

func (s *Server) fsReadFile(w http.ResponseWriter, r *http.Request) {
	file, cp, ok := s.resolveValidatedSkillFile(w, r.PathValue("name"), r.PathValue("file"), true, "file not found")
	if !ok {
		return
	}
	data, err := os.ReadFile(cp.realPath)
	if os.IsNotExist(err) {
		writeErr(w, 404, "file not found")
		return
	}
	if err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	writeJSON(w, 200, map[string]any{"content": string(data), "file": file})
}

func (s *Server) fsWriteFile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !validSkillName(name) {
		writeErr(w, 400, "invalid skill name")
		return
	}
	rawFile := r.PathValue("file")
	if _, errMsg := skillRelPath(rawFile); errMsg != "" {
		writeErr(w, 400, errMsg)
		return
	}
	body, ok := decodeJSON[struct {
		Content string `json:"content"`
	}](w, r, 0)
	if !ok {
		return
	}
	_, cp, ok := s.resolveValidatedSkillFile(w, name, rawFile, false, "skill not found")
	if !ok {
		return
	}
	if err := os.MkdirAll(filepath.Dir(cp.realPath), 0o755); err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	if err := os.WriteFile(cp.realPath, []byte(body.Content), 0o644); err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	invalidateSkillsCache()
	writeOK(w)
}

func (s *Server) fsCreateDir(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !validSkillName(name) {
		writeErr(w, 400, "invalid skill name")
		return
	}
	body, ok := decodeJSON[struct {
		Path string `json:"path"`
	}](w, r, 0)
	if !ok {
		return
	}
	dir, cp, ok := s.resolveValidatedSkillFile(w, name, body.Path, false, "skill not found")
	if !ok {
		return
	}
	if err := os.MkdirAll(cp.realPath, 0o755); err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	writeJSON(w, 201, map[string]any{"dir": dir})
}

func (s *Server) fsDeletePath(w http.ResponseWriter, r *http.Request) {
	file, cp, ok := s.resolveValidatedSkillFile(w, r.PathValue("name"), r.PathValue("file"), true, "not found")
	if !ok {
		return
	}
	if err := os.RemoveAll(cp.entryPath); err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": file})
}

// ---------- visibility ----------

func (s *Server) pgSkillVisibility(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	agents, err := pg.SkillAgents(r.PathValue("name"))
	writeJSONOrErr(w, 200, map[string]any{"agents": idStrings(agents)}, err)
}

func (s *Server) pgToggleSkillVisibility(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	body, ok := decodeJSON[struct {
		AgentID   int64  `json:"agent_id,string"`
		SkillName string `json:"skill_name"`
		Visible   bool   `json:"visible"`
	}](w, r, 0)
	if !ok {
		return
	}
	writeOKOrErr(w, pg.ToggleSkillVisibility(body.AgentID, body.SkillName, body.Visible))
}

func (s *Server) pgResourceVisibility(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, _ := pathInt(r, "id")
	agents, err := pg.ResourceAgents(r.PathValue("kind"), id)
	writeJSONOrErr(w, 200, map[string]any{"agents": idStrings(agents)}, err)
}

func (s *Server) pgToggleVisibility(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	body, ok := decodeJSON[struct {
		AgentID    int64  `json:"agent_id,string"`
		Kind       string `json:"kind"`
		ResourceID int64  `json:"resource_id"`
		Visible    bool   `json:"visible"`
	}](w, r, 0)
	if !ok {
		return
	}
	writeOKOrErr(w, pg.ToggleVisibility(body.AgentID, body.Kind, body.ResourceID, body.Visible))
}

// ---------- llm profiles ----------

func (s *Server) pgListProfiles(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ps, err := pg.ListProfiles()
	writeJSONOrErr(w, 200, map[string]any{"profiles": llmProfileDTOs(ps)}, err)
}

func (s *Server) pgSaveProfile(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	body, ok := decodeJSON[struct {
		db.LLMProfile
		APIKey           string   `json:"api_key"`
		Streaming        *bool    `json:"streaming"`
		SourceProfileID  *int64   `json:"source_profile_id"`
		PriceInputPerM   *float64 `json:"price_input_per_m"`
		PriceOutputPerM  *float64 `json:"price_output_per_m"`
		PriceCacheReadM  *float64 `json:"price_cache_read_per_m"`
		PriceCacheWriteM *float64 `json:"price_cache_write_per_m"`
	}](w, r, 0)
	if !ok {
		return
	}
	p := body.LLMProfile
	hasExplicitPrices := body.PriceInputPerM != nil || body.PriceOutputPerM != nil || body.PriceCacheReadM != nil || body.PriceCacheWriteM != nil
	if body.PriceInputPerM != nil {
		p.PriceInputPerM = max(0, *body.PriceInputPerM)
	}
	if body.PriceOutputPerM != nil {
		p.PriceOutputPerM = max(0, *body.PriceOutputPerM)
	}
	if body.PriceCacheReadM != nil {
		p.PriceCacheReadPerM = max(0, *body.PriceCacheReadM)
	}
	if body.PriceCacheWriteM != nil {
		p.PriceCacheWritePerM = max(0, *body.PriceCacheWriteM)
	}
	if strings.EqualFold(strings.TrimSpace(p.Format), "anthropic-oauth") {
		writeErr(w, 400, `direct Anthropic OAuth ("anthropic-oauth") has been removed; use "claude-cli" instead`)
		return
	}
	p.APIKey = strings.TrimSpace(body.APIKey)
	p.Streaming = body.Streaming == nil || *body.Streaming
	var stored, srcProfile *db.LLMProfile
	if p.ID == 0 && body.SourceProfileID != nil && *body.SourceProfileID > 0 {
		var err error
		if srcProfile, err = pg.ProfileByID(*body.SourceProfileID); checkErr(w, err) {
			return
		}
		if srcProfile == nil {
			writeErr(w, 400, "source profile not found")
			return
		}
	}
	// Restore masked proxy only when a stored proxy exists and endpoint scope is unchanged.
	if isMaskedSecret(p.Proxy) {
		var ref *db.LLMProfile
		if p.ID != 0 {
			var err error
			if stored, err = pg.ProfileByID(p.ID); err == nil {
				ref = stored
			}
		} else {
			ref = srcProfile
		}
		if ref == nil || strings.TrimSpace(ref.Proxy) == "" {
			writeErr(w, 400, "proxy is a masked placeholder but no stored proxy to keep; enter the proxy or clear it")
			return
		}
		if !sameAPIKeyScope(p.Format, p.BaseURL, ref.Format, ref.BaseURL) {
			writeErr(w, 400, "the stored proxy is only valid for its original endpoint; re-enter proxy when changing provider or base_url")
			return
		}
		p.Proxy = ref.Proxy
	}
	targetCfg := agent.ConfigFrom(p.Format, "", p.BaseURL, "", "")
	if targetCfg.OAuthProvider() != "" {
		p.APIKey, p.APIKeyHint, p.ClearAPIKey = "", "", true
	} else if p.ID == 0 && p.APIKey == "" {
		if srcProfile != nil && strings.TrimSpace(srcProfile.APIKey) != "" {
			if !sameAPIKeyScope(p.Format, p.BaseURL, srcProfile.Format, srcProfile.BaseURL) || !sameLLMProxy(p.Proxy, srcProfile.Proxy) {
				writeErr(w, 400, "the source profile API key is only valid for its original endpoint and proxy; enter api_key when changing provider, base_url, or proxy")
				return
			}
			p.APIKey = srcProfile.APIKey
		} else if targetCfg.NeedsAPIKey() {
			p.APIKey = s.findEndpointAPIKey(p.Format, p.BaseURL, p.Proxy)
		}
	}
	if p.ID != 0 && p.APIKey == "" {
		if stored == nil {
			var err error
			if stored, err = pg.ProfileByID(p.ID); checkErr(w, err) {
				return
			}
		}
		if stored != nil && strings.TrimSpace(stored.APIKey) != "" {
			if !sameAPIKeyScope(p.Format, p.BaseURL, stored.Format, stored.BaseURL) || !sameLLMProxy(p.Proxy, stored.Proxy) {
				if targetCfg.NeedsAPIKey() {
					writeErr(w, 400, "the saved API key is only valid for its original endpoint and proxy; re-enter api_key when changing provider, base_url, or proxy")
					return
				}
				p.APIKeyHint, p.ClearAPIKey = "", true
			}
		} else if targetCfg.NeedsAPIKey() {
			p.APIKey = s.findEndpointAPIKey(p.Format, p.BaseURL, p.Proxy)
		}
	}
	if targetCfg.NeedsAPIKey() && p.APIKey == "" && (p.ID == 0 || stored == nil || strings.TrimSpace(stored.APIKey) == "") {
		writeErr(w, 400, "api_key required")
		return
	}
	if p.ContextWindowK < 0 {
		p.ContextWindowK = 0
	} else if p.ContextWindowK >= 8192 {
		p.ContextWindowK = (p.ContextWindowK + 500) / 1000
	}
	p.ContextWindowK = min(p.ContextWindowK, 2000)
	p.MaxTokens = max(0, p.MaxTokens)
	if p.Format != "openai" || p.MaxTokensField != llm.MaxTokensFieldCompletion {
		p.MaxTokensField = ""
	}
	if err := validateProfileThinking(&p); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ua, err := agent.ValidateUserAgent(p.UserAgent)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	p.UserAgent = ua
	if targetCfg.OAuthProvider() != "" && strings.TrimSpace(p.BaseURL) != "" && !sameLLMEndpoint(p.Format, p.BaseURL, p.Format, "") {
		writeErr(w, 400, "OAuth credentials are only sent to the canonical provider endpoint; custom base_url is not allowed")
		return
	}
	guard := newModelURLGuard(s)
	if targetCfg.Format != agent.FormatAntigravity && targetCfg.Format != agent.FormatClaudeCLI && targetCfg.Format != agent.FormatQoderCLI && strings.TrimSpace(p.BaseURL) != "" {
		if _, _, _, err := guard.validateURLSyntax(p.BaseURL, "base_url", false); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if strings.TrimSpace(p.Proxy) != "" {
		if _, _, _, err := guard.validateURLSyntax(p.Proxy, "proxy", true); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	// Preserve stored prices or auto-seed catalog prices (per 1M tokens) only when
	// the request omitted all price fields, allowing operators to explicitly zero prices.
	if !hasExplicitPrices && p.PriceInputPerM == 0 && p.PriceOutputPerM == 0 && p.PriceCacheReadPerM == 0 && p.PriceCacheWritePerM == 0 {
		if p.ID != 0 && stored == nil {
			stored, _ = pg.ProfileByID(p.ID)
		}
		if stored != nil && stored.Format == p.Format && strings.EqualFold(stored.Model, p.Model) &&
			(stored.PriceInputPerM > 0 || stored.PriceOutputPerM > 0 || stored.PriceCacheReadPerM > 0 || stored.PriceCacheWritePerM > 0) {
			p.PriceInputPerM, p.PriceOutputPerM = stored.PriceInputPerM, stored.PriceOutputPerM
			p.PriceCacheReadPerM, p.PriceCacheWritePerM = stored.PriceCacheReadPerM, stored.PriceCacheWritePerM
		} else if p.Format != "ollama" {
			if det, ok := s.lookupBestModelDetail(p.Format, p.Model); ok && (det.PriceInputPerM > 0 || det.PriceOutputPerM > 0) {
				p.PriceInputPerM, p.PriceOutputPerM = det.PriceInputPerM, det.PriceOutputPerM
				p.PriceCacheReadPerM, p.PriceCacheWritePerM = det.PriceCacheReadPerM, det.PriceCacheWritePerM
			}
		}
	}
	id, err := pg.SaveProfile(&p)
	if err != nil {
		if errors.Is(err, db.ErrLLMProfileNotFound) {
			writeErr(w, 404, err.Error())
		} else {
			writeErr(w, 500, err.Error())
		}
		return
	}
	p.ID = id
	if p.APIKey != "" && !p.ClearAPIKey && targetCfg.NeedsAPIKey() {
		s.backfillKeylessSiblingProfiles(&p)
	}
	s.invalidateProfileAgents()
	if !s.reapplyActiveProfile() {
		s.wakeRunnableTasks()
	}
	s.reopenTransientBlockedIntentsOnActiveTasks()
	writeJSON(w, 200, map[string]any{"id": id})
}

var adaptiveOnlyPrefixes = []string{"claude-opus-5", "claude-sonnet-5", "claude-haiku-5", "claude-opus-4-8", "claude-opus-4.8", "claude-opus-4-7", "claude-opus-4.7"}

func validateProfileThinking(p *db.LLMProfile) error {
	p.ThinkingType, p.ThinkingDisplay, p.ReasoningEffort = strings.TrimSpace(p.ThinkingType), strings.TrimSpace(p.ThinkingDisplay), strings.TrimSpace(p.ReasoningEffort)
	p.ThinkingBudget = max(0, p.ThinkingBudget)
	switch p.ThinkingType {
	case "", "disabled", "enabled", "adaptive":
	default:
		return fmt.Errorf("invalid thinking_type %q (allowed: empty, disabled, enabled, adaptive)", p.ThinkingType)
	}
	switch p.ThinkingDisplay {
	case "", "summarized", "omitted":
	default:
		return fmt.Errorf("invalid thinking_display %q (allowed: empty, summarized, omitted)", p.ThinkingDisplay)
	}
	if p.ThinkingType != "enabled" {
		p.ThinkingBudget = 0
	}
	if p.Format != "anthropic" && p.Format != "anthropic-oauth" && p.Format != "claude-cli" {
		return nil
	}
	norm := normalizeModelKey(p.Model)
	isAdaptiveOnly := strings.Contains(norm, "fable") || strings.Contains(norm, "mythos")
	for _, pref := range adaptiveOnlyPrefixes {
		if strings.HasPrefix(norm, pref) {
			isAdaptiveOnly = true
			break
		}
	}
	if isAdaptiveOnly && p.ThinkingType == "enabled" {
		return fmt.Errorf("model %q requires thinking_type \"adaptive\" (not \"enabled\")", p.Model)
	}
	if strings.HasPrefix(norm, "claude-") {
		if det, known := lookupKnownModelSpec(p.Format, p.Model); known {
			if det.ThinkingType == "enabled" && p.ThinkingType == "adaptive" {
				return fmt.Errorf("model %q does not support thinking_type \"adaptive\" (use \"enabled\" with thinking_budget)", p.Model)
			}
			if det.ThinkingType == "" && len(det.ReasoningLevels) == 0 && p.ThinkingType != "" && p.ThinkingType != "disabled" {
				return fmt.Errorf("model %q does not support extended thinking", p.Model)
			}
			if p.ReasoningEffort != "" && p.ReasoningEffort != "none" {
				if len(det.ReasoningLevels) == 0 {
					return fmt.Errorf("model %q does not support reasoning_effort %q", p.Model, p.ReasoningEffort)
				}
				if !containsStr(det.ReasoningLevels, p.ReasoningEffort) {
					return fmt.Errorf("model %q does not support reasoning_effort %q (supported: %s)", p.Model, p.ReasoningEffort, strings.Join(det.ReasoningLevels, ", "))
				}
			}
		}
	}
	if p.ThinkingType == "enabled" {
		if p.ThinkingBudget > 0 && p.ThinkingBudget < 1024 {
			return fmt.Errorf("thinking_budget must be at least 1024 when thinking_type is \"enabled\"")
		}
		if p.MaxTokens > 0 {
			effBudget := max(1024, p.ThinkingBudget)
			if p.MaxTokens <= effBudget {
				return fmt.Errorf("max_tokens (%d) must be greater than thinking_budget (%d) when thinking_type is \"enabled\"", p.MaxTokens, effBudget)
			}
		}
	}
	if p.ThinkingType == "adaptive" && p.MaxTokens > 0 && p.MaxTokens < 1024 {
		return fmt.Errorf("max_tokens (%d) must be at least 1024 when thinking_type is \"adaptive\"", p.MaxTokens)
	}
	return nil
}

func (s *Server) pgGetLLMRetryPolicy(w http.ResponseWriter, r *http.Request) {
	if pg := s.pg(w); pg != nil {
		writeJSON(w, 200, pg.LLMRetryPolicy())
	}
}

func (s *Server) pgSaveLLMRetryPolicy(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	pol, ok := decodeJSON[db.LLMRetryPolicy](w, r, 0)
	if !ok {
		return
	}
	if checkErr(w, pg.SetLLMRetryPolicy(pol)) {
		return
	}
	s.applyRetryPolicy()
	s.invalidateProfileAgents()
	s.reapplyActiveProfile()
	writeJSON(w, 200, pg.LLMRetryPolicy())
}

func (s *Server) pgDeleteProfile(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, _ := pathInt(r, "id")
	if err := pg.DeleteProfileContext(r.Context(), id); err != nil {
		switch {
		case errors.Is(err, db.ErrActiveLLMProfileDelete):
			writeErr(w, 409, "the currently active LLM profile cannot be deleted; activate another profile first")
		case errors.Is(err, db.ErrLLMProfileReferencesChanged):
			writeErr(w, 409, "the LLM profile is being modified by a task or session; retry")
		case errors.Is(err, context.DeadlineExceeded):
			writeErr(w, 409, "timed out waiting for LLM profile references to be released; retry")
		case errors.Is(err, db.ErrLLMProfileNotFound):
			writeErr(w, 404, err.Error())
		default:
			writeErr(w, 500, err.Error())
		}
		return
	}
	s.invalidateProfileAgents()
	s.llmHealth.Reset(id)
	s.restoreTasksAfterProfileDelete(pg)
	if !s.reapplyActiveProfile() {
		s.wakeRunnableTasks()
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) restoreTasksAfterProfileDelete(pg *db.DB) {
	for _, task := range s.m.List() {
		if taskID, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
			if pt, err := pg.GetTask(taskID); err == nil && pt != nil {
				s.syncTaskLLMState(pt)
				s.invalidateTaskLLMCaches(task.ID)
				if !isTerminalStatus(task.lifecycleSnapshot().Status) && s.taskRuntimeAvailable(task, "planner", "worker") {
					if _, reopenErr := task.Store.ReopenIntentsByBlockedReason(db.IntentBlockedLLMQuota); reopenErr != nil {
						log.Printf("[llm-profile] task %s reopen quota-blocked intents after profile delete: %v", task.ID, reopenErr)
					}
				}
				task.Notify()
			}
		}
	}
}

func (s *Server) pgActivateProfile(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	body, ok := decodeJSON[struct {
		ID int64 `json:"id"`
	}](w, r, 0)
	if !ok {
		return
	}
	if checkErr(w, pg.SetActiveProfile(body.ID)) {
		return
	}
	s.invalidateProfileAgents()
	s.reapplyActiveProfile()
	s.reopenTransientBlockedIntentsOnActiveTasks()
	writeOK(w)
}

func (s *Server) pgLLMPoolStatus(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) != nil {
		writeJSON(w, 200, s.llmPoolStatus())
	}
}

func (s *Server) pgLLMPoolReset(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	body, ok := decodeJSON[struct {
		ID int64 `json:"id"`
	}](w, r, 0)
	if !ok {
		return
	}
	if body.ID > 0 {
		s.llmHealth.Reset(body.ID)
	} else {
		for id := range s.llmHealth.Snapshot() {
			s.llmHealth.Reset(id)
		}
	}
	s.reopenTransientBlockedIntentsOnActiveTasks()
	s.wakeRunnableTasks()
	writeJSON(w, 200, s.llmPoolStatus())
}

const (
	maxModelRedirects      = 5
	LLMPrivateEndpointsEnv = "ARTEX_LLM_PRIVATE_ENDPOINTS"
)

type modelURLRefusalError struct{ msg string }

func (e *modelURLRefusalError) Error() string { return e.msg }

func normalizeModelHost(host string) (kind, normalized string, ok bool) {
	if host = strings.TrimSpace(host); host == "" {
		return "", "", false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return intercept.TargetIP, addr.Unmap().WithZone("").String(), true
	}
	t, ok := intercept.NormalizeTarget(host)
	if !ok || t.Kind == intercept.TargetCIDR || t.Host == "" {
		return "", "", false
	}
	return t.Kind, t.Host, true
}

func urlEffectivePort(u *url.URL) (int, bool) {
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		return n, err == nil && n >= 1 && n <= 65535
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return 80, true
	case "https":
		return 443, true
	case "socks5":
		return 1080, true
	}
	return 0, false
}

func parsePrivateModelEndpoints(raw string) map[string]bool {
	out := map[string]bool{}
	for _, entry := range strings.Split(raw, ",") {
		if entry = strings.TrimSpace(entry); entry == "" {
			continue
		}
		host, portStr, err := net.SplitHostPort(entry)
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			continue
		}
		if _, normHost, ok := normalizeModelHost(host); ok {
			out[net.JoinHostPort(normHost, strconv.Itoa(port))] = true
		}
	}
	return out
}

func sameRedirectHost(a, b *url.URL) bool {
	ha := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.Hostname())), ".")
	hb := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(b.Hostname())), ".")
	return ha != "" && ha == hb
}

func sameRedirectAuthTarget(orig, next *url.URL) bool {
	if !sameRedirectHost(orig, next) {
		return false
	}
	origPort, okA := urlEffectivePort(orig)
	nextPort, okB := urlEffectivePort(next)
	if !okA || !okB {
		return false
	}
	os, ns := strings.ToLower(orig.Scheme), strings.ToLower(next.Scheme)
	if os == ns {
		return origPort == nextPort
	}
	return os == "http" && ns == "https" && origPort == 80 && nextPort == 443
}

// stripCrossOriginRedirectAuth strips credentials whenever a redirect leaves the original host/port.
func stripCrossOriginRedirectAuth(req *http.Request, via []*http.Request) {
	if len(via) == 0 {
		return
	}
	orig := via[0].URL
	strip := !sameRedirectAuthTarget(orig, req.URL)
	for i := 1; !strip && i < len(via); i++ {
		strip = !sameRedirectAuthTarget(orig, via[i].URL)
	}
	if strip {
		for _, h := range []string{"x-api-key", "Authorization", "Proxy-Authorization", "Cookie"} {
			req.Header.Del(h)
		}
	}
}

func (s *Server) isBlockedModelAddr(addr netip.Addr, allowPrivate bool) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap().WithZone("")
	if (s != nil && s.allowLoopbackModels && addr.IsLoopback()) || !intercept.IsNonPublicAddr(addr) {
		return false
	}
	// Allow-listed private endpoints may reach loopback/RFC1918, never link-local/metadata.
	return !(allowPrivate && (addr.IsLoopback() || (addr.IsPrivate() && intercept.ValidateExemptionHost(addr.String()) == nil)))
}

func (s *Server) lookupModelIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	if s != nil && s.modelLookupIP != nil {
		return s.modelLookupIP(ctx, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

type modelURLGuard struct {
	s                *Server
	privateEndpoints map[string]bool
	mu               sync.Mutex
	allowedDialAddrs map[string]bool
}

func newModelURLGuard(s *Server) *modelURLGuard {
	return &modelURLGuard{s: s, privateEndpoints: parsePrivateModelEndpoints(os.Getenv(LLMPrivateEndpointsEnv))}
}

func (g *modelURLGuard) allowDialAddr(addr netip.Addr, port int) {
	if !addr.IsValid() || port < 1 || port > 65535 {
		return
	}
	key := net.JoinHostPort(addr.Unmap().WithZone("").String(), strconv.Itoa(port))
	g.mu.Lock()
	if g.allowedDialAddrs == nil {
		g.allowedDialAddrs = map[string]bool{}
	}
	g.allowedDialAddrs[key] = true
	g.mu.Unlock()
}

func (g *modelURLGuard) isAllowedDialAddr(addr netip.Addr, port string) bool {
	key := net.JoinHostPort(addr.Unmap().WithZone("").String(), port)
	g.mu.Lock()
	ok := g.allowedDialAddrs[key]
	g.mu.Unlock()
	return ok
}

func (g *modelURLGuard) blockDial(_, address string, _ syscall.RawConn) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return &modelURLRefusalError{msg: "target address is not allowed"}
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || g.s.isBlockedModelAddr(addr, g.isAllowedDialAddr(addr, port)) {
		return &modelURLRefusalError{msg: "target address is not allowed"}
	}
	return nil
}

// validateURLSyntax validates scheme, host, port, and literal/localhost SSRF policy without DNS resolution.
func (g *modelURLGuard) validateURLSyntax(rawURL, role string, allowSocks5 bool) (*url.URL, string, bool, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, "", false, &modelURLRefusalError{msg: fmt.Sprintf("invalid %s URL", role)}
	}
	scheme := strings.ToLower(u.Scheme)
	allowedScheme := scheme == "http" || scheme == "https" || (allowSocks5 && scheme == "socks5")
	if !allowedScheme {
		if allowSocks5 {
			return nil, "", false, &modelURLRefusalError{msg: fmt.Sprintf("%s URL must use http, https, or socks5", role)}
		}
		return nil, "", false, &modelURLRefusalError{msg: fmt.Sprintf("%s URL must use http or https", role)}
	}
	if u.Opaque != "" {
		return nil, "", false, &modelURLRefusalError{msg: fmt.Sprintf("invalid %s URL", role)}
	}
	port, ok := urlEffectivePort(u)
	if !ok {
		return nil, "", false, &modelURLRefusalError{msg: fmt.Sprintf("invalid %s URL", role)}
	}
	kind, normHost, ok := normalizeModelHost(u.Hostname())
	if !ok {
		return nil, "", false, &modelURLRefusalError{msg: fmt.Sprintf("invalid %s URL host", role)}
	}
	allowPrivate := g.privateEndpoints[net.JoinHostPort(normHost, strconv.Itoa(port))]
	if kind == intercept.TargetIP {
		addr, err := netip.ParseAddr(normHost)
		if err != nil || g.s.isBlockedModelAddr(addr, allowPrivate) {
			return nil, "", false, &modelURLRefusalError{msg: fmt.Sprintf("%s URL host is not allowed", role)}
		}
		if allowPrivate {
			g.allowDialAddr(addr, port)
		}
		return u, normHost, true, nil
	}
	if !allowPrivate && !(g.s != nil && g.s.allowLoopbackModels) && (normHost == "localhost" || strings.HasSuffix(normHost, ".localhost")) {
		return nil, "", false, &modelURLRefusalError{msg: fmt.Sprintf("%s URL host is not allowed", role)}
	}
	return u, normHost, false, nil
}

// validateURL enforces public-only http(s) endpoints unless exact host:port is in ARTEX_LLM_PRIVATE_ENDPOINTS.
func (g *modelURLGuard) validateURL(ctx context.Context, rawURL, role string) (*url.URL, error) {
	u, normHost, isIP, err := g.validateURLSyntax(rawURL, role, false)
	if err != nil || isIP {
		return u, err
	}
	port, _ := urlEffectivePort(u)
	allowPrivate := g.privateEndpoints[net.JoinHostPort(normHost, strconv.Itoa(port))]
	addrs, err := g.s.lookupModelIPs(ctx, normHost)
	if err != nil || len(addrs) == 0 {
		return nil, &modelURLRefusalError{msg: fmt.Sprintf("failed to resolve %s host", role)}
	}
	for _, addr := range addrs {
		if g.s.isBlockedModelAddr(addr, allowPrivate) {
			return nil, &modelURLRefusalError{msg: fmt.Sprintf("%s URL host is not allowed", role)}
		}
	}
	if allowPrivate {
		for _, addr := range addrs {
			g.allowDialAddr(addr, port)
		}
	}
	return u, nil
}

type cachedModelCatalog struct {
	models    []string
	details   []modelDetail
	expiresAt time.Time
}

const modelCatalogCacheTTL = 10 * time.Minute

func (s *Server) getCachedModelCatalog(provider string) ([]string, []modelDetail, bool) {
	s.modelCatalogMu.Lock()
	defer s.modelCatalogMu.Unlock()
	c, ok := s.modelCatalogCache[provider]
	if !ok || time.Now().After(c.expiresAt) {
		return nil, nil, false
	}
	return append([]string(nil), c.models...), append([]modelDetail(nil), c.details...), true
}

func (s *Server) putCachedModelCatalog(provider string, models []string, details []modelDetail) {
	s.modelCatalogMu.Lock()
	defer s.modelCatalogMu.Unlock()
	if s.modelCatalogCache == nil {
		s.modelCatalogCache = map[string]cachedModelCatalog{}
	}
	s.modelCatalogCache[provider] = cachedModelCatalog{
		models: append([]string(nil), models...), details: append([]modelDetail(nil), details...),
		expiresAt: time.Now().Add(modelCatalogCacheTTL),
	}
}

func (s *Server) modelCatalogGeneration(provider string) uint64 {
	s.modelCatalogMu.Lock()
	defer s.modelCatalogMu.Unlock()
	return s.modelCatalogGen[provider]
}

func (s *Server) commitModelCatalogIfCurrent(provider string, expectedGen uint64, oauthProv string, models []string, details []modelDetail, persistDisk bool) bool {
	if oauthProv != "" && !s.ensureOAuth().IsConnected(oauthProv) {
		return false
	}
	s.modelCatalogMu.Lock()
	defer s.modelCatalogMu.Unlock()
	if s.modelCatalogGen[provider] != expectedGen {
		return false
	}
	if s.modelCatalogCache == nil {
		s.modelCatalogCache = map[string]cachedModelCatalog{}
	}
	s.modelCatalogCache[provider] = cachedModelCatalog{
		models: append([]string(nil), models...), details: append([]modelDetail(nil), details...),
		expiresAt: time.Now().Add(modelCatalogCacheTTL),
	}
	if persistDisk {
		s.writeDiskProviderCatalog(provider, models, details)
	}
	return true
}

func (s *Server) invalidateModelCatalogCache(provider string) {
	s.modelCatalogMu.Lock()
	if s.modelCatalogGen == nil {
		s.modelCatalogGen = map[string]uint64{}
	}
	s.modelCatalogGen[provider]++
	delete(s.modelCatalogCache, provider)
	s.deleteDiskProviderCatalog(provider)
	s.modelCatalogMu.Unlock()
}

func (s *Server) tryBeginCatalogRefresh(provider string) bool {
	s.modelCatalogMu.Lock()
	defer s.modelCatalogMu.Unlock()
	if s.modelCatalogRefreshing == nil {
		s.modelCatalogRefreshing = map[string]bool{}
	}
	if s.modelCatalogRefreshing[provider] {
		return false
	}
	s.modelCatalogRefreshing[provider] = true
	return true
}

func (s *Server) endCatalogRefresh(provider string) {
	s.modelCatalogMu.Lock()
	delete(s.modelCatalogRefreshing, provider)
	s.modelCatalogMu.Unlock()
}

func (s *Server) pgListDevinOrAgyModels(w http.ResponseWriter, r *http.Request, provider, rawBaseURL, rawProxy string, force bool) {
	if strings.TrimSpace(rawBaseURL) != "" && !sameLLMEndpoint(provider, rawBaseURL, provider, "") {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "OAuth credentials are only sent to the canonical provider endpoint; custom base_url is not allowed"})
		return
	}
	oauthProv := oauth.ProviderAntigravity
	if provider == "devin" {
		oauthProv = oauth.ProviderDevin
	} else if provider == "claude-cli" {
		oauthProv = oauth.ProviderClaudeCLI
	} else if provider == "qoder-cli" {
		oauthProv = oauth.ProviderQoderCLI
	}
	if !s.ensureOAuth().IsConnected(oauthProv) {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "OAuth account is not signed in; click Sign in first"})
		return
	}
	reg := s.ensureModelRegistry()
	if reg != nil {
		reg.TriggerBackgroundRefresh(s.ctx)
	}
	if !force {
		if models, details, ok := s.getCachedModelCatalog(provider); ok {
			writeJSON(w, 200, map[string]any{"ok": true, "models": models, "model_details": details, "cache_source": "memory"})
			return
		}
		diskGen := s.modelCatalogGeneration(provider)
		if models, details, updatedAt, ok := s.readDiskProviderCatalog(provider); ok {
			s.commitModelCatalogIfCurrent(provider, diskGen, oauthProv, models, details, false)
			if time.Since(updatedAt) > diskCatalogStaleAfter && s.tryBeginCatalogRefresh(provider) {
				bgGen := s.modelCatalogGeneration(provider)
				go func() {
					defer s.endCatalogRefresh(provider)
					bgCtx := s.ctx
					if bgCtx == nil {
						bgCtx = context.Background()
					}
					ctx, cancel := context.WithTimeout(bgCtx, 45*time.Second)
					defer cancel()
					_, _, _, _ = s.fetchDevinOrAgyLive(ctx, provider, rawProxy, reg, bgGen)
				}()
			}
			writeJSON(w, 200, map[string]any{"ok": true, "models": models, "model_details": details, "cache_source": "disk"})
			return
		}
	}
	models, details, liveOK, errMsg := s.fetchDevinOrAgyLive(r.Context(), provider, rawProxy, reg, s.modelCatalogGeneration(provider))
	if errMsg != "" {
		writeJSON(w, 200, map[string]any{"ok": false, "error": errMsg})
		return
	}
	src := "fallback"
	if liveOK {
		src = "live"
	}
	writeJSON(w, 200, map[string]any{"ok": true, "models": models, "model_details": details, "cache_source": src})
}

func (s *Server) fetchDevinOrAgyLive(ctx context.Context, provider, rawProxy string, reg *modelRegistry, expectedGen uint64) ([]string, []modelDetail, bool, string) {
	client := &http.Client{Timeout: 30 * time.Second}
	if p := strings.TrimSpace(rawProxy); p != "" {
		guard := newModelURLGuard(s)
		proxyURL, err := guard.validateURL(ctx, p, "proxy")
		if err != nil {
			return nil, nil, false, err.Error()
		}
		var cleanup func()
		client, cleanup = s.newGuardedModelHTTPClient(guard, proxyURL, 10*time.Second, 30*time.Second, false)
		defer cleanup()
	}
	enrich := func(d *modelDetail, lookupKey string) {
		if reg != nil {
			if md, ok := reg.Lookup(provider, lookupKey); ok {
				mergeModelDetailFallback(d, md)
			}
		}
		if known, ok := lookupKnownModelSpec(provider, lookupKey); ok {
			mergeModelDetailFallback(d, known)
		}
		fillDefaultReasoningEffort(d)
	}
	if provider == "devin" {
		tok, err := s.ensureOAuth().AccessToken(ctx, oauth.ProviderDevin, false)
		if err != nil {
			return nil, nil, false, err.Error()
		}
		entries, err := llm.FetchDevinModelConfigs(ctx, client, llm.DevinDefaultBaseURL, tok)
		if err != nil {
			var hse *llm.HTTPStatusError
			if errors.As(err, &hse) && (hse.StatusCode == http.StatusUnauthorized || hse.StatusCode == http.StatusForbidden) {
				return nil, nil, false, err.Error()
			}
			entries = llm.DevinFallbackCatalog()
		}
		models, details := make([]string, 0, len(entries)), make([]modelDetail, 0, len(entries))
		src := "api"
		if err != nil {
			src = "known"
		}
		for _, e := range entries {
			d := modelDetail{
				ID: e.ID, Label: e.Name, ContextWindow: e.ContextWindow, ContextWindowK: tokensToK(e.ContextWindow),
				MaxOutputTokens: e.MaxOutputTokens, ReasoningLevels: append([]string(nil), e.ReasoningLevels...), Source: src,
			}
			enrich(&d, e.ID)
			models, details = append(models, e.ID), append(details, d)
		}
		if err == nil && len(models) > 0 {
			s.commitModelCatalogIfCurrent(provider, expectedGen, oauth.ProviderDevin, models, details, true)
		}
		return models, details, err == nil, ""
	}
	if provider == "claude-cli" {
		entries, probeErr := llm.ProbeClaudeCLIModels(ctx, strings.TrimSpace(rawProxy))
		usedFallback := probeErr != nil || len(entries) == 0
		if usedFallback {
			entries = llm.ClaudeCLIFallbackCatalog()
		}
		src := "api"
		if usedFallback {
			src = "known"
		}
		aliases, pinned := make([]modelDetail, 0, len(entries)), make([]modelDetail, 0, len(entries))
		for _, e := range entries {
			thinkingType := ""
			if e.SupportsAdaptiveThinking {
				thinkingType = "adaptive"
			}
			d := modelDetail{
				ID: e.ID, Label: e.DisplayName, ContextWindow: e.ContextWindow, ContextWindowK: tokensToK(e.ContextWindow),
				MaxOutputTokens: e.MaxOutputTokens, ReasoningLevels: append([]string(nil), e.ReasoningLevels...), ThinkingType: thinkingType, Source: src,
			}
			lookupID := e.ID
			if strings.TrimSpace(e.ResolvedModel) != "" {
				lookupID = e.ResolvedModel
			}
			lookupBase, has1MLookup := stripModel1MSuffix(lookupID)
			_, has1MID := stripModel1MSuffix(e.ID)
			reasoningAuthoritative := !e.SupportsEffort || len(e.ReasoningLevels) > 0
			mergeEnrichment := func(enr modelDetail) {
				if reasoningAuthoritative {
					mergeModelDetailMetadataOnly(&d, enr)
					return
				}
				if enr.ThinkingType == "enabled" {
					enr.ThinkingType = ""
				}
				mergeModelDetailFallback(&d, enr)
			}
			if reg != nil {
				if md, ok := reg.Lookup(provider, lookupBase); ok {
					mergeEnrichment(md)
				}
			}
			if known, ok := lookupKnownModelSpec(provider, lookupBase); ok {
				mergeEnrichment(known)
			}
			if (has1MLookup || has1MID) && d.ContextWindow < 1_000_000 {
				d.ContextWindow, d.ContextWindowK = 1_000_000, tokensToK(1_000_000)
			}
			fillDefaultReasoningEffort(&d)
			if d.ContextWindow == 0 {
				d.ContextWindow, d.ContextWindowK = 200_000, tokensToK(200_000)
			}
			if d.MaxOutputTokens == 0 {
				d.MaxOutputTokens = 64_000
			}
			if !strings.HasPrefix(strings.ToLower(d.ID), "claude-") {
				aliases = append(aliases, d)
			} else {
				pinned = append(pinned, d)
			}
		}
		sortModelDetails(pinned)
		details := append(aliases, pinned...)
		models := make([]string, len(details))
		for i, d := range details {
			models[i] = d.ID
		}
		if !usedFallback && len(models) > 0 {
			s.commitModelCatalogIfCurrent(provider, expectedGen, oauth.ProviderClaudeCLI, models, details, true)
		}
		return models, details, !usedFallback, ""
	}
	if provider == "qoder-cli" {
		entries, probeErr := llm.ProbeQoderCLIModels(ctx, strings.TrimSpace(rawProxy))
		usedFallback := probeErr != nil || len(entries) == 0
		if usedFallback {
			entries = llm.QoderCLIFallbackCatalog()
		}
		src := "api"
		if usedFallback {
			src = "known"
		}
		models, details := make([]string, 0, len(entries)), make([]modelDetail, 0, len(entries))
		for _, e := range entries {
			d := modelDetail{
				ID:              e.ID,
				Label:           e.DisplayName,
				ContextWindow:   e.ContextWindow,
				ContextWindowK:  tokensToK(e.ContextWindow),
				MaxOutputTokens: e.MaxOutputTokens,
				ReasoningLevels: append([]string(nil), e.ReasoningLevels...),
				Source:          src,
			}
			if e.SupportsVision {
				v := true
				d.SupportsVision = &v
			}
			// Qoder ACP advertises reasoning capability authoritatively per model; only enrich
			// context_window / max_output_tokens / metadata from models.dev and knownModelRules.
			for _, key := range []string{e.DisplayName, e.ID} {
				key = strings.TrimSpace(key)
				if key == "" {
					continue
				}
				if reg != nil {
					if md, ok := reg.Lookup(provider, key); ok {
						mergeModelDetailMetadataOnly(&d, md)
					}
				}
				if known, ok := lookupKnownModelSpec(provider, key); ok {
					mergeModelDetailMetadataOnly(&d, known)
				}
			}
			fillDefaultReasoningEffort(&d)
			if d.ContextWindow == 0 {
				d.ContextWindow, d.ContextWindowK = 200_000, tokensToK(200_000)
			}
			if d.MaxOutputTokens == 0 {
				d.MaxOutputTokens = 64_000
			}
			models, details = append(models, e.ID), append(details, d)
		}
		if !usedFallback && len(models) > 0 {
			s.commitModelCatalogIfCurrent(provider, expectedGen, oauth.ProviderQoderCLI, models, details, true)
		}
		return models, details, !usedFallback, ""
	}
	cred, err := s.ensureOAuth().Credential(ctx, oauth.ProviderAntigravity, false)
	if err != nil {
		return nil, nil, false, err.Error()
	}
	entries, probeErr := llm.ProbeAntigravityModelsWithProxy(ctx, client, llm.AgyCredential{
		Access: cred.AccessToken, Refresh: cred.RefreshToken, ExpiresMS: cred.ExpiresAt * 1000,
		Email: cred.AccountHint, AccountID: cred.IDToken,
	}, rawProxy)
	usedFallback := probeErr != nil || len(entries) == 0
	if usedFallback {
		entries = llm.AntigravityFallbackCatalog()
	}
	src := "api"
	if usedFallback {
		src = "known"
	}
	models, details := make([]string, 0, len(entries)), make([]modelDetail, 0, len(entries))
	for _, e := range entries {
		d := modelDetail{
			ID: e.ID, Label: e.DisplayName, ContextWindow: e.ContextWindow, ContextWindowK: tokensToK(e.ContextWindow),
			MaxOutputTokens: e.MaxOutputTokens, ReasoningLevels: append([]string(nil), e.ReasoningLevels...), Source: src,
		}
		enrich(&d, e.ID)
		if d.ContextWindow == 0 {
			d.ContextWindow, d.ContextWindowK = 200_000, tokensToK(200_000)
		}
		if d.MaxOutputTokens == 0 {
			d.MaxOutputTokens = 64_000
		}
		models, details = append(models, e.ID), append(details, d)
	}
	if !usedFallback && len(models) > 0 {
		s.commitModelCatalogIfCurrent(provider, expectedGen, oauth.ProviderAntigravity, models, details, true)
	}
	return models, details, !usedFallback, ""
}

func (s *Server) pgListModels(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSON[struct {
		Provider   string `json:"provider"`
		BaseURL    string `json:"base_url"`
		APIKey     string `json:"api_key"`
		Proxy      string `json:"proxy"`
		ProfileID  *int64 `json:"profile_id"`
		Force      bool   `json:"force"`
		IncludeAll bool   `json:"include_all"`
	}](w, r, 0)
	if !ok {
		return
	}
	apiKey := strings.TrimSpace(req.APIKey)
	withheld := false
	var storedProf *db.LLMProfile
	if (apiKey == "" || isMaskedSecret(req.Proxy)) && req.ProfileID != nil {
		if p, err := s.m.pg.ProfileByID(*req.ProfileID); err == nil {
			storedProf = p
		}
	}
	if isMaskedSecret(req.Proxy) {
		if storedProf == nil || strings.TrimSpace(storedProf.Proxy) == "" {
			writeJSON(w, 200, map[string]any{"ok": false, "error": "proxy is a masked placeholder but no stored proxy to keep; enter the proxy or clear it"})
			return
		}
		if !sameAPIKeyScope(req.Provider, req.BaseURL, storedProf.Format, storedProf.BaseURL) {
			writeJSON(w, 200, map[string]any{"ok": false, "error": "the stored proxy is only valid for its original endpoint; re-enter proxy when changing provider or base_url"})
			return
		}
		req.Proxy = storedProf.Proxy
	}
	if apiKey == "" && storedProf != nil {
		if sameAPIKeyScope(req.Provider, req.BaseURL, storedProf.Format, storedProf.BaseURL) && sameLLMProxy(req.Proxy, storedProf.Proxy) {
			apiKey = storedProf.APIKey
		} else {
			withheld = storedProf.APIKey != ""
		}
	}
	if apiKey == "" && !withheld {
		apiKey = s.findEndpointAPIKey(req.Provider, req.BaseURL, req.Proxy)
	}
	provider := strings.TrimSpace(req.Provider)
	if provider == "devin" || provider == "antigravity-cli" || provider == "claude-cli" || provider == "qoder-cli" {
		s.pgListDevinOrAgyModels(w, r, provider, req.BaseURL, req.Proxy, req.Force)
		return
	}
	if provider == "chatgpt" || provider == "anthropic-oauth" {
		if strings.TrimSpace(req.BaseURL) != "" && !sameLLMEndpoint(provider, req.BaseURL, provider, "") {
			writeJSON(w, 200, map[string]any{"ok": false, "error": "OAuth credentials are only sent to the canonical provider endpoint; custom base_url is not allowed"})
			return
		}
		oauthProv := "chatgpt"
		if provider == "anthropic-oauth" {
			oauthProv = "anthropic"
		}
		tok, err := s.ensureOAuth().AccessToken(r.Context(), oauthProv, false)
		if err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		apiKey = tok
	}
	if apiKey == "" && provider != "ollama" && provider != "opencode-zen" && provider != "opencode-go" {
		msg := "no API Key provided"
		if withheld {
			msg = "no API Key provided: the saved key is only sent to the endpoint and proxy it was saved for; enter the key to list models from a different base URL, provider, or proxy"
		}
		writeJSON(w, 200, map[string]any{"ok": false, "error": msg})
		return
	}
	reg := s.ensureModelRegistry()
	var regWait <-chan struct{}
	if reg != nil {
		if req.Force {
			done := make(chan struct{})
			regWait = done
			go func() {
				defer close(done)
				bgCtx := s.ctx
				if bgCtx == nil {
					bgCtx = context.Background()
				}
				rCtx, rCancel := context.WithTimeout(bgCtx, 10*time.Second)
				defer rCancel()
				reg.Refresh(rCtx, true)
			}()
		} else {
			reg.TriggerBackgroundRefresh(s.ctx)
		}
	}
	waitReg := func() {
		if regWait == nil {
			return
		}
		t := time.NewTimer(2500 * time.Millisecond)
		defer t.Stop()
		select {
		case <-regWait:
		case <-t.C:
		case <-r.Context().Done():
		}
		regWait = nil
	}
	rawBaseURL := strings.TrimSpace(req.BaseURL)
	baseURL := strings.TrimRight(rawBaseURL, "/")
	defaultOllama := provider == "ollama" && rawBaseURL == ""
	type candidate struct {
		url      string
		hdr      http.Header
		paginate bool
	}
	bearerHdr := func() http.Header {
		h := http.Header{}
		if apiKey != "" {
			h.Set("Authorization", "Bearer "+apiKey)
		}
		return h
	}
	var candidates []candidate
	switch provider {
	case "openai", "openai-responses", "chatgpt":
		if baseURL == "" {
			baseURL = "https://api.openai.com/v1"
		}
		b := strings.TrimRight(strings.TrimSuffix(strings.TrimSuffix(baseURL, "/chat/completions"), "/responses"), "/")
		candidates = append(candidates, candidate{url: b + "/models", hdr: bearerHdr()})
	case "opendesign":
		if baseURL == "" {
			baseURL = agent.DefaultOpenDesignBaseURL
		}
		b := strings.TrimRight(baseURL, "/")
		b = strings.TrimRight(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(b, "/chat/completions"), "/responses"), "/messages"), "/")
		if !strings.HasSuffix(b, "/v1") && strings.Contains(strings.ToLower(b), "open-design.ai") {
			b += "/v1"
		}
		candidates = append(candidates, candidate{url: b + "/models", hdr: bearerHdr()})
	case "opencode-zen", "opencode-go":
		if baseURL == "" {
			if provider == "opencode-go" {
				baseURL = agent.DefaultOpenCodeGoBaseURL
			} else {
				baseURL = agent.DefaultOpenCodeZenBaseURL
			}
		}
		b := strings.TrimRight(strings.TrimSuffix(strings.TrimSuffix(baseURL, "/chat/completions"), "/responses"), "/")
		hdr := bearerHdr()
		if provider == "opencode-go" && (rawBaseURL == "" || sameLLMEndpoint(provider, rawBaseURL, provider, "")) {
			if apiKey != "" {
				candidates = append(candidates,
					candidate{url: "https://opencode.ai/console/api/v1/models", hdr: hdr},
					candidate{url: "https://opencode.ai/inference/go/v1/models", hdr: hdr},
				)
			}
			candidates = append(candidates,
				candidate{url: "https://opencode.ai/inference/go/v1/models", hdr: http.Header{}},
				candidate{url: b + "/models", hdr: hdr},
			)
		} else {
			candidates = append(candidates, candidate{url: b + "/models", hdr: hdr})
		}
	case "anthropic-oauth":
		if baseURL == "" {
			baseURL = "https://api.anthropic.com"
		}
		b := strings.TrimRight(strings.TrimSuffix(baseURL, "/v1/messages"), "/")
		hdr := bearerHdr()
		hdr.Set("anthropic-version", "2023-06-01")
		hdr.Set("anthropic-beta", "oauth-2025-04-20")
		candidates = append(candidates, candidate{url: b + "/v1/models?limit=100", hdr: hdr, paginate: true})
	case "ollama":
		if baseURL == "" {
			baseURL = agent.DefaultOllamaBaseURL
		}
		b := strings.TrimSuffix(baseURL, "/chat/completions")
		if !strings.HasSuffix(b, "/v1") {
			b += "/v1"
		}
		candidates = append(candidates, candidate{url: b + "/models", hdr: bearerHdr()})
	default:
		if baseURL == "" {
			baseURL = "https://api.anthropic.com"
		}
		b := strings.TrimRight(strings.TrimSuffix(baseURL, "/v1/messages"), "/")
		hdr := http.Header{}
		hdr.Set("x-api-key", apiKey)
		hdr.Set("anthropic-version", "2023-06-01")
		candidates = append(candidates, candidate{url: b + "/v1/models?limit=100", hdr: hdr, paginate: true})
		if root := strings.TrimRight(strings.TrimSuffix(b, "/anthropic"), "/"); root != b {
			candidates = append(candidates,
				candidate{url: root + "/models", hdr: bearerHdr()},
				candidate{url: root + "/v1/models", hdr: bearerHdr()},
			)
		}
	}
	guard := newModelURLGuard(s)
	var proxyURL *url.URL
	if p := strings.TrimSpace(req.Proxy); p != "" {
		var err error
		if proxyURL, err = guard.validateURL(r.Context(), p, "proxy"); err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}
	if defaultOllama {
		allowDefaultOllamaDial(guard)
	} else {
		for _, c := range candidates {
			if _, err := guard.validateURL(r.Context(), c.url, "endpoint"); err != nil {
				writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
				return
			}
		}
	}
	client, cleanup := s.newGuardedModelHTTPClient(guard, proxyURL, 10*time.Second, 30*time.Second, true)
	defer cleanup()
	var lastErr string
	emptyOK := false
	for i, c := range candidates {
		if i > 0 && !defaultOllama {
			if _, err := guard.validateURL(r.Context(), c.url, "endpoint"); err != nil {
				writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
				return
			}
		}
		var details []modelDetail
		seenIDs := map[string]struct{}{}
		nextURL, prevLastID, candidateFailed := c.url, "", false
		for page := 0; page < 10; page++ {
			if page > 0 && !defaultOllama {
				if _, err := guard.validateURL(r.Context(), nextURL, "endpoint"); err != nil {
					writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
					return
				}
			}
			httpReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, nextURL, nil)
			if err != nil {
				lastErr, candidateFailed = "failed to build request: "+err.Error(), true
				break
			}
			httpReq.Header = c.hdr.Clone()
			resp, err := client.Do(httpReq)
			if err != nil {
				var refusal *modelURLRefusalError
				if errors.As(err, &refusal) {
					writeJSON(w, 200, map[string]any{"ok": false, "error": refusal.Error()})
					return
				}
				lastErr, candidateFailed = "request failed: "+err.Error(), true
				break
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				lastErr, candidateFailed = fmt.Sprintf("API returned %d: %s", resp.StatusCode, string(body[:min(len(body), 512)])), true
				break
			}
			waitReg()
			if (provider == "opencode-go" || provider == "opencode-zen") && page == 0 {
				if rich, ok := parseOpenCodeCatalogBody(provider, body, reg); ok {
					for _, d := range rich {
						if _, dup := seenIDs[d.ID]; !dup {
							seenIDs[d.ID] = struct{}{}
							details = append(details, d)
						}
					}
					break
				}
			}
			var parsed struct {
				Data    []rawModelEntry `json:"data"`
				HasMore bool            `json:"has_more"`
				LastID  string          `json:"last_id"`
			}
			if err := json.Unmarshal(body, &parsed); err != nil {
				lastErr, candidateFailed = "failed to parse response: "+err.Error(), true
				break
			}
			for _, m := range parsed.Data {
				if m.ID == "" {
					continue
				}
				if _, dup := seenIDs[m.ID]; !dup {
					seenIDs[m.ID] = struct{}{}
					details = append(details, buildModelDetailFromAPI(provider, m, reg))
				}
			}
			nextCursor := strings.TrimSpace(parsed.LastID)
			if !c.paginate || !parsed.HasMore || nextCursor == "" || nextCursor == prevLastID {
				break
			}
			prevLastID = nextCursor
			baseParsed, err := url.Parse(c.url)
			if err != nil {
				break
			}
			q := baseParsed.Query()
			q.Set("after_id", nextCursor)
			baseParsed.RawQuery = q.Encode()
			nextURL = baseParsed.String()
		}
		if candidateFailed && len(details) == 0 {
			continue
		}
		if len(details) > 0 {
			if provider == "ollama" {
				enrichOllamaDetails(r.Context(), client, strings.TrimSuffix(strings.TrimSuffix(c.url, "/models"), "/v1"), c.hdr, details)
			}
			filteredCount := 0
			if !req.IncludeAll && (provider == "openai" || provider == "openai-responses" || provider == "chatgpt") {
				kept := make([]modelDetail, 0, len(details))
				for _, d := range details {
					if d.NonChat {
						filteredCount++
					} else {
						kept = append(kept, d)
					}
				}
				if len(kept) > 0 {
					details = kept
				} else {
					filteredCount = 0
				}
			}
			sortModelDetails(details)
			models := make([]string, len(details))
			for idx, d := range details {
				models[idx] = d.ID
			}
			respObj := map[string]any{"ok": true, "models": models, "model_details": details}
			if filteredCount > 0 {
				respObj["filtered_count"] = filteredCount
			}
			writeJSON(w, 200, respObj)
			return
		}
		emptyOK = true
	}
	if emptyOK {
		writeJSON(w, 200, map[string]any{"ok": true, "models": []string{}})
		return
	}
	if lastErr == "" {
		lastErr = "no model list received"
	}
	writeJSON(w, 200, map[string]any{"ok": false, "error": lastErr})
}

// --- prompt template helpers ---

var globalPromptVars = []db.PromptVar{
	{Name: "Now", Description: "current server time (refreshed live on every run; subtract a fixed start time from it to measure elapsed time)", Example: "2026-08-11 14:30:00 CST", Source: "runtime"},
	{Name: "DataDir", Description: "server data root directory (the root of all task/session artifacts; each agent actually writes to a subdirectory beneath it, e.g. <DataDir>/<taskID>)", Example: "/app/data", Source: "runtime"},
}

func withGlobalVars(vars []db.PromptVar) []db.PromptVar {
	globalNames := make(map[string]bool, len(globalPromptVars))
	for _, g := range globalPromptVars {
		globalNames[g.Name] = true
	}
	out := make([]db.PromptVar, 0, len(vars)+len(globalPromptVars))
	for _, v := range vars {
		if !globalNames[v.Name] {
			out = append(out, v)
		}
	}
	return append(out, globalPromptVars...)
}

func validateTemplate(tmpl string, catalog []db.PromptVar) string {
	t, err := template.New("p").Option("missingkey=error").Parse(tmpl)
	if err != nil {
		return "template syntax error: " + err.Error()
	}
	allowed := make(map[string]bool, len(catalog))
	for _, v := range catalog {
		allowed[v.Name] = true
	}
	for _, name := range templateFields(t) {
		if !allowed[name] {
			return "variable {{." + name + "}} is not in this agent's allowlist"
		}
	}
	return ""
}

func renderPrompt(tmpl string, catalog []db.PromptVar, sample map[string]string) (string, error) {
	t, err := template.New("p").Option("missingkey=error").Parse(tmpl)
	if err != nil {
		return "", err
	}
	data := make(map[string]any, len(catalog)+len(sample))
	for _, v := range catalog {
		data[v.Name] = v.Example
	}
	for k, val := range sample {
		data[k] = val
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func templateFields(t *template.Template) []string {
	seen := map[string]bool{}
	var out []string
	collect := func(p *parse.PipeNode) {
		if p == nil {
			return
		}
		for _, cmd := range p.Cmds {
			for _, arg := range cmd.Args {
				if f, ok := arg.(*parse.FieldNode); ok && len(f.Ident) > 0 && !seen[f.Ident[0]] {
					seen[f.Ident[0]] = true
					out = append(out, f.Ident[0])
				}
			}
		}
	}
	var walk func(n parse.Node)
	walkBranch := func(p *parse.PipeNode, l, el *parse.ListNode) {
		collect(p)
		walk(l)
		walk(el)
	}
	walk = func(n parse.Node) {
		switch x := n.(type) {
		case *parse.ListNode:
			if x != nil {
				for _, c := range x.Nodes {
					walk(c)
				}
			}
		case *parse.ActionNode:
			collect(x.Pipe)
		case *parse.IfNode:
			walkBranch(x.Pipe, x.List, x.ElseList)
		case *parse.RangeNode:
			walkBranch(x.Pipe, x.List, x.ElseList)
		case *parse.WithNode:
			walkBranch(x.Pipe, x.List, x.ElseList)
		}
	}
	if t.Tree != nil {
		walk(t.Tree.Root)
	}
	return out
}
