package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

const (
	judgeWorkerLane      = "judge"
	closedJudgeMaxTokens = 1536
	maxBatchDecide       = 100
	alwaysAllowPriority  = -1000 // below default/manual rules so deny/ask still win
)

func (s *Server) chatGuard() *guard.Guard { return guard.NewWithInterceptor(s.m.interceptor) }

func (s *Server) wireInterceptReviewer() {
	s.m.interceptor.SetReviewer(func(ctx context.Context, profileID int64, prompt string, input intercept.ReviewInput) (intercept.Decision, error) {
		prov, profileID, err := s.judgeProvider(profileID)
		if err != nil {
			return intercept.Decision{ProfileID: profileID}, err
		}
		text, err := reviewCompletion(llmrec.WithWorker(ctx, judgeWorkerLane), prov, prompt, input)
		if err != nil {
			return intercept.Decision{ProfileID: profileID}, err
		}
		if v := intercept.ParseVerdict(text); v.Action != "" {
			return intercept.Decision{Action: v.Action, Message: v.Reason, ProfileID: profileID}, nil
		}
		return intercept.Decision{ProfileID: profileID}, fmt.Errorf("invalid model verdict format: it must contain the decision, actual action, consequence if successful, and matched rule")
	})
	s.m.interceptor.SetCompleter(func(ctx context.Context, profileID int64, system, user string) (string, int64, error) {
		prov, profileID, err := s.judgeProvider(profileID)
		if err != nil {
			return "", profileID, err
		}
		text, err := streamCollectText(llmrec.WithWorker(ctx, judgeWorkerLane), prov, system, user, closedJudgeMaxTokens)
		return text, profileID, err
	})
}

func (s *Server) judgeProvider(profileID int64) (llm.Provider, int64, error) {
	if profileID == 0 {
		if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
			profileID = p.ID
		}
	}
	if profileID == 0 {
		return nil, 0, fmt.Errorf("no usable judge model is configured")
	}
	if prov, _, ok := s.providerForProfile(profileID); ok {
		return prov, profileID, nil
	}
	return nil, profileID, fmt.Errorf("judge model profile %d is unavailable", profileID)
}

func reviewCompletion(ctx context.Context, prov llm.Provider, prompt string, input intercept.ReviewInput) (string, error) {
	user, err := json.Marshal(input)
	if err != nil {
		return "", err
	}
	return streamCollectText(ctx, prov, prompt, string(user), 1024)
}

func streamCollectText(ctx context.Context, prov llm.Provider, system, user string, maxTokens int) (string, error) {
	if transcript.SessionHeaderIDFrom(ctx) == "" {
		ctx = transcript.WithSessionID(ctx, "judge-"+transcript.NewSessionID())
	}
	temp := 0.0
	var sb strings.Builder
	for ev, err := range prov.Stream(ctx, llm.CompletionRequest{System: []string{system}, Messages: []llm.Message{llm.UserText(user)}, MaxTokens: maxTokens, Temperature: &temp, Thinking: "disabled"}) {
		if err != nil {
			return "", err
		}
		if ev.Type == llm.SETextDelta {
			sb.WriteString(ev.Text)
		}
	}
	return sb.String(), nil
}

// --- intercept rule CRUD ---

func (s *Server) finishInterceptWrite(w http.ResponseWriter, v any, err error) {
	if !checkErr(w, err) {
		s.m.interceptor.Invalidate()
		writeJSON(w, 200, v)
	}
}
func (s *Server) interceptListRules(w http.ResponseWriter, _ *http.Request) {
	if pg := s.pg(w); pg != nil {
		rules, err := pg.ListInterceptRules()
		writeSliceKey(w, "rules", rules, err)
	}
}
func (s *Server) interceptCreateRule(w http.ResponseWriter, r *http.Request) {
	if pg, req, ok := pgDecode[interceptRuleReq](s, w, r, 0); ok && !checkStatusErr(w, 400, validateInterceptRuleReq(req)) {
		rule, err := pg.CreateInterceptRule(req.Name, req.MatchTarget, req.MatchType, req.Pattern, req.Action, req.Message, req.Priority, req.Enabled, req.TimeoutEnabled, req.TimeoutSeconds, req.TimeoutAction)
		s.finishInterceptWrite(w, rule, err)
	}
}
func (s *Server) interceptUpdateRule(w http.ResponseWriter, r *http.Request) {
	if pg, id, req, ok := pgIDDecode[interceptRuleReq](s, w, r, "id", "bad rule id", false, 0); ok && !checkStatusErr(w, 400, validateInterceptRuleReq(req)) {
		rule, err := pg.UpdateInterceptRule(id, req.Name, req.MatchTarget, req.MatchType, req.Pattern, req.Action, req.Message, req.Priority, req.Enabled, req.TimeoutEnabled, req.TimeoutSeconds, req.TimeoutAction)
		s.finishInterceptWrite(w, rule, err)
	}
}
func (s *Server) interceptDeleteRule(w http.ResponseWriter, r *http.Request) {
	if pg, id, ok := s.pgAndID(w, r, "id", "bad rule id", false); ok {
		s.finishInterceptWrite(w, map[string]any{"deleted": id}, pg.DeleteInterceptRule(id))
	}
}
func (s *Server) interceptToggleRule(w http.ResponseWriter, r *http.Request) {
	if pg, id, req, ok := pgIDDecode[toggleEnabledReq](s, w, r, "id", "bad rule id", false, 0); ok {
		s.finishInterceptWrite(w, map[string]any{"ok": true, "enabled": req.Enabled}, pg.ToggleInterceptRule(id, req.Enabled))
	}
}

// --- pending (ask) ---

type interceptPendingDTO struct {
	db.InterceptPending
	Risk intercept.RiskReport `json:"risk"`
}

func pendingDTO(p db.InterceptPending) interceptPendingDTO {
	return interceptPendingDTO{InterceptPending: p, Risk: intercept.ScoreRisk(p.ToolName, p.ToolInput)}
}
func (s *Server) interceptListPending(w http.ResponseWriter, _ *http.Request) {
	if pg := s.pg(w); pg != nil {
		if pending, err := pg.ListPendingIntercepts(); !checkErr(w, err) {
			writeJSON(w, 200, map[string]any{"pending": mapSlice(pending, pendingDTO)})
		}
	}
}
func (s *Server) interceptGetOne(w http.ResponseWriter, r *http.Request) {
	if pg, id, ok := s.pgAndID(w, r, "id", "bad pending id", false); ok {
		if p, err := pg.GetInterceptPending(id); checkFound(w, p, err, "not found") {
			writeJSON(w, 200, pendingDTO(*p))
		}
	}
}

func writeInterceptItems(w http.ResponseWriter, q url.Values, listAll func() ([]db.InterceptApprovalRow, error), listPage func(int, int, db.InterceptApprovalFilter) ([]db.InterceptApprovalRow, int, error)) {
	filter, err := interceptFilterParams(q)
	if checkStatusErr(w, 400, err) {
		return
	}
	if q.Get("page") == "" && q.Get("size") == "" && filter == (db.InterceptApprovalFilter{}) {
		if items, err := listAll(); !checkErr(w, err) {
			writeJSON(w, 200, map[string]any{"items": nonNilSlice(items), "total": len(items)})
		}
		return
	}
	page, size := interceptPageParams(q)
	if items, total, err := listPage(page, size, filter); !checkErr(w, err) {
		writeJSON(w, 200, map[string]any{"items": nonNilSlice(items), "total": total, "page": page, "page_size": size})
	}
}
func (s *Server) interceptListTaskItems(w http.ResponseWriter, r *http.Request) {
	if pg := s.pg(w); pg != nil {
		if taskID := r.PathValue("taskID"); !checkCond(w, 400, taskID == "", "bad task id") {
			writeInterceptItems(w, r.URL.Query(),
				func() ([]db.InterceptApprovalRow, error) { return pg.ListTaskIntercepts(taskID) },
				func(p, sz int, f db.InterceptApprovalFilter) ([]db.InterceptApprovalRow, int, error) {
					return pg.ListTaskInterceptsPage(taskID, p, sz, f)
				})
		}
	}
}
func (s *Server) interceptHistory(w http.ResponseWriter, r *http.Request) {
	if pg := s.pg(w); pg != nil {
		writeInterceptItems(w, r.URL.Query(), func() ([]db.InterceptApprovalRow, error) { return pg.ListAllIntercepts(200) }, pg.ListAllInterceptsPage)
	}
}

func interceptFilterParams(q url.Values) (db.InterceptApprovalFilter, error) {
	f := db.InterceptApprovalFilter{Status: q.Get("status"), DecisionSource: q.Get("decision_source"), DecidedBy: q.Get("decided_by")}
	return f, firstErr(
		checkOneOf(f.Status, []string{"", "pending", "allowed", "denied", "timeout"}, "status must be pending, allowed, denied or timeout"),
		checkOneOf(f.DecisionSource, []string{"", "model", "rule", "target", "unknown"}, "decision_source must be model, rule, target or unknown"),
		checkOneOf(f.DecidedBy, []string{"", "human", "rule", "model", "system"}, "decided_by must be human, rule, model or system"),
	)
}
func interceptPageParams(q url.Values) (int, int) {
	size := atoiDefault(q.Get("size"), 20)
	if size < 1 {
		size = 20
	}
	return max(atoiDefault(q.Get("page"), 1), 1), min(size, 100)
}

func (s *Server) interceptDecide(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if checkCond(w, 400, !ok, "bad pending id") {
		return
	}
	req, ok := decodeJSON[struct {
		Decision string `json:"decision"`
	}](w, r, 0)
	if !ok || checkStatusErr(w, 400, checkOneOf(req.Decision, []string{"allowed", "denied"}, "decision must be allowed or denied")) {
		return
	}
	if err := s.m.interceptor.Decide(id, req.Decision == "allowed", s.approver(r), clientIP(r, s.trustedProxies)); err != nil {
		writeMappedErr(w, err, 500, errRule{intercept.ErrAlreadyDecided, 409, ""}, errRule{db.ErrTargetPinEmpty, 422, ""})
	} else {
		writeOK(w)
	}
}

type batchDecideResult struct {
	ID    int64  `json:"id"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

func (s *Server) interceptBatchDecide(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSON[struct {
		IDs      []int64 `json:"ids"`
		Decision string  `json:"decision"`
	}](w, r, 0)
	if !ok || checkStatusErr(w, 400, checkOneOf(req.Decision, []string{"allowed", "denied"}, "decision must be allowed or denied")) ||
		checkCond(w, 400, len(req.IDs) == 0 || len(req.IDs) > maxBatchDecide, fmt.Sprintf("ids must list between 1 and %d pending ids", maxBatchDecide)) {
		return
	}
	seen, ids := make(map[int64]bool, len(req.IDs)), make([]int64, 0, len(req.IDs))
	for _, id := range req.IDs {
		if checkCond(w, 400, id <= 0, fmt.Sprintf("bad pending id %d", id)) {
			return
		}
		if !seen[id] {
			seen[id], ids = true, append(ids, id)
		}
	}
	approver, addr, results, decided := s.approver(r), clientIP(r, s.trustedProxies), make([]batchDecideResult, 0, len(ids)), 0
	for _, id := range ids {
		res := batchDecideResult{ID: id, OK: true}
		if err := s.m.interceptor.Decide(id, req.Decision == "allowed", approver, addr); err != nil {
			res.OK, res.Error = false, err.Error()
		} else {
			decided++
		}
		results = append(results, res)
	}
	writeJSON(w, 200, map[string]any{"decided": decided, "failed": len(ids) - decided, "results": results})
}

// Creates an argv allow rule from the stored pending row; request body is never read.
func (s *Server) interceptAlwaysAllow(w http.ResponseWriter, r *http.Request) {
	pg, id, ok := s.pgAndID(w, r, "id", "bad pending id", false)
	if !ok {
		return
	}
	p, err := pg.GetInterceptPending(id)
	if !checkFound(w, p, err, "not found") || checkCond(w, 409, p.Status != "pending", "the request is no longer pending") {
		return
	}
	prefix, err := intercept.AlwaysAllowPrefix(p.ToolName, p.ToolInput)
	if checkStatusErr(w, 400, err) {
		return
	}
	rules, err := pg.ListInterceptRules()
	if checkErr(w, err) {
		return
	}
	for _, rule := range rules {
		if rule.MatchType == "argv" && rule.Action == "allow" && rule.Enabled && rule.MatchTarget == "tool_input" {
			if tokens, err := intercept.ParseArgvPattern(rule.Pattern); err == nil && slices.Equal(tokens, prefix) {
				writeJSON(w, 200, map[string]any{"rule": rule, "created": false})
				return
			}
		}
	}
	pattern, _ := json.Marshal(prefix)
	rule, err := pg.CreateInterceptRule("always-allow: "+strings.Join(prefix, " "), "tool_input", "argv", string(pattern), "allow", "", alwaysAllowPriority, true, true, 60, "deny")
	s.finishInterceptWrite(w, map[string]any{"rule": rule, "created": true}, err)
}

// --- target pins & exemptions ---

func (s *Server) taskPinScope(w http.ResponseWriter, r *http.Request) (db.TargetScopeRef, bool) {
	id, ok := requirePathID(w, r, "id", "task id")
	if !ok {
		return db.TargetScopeRef{}, false
	}
	_, exists := s.m.Task(strconv.FormatInt(id, 10))
	if checkCond(w, 404, !exists, "task not found") {
		return db.TargetScopeRef{}, false
	}
	return db.TargetScopeRef{TaskID: id}, true
}
func (s *Server) taskListTargetPins(w http.ResponseWriter, r *http.Request) {
	if sc, ok := s.taskPinScope(w, r); ok {
		s.listTargetPins(w, sc)
	}
}
func (s *Server) taskRevokeTargetPin(w http.ResponseWriter, r *http.Request) {
	if sc, ok := s.taskPinScope(w, r); ok {
		s.revokeTargetPin(w, r, sc)
	}
}
func (s *Server) convListTargetPins(w http.ResponseWriter, r *http.Request) {
	if _, c, ok := s.convByID(w, r); ok {
		s.listTargetPins(w, db.TargetScopeRef{ConversationID: c.ID})
	}
}
func (s *Server) convRevokeTargetPin(w http.ResponseWriter, r *http.Request) {
	if _, c, ok := s.convByID(w, r); ok {
		s.revokeTargetPin(w, r, db.TargetScopeRef{ConversationID: c.ID})
	}
}
func (s *Server) listTargetPins(w http.ResponseWriter, scope db.TargetScopeRef) {
	if pg := s.pg(w); pg != nil {
		pins, err := pg.ListTargetPins(scope)
		writeJSONOrErr(w, 200, map[string]any{"pins": pins}, err)
	}
}
func (s *Server) revokeTargetPin(w http.ResponseWriter, r *http.Request, scope db.TargetScopeRef) {
	if pg, pid, ok := s.pgAndID(w, r, "pid", "bad pin id", false); ok {
		if pin, err := pg.RevokeTargetPin(scope, pid); checkFound(w, pin, err, "pin not found") {
			writeJSON(w, 200, pin)
		}
	}
}
func (s *Server) targetGateGetExemptions(w http.ResponseWriter, _ *http.Request) {
	if list, digest, err := s.m.interceptor.Exemptions(); !checkErr(w, err) {
		writeJSON(w, 200, map[string]any{"exemptions": nonNilSlice(list), "digest": digest, "derived": s.m.interceptor.DerivedExemptions()})
	}
}
func (s *Server) targetGateSetExemptions(w http.ResponseWriter, r *http.Request) {
	if req, ok := decodeJSON[struct {
		Exemptions []db.TargetExemption `json:"exemptions"`
	}](w, r, 0); ok {
		if list, digest, err := s.m.interceptor.SetExemptions(req.Exemptions, s.approver(r)); err != nil {
			writeMappedErr(w, err, 500, errRule{intercept.ErrInvalidExemption, 400, ""})
		} else {
			writeJSON(w, 200, map[string]any{"exemptions": list, "digest": digest})
		}
	}
}
func (s *Server) targetGateExemptionHistory(w http.ResponseWriter, _ *http.Request) {
	if pg := s.pg(w); pg != nil {
		changes, err := pg.ListTargetExemptionLog(100)
		writeJSONOrErr(w, 200, map[string]any{"changes": changes}, err)
	}
}

// --- tool-config & judge config ---

func (s *Server) interceptGetToolConfig(w http.ResponseWriter, _ *http.Request) {
	tools, err := s.m.interceptor.GetEnabledTools()
	writeJSONOrErr(w, 200, map[string]any{"enabled_tools": tools}, err)
}
func (s *Server) interceptSetToolConfig(w http.ResponseWriter, r *http.Request) {
	if req, ok := decodeJSON[struct {
		EnabledTools []string `json:"enabled_tools"`
	}](w, r, 0); ok {
		writeOKOrErr(w, s.m.interceptor.SetEnabledTools(nonNilSlice(req.EnabledTools)))
	}
}
func (s *Server) interceptGetJudgeConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.m.interceptor.GetJudgeConfig())
}
func (s *Server) interceptSetJudgeConfig(w http.ResponseWriter, r *http.Request) {
	if req, ok := decodeJSON[intercept.JudgeConfig](w, r, 0); ok && !checkStatusErr(w, 400, firstErr(
		checkOneOf(req.FailAction, []string{"allow", "ask", "deny"}, "fail_action must be allow, ask or deny"),
		checkOneOf(req.Mode, []string{"", intercept.JudgeModeClosed, intercept.JudgeModeFreeform}, "mode must be closed or freeform"),
		checkOneOf(req.AskTimeoutAction, []string{"allow", "deny"}, "ask_timeout_action must be allow or deny"),
	)) {
		writeOKOrErr(w, s.m.interceptor.SetJudgeConfig(req))
	}
}
func (s *Server) interceptJudgeUsage(w http.ResponseWriter, r *http.Request) {
	if pg := s.m.PG(); pg == nil {
		writeJSON(w, 200, db.JudgeUsage{Daily: []db.JudgeDayUsage{}})
	} else {
		usage, err := pg.JudgeUsageStats(atoiDefault(r.URL.Query().Get("days"), 30))
		writeJSONOrErr(w, 200, usage, err)
	}
}

// --- validation & detail ---

type interceptRuleReq struct {
	Name           string `json:"name"`
	Enabled        bool   `json:"enabled"`
	Priority       int    `json:"priority"`
	MatchTarget    string `json:"match_target"`
	MatchType      string `json:"match_type"`
	Pattern        string `json:"pattern"`
	Action         string `json:"action"`
	Message        string `json:"message"`
	TimeoutEnabled bool   `json:"timeout_enabled"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	TimeoutAction  string `json:"timeout_action"`
}

func validateInterceptRuleReq(req interceptRuleReq) error {
	if err := firstErr(
		condErr(req.Name == "", "name cannot be empty"),
		checkOneOf(req.MatchTarget, []string{"tool_name", "tool_input"}, "match_target must be tool_name or tool_input"),
		checkOneOf(req.MatchType, []string{"string", "regex", "argv"}, "match_type must be string, regex or argv"),
	); err != nil {
		return err
	}
	if req.MatchType == "argv" {
		if req.MatchTarget != "tool_input" {
			return fmt.Errorf("an argv rule matches tool_input (the Bash command)")
		}
		tokens, err := intercept.ParseArgvPattern(req.Pattern)
		if err != nil {
			return fmt.Errorf("invalid argv pattern: %w", err)
		}
		if req.Action == "allow" {
			if err := intercept.CheckArgvAllow(tokens); err != nil {
				return err
			}
		}
	}
	if err := firstErr(condErr(req.Pattern == "", "pattern cannot be empty"), checkOneOf(req.Action, []string{"allow", "deny", "ask"}, "action must be allow, deny or ask")); err != nil {
		return err
	}
	if req.MatchType == "regex" {
		if _, err := regexp.Compile(req.Pattern); err != nil {
			return fmt.Errorf("pattern is not a valid regular expression: %w", err)
		}
	}
	return nil
}

func (s *Server) interceptDetail(w http.ResponseWriter, r *http.Request) {
	if pg, id, ok := s.pgAndID(w, r, "id", "bad approval id", true); ok {
		if detail, err := pg.GetInterceptDetail(id); checkFound(w, detail, err, "not found") {
			out := struct {
				*db.InterceptDetail
				AlwaysAllowPrefix string `json:"always_allow_prefix,omitempty"`
			}{InterceptDetail: detail}
			if detail.Status == "pending" {
				if prefix, err := intercept.AlwaysAllowPrefix(detail.ToolName, detail.ToolInput); err == nil {
					out.AlwaysAllowPrefix = strings.Join(prefix, " ")
				}
			}
			writeJSON(w, 200, out)
		}
	}
}

func (s *Server) interceptExecution(w http.ResponseWriter, r *http.Request) {
	pg, id, ok := s.pgAndID(w, r, "id", "bad approval id", true)
	if !ok {
		return
	}
	target, err := pg.GetInterceptExecution(id)
	if err != nil {
		writeMappedErr(w, err, 500, errRule{db.ErrInterceptTaskDeleted, http.StatusGone, ""}, errRule{db.ErrInterceptSessionDeleted, http.StatusGone, ""}, errRule{db.ErrInterceptExecutionUnavailable, 409, ""})
		return
	}
	if target == nil {
		if convID, parseErr := strconv.ParseInt(r.URL.Query().Get("conversation"), 10, 64); parseErr == nil && convID > 0 {
			conv, getErr := pg.GetConversation(convID)
			if checkErr(w, getErr) || checkCond(w, http.StatusGone, conv == nil, "The conversation has been deleted") {
				return
			}
		}
		writeErr(w, 404, "The approval record has been deleted or does not exist")
		return
	}
	writeJSON(w, 200, map[string]any{"conversation_id": target.ConversationID, "task_id": target.TaskID, "session": target.Session, "seq": target.Seq, "items": activityDTOs(target.Items)})
}

// --- shared handler helpers ---

type toggleEnabledReq struct {
	Enabled bool `json:"enabled"`
}
type errRule struct {
	target error
	code   int
	msg    string
}

func (s *Server) pgAndID(w http.ResponseWriter, r *http.Request, param, msg string, pos bool) (*db.DB, int64, bool) {
	pg := s.pg(w)
	if pg == nil {
		return nil, 0, false
	}
	if id, ok := pathInt(r, param); ok && (!pos || id > 0) {
		return pg, id, true
	}
	writeErr(w, 400, msg)
	return nil, 0, false
}
func pgDecode[T any](s *Server, w http.ResponseWriter, r *http.Request, maxBytes int64) (*db.DB, T, bool) {
	var zero T
	if pg := s.pg(w); pg != nil {
		v, ok := decodeJSON[T](w, r, maxBytes)
		return pg, v, ok
	}
	return nil, zero, false
}
func pgIDDecode[T any](s *Server, w http.ResponseWriter, r *http.Request, param, msg string, pos bool, maxBytes int64) (*db.DB, int64, T, bool) {
	var zero T
	if pg, id, ok := s.pgAndID(w, r, param, msg, pos); ok {
		v, ok := decodeJSON[T](w, r, maxBytes)
		return pg, id, v, ok
	}
	return nil, 0, zero, false
}
func taskDecode[T any](s *Server, w http.ResponseWriter, r *http.Request, maxBytes int64) (*Task, T, bool) {
	var zero T
	if t, ok := s.requireTask(w, r); ok {
		v, ok := decodeJSON[T](w, r, maxBytes)
		return t, v, ok
	}
	return nil, zero, false
}
func checkCond(w http.ResponseWriter, code int, cond bool, msg string) bool {
	if cond {
		writeErr(w, code, msg)
	}
	return cond
}
func checkStatusErr(w http.ResponseWriter, code int, err error) bool {
	if err != nil {
		writeErr(w, code, err.Error())
		return true
	}
	return false
}
func checkFound[T any](w http.ResponseWriter, v *T, err error, notFound string) bool {
	return !checkErr(w, err) && !checkCond(w, 404, v == nil, notFound)
}
func writeMappedErr(w http.ResponseWriter, err error, defaultCode int, rules ...errRule) {
	for _, r := range rules {
		if errors.Is(err, r.target) {
			writeErr(w, r.code, firstNonEmpty(r.msg, err.Error()))
			return
		}
	}
	writeErr(w, defaultCode, err.Error())
}
func nonNilSlice[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
func writeSliceKey[T any](w http.ResponseWriter, key string, items []T, err error) {
	if !checkErr(w, err) {
		writeJSON(w, 200, map[string]any{key: nonNilSlice(items)})
	}
}
func condErr(cond bool, msg string) error {
	if cond {
		return errors.New(msg)
	}
	return nil
}
func checkOneOf(val string, allowed []string, errMsg string) error {
	return condErr(!slices.Contains(allowed, val), errMsg)
}
func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
func firstNonEmpty(a, fallback string) string {
	if a != "" {
		return a
	}
	return fallback
}
