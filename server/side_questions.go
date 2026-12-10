package server

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/sidequestion"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

type sideRun struct {
	key    string
	parent sidequestion.Parent
	cancel context.CancelFunc
	done   chan struct{}
}
type sideQuestionState struct {
	mu           sync.Mutex
	commands     sync.Mutex // short admission/clear only, never inference
	flushMu      sync.Mutex // serializes snapshot flushes without blocking commands
	pending      map[string]sidequestion.Snapshot
	latest       map[string]sidequestion.Snapshot
	seen         map[string][2]int64
	runs         map[string]sideRun
	wake, done   chan struct{}
	outputTokens int
}

func sideModel(cfg agent.Config, id int64, name string) sidequestion.Model {
	b, _ := json.Marshal([]any{cfg.Format, cfg.BaseURL, cfg.Model, cfg.ThinkingType, cfg.ReasoningEffort, cfg.Stream, cfg.MaxTokensField, cfg.SessionHeaderKey, cfg.UserAgent})
	h := sha256.Sum256(b)
	return sidequestion.Model{ProfileID: id, Name: name, Format: string(cfg.Format), Model: cfg.Model, Identity: hex.EncodeToString(h[:]), Streaming: cfg.Stream, WindowTokens: cfg.ContextWindowTokens()}
}
func bindSideProvider(p llm.Provider, cfg agent.Config, id int64, name string) llm.Provider {
	return sidequestion.Bind(p, sideModel(cfg, id, name))
}

func (s *Server) initSideQuestions() {
	s.side = &sideQuestionState{
		pending: map[string]sidequestion.Snapshot{}, latest: map[string]sidequestion.Snapshot{},
		seen: map[string][2]int64{}, runs: map[string]sideRun{},
		wake: make(chan struct{}, 1), done: make(chan struct{}),
	}
	if n, err := strconv.Atoi(os.Getenv("ARTEX_BTW_MAX_OUTPUT_TOKENS")); err == nil && n >= 256 && n <= 32768 {
		s.side.outputTokens = n
	}
	if s.engine != nil {
		s.engine.SetAntiStagnationAdvisor(s.askAntiStagnationSideQuestion)
	}
	if s.m.pg == nil {
		close(s.side.done)
		return
	}
	if err := s.m.pg.InterruptSideRequests(s.ctx); err != nil {
		log.Printf("[btw] recover: %v", err)
	}
	s.ctx = sidequestion.WithPublisher(s.ctx, func(snap sidequestion.Snapshot) {
		if withLockVal(&s.side.mu, func() bool {
			key := snap.Parent.Key()
			if old, ok := s.side.seen[key]; ok && (old[0] > snap.RunID || old[0] == snap.RunID && old[1] >= snap.Version) {
				return false
			}
			s.side.latest[key], s.side.seen[key], s.side.pending[key] = snap, [2]int64{snap.RunID, snap.Version}, snap
			return true
		}) {
			trySend(s.side.wake, struct{}{})
		}
	})
	ctx := s.ctx
	go func() {
		defer close(s.side.done)
		timer := time.NewTimer(time.Hour)
		timer.Stop()
		defer timer.Stop()
		var flushC <-chan time.Time
		var retry time.Duration
		arm := func(d time.Duration) { timer.Reset(d); flushC = timer.C }
		for {
			select {
			case <-s.side.wake:
				if flushC == nil {
					arm(250 * time.Millisecond)
				}
			case <-flushC:
				flushC = nil
				if s.flushSideSnapshots() {
					retry = min(max(retry*2, time.Second), 30*time.Second)
					arm(retry)
				} else {
					retry = 0
				}
			case <-ctx.Done():
				s.flushSideSnapshots()
				return
			}
		}
	}()
}

func (s *Server) flushSideSnapshots() bool {
	if s.side == nil || s.m.pg == nil {
		return false
	}
	s.side.flushMu.Lock()
	defer s.side.flushMu.Unlock()
	pending := withLockVal(&s.side.mu, func() map[string]sidequestion.Snapshot {
		p := s.side.pending
		s.side.pending = map[string]sidequestion.Snapshot{}
		return p
	})
	for key, snap := range pending {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := s.m.pg.SaveSideSnapshot(ctx, snap)
		cancel()
		withLock(&s.side.mu, func() {
			if err == nil || errors.Is(err, db.ErrSideParentGone) {
				if cur, ok := s.side.latest[key]; ok && cur.RunID == snap.RunID && cur.Version == snap.Version {
					delete(s.side.latest, key)
				}
			} else if newer, ok := s.side.pending[key]; !ok || newer.RunID < snap.RunID || newer.RunID == snap.RunID && newer.Version < snap.Version {
				s.side.pending[key] = snap
			}
		})
		if err != nil && !errors.Is(err, db.ErrSideParentGone) {
			log.Printf("[btw] checkpoint persistence: %v", err)
		}
	}
	return withLockVal(&s.side.mu, func() bool { return len(s.side.pending) > 0 })
}

func (s *Server) sideSnapshot(ctx context.Context, p sidequestion.Parent) (*sidequestion.Snapshot, error) {
	if snap := withLockVal(&s.side.mu, func() *sidequestion.Snapshot {
		if v, ok := s.side.latest[p.Key()]; ok {
			return &v
		}
		return nil
	}); snap != nil {
		return snap, nil
	}
	return s.m.pg.SideSnapshot(ctx, p.Key())
}
func (s *Server) cancelSideWhere(match func(sidequestion.Parent) bool) []<-chan struct{} {
	if s.side == nil {
		return nil
	}
	return withLockVal(&s.side.mu, func() (done []<-chan struct{}) {
		for _, run := range s.side.runs {
			if match(run.parent) {
				run.cancel()
				done = append(done, run.done)
			}
		}
		return done
	})
}
func waitDoneChans(ctx context.Context, chans []<-chan struct{}) error {
	for _, ch := range chans {
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}
func (s *Server) drainTaskSideQuestions(ctx context.Context, taskID string) error {
	if s.side == nil {
		return nil
	}
	id, _ := strconv.ParseInt(taskID, 10, 64)
	done := withLockVal(&s.side.commands, func() []<-chan struct{} {
		return s.cancelSideWhere(func(p sidequestion.Parent) bool { return p.TaskID == id })
	})
	if err := waitDoneChans(ctx, done); err != nil {
		return err
	}
	s.flushSideSnapshots()
	return withLockVal(&s.side.mu, func() error {
		for _, snap := range s.side.pending {
			if snap.Parent.TaskID == id {
				return errors.New("side-question context is not saved yet, please retry")
			}
		}
		return nil
	})
}
func (s *Server) waitSideQuestions(ctx context.Context) error {
	if s == nil || s.side == nil {
		return nil
	}
	for {
		var busy int
		done := withLockVal(&s.side.mu, func() (out []<-chan struct{}) {
			busy = len(s.side.runs)
			for _, run := range s.side.runs {
				if run.done != nil {
					out = append(out, run.done)
				}
			}
			return out
		})
		if busy == 0 {
			break
		}
		if len(done) == 0 {
			timer := time.NewTimer(20 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		} else if err := waitDoneChans(ctx, done); err != nil {
			return err
		}
	}
	if s.side.done != nil {
		return waitDoneChans(ctx, []<-chan struct{}{s.side.done})
	}
	return nil
}
func (s *Server) cancelWorkerSide(taskID string, expID, iid int64) {
	if s.side == nil {
		return
	}
	id, _ := strconv.ParseInt(taskID, 10, 64)
	p := sidequestion.Parent{TaskID: id, ExplorationID: expID, IntentID: iid}
	withLock(&s.side.commands, func() { s.cancelSideWhere(func(parent sidequestion.Parent) bool { return parent == p }) })
}

func (s *Server) sideProvider(model sidequestion.Model) (llm.Provider, error) {
	const errChanged = "the model profile was deleted or changed; run the main Agent first to refresh the context"
	var p llm.Provider
	var cfg agent.Config
	var ok bool
	if model.ProfileID > 0 {
		if cur, exists := s.loadProfileConfig(model.ProfileID); !exists || sideModel(cur, model.ProfileID, model.Name).Identity != model.Identity {
			return nil, errors.New(errChanged)
		}
		p, cfg, ok = s.providerForProfile(model.ProfileID)
		if !ok || p == nil || sideModel(cfg, model.ProfileID, model.Name).Identity != model.Identity {
			return nil, errors.New(errChanged)
		}
		if pool := s.poolChain(model.ProfileID, p, cfg); pool != nil {
			return pool, nil
		}
		return p, nil
	}
	var pooled llm.Provider
	withLock(&s.cfgMu, func() { p, pooled, cfg, ok = s.llmDirect, s.llmProv, s.llmCfg, s.llmOn })
	if !ok || p == nil || sideModel(cfg, model.ProfileID, model.Name).Identity != model.Identity {
		return nil, errors.New(errChanged)
	}
	if s.m != nil && s.m.LLMPoolEnabled() && pooled != nil {
		return pooled, nil
	}
	return p, nil
}

const (
	antiStagnationSideTimeout   = 15 * time.Second
	antiStagnationMaxOutputToks = 512
	antiStagnationMaxRunes      = 800
	antiStagnationSidePrompt    = "The worker has executed several consecutive probes without recording new verified progress. Based strictly on the current session context, propose exactly ONE concrete alternative hypothesis or different verification angle (specific endpoint, parameter, auth role, or technique not yet tried). Be concise (2-4 sentences). Do not call tools."
)

// askAntiStagnationSideQuestion runs an internal, tool-less sidequestion against
// the worker's latest warm snapshot to generate a single alternative hypothesis
// for injection via SteerWork. Errors or missing snapshots fail closed without blocking.
func (s *Server) askAntiStagnationSideQuestion(ctx context.Context, t *Task, intentID int64) (string, error) {
	if s == nil || s.side == nil || s.m == nil || t == nil || intentID <= 0 {
		return "", nil
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return "", nil
	}
	parent := sidequestion.Parent{TaskID: taskID, ExplorationID: t.ExpID, IntentID: intentID}
	snap, err := s.sideSnapshot(ctx, parent)
	if err != nil || snap == nil {
		return "", err
	}
	if atCap := withLockVal(&s.side.mu, func() bool { return len(s.side.runs) >= 4 }); atCap {
		return "", nil
	}
	provider, err := s.sideProvider(snap.Model)
	if err != nil {
		return "", err
	}
	callCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var timeoutCancel context.CancelFunc
		callCtx, timeoutCancel = context.WithTimeout(ctx, antiStagnationSideTimeout)
		defer timeoutCancel()
	}
	var runCancel context.CancelFunc
	callCtx, runCancel = context.WithCancel(callCtx)
	defer runCancel()
	if s.ctx != nil {
		stopAfter := context.AfterFunc(s.ctx, runCancel)
		defer stopAfter()
	}
	runID := fmt.Sprintf("anti-stagnation-%d-%d-%d", taskID, intentID, time.Now().UnixNano())
	doneCh := make(chan struct{})
	stopReason := withLockVal(&s.side.mu, func() string {
		if s.ctx != nil && s.ctx.Err() != nil {
			return "shutdown"
		}
		if len(s.side.runs) >= 4 {
			return "cap"
		}
		s.side.runs[runID] = sideRun{key: parent.Key(), parent: parent, cancel: runCancel, done: doneCh}
		return ""
	})
	if stopReason == "shutdown" {
		return "", s.ctx.Err()
	}
	if stopReason == "cap" {
		return "", nil
	}
	defer withLock(&s.side.mu, func() {
		if run, ok := s.side.runs[runID]; ok {
			close(run.done)
		}
		delete(s.side.runs, runID)
	})
	callCtx = llmrec.WithTaskID(callCtx, t.ID)
	var summaryProv llm.Provider
	if s.m.pg != nil {
		summaryProv, _, _ = agent.SummaryProviderFromEnvWithOAuth(s.ensureOAuth())
	}
	ans, _, err := (sidequestion.SideQuestionService{
		Provider:        provider,
		SummaryProvider: summaryProv,
	}).Respond(callCtx, *snap, antiStagnationSidePrompt, sidequestion.Replay{}, sidequestion.ContextOptions{
		OutputTokens: antiStagnationMaxOutputToks,
	}, nil)
	if err != nil {
		return "", err
	}
	text := strings.TrimSpace(ans.Text)
	if text == "" || ans.ToolUse {
		return "", nil
	}
	if r := []rune(text); len(r) > antiStagnationMaxRunes {
		text = strings.TrimSpace(string(r[:antiStagnationMaxRunes])) + "..."
	}
	return text, nil
}

func (s *Server) sideParent(w http.ResponseWriter, r *http.Request, kind string) (sidequestion.Parent, bool) {
	var p sidequestion.Parent
	if rejectIf(w, s.side == nil || s.m.pg == nil, 503, "side-question service unavailable") {
		return p, false
	}
	id, ok := requirePathID(w, r, "id", "id")
	if !ok {
		return p, false
	}
	if kind == "conversation" {
		if c, err := s.m.pg.GetConversation(id); checkErr(w, err) || rejectIf(w, c == nil, 404, "conversation not found") {
			return p, false
		}
		p.ConversationID = id
		return p, true
	}
	t, ok := s.requireTask(w, r)
	if !ok {
		return p, false
	}
	if pt, err := s.m.pg.GetTask(id); checkErr(w, err) || rejectIf(w, pt == nil || s.engine.IsDeleting(t.ID), 409, "task is archived or being deleted") {
		return p, false
	}
	p.TaskID, p.ExplorationID = id, t.ExpID
	if kind == "planner" {
		p.Role = "planner"
		return p, true
	}
	if kind == "worker" {
		iid, ok := requirePathID(w, r, "iid", "intent id")
		if !ok {
			return p, false
		}
		if n, err := t.Store.GetNode(iid); checkErr(w, err) || rejectIf(w, n == nil || n.Kind != db.KindIntent, 404, "intent not found") || rejectIf(w, n.State == db.StateIntentDeleted, 409, "Worker already deleted") {
			return p, false
		}
		p.IntentID = iid
	}
	return p, true
}

func (s *Server) registerSideRoutes(mux *http.ServeMux) {
	for _, route := range []struct{ path, kind string }{
		{"/api/conversations/{id}", "conversation"}, {"/api/tasks/{id}/chat", "main"}, {"/api/tasks/{id}/planner", "planner"}, {"/api/tasks/{id}/intents/{iid}", "worker"},
	} {
		for _, method := range []string{"GET", "POST", "DELETE"} {
			mux.HandleFunc(method+" "+route.path+"/side-questions", func(w http.ResponseWriter, r *http.Request) {
				if p, ok := s.sideParent(w, r, route.kind); ok {
					s.handleSideQuestions(w, r, p)
				}
			})
		}
	}
	mux.HandleFunc("GET /api/side-questions/{requestID}/events", s.sideEvents)
	mux.HandleFunc("POST /api/side-questions/{requestID}/cancel", s.cancelSideRequest)
}

func (s *Server) sideSlotErr(p sidequestion.Parent, key string) (int, string) {
	if p.TaskID > 0 && s.engine.IsDeleting(i64s(p.TaskID)) {
		return 409, "task is being archived or deleted"
	}
	var full, busy bool
	withLock(&s.side.mu, func() {
		full = len(s.side.runs) >= 4
		for _, run := range s.side.runs {
			if run.key == key {
				busy = true
				break
			}
		}
	})
	if busy {
		return 409, db.ErrSideBusy.Error()
	}
	if full {
		return 429, "side-question requests hit the concurrency limit, please retry later"
	}
	return 0, ""
}

func (s *Server) handleSideQuestions(w http.ResponseWriter, r *http.Request, p sidequestion.Parent) {
	key := p.Key()
	if r.Method == "DELETE" {
		withLock(&s.side.commands, func() {
			withLock(&s.side.mu, func() {
				for _, run := range s.side.runs {
					if run.key == key {
						run.cancel()
					}
				}
			})
			writeJSONOrErr(w, 200, map[string]bool{"cleared": true}, s.m.pg.ClearSideHistory(r.Context(), key))
		})
		return
	}
	snap, err := s.sideSnapshot(r.Context(), p)
	if checkErr(w, err) {
		return
	}
	if r.Method == "GET" {
		before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
		items, err := s.m.pg.SideHistory(r.Context(), key, before, 21)
		if checkErr(w, err) {
			return
		}
		var next int64
		if len(items) > 20 {
			items, next = items[:20], items[19].Ordinal
		}
		current, err := s.m.pg.CurrentSideRequest(r.Context(), key)
		if checkErr(w, err) {
			return
		}
		var meta any
		if snap != nil {
			_, modelErr := s.sideProvider(snap.Model)
			reason := ""
			if modelErr != nil {
				reason = modelErr.Error()
			}
			meta = map[string]any{"captured_at": snap.CapturedAt, "model": snap.Model, "available": modelErr == nil, "reason": reason}
		}
		writeJSON(w, 200, map[string]any{"items": items, "current": current, "next_cursor": next, "snapshot": meta})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	var in struct {
		Question string `json:"question"`
		ClientID string `json:"client_request_id"`
	}
	if rejectIf(w, json.NewDecoder(r.Body).Decode(&in) != nil, 400, "bad json") {
		return
	}
	in.Question = strings.TrimSpace(in.Question)
	if rejectIf(w, in.Question == "" || len([]rune(in.Question)) > 4000 || !validWorkerMessageRequestID(in.ClientID), 400, "question must be 1–4000 characters with a valid request ID") ||
		rejectIf(w, p.TaskID > 0 && s.engine.IsDeleting(i64s(p.TaskID)), 409, "task is being archived or deleted") {
		return
	}
	if existing, err := s.m.pg.ExistingSideRequest(r.Context(), key, in.ClientID); checkErr(w, err) {
		return
	} else if existing != nil {
		if !rejectIf(w, existing.Question != in.Question, 409, "the same request ID cannot be used for a different question") {
			writeJSON(w, 200, existing)
		}
		return
	}
	if rejectIf(w, snap == nil, 409, "no context snapshot yet; run the main Agent first") {
		return
	}
	provider, err := s.sideProvider(snap.Model)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if code, msg := s.sideSlotErr(p, key); rejectIf(w, code != 0, code, msg) {
		return
	}
	agentQuestion, ok := s.prepareChatMentionMessage(w, in.Question)
	if !ok || checkErr(w, s.m.pg.SaveSideSnapshot(r.Context(), *snap)) {
		return
	}
	var e *sidequestion.Exchange
	var code int
	var msg string
	withLock(&s.side.commands, func() {
		if code, msg = s.sideSlotErr(p, key); code != 0 {
			return
		}
		var created bool
		if e, created, err = s.m.pg.StartSideRequest(r.Context(), *snap, in.ClientID, in.Question); err != nil {
			code, msg = 409, err.Error()
			return
		}
		if created {
			ctx, cancel := context.WithTimeout(s.ctx, 120*time.Second)
			withLock(&s.side.mu, func() { s.side.runs[e.ID] = sideRun{key, p, cancel, make(chan struct{})} })
			go s.runSide(ctx, cancel, *e, p, provider, *snap, agentQuestion)
		}
	})
	if !rejectIf(w, code != 0, code, msg) {
		writeJSON(w, 202, e)
	}
}

type sideDeltaFrame struct {
	ID       string                   `json:"id"`
	Sequence int64                    `json:"sequence"`
	Append   string                   `json:"append"`
	Context  sidequestion.ContextInfo `json:"context"`
}

func (s *Server) runSide(ctx context.Context, cancel context.CancelFunc, e sidequestion.Exchange, parent sidequestion.Parent, provider llm.Provider, snapshot sidequestion.Snapshot, agentQuestion string) {
	defer cancel()
	defer withLock(&s.side.mu, func() {
		if run, ok := s.side.runs[e.ID]; ok {
			close(run.done)
		}
		delete(s.side.runs, e.ID)
	})
	sideSess := cmp.Or(e.SessionKey, e.ID)
	ctx = transcript.WithSessionHeaderID(transcript.WithSessionID(ctx, fmt.Sprintf("exp%d-btw-%s", parent.ExplorationID, sideSess)), sideSess)
	if parent.TaskID > 0 {
		ctx = llmrec.WithTaskID(ctx, i64s(parent.TaskID))
	}
	go func() {
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if row, err := s.m.pg.SideRequest(ctx, e.ID); err == nil && (row == nil || !row.Running()) {
					cancel()
					return
				}
			}
		}
	}()

	var (
		lastPush         time.Time
		saveMu           sync.Mutex
		pendingSave      *sidequestion.Exchange
		pendingImmediate bool
		flushWaiters     []chan struct{}
		saveWake         = make(chan struct{}, 1)
		saveStop         = make(chan struct{})
		saveDone         = make(chan struct{})
	)
	persistSync := func(ex sidequestion.Exchange) (bool, error) {
		writeCtx, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		ok, err := s.m.pg.UpdateSideRequest(writeCtx, ex)
		if err != nil {
			log.Printf("[btw] answer persistence: %v", err)
			return true, err
		}
		return ok, nil
	}
	closeWaiters := func(ws []chan struct{}) {
		for _, ch := range ws {
			close(ch)
		}
	}
	go func() {
		defer func() {
			closeWaiters(withLockVal(&saveMu, func() []chan struct{} { w := flushWaiters; flushWaiters = nil; return w }))
			close(saveDone)
		}()
		var lastWrite time.Time
		for {
			select {
			case <-saveStop:
				return
			case <-saveWake:
			}
			imm := withLockVal(&saveMu, func() bool { return pendingImmediate })
			if !imm && !lastWrite.IsZero() {
				if d := time.Second - time.Since(lastWrite); d > 0 {
					t := time.NewTimer(d)
					for !imm {
						select {
						case <-saveStop:
							t.Stop()
							return
						case <-t.C:
							imm = true
						case <-saveWake:
							imm = withLockVal(&saveMu, func() bool { return pendingImmediate })
						}
					}
					t.Stop()
				}
			}
			var next *sidequestion.Exchange
			var ws []chan struct{}
			withLock(&saveMu, func() {
				next, ws, pendingSave, pendingImmediate, flushWaiters = pendingSave, flushWaiters, nil, false, nil
			})
			if next != nil {
				lastWrite = time.Now()
				ok, _ := persistSync(*next)
				closeWaiters(ws)
				if !ok {
					cancel()
					return
				}
			} else {
				closeWaiters(ws)
			}
		}
	}()
	queuePersist := func(ex sidequestion.Exchange, flush bool) {
		cp := ex
		var done chan struct{}
		withLock(&saveMu, func() {
			pendingSave = &cp
			if flush {
				pendingImmediate, done = true, make(chan struct{})
				flushWaiters = append(flushWaiters, done)
			}
		})
		trySend(saveWake, struct{}{})
		if flush {
			select {
			case <-done:
			case <-saveDone:
			}
		}
	}

	memory, runErr := s.m.pg.SideMemory(ctx, e)
	var answer sidequestion.Answer
	if runErr == nil {
		summaryProv, _, _ := agent.SummaryProviderFromEnvWithOAuth(s.ensureOAuth())
		var answerBuf, pendingDelta strings.Builder
		answerSynced := true
		answer, e.Context, runErr = (sidequestion.SideQuestionService{Provider: provider, SummaryProvider: summaryProv}).Respond(ctx, snapshot, agentQuestion, sidequestion.Replay{
			Memory: memory,
			Load: func(ctx context.Context, after int64) ([]sidequestion.Exchange, error) {
				return s.m.pg.SideReplayPage(ctx, e, after)
			},
			Save: func(ctx context.Context, memory sidequestion.Memory) error {
				return s.m.pg.SaveSideMemory(ctx, e, memory)
			},
		}, sidequestion.ContextOptions{OutputTokens: s.side.outputTokens}, func(a sidequestion.Answer, info sidequestion.ContextInfo) {
			phaseChanged := e.Context.Phase != info.Phase
			if a.Delta != "" {
				answerBuf.WriteString(a.Delta)
				pendingDelta.WriteString(a.Delta)
				answerSynced = false
			}
			e.Usage, e.Context = a.Usage, info
			firstPush := lastPush.IsZero()
			if phaseChanged || firstPush || time.Since(lastPush) >= 40*time.Millisecond {
				lastPush = time.Now()
				if !answerSynced {
					e.Answer, answerSynced = answerBuf.String(), true
				}
				e.Sequence++
				if s.deltaHub != nil {
					if phaseChanged || firstPush || pendingDelta.Len() == 0 {
						s.deltaHub.Publish("side:"+e.ID, DeltaMsg{Event: "side", Data: e})
					} else {
						s.deltaHub.Publish("side:"+e.ID, DeltaMsg{Event: "delta", Data: sideDeltaFrame{
							ID: e.ID, Sequence: e.Sequence, Append: pendingDelta.String(), Context: e.Context,
						}})
					}
				}
				pendingDelta.Reset()
				queuePersist(e, phaseChanged && info.Phase != "answering")
			}
		})
	}
	close(saveStop)
	e.Answer, e.Usage, e.Status = answer.Text, answer.Usage, "completed"
	if ctx.Err() != nil {
		e.Status, e.Error = "cancelled", "answer stopped"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			e.Status, e.Error = "failed", "side-question answer exceeded 120 seconds and was stopped"
		}
	} else if runErr != nil {
		e.Status, e.Error = "failed", runErr.Error()
	}
	e.Sequence++
	if s.deltaHub != nil {
		s.deltaHub.Publish("side:"+e.ID, DeltaMsg{Event: "side", Data: e})
	}
	<-saveDone
	for attempt := range 3 {
		if _, err := persistSync(e); err == nil {
			break
		}
		if attempt < 2 {
			time.Sleep(100 * time.Millisecond)
		}
	}
}

func (s *Server) requireSidePG(w http.ResponseWriter) bool {
	return s.pg(w) != nil && !rejectIf(w, s.side == nil, 503, errDataSourceUnavailable)
}
func (s *Server) cancelSideRequest(w http.ResponseWriter, r *http.Request) {
	if !s.requireSidePG(w) {
		return
	}
	e, err := s.m.pg.SideRequest(r.Context(), r.PathValue("requestID"))
	if checkErr(w, err) || rejectIf(w, e == nil, 404, "side question not found") {
		return
	}
	withLock(&s.side.mu, func() {
		if run, ok := s.side.runs[e.ID]; ok {
			run.cancel()
		}
	})
	writeJSON(w, 200, map[string]bool{"cancelled": true})
}

func (s *Server) sideEvents(w http.ResponseWriter, r *http.Request) {
	tok := extractToken(r)
	if !s.requireSidePG(w) || rejectIf(w, !s.sessionOK(tok), 401, "token is invalid or expired") {
		return
	}
	flusher, ok := w.(http.Flusher)
	if rejectIf(w, !ok, 500, "streaming unavailable") {
		return
	}
	id := r.PathValue("requestID")
	var dch <-chan DeltaMsg
	if s.deltaHub != nil {
		var dunsub func()
		dch, dunsub = s.deltaHub.Subscribe("side:" + id)
		defer dunsub()
	}
	first, err := s.m.pg.SideRequest(r.Context(), id)
	if checkErr(w, err) || rejectIf(w, first == nil, 404, "side question not found") {
		return
	}
	writeSSEHeaders(w, false)
	seq := int64(-1)
	var lastText, lastPhase, lastStatus string
	sendExchange := func(e *sidequestion.Exchange) bool {
		if e == nil {
			fmt.Fprint(w, "event: cleared\ndata: {}\n\n")
			flusher.Flush()
			return true
		}
		if e.Sequence > seq {
			if lastText != "" && e.Status == lastStatus && e.Context.Phase == lastPhase &&
				len(e.Answer) > len(lastText) && strings.HasPrefix(e.Answer, lastText) {
				writeSSE(w, e.Sequence, "delta", struct {
					ID       string                   `json:"id"`
					Sequence int64                    `json:"sequence"`
					Append   string                   `json:"append"`
					Usage    llm.Usage                `json:"usage"`
					Context  sidequestion.ContextInfo `json:"context"`
				}{e.ID, e.Sequence, e.Answer[len(lastText):], e.Usage, e.Context})
			} else {
				writeSSE(w, e.Sequence, "snapshot", e)
			}
			flusher.Flush()
			seq, lastText, lastPhase, lastStatus = e.Sequence, e.Answer, e.Context.Phase, e.Status
		}
		return !e.Running()
	}
	if sendExchange(first) {
		return
	}
	tick, heartbeat := time.NewTicker(5*time.Second), time.NewTicker(15*time.Second)
	defer tick.Stop()
	defer heartbeat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.ctx.Done():
			return
		case msg, ok := <-dch:
			if !ok || !s.sessionOK(tok) {
				return
			}
			if ex, isEx := msg.Data.(sidequestion.Exchange); isEx && sendExchange(&ex) {
				return
			}
			if df, isDelta := msg.Data.(sideDeltaFrame); isDelta && df.Sequence > seq {
				writeSSE(w, df.Sequence, "delta", df)
				flusher.Flush()
				seq = df.Sequence
				lastText += df.Append
				lastPhase = df.Context.Phase
			}
		case <-tick.C:
			if !s.sessionOK(tok) {
				return
			}
			if e, err := s.m.pg.SideRequest(r.Context(), id); err != nil || sendExchange(e) {
				return
			}
		case <-heartbeat.C:
			if !s.sessionOK(tok) {
				return
			}
			fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		}
	}
}
