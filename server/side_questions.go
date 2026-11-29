package server

import (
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
	commands     sync.Mutex // short admission / clear operations only, never inference
	flushMu      sync.Mutex // serializes snapshot flushes without blocking commands
	pending      map[string]sidequestion.Snapshot
	latest       map[string]sidequestion.Snapshot
	seen         map[string][2]int64
	runs         map[string]sideRun
	wake         chan struct{}
	done         chan struct{}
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
		pending: map[string]sidequestion.Snapshot{},
		latest:  map[string]sidequestion.Snapshot{},
		seen:    map[string][2]int64{},
		runs:    map[string]sideRun{},
		wake:    make(chan struct{}, 1),
		done:    make(chan struct{}),
	}
	if n, err := strconv.Atoi(os.Getenv("ARTEX_BTW_MAX_OUTPUT_TOKENS")); err == nil && n >= 256 && n <= 32768 {
		s.side.outputTokens = n
	}
	if s.m.pg == nil {
		close(s.side.done)
		return
	}
	if err := s.m.pg.InterruptSideRequests(s.ctx); err != nil {
		log.Printf("[btw] recover: %v", err)
	}
	s.ctx = sidequestion.WithPublisher(s.ctx, func(snap sidequestion.Snapshot) {
		s.side.mu.Lock()
		key := snap.Parent.Key()
		old, ok := s.side.seen[key]
		if ok && (old[0] > snap.RunID || old[0] == snap.RunID && old[1] >= snap.Version) {
			s.side.mu.Unlock()
			return
		}
		s.side.latest[key] = snap
		s.side.seen[key] = [2]int64{snap.RunID, snap.Version}
		s.side.pending[key] = snap
		s.side.mu.Unlock()
		select {
		case s.side.wake <- struct{}{}:
		default:
		}
	})
	ctx := s.ctx
	go func() {
		defer close(s.side.done)
		const (
			normalFlushDelay = 250 * time.Millisecond
			initialRetry     = time.Second
			maxRetry         = 30 * time.Second
		)
		var (
			flushTimer *time.Timer
			flushC     <-chan time.Time
			retryDelay time.Duration
		)
		armTimer := func(d time.Duration) {
			if flushTimer == nil {
				flushTimer = time.NewTimer(d)
			} else {
				if !flushTimer.Stop() {
					select {
					case <-flushTimer.C:
					default:
					}
				}
				flushTimer.Reset(d)
			}
			flushC = flushTimer.C
		}
		defer func() {
			if flushTimer != nil {
				flushTimer.Stop()
			}
		}()
		for {
			select {
			case <-s.side.wake:
				if flushC == nil {
					armTimer(normalFlushDelay)
				}
			case <-flushC:
				flushC = nil
				if s.flushSideSnapshots() {
					if retryDelay == 0 {
						retryDelay = initialRetry
					} else if retryDelay < maxRetry {
						retryDelay *= 2
						if retryDelay > maxRetry {
							retryDelay = maxRetry
						}
					}
					armTimer(retryDelay)
				} else {
					retryDelay = 0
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
	// Serialize flushes on flushMu (separate from commands so POST/DELETE
	// handlers remain unblocked) so drainTaskSideQuestions waits for any
	// in-flight background flush to finish and re-queue failed writes before
	// inspecting s.side.pending.
	s.side.flushMu.Lock()
	defer s.side.flushMu.Unlock()
	s.side.mu.Lock()
	pending := s.side.pending
	s.side.pending = map[string]sidequestion.Snapshot{}
	s.side.mu.Unlock()
	for key, snap := range pending {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := s.m.pg.SaveSideSnapshot(ctx, snap)
		cancel()
		s.side.mu.Lock()
		if err == nil || errors.Is(err, db.ErrSideParentGone) {
			if cur, ok := s.side.latest[key]; ok && cur.RunID == snap.RunID && cur.Version == snap.Version {
				delete(s.side.latest, key)
			}
		} else if newer, ok := s.side.pending[key]; !ok || newer.RunID < snap.RunID || newer.RunID == snap.RunID && newer.Version < snap.Version {
			s.side.pending[key] = snap
		}
		s.side.mu.Unlock()
		if err != nil && !errors.Is(err, db.ErrSideParentGone) {
			log.Printf("[btw] checkpoint persistence: %v", err)
		}
	}
	s.side.mu.Lock()
	remaining := len(s.side.pending) > 0
	s.side.mu.Unlock()
	return remaining
}

func (s *Server) sideSnapshot(ctx context.Context, p sidequestion.Parent) (*sidequestion.Snapshot, error) {
	s.side.mu.Lock()
	snap, ok := s.side.latest[p.Key()]
	s.side.mu.Unlock()
	if ok {
		return &snap, nil
	}
	return s.m.pg.SideSnapshot(ctx, p.Key())
}

func (s *Server) cancelSideWhere(match func(sidequestion.Parent) bool) []<-chan struct{} {
	if s.side == nil {
		return nil
	}
	s.side.mu.Lock()
	defer s.side.mu.Unlock()
	var done []<-chan struct{}
	for _, run := range s.side.runs {
		if match(run.parent) {
			run.cancel()
			done = append(done, run.done)
		}
	}
	return done
}

// Called after the task admission barrier closes and the main loops drain.
// Wait for final answer/usage writes before taking the archive snapshot.
func (s *Server) drainTaskSideQuestions(ctx context.Context, taskID string) error {
	if s.side == nil {
		return nil
	}
	id, _ := strconv.ParseInt(taskID, 10, 64)
	s.side.commands.Lock()
	done := s.cancelSideWhere(func(p sidequestion.Parent) bool { return p.TaskID == id })
	s.side.commands.Unlock()
	for _, ch := range done {
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	s.flushSideSnapshots()
	// A failed flush must not silently leave the latest checkpoint out of archive.
	s.side.mu.Lock()
	defer s.side.mu.Unlock()
	for _, snap := range s.side.pending {
		if snap.Parent.TaskID == id {
			return errors.New("side-question context is not saved yet, please retry")
		}
	}
	return nil
}

// waitSideQuestions waits for all active side-question runs to finish persisting
// their terminal state and for the snapshot flusher goroutine to exit, bounded by ctx.
func (s *Server) waitSideQuestions(ctx context.Context) error {
	if s == nil || s.side == nil {
		return nil
	}
	for {
		s.side.mu.Lock()
		var done []<-chan struct{}
		for _, run := range s.side.runs {
			if run.done != nil {
				done = append(done, run.done)
			}
		}
		busy := len(s.side.runs)
		s.side.mu.Unlock()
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
			continue
		}
		for _, ch := range done {
			select {
			case <-ch:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	if s.side.done != nil {
		select {
		case <-s.side.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (s *Server) cancelWorkerSide(taskID string, expID, iid int64) {
	if s.side == nil {
		return
	}
	id, _ := strconv.ParseInt(taskID, 10, 64)
	p := sidequestion.Parent{TaskID: id, ExplorationID: expID, IntentID: iid}
	s.side.commands.Lock()
	defer s.side.commands.Unlock()
	s.cancelSideWhere(func(parent sidequestion.Parent) bool { return parent == p })
}

func (s *Server) sideProvider(model sidequestion.Model) (llm.Provider, error) {
	var p llm.Provider
	var cfg agent.Config
	var ok bool
	if model.ProfileID > 0 {
		// Validate the persisted reference even if a previous provider is cached.
		current, exists := s.loadProfileConfig(model.ProfileID)
		if !exists || sideModel(current, model.ProfileID, model.Name).Identity != model.Identity {
			return nil, errors.New("the model profile was deleted or changed; run the main Agent first to refresh the context")
		}
		p, cfg, ok = s.providerForProfile(model.ProfileID)
	} else {
		s.cfgMu.Lock()
		p, cfg, ok = s.llmDirect, s.llmCfg, s.llmOn
		s.cfgMu.Unlock()
	}
	if !ok || p == nil || sideModel(cfg, model.ProfileID, model.Name).Identity != model.Identity {
		return nil, errors.New("the model profile was deleted or changed; run the main Agent first to refresh the context")
	}
	return p, nil
}

func (s *Server) sideParent(w http.ResponseWriter, r *http.Request, kind string) (sidequestion.Parent, bool) {
	p := sidequestion.Parent{}
	if s.side == nil || s.m.pg == nil {
		writeErr(w, 503, "side-question service unavailable")
		return p, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad id")
		return p, false
	}
	if kind == "conversation" {
		c, err := s.m.pg.GetConversation(id)
		if err != nil {
			writeErr(w, 500, err.Error())
			return p, false
		}
		if c == nil {
			writeErr(w, 404, "conversation not found")
			return p, false
		}
		p.ConversationID = id
		return p, true
	}
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return p, false
	}
	pt, err := s.m.pg.GetTask(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return p, false
	}
	if pt == nil || s.engine.IsDeleting(t.ID) {
		writeErr(w, 409, "task is archived or being deleted")
		return p, false
	}
	p.TaskID, p.ExplorationID = id, t.ExpID
	if kind == "worker" {
		iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
		if err != nil || iid <= 0 {
			writeErr(w, 400, "bad intent id")
			return p, false
		}
		n, err := t.Store.GetNode(iid)
		if err != nil {
			writeErr(w, 500, err.Error())
			return p, false
		}
		if n == nil || n.Kind != db.KindIntent {
			writeErr(w, 404, "intent not found")
			return p, false
		}
		if n.State == "stopped" {
			writeErr(w, 409, "Worker already deleted")
			return p, false
		}
		p.IntentID = iid
	}
	return p, true
}

func (s *Server) registerSideRoutes(mux *http.ServeMux) {
	for _, route := range []struct{ path, kind string }{{"/api/conversations/{id}", "conversation"}, {"/api/tasks/{id}/chat", "main"}, {"/api/tasks/{id}/intents/{iid}", "worker"}} {
		for _, method := range []string{"GET", "POST", "DELETE"} {
			mux.HandleFunc(method+" "+route.path+"/side-questions", func(w http.ResponseWriter, r *http.Request) {
				p, ok := s.sideParent(w, r, route.kind)
				if ok {
					s.handleSideQuestions(w, r, p)
				}
			})
		}
	}
	mux.HandleFunc("GET /api/side-questions/{requestID}/events", s.sideEvents)
	mux.HandleFunc("POST /api/side-questions/{requestID}/cancel", s.cancelSideRequest)
}

func (s *Server) handleSideQuestions(w http.ResponseWriter, r *http.Request, p sidequestion.Parent) {
	key := p.Key()
	if r.Method == "DELETE" {
		s.side.commands.Lock()
		defer s.side.commands.Unlock()
		s.side.mu.Lock()
		for _, run := range s.side.runs {
			if run.key == key {
				run.cancel()
			}
		}
		s.side.mu.Unlock()
		if err := s.m.pg.ClearSideHistory(r.Context(), key); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]bool{"cleared": true})
		return
	}
	snap, err := s.sideSnapshot(r.Context(), p)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if r.Method == "GET" {
		before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
		items, err := s.m.pg.SideHistory(r.Context(), key, before, 21)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		var next int64
		if len(items) > 20 {
			items = items[:20]
			next = items[len(items)-1].Ordinal
		}
		current, err := s.m.pg.CurrentSideRequest(r.Context(), key)
		if err != nil {
			writeErr(w, 500, err.Error())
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
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		writeErr(w, 400, "bad json")
		return
	}
	in.Question = strings.TrimSpace(in.Question)
	if in.Question == "" || len([]rune(in.Question)) > 4000 || !validWorkerMessageRequestID(in.ClientID) {
		writeErr(w, 400, "question must be 1–4000 characters with a valid request ID")
		return
	}
	// Everything up to StartSideRequest is read-only preparation or an
	// idempotent write — running it under the global commands lock serialized
	// every side-question POST behind several Postgres round-trips (profile
	// load, mention expansion, snapshot write). StartSideRequest is itself
	// transactional (FOR UPDATE + client-id dedup), so the lock only guards the
	// insert+register critical section against a concurrent DELETE/clear.
	if p.TaskID > 0 && s.engine.IsDeleting(strconv.FormatInt(p.TaskID, 10)) {
		writeErr(w, 409, "task is being archived or deleted")
		return
	}
	if existing, err := s.m.pg.ExistingSideRequest(r.Context(), key, in.ClientID); err != nil {
		writeErr(w, 500, err.Error())
		return
	} else if existing != nil {
		if existing.Question != in.Question {
			writeErr(w, 409, "the same request ID cannot be used for a different question")
			return
		}
		writeJSON(w, 200, existing)
		return
	}
	if snap == nil {
		writeErr(w, 409, "no context snapshot yet; run the main Agent first")
		return
	}
	provider, err := s.sideProvider(snap.Model)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	s.side.mu.Lock()
	full := len(s.side.runs) >= 4
	busy := false
	for _, run := range s.side.runs {
		if run.key == key {
			busy = true
		}
	}
	s.side.mu.Unlock()
	if busy {
		writeErr(w, 409, db.ErrSideBusy.Error())
		return
	}
	if full {
		writeErr(w, 429, "side-question requests hit the concurrency limit, please retry later")
		return
	}
	agentQuestion, ok := s.prepareChatMentionMessage(w, in.Question)
	if !ok {
		return
	}
	if err = s.m.pg.SaveSideSnapshot(r.Context(), *snap); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.side.commands.Lock()
	if p.TaskID > 0 && s.engine.IsDeleting(strconv.FormatInt(p.TaskID, 10)) {
		s.side.commands.Unlock()
		writeErr(w, 409, "task is being archived or deleted")
		return
	}
	s.side.mu.Lock()
	full = len(s.side.runs) >= 4
	busy = false
	for _, run := range s.side.runs {
		if run.key == key {
			busy = true
		}
	}
	s.side.mu.Unlock()
	if busy {
		s.side.commands.Unlock()
		writeErr(w, 409, db.ErrSideBusy.Error())
		return
	}
	if full {
		s.side.commands.Unlock()
		writeErr(w, 429, "side-question requests hit the concurrency limit, please retry later")
		return
	}
	e, created, err := s.m.pg.StartSideRequest(r.Context(), *snap, in.ClientID, in.Question)
	if err != nil {
		s.side.commands.Unlock()
		writeErr(w, 409, err.Error())
		return
	}
	if created {
		ctx, cancel := context.WithTimeout(s.ctx, 120*time.Second)
		s.side.mu.Lock()
		s.side.runs[e.ID] = sideRun{key: key, parent: p, cancel: cancel, done: make(chan struct{})}
		s.side.mu.Unlock()
		go s.runSide(ctx, cancel, *e, p, provider, *snap, agentQuestion)
	}
	s.side.commands.Unlock()
	writeJSON(w, 202, e)
}

func (s *Server) runSide(ctx context.Context, cancel context.CancelFunc, e sidequestion.Exchange, parent sidequestion.Parent, provider llm.Provider, snapshot sidequestion.Snapshot, agentQuestion string) {
	defer cancel()
	defer func() {
		s.side.mu.Lock()
		if run, ok := s.side.runs[e.ID]; ok {
			close(run.done)
		}
		delete(s.side.runs, e.ID)
		s.side.mu.Unlock()
	}()
	sideSess := e.SessionKey
	if sideSess == "" {
		sideSess = e.ID
	}
	ctx = transcript.WithSessionID(ctx, fmt.Sprintf("exp%d-btw-%s", parent.ExplorationID, sideSess))
	// Keep session-sticky cache routing on the parent's shard: the btw id only
	// distinguishes this sidechain in transcripts/llmrec.
	ctx = transcript.WithSessionHeaderID(ctx, sideSess)
	if parent.TaskID > 0 {
		ctx = llmrec.WithTaskID(ctx, strconv.FormatInt(parent.TaskID, 10))
	}
	// Deletions are cancelled immediately via s.side.runs; keep a light 5s DB
	// fallback in case a deletion happened externally before registration.
	go func() {
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				row, err := s.m.pg.SideRequest(ctx, e.ID)
				if err == nil && (row == nil || !row.Running()) {
					cancel()
					return
				}
			}
		}
	}()
	lastPush := time.Time{}
	var saveMu sync.Mutex
	var pendingSave *sidequestion.Exchange
	var pendingImmediate bool
	var flushWaiters []chan struct{}
	saveWake := make(chan struct{}, 1)
	saveImmediate := make(chan struct{}, 1)
	saveStop := make(chan struct{})
	saveDone := make(chan struct{})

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

	closeWaiters := func(waiters []chan struct{}) {
		for _, ch := range waiters {
			close(ch)
		}
	}

	go func() {
		defer func() {
			saveMu.Lock()
			waiters := flushWaiters
			flushWaiters = nil
			saveMu.Unlock()
			closeWaiters(waiters)
			close(saveDone)
		}()
		lastWrite := time.Time{}
		for {
			var immediate bool
			select {
			case <-saveStop:
				return
			case <-saveImmediate:
				immediate = true
			case <-saveWake:
				saveMu.Lock()
				immediate = pendingImmediate
				saveMu.Unlock()
			}
			if !immediate {
				if d := time.Second - time.Since(lastWrite); d > 0 && !lastWrite.IsZero() {
					t := time.NewTimer(d)
					select {
					case <-saveStop:
						t.Stop()
						return
					case <-saveImmediate:
						t.Stop()
					case <-t.C:
					}
				}
			}
			saveMu.Lock()
			next := pendingSave
			pendingSave = nil
			pendingImmediate = false
			waiters := flushWaiters
			flushWaiters = nil
			saveMu.Unlock()
			if next != nil {
				lastWrite = time.Now()
				ok, _ := persistSync(*next)
				closeWaiters(waiters)
				if !ok {
					cancel()
					return
				}
			} else {
				closeWaiters(waiters)
			}
		}
	}()

	queuePersist := func(ex sidequestion.Exchange, flush bool) {
		cp := ex
		var done chan struct{}
		saveMu.Lock()
		pendingSave = &cp
		if flush {
			pendingImmediate = true
			done = make(chan struct{})
			flushWaiters = append(flushWaiters, done)
		}
		saveMu.Unlock()
		if flush {
			select {
			case saveImmediate <- struct{}{}:
			default:
			}
			select {
			case <-done:
			case <-saveDone:
			}
			return
		}
		select {
		case saveWake <- struct{}{}:
		default:
		}
	}

	memory, runErr := s.m.pg.SideMemory(ctx, e)
	var answer sidequestion.Answer
	if runErr == nil {
		summaryProv, _, _ := agent.SummaryProviderFromEnv()
		var answerBuf strings.Builder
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
			// Append the streamed delta; the full answer is materialized into
			// e.Answer only when a throttled push actually fires — rebuilding
			// the whole string per token made streaming O(N²).
			if a.Delta != "" {
				answerBuf.WriteString(a.Delta)
				answerSynced = false
			}
			e.Usage, e.Context = a.Usage, info
			if phaseChanged || lastPush.IsZero() || time.Since(lastPush) >= 40*time.Millisecond {
				lastPush = time.Now()
				if !answerSynced {
					e.Answer = answerBuf.String()
					answerSynced = true
				}
				e.Sequence++
				snap := e
				if s.deltaHub != nil {
					s.deltaHub.Publish("side:"+e.ID, DeltaMsg{Event: "side", Data: snap})
				}
				queuePersist(snap, phaseChanged)
			}
		})
	}
	close(saveStop)
	e.Answer, e.Usage = answer.Text, answer.Usage
	e.Status = "completed"
	if ctx.Err() != nil {
		e.Status = "cancelled"
		e.Error = "answer stopped"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			e.Status = "failed"
			e.Error = "side-question answer exceeded 120 seconds and was stopped"
		}
	} else if runErr != nil {
		e.Status = "failed"
		e.Error = runErr.Error()
	}
	e.Sequence++
	// Deliver the terminal state to SSE subscribers BEFORE draining the queued
	// intermediate writes — subscribers waited on the save backlog otherwise.
	if s.deltaHub != nil {
		s.deltaHub.Publish("side:"+e.ID, DeltaMsg{Event: "side", Data: e})
	}
	<-saveDone
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := persistSync(e); err == nil {
			break
		}
		if attempt < 2 {
			time.Sleep(100 * time.Millisecond)
		}
	}
}

func (s *Server) cancelSideRequest(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	if s.side == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	e, err := s.m.pg.SideRequest(r.Context(), r.PathValue("requestID"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if e == nil {
		writeErr(w, 404, "side question not found")
		return
	}
	s.side.mu.Lock()
	if run, ok := s.side.runs[e.ID]; ok {
		run.cancel()
	}
	s.side.mu.Unlock()
	writeJSON(w, 200, map[string]bool{"cancelled": true})
}

func (s *Server) sideEvents(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	if s.side == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	tok := extractToken(r)
	if !s.sessionOK(tok) {
		writeErr(w, 401, "token is invalid or expired")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unavailable")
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
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if first == nil {
		writeErr(w, 404, "side question not found")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")

	seq := int64(-1)
	lastText := ""
	lastPhase := ""
	lastStatus := ""

	sendExchange := func(e *sidequestion.Exchange) bool {
		if e == nil {
			fmt.Fprint(w, "event: cleared\ndata: {}\n\n")
			flusher.Flush()
			return true
		}
		if e.Sequence > seq {
			if lastText != "" && e.Status == lastStatus && e.Context.Phase == lastPhase &&
				len(e.Answer) > len(lastText) && strings.HasPrefix(e.Answer, lastText) {
				payload := struct {
					ID       string                  `json:"id"`
					Sequence int64                   `json:"sequence"`
					Append   string                  `json:"append"`
					Usage    llm.Usage               `json:"usage"`
					Context  sidequestion.ContextInfo `json:"context"`
				}{
					ID:       e.ID,
					Sequence: e.Sequence,
					Append:   e.Answer[len(lastText):],
					Usage:    e.Usage,
					Context:  e.Context,
				}
				b, _ := json.Marshal(payload)
				fmt.Fprintf(w, "id: %d\nevent: delta\ndata: %s\n\n", e.Sequence, b)
			} else {
				b, _ := json.Marshal(e)
				fmt.Fprintf(w, "id: %d\nevent: snapshot\ndata: %s\n\n", e.Sequence, b)
			}
			flusher.Flush()
			seq = e.Sequence
			lastText = e.Answer
			lastPhase = e.Context.Phase
			lastStatus = e.Status
		}
		return !e.Running()
	}

	if sendExchange(first) {
		return
	}
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	heartbeat := time.NewTicker(15 * time.Second)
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
			if ex, isEx := msg.Data.(sidequestion.Exchange); isEx {
				if sendExchange(&ex) {
					return
				}
			}
		case <-tick.C:
			if !s.sessionOK(tok) {
				return
			}
			e, err := s.m.pg.SideRequest(r.Context(), id)
			if err != nil {
				return
			}
			if sendExchange(e) {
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
