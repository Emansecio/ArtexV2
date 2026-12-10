package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/sidequestion"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	maxConversationRequestBytes  = 64 << 10
	maxConversationAgentKeyRunes = 120
	maxConversationTitleRunes    = 200
	maxConversationDeleteBatch   = 100
	errUnusableLLMProfile        = "The specified LLM profile does not exist or is not usable (no API key for the key-requiring formats)"
)

func rejectIf(w http.ResponseWriter, bad bool, code int, msg string) bool {
	if bad {
		writeErr(w, code, msg)
	}
	return bad
}
func trySend[T any](ch chan<- T, v T) {
	select {
	case ch <- v:
	default:
	}
}
func withLock(mu *sync.Mutex, fn func()) { mu.Lock(); defer mu.Unlock(); fn() }
func withLockVal[T any](mu *sync.Mutex, fn func() T) T {
	mu.Lock()
	defer mu.Unlock()
	return fn()
}
func decodeConversationRequest(w http.ResponseWriter, r *http.Request, value any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxConversationRequestBytes)
	if err := decode(w, r, value); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "Request body too large")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return false
	}
	return true
}
func convChanName(id int64) string            { return "conv:" + i64s(id) }
func (s *Server) convBusyKey(id int64) string { return "conv-" + i64s(id) }
func (s *Server) isConvRunning(id int64) bool {
	return withLockVal(&s.chatMu, func() bool { return s.chatBusy[s.convBusyKey(id)] })
}
func writeSSEHeaders(w http.ResponseWriter, keepAlive bool) {
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	if keepAlive {
		h.Set("Connection", "keep-alive")
	}
	h.Set("X-Accel-Buffering", "no")
}
func writeSSE(w http.ResponseWriter, id int64, event string, data any) {
	b, _ := json.Marshal(data)
	if id >= 0 {
		fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", id, event, b)
		return
	}
	fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
}
func (s *Server) validateConvProfile(w http.ResponseWriter, profileID *int64) bool {
	if profileID == nil {
		return true
	}
	_, ok := s.loadProfileConfig(*profileID)
	return !rejectIf(w, !ok, 400, errUnusableLLMProfile)
}
func (s *Server) appendAndPublishConvActivity(pg *db.DB, convID int64, rec db.Activity, logLabel string) {
	seq, err := pg.AppendConvActivity(convID, rec)
	if err != nil {
		if logLabel != "" {
			log.Printf("[conv %d] %s: %v", convID, logLabel, err)
		}
		return
	}
	if s.deltaHub != nil {
		rec.ID = seq
		if rec.CreatedAt.IsZero() {
			rec.CreatedAt = time.Now()
		}
		s.deltaHub.Publish(convChanName(convID), DeltaMsg{Event: "activity", Data: activityDTO(rec)})
	}
}
func (s *Server) cancelConvAndSide(id int64) {
	s.cancelConversation(id)
	s.cancelSideWhere(func(p sidequestion.Parent) bool { return p.ConversationID == id })
}
func (s *Server) cleanupDeletedConv(pg *db.DB, id int64) {
	_ = pg.DeletePendingChatTurn(convChanName(id))
	s.removeConversationSpill(id)
	s.removeConversationSessionAndTranscripts(id)
}

type conversationListItem struct {
	*db.Conversation
	Running bool `json:"running"`
}
type conversationDeleteItem struct {
	ID    int64  `json:"id"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

func (s *Server) pgListConversations(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	cs, err := pg.ListConversations()
	if checkErr(w, err) {
		return
	}
	items := make([]conversationListItem, len(cs))
	withLock(&s.chatMu, func() {
		for i, c := range cs {
			items[i] = conversationListItem{c, s.chatBusy[s.convBusyKey(c.ID)]}
		}
	})
	writeJSON(w, 200, map[string]any{"conversations": items})
}

func (s *Server) pgCreateConversation(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		AgentKey     string `json:"agent_key"`
		Title        string `json:"title"`
		LLMProfileID *int64 `json:"llm_profile_id"`
		TargetGate   bool   `json:"target_gate"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	req.AgentKey = strings.TrimSpace(req.AgentKey)
	if rejectIf(w, req.AgentKey == "", 400, "agent_key cannot be empty") ||
		rejectIf(w, utf8.RuneCountInString(req.AgentKey) > maxConversationAgentKeyRunes, 400, fmt.Sprintf("agent_key must be at most %d characters", maxConversationAgentKeyRunes)) {
		return
	}
	if a, err := pg.GetAgentByKey(req.AgentKey); checkErr(w, err) || rejectIf(w, a == nil, 404, "agent not found") {
		return
	}
	title := cmp.Or(strings.TrimSpace(req.Title), "New conversation")
	if !s.validateConvProfile(w, req.LLMProfileID) ||
		rejectIf(w, utf8.RuneCountInString(title) > maxConversationTitleRunes, 400, fmt.Sprintf("Title must be at most %d characters", maxConversationTitleRunes)) {
		return
	}
	c, err := pg.CreateConversationGated(req.AgentKey, title, req.LLMProfileID, req.TargetGate)
	writeJSONOrErr(w, 200, c, err)
}

func (s *Server) pgUpdateConversation(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	var req struct {
		LLMProfileID *int64 `json:"llm_profile_id"`
	}
	if !ok || !decodeConversationRequest(w, r, &req) || !s.validateConvProfile(w, req.LLMProfileID) || checkErr(w, pg.UpdateConversationProfile(c.ID, req.LLMProfileID)) {
		return
	}
	s.resumeDeferredPendingChatTurns()
	writeOK(w)
}

func (s *Server) convByID(w http.ResponseWriter, r *http.Request) (*db.DB, *db.Conversation, bool) {
	pg := s.pg(w)
	if pg == nil {
		return nil, nil, false
	}
	id, ok := pathInt(r, "id")
	if rejectIf(w, !ok, 400, "bad conversation id") {
		return nil, nil, false
	}
	c, err := pg.GetConversation(id)
	if checkErr(w, err) || rejectIf(w, c == nil, 404, "conversation not found") {
		return nil, nil, false
	}
	return pg, c, true
}

func (s *Server) pgRenameConversation(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	var req struct {
		Title      *string `json:"title"`
		Pinned     *bool   `json:"pinned"`
		TargetGate *bool   `json:"target_gate"`
	}
	if !ok || !decodeConversationRequest(w, r, &req) || rejectIf(w, req.Title == nil && req.Pinned == nil && req.TargetGate == nil, 400, "Provide at least title, pinned or target_gate") {
		return
	}
	if req.Title != nil {
		title := strings.TrimSpace(*req.Title)
		if rejectIf(w, title == "", 400, "Title cannot be empty") ||
			rejectIf(w, utf8.RuneCountInString(title) > maxConversationTitleRunes, 400, fmt.Sprintf("Title must be at most %d characters", maxConversationTitleRunes)) {
			return
		}
		req.Title = &title
	}
	if updated, err := pg.UpdateConversation(c.ID, db.ConversationPatch{Title: req.Title, Pinned: req.Pinned, TargetGate: req.TargetGate}); !checkErr(w, err) && !rejectIf(w, updated == nil, 404, "conversation not found") {
		writeJSON(w, 200, updated)
	}
}

func (s *Server) pgDeleteConversation(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	s.cancelConvAndSide(c.ID)
	if !checkErr(w, pg.DeleteConversation(c.ID)) {
		s.cleanupDeletedConv(pg, c.ID)
		writeJSON(w, 200, map[string]any{"deleted": c.ID})
	}
}

func (s *Server) removeConversationSpill(id int64) {
	if s == nil || s.m == nil || s.m.dir == "" {
		return
	}
	if dir := agent.SessionSpillDir(s.m.dir, s.convBusyKey(id)); dir != "" {
		if err := os.RemoveAll(dir); err != nil {
			log.Printf("[conv %d] remove the spill directory %s: %v", id, dir, err)
		}
	}
}

func (s *Server) removeConversationSessionAndTranscripts(id int64) {
	if s == nil || s.m == nil || s.m.dir == "" {
		return
	}
	busyKey := s.convBusyKey(id)
	sessionDir := filepath.Join(s.m.dir, "sessions", busyKey)
	if err := os.RemoveAll(sessionDir); err != nil {
		log.Printf("[conv %d] remove the session directory %s: %v", id, sessionDir, err)
	}
	txDir := filepath.Join(s.m.dir, "transcripts")
	mainJSONL := filepath.Join(txDir, busyKey+".jsonl")
	s.txMu.Lock()
	tx := s.txStore
	s.txMu.Unlock()
	if tx != nil {
		_ = tx.ClosePath(mainJSONL)
		sidechainDir := filepath.Join(txDir, busyKey)
		_ = filepath.WalkDir(sidechainDir, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.HasSuffix(d.Name(), ".jsonl") {
				_ = tx.ClosePath(p)
			}
			return nil
		})
	}
	for _, target := range []string{mainJSONL, mainJSONL + ".zst", filepath.Join(txDir, busyKey)} {
		if err := os.RemoveAll(target); err != nil {
			log.Printf("[conv %d] remove transcript %s: %v", id, target, err)
		}
	}
}
func (s *Server) cancelConversation(id int64) {
	busyKey := s.convBusyKey(id)
	if cancel := withLockVal(&s.chatMu, func() context.CancelCauseFunc {
		delete(s.deferredPendingTurns, convChanName(id))
		return s.chatCancel[busyKey]
	}); cancel != nil {
		cancel(agent.AbortChatStoppedByUser)
	}
}

func (s *Server) pgDeleteConversationsBatch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	var request struct {
		IDs []int64 `json:"ids"`
	}
	if pg == nil || !decodeConversationRequest(w, r, &request) {
		return
	}
	ids, seen := make([]int64, 0, len(request.IDs)), make(map[int64]struct{}, len(request.IDs))
	for _, id := range request.IDs {
		if rejectIf(w, id <= 0, http.StatusBadRequest, "invalid conversation id") {
			return
		}
		if _, exists := seen[id]; !exists {
			seen[id], ids = struct{}{}, append(ids, id)
		}
	}
	if rejectIf(w, len(ids) == 0 || len(ids) > maxConversationDeleteBatch, http.StatusBadRequest, fmt.Sprintf("ids must contain 1-%d entries", maxConversationDeleteBatch)) {
		return
	}
	for _, id := range ids {
		s.cancelConvAndSide(id)
	}
	deleted, err := pg.DeleteConversations(ids)
	if checkErr(w, err) {
		return
	}
	deletedSet := make(map[int64]struct{}, len(deleted))
	for _, id := range deleted {
		deletedSet[id] = struct{}{}
		s.cleanupDeletedConv(pg, id)
	}
	items := mapSlice(ids, func(id int64) conversationDeleteItem {
		if _, ok := deletedSet[id]; ok {
			return conversationDeleteItem{ID: id, OK: true}
		}
		return conversationDeleteItem{ID: id, Error: "conversation not found"}
	})
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) pgStreamConversation(w http.ResponseWriter, r *http.Request) {
	tok := extractToken(r)
	if rejectIf(w, !s.sessionOK(tok), 401, "token is invalid or expired") {
		return
	}
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	flusher, ok := w.(http.Flusher)
	if rejectIf(w, !ok, 500, "streaming unsupported") {
		return
	}
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	if n, err := strconv.ParseInt(r.Header.Get("Last-Event-ID"), 10, 64); err == nil {
		since = n
	}
	writeSSEHeaders(w, true)
	ch, unsub := s.deltaHub.Subscribe(convChanName(c.ID))
	defer unsub()
	for {
		if !s.sessionOK(tok) {
			return
		}
		items, cursor, err := pg.ConvActivityList(c.ID, since, 500)
		if err != nil {
			return
		}
		for idx, a := range items {
			writeSSE(w, a.ID, "activity", activityDTO(a))
			if idx%50 == 49 {
				flusher.Flush()
			}
		}
		flusher.Flush()
		since = max(since, cursor)
		if len(items) < 500 {
			break
		}
	}
	writeSSE(w, -1, "status", map[string]bool{"running": s.isConvRunning(c.ID)})
	flusher.Flush()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.ctx.Done():
			return
		case msg, ok := <-ch:
			if !ok || !s.sessionOK(tok) {
				return
			}
			if msg.Event == "activity" {
				if dto, ok := msg.Data.(ActivityDTO); ok {
					if dto.Seq > 0 && dto.Seq <= since {
						continue
					}
					since = max(since, dto.Seq)
					writeSSE(w, dto.Seq, "activity", dto)
				}
			} else {
				writeSSE(w, -1, msg.Event, msg.Data)
			}
			flusher.Flush()
		case <-ping.C:
			if !s.sessionOK(tok) {
				return
			}
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (s *Server) pgConversationMessages(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	q, running := r.URL.Query(), s.isConvRunning(c.ID)
	if sv := q.Get("since"); sv != "" {
		since, _ := strconv.ParseInt(sv, 10, 64)
		items, cursor, err := pg.ConvActivityList(c.ID, since, 1000)
		writeJSONOrErr(w, 200, map[string]any{"items": activityDTOs(items), "cursor": cursor, "running": running, "hasMore": false}, err)
		return
	}
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	items, hasMore, err := pg.ConvActivityPage(c.ID, before, convMessageLimit(q.Get("limit"), 200, 200))
	if checkErr(w, err) {
		return
	}
	cursor := before
	if n := len(items); n > 0 {
		cursor = items[n-1].ID
	}
	writeJSON(w, 200, map[string]any{"items": activityDTOs(items), "cursor": cursor, "running": running, "hasMore": hasMore})
}

func convMessageLimit(raw string, maxN, def int) int {
	if n := atoiDefault(raw, def); n >= 1 {
		return min(n, maxN)
	}
	return def
}
func (s *Server) pgConversationMsgDetail(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	seq, ok := pathInt(r, "seq")
	if !rejectIf(w, !ok, 400, "bad seq") {
		detail, err := pg.ConvActivityDetail(c.ID, seq)
		writeJSONOrErr(w, 200, map[string]any{"detail": detail}, err)
	}
}

func (s *Server) pgStopConversation(w http.ResponseWriter, r *http.Request) {
	_, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	busyKey, scopeKey := s.convBusyKey(c.ID), convChanName(c.ID)
	var cancel context.CancelCauseFunc
	var clearDeferredDB bool
	withLock(&s.chatMu, func() {
		cancel = s.chatCancel[busyKey]
		_, hadDeferred := s.deferredPendingTurns[scopeKey]
		delete(s.deferredPendingTurns, scopeKey)
		if clearDeferredDB = cancel == nil && !s.chatBusy[busyKey] && hadDeferred && s.m != nil && s.m.pg != nil; clearDeferredDB {
			if s.chatBusy == nil {
				s.chatBusy = map[string]bool{}
			}
			s.chatBusy[busyKey] = true
		}
	})
	if cancel == nil {
		if clearDeferredDB {
			s.finishDiscardPendingTurn(scopeKey, busyKey)
		}
		writeJSON(w, 200, map[string]any{"status": "idle"})
		return
	}
	cancel(agent.AbortChatStoppedByUser)
	writeJSON(w, 200, map[string]any{"status": "stopping"})
}

func (s *Server) pgSendConversationMessage(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	req, ok := decodeJSON[struct {
		Message     string           `json:"message"`
		Attachments []chatAttachment `json:"attachments,omitempty"`
	}](w, r, 0)
	if !ok {
		return
	}
	msg := strings.TrimSpace(req.Message)
	if rejectIf(w, msg == "" && len(req.Attachments) == 0, 400, "Message cannot be empty") {
		return
	}
	agentMessage, ok := s.prepareChatMentionMessage(w, msg)
	if !ok || rejectIf(w, s.resolveChatAgent(c) == nil, 503, s.chatUnavailableReason()) {
		return
	}
	busyKey := s.convBusyKey(c.ID)
	var ctx context.Context
	var cancel context.CancelCauseFunc
	busy := withLockVal(&s.chatMu, func() bool {
		if s.chatBusy[busyKey] {
			return true
		}
		ctx, cancel = s.registerConversationCancelLocked(c.ID, busyKey)
		delete(s.deferredPendingTurns, convChanName(c.ID))
		return false
	})
	if rejectIf(w, busy, 409, "This conversation is still processing the previous message; please wait") {
		return
	}
	ua := userActivityWithAttachments(c.AgentKey, msg, req.Attachments)
	ua.Summary, ua.Detail = firstLine(msg, 200), cmp.Or(ua.Detail, msg)
	s.appendAndPublishConvActivity(pg, c.ID, ua, "append user msg failed")
	if c.Title == "" || c.Title == "New conversation" {
		_ = pg.RenameConversation(c.ID, cmp.Or(firstLine(msg, 40), "Message with attachments"))
	}
	_ = pg.TouchConversation(c.ID)
	ctx = intercept.WithReviewContext(ctx, "", intercept.ReviewBackground{Source: intercept.BackgroundUserMessage, Text: msg})
	agentMsg := composeAgentMessage(agentMessage, req.Attachments, filepath.Join(s.m.dir, "sessions", busyKey))
	s.launchConversationTurn(ctx, cancel, c, agentMsg, agentMsg, busyKey)
	writeJSON(w, 202, map[string]any{"status": "accepted"})
}

func (s *Server) launchConversationTurn(ctx context.Context, cancel context.CancelCauseFunc, c *db.Conversation, persistedMsg, runMsg, busyKey string) {
	s.persistPendingConversationTurn(ctx, c, persistedMsg)
	go s.runConversationTurnWithPersist(ctx, cancel, c, persistedMsg, runMsg, busyKey, true)
}
func (s *Server) runConversationResume(ctx context.Context, cancel context.CancelCauseFunc, c *db.Conversation, persistedMsg, runMsg, busyKey string) {
	s.launchConversationTurn(ctx, cancel, c, persistedMsg, runMsg, busyKey)
}
func (s *Server) runConversationSync(ctx context.Context, cancel context.CancelCauseFunc, c *db.Conversation, msg, busyKey string) {
	s.runConversationTurnWithPersist(ctx, cancel, c, msg, msg, busyKey, false)
}
func (s *Server) runConversationTurn(ctx context.Context, cancel context.CancelCauseFunc, c *db.Conversation, msg, busyKey string) {
	s.runConversationTurnWithPersist(ctx, cancel, c, msg, msg, busyKey, false)
}

// registerConversationCancelLocked registers chatBusy+chatCancel atomically. Caller MUST hold s.chatMu.
func (s *Server) registerConversationCancelLocked(id int64, busyKey string) (context.Context, context.CancelCauseFunc) {
	return s.registerConversationCancelWithBaseLocked(s.ctx, id, busyKey)
}
func (s *Server) registerConversationCancelWithBaseLocked(baseCtx context.Context, id int64, busyKey string) (context.Context, context.CancelCauseFunc) {
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithCancelCause(intercept.WithConvID(baseCtx, id))
	if s.chatBusy == nil {
		s.chatBusy = map[string]bool{}
	}
	if s.chatCancel == nil {
		s.chatCancel = map[string]context.CancelCauseFunc{}
	}
	s.chatBusy[busyKey], s.chatCancel[busyKey] = true, cancel
	return ctx, cancel
}
func (s *Server) conversationRunContext(id int64, busyKey string) (context.Context, context.CancelCauseFunc) {
	ctx, cancel := context.WithCancelCause(intercept.WithConvID(s.ctx, id))
	withLock(&s.chatMu, func() {
		if s.chatCancel == nil {
			s.chatCancel = map[string]context.CancelCauseFunc{}
		}
		s.chatCancel[busyKey] = cancel
	})
	return ctx, cancel
}
func (s *Server) persistPendingConversationTurn(ctx context.Context, c *db.Conversation, persistedMsg string) bool {
	if s.m == nil || s.m.pg == nil || c == nil || c.AgentKey == db.FindingRetestAgentKey {
		return false
	}
	if ctx.Err() == nil {
		if err := s.m.pg.UpsertPendingChatTurn(db.PendingChatTurn{ScopeKey: convChanName(c.ID), ConvID: c.ID, AgentMsg: persistedMsg}); err != nil {
			log.Printf("[conv %d] persist pending turn: %v", c.ID, err)
		}
	}
	return true
}

func (s *Server) runConversationTurnWithPersist(ctx context.Context, cancel context.CancelCauseFunc, c *db.Conversation, persistedMsg, msg, busyKey string, alreadyPersisted bool) {
	releaseAutoVerify := takeAutoVerifySlotRelease(ctx)
	var releaseAutoVerifyOnce sync.Once
	releaseSlot := func() {
		if releaseAutoVerify != nil {
			releaseAutoVerifyOnce.Do(releaseAutoVerify)
		}
	}
	defer releaseSlot()
	convChan := convChanName(c.ID)
	trackPending := s.m != nil && s.m.pg != nil && c.AgentKey != db.FindingRetestAgentKey
	if trackPending && !alreadyPersisted {
		s.persistPendingConversationTurn(ctx, c, persistedMsg)
	}
	publishStatus := func(running bool) {
		if s.deltaHub != nil {
			s.deltaHub.Publish(convChan, DeltaMsg{Event: "status", Data: map[string]bool{"running": running}})
		}
	}
	publishStatus(true)
	defer func() {
		keep := shouldKeepPendingTurn(ctx, s.ctx)
		cancel(agent.AbortChatTurnFinished)
		if trackPending && !keep {
			if err := s.m.pg.DeletePendingChatTurn(convChan); err != nil {
				log.Printf("[conv %d] delete pending turn: %v", c.ID, err)
			}
		}
		withLock(&s.chatMu, func() { delete(s.chatBusy, busyKey); delete(s.chatCancel, busyKey) })
		publishStatus(false)
	}()
	finishStatus, finishReason := "failed", "retest failed to start"
	var findingTaskID int64
	var activeRetest *db.FindingRetest
	var autoVerifyInTok, autoVerifyOutTok atomic.Int64
	autoVerifyStart := time.Now()
	var isAutoVerify bool
	var findingVulnClass string
	if c.AgentKey == db.FindingRetestAgentKey {
		r, err := s.m.pg.FindingRetestForConversation(context.Background(), c.ID)
		if err != nil {
			log.Printf("[conv %d] load retest: %v", c.ID, err)
			if err := s.m.pg.FailPendingRetestForConversation(c.ID, "failed to read retest status; please start it again"); err != nil {
				log.Printf("[conv %d] seal retest: %v", c.ID, err)
			}
			return
		}
		activeRetest = r
		if r != nil {
			isAutoVerify = r.Mode == "auto_verify"
			if f, ferr := s.m.pg.GetFinding(r.FindingID); ferr == nil && f != nil {
				if f.TaskID != nil && *f.TaskID > 0 {
					findingTaskID = *f.TaskID
				}
				if isAutoVerify {
					findingVulnClass = firstNonEmpty(normalizeOracleClass(f.VulnClass, f.Name), strings.ToLower(strings.TrimSpace(f.VulnClass)))
				}
			}
		}
		if r != nil && r.Status == "pending" {
			defer func() {
				// Release the Round 1 auto_verify slot before finishRetest potentially launches
				// a Round 2 consensus run so concurrent consensus rounds can never deadlock.
				releaseSlot()
				if ctx.Err() != nil {
					finishStatus, finishReason = "stopped", "retest stopped or service shut down"
				}
				out := s.finishRetestOutcome(r.ID, finishStatus, finishReason)
				if isAutoVerify && s.m != nil && s.m.pg != nil {
					evVerdict := finishStatus
					evReason := finishReason
					if out.FinalStatus != "" {
						evVerdict = out.FinalStatus
					}
					if evVerdict == "failed" && evReason == "" {
						evReason = "Agent did not save the retest conclusion; please review the conversation and retest again"
					}
					_ = s.m.pg.RecordVerificationPipelineEvent(context.Background(), db.VerificationPipelineEvent{
						TaskID:       findingTaskID,
						FindingID:    r.FindingID,
						Stage:        "auto_verify",
						VulnClass:    findingVulnClass,
						Verdict:      evVerdict,
						Reason:       evReason,
						DurationMS:   time.Since(autoVerifyStart).Milliseconds(),
						InputTokens:  int(autoVerifyInTok.Load()),
						OutputTokens: int(autoVerifyOutTok.Load()),
					})
				}
			}()
			if ctx.Err() != nil {
				return
			}
			if started, err := s.m.pg.StartFindingRetest(ctx, r.ID); err != nil {
				finishReason = err.Error()
				return
			} else if !started {
				return
			}
		}
	}
	if ctx.Err() != nil {
		return
	}
	ca := s.resolveChatAgent(c)
	if ca == nil {
		finishReason = s.chatUnavailableReason()
		return
	}
	pg, webSearch := s.m.pg, false
	if a, err := s.cachedAgentByKey(c.AgentKey); err == nil && a != nil {
		webSearch = a.WebSearch
	}
	em := newActEmitter(func(rec db.Activity) { s.appendAndPublishConvActivity(pg, c.ID, rec, "append activity failed") })
	defer em.flush()
	gate := c.TargetGate
	convWait := intercept.DefaultTargetWaitBound
	if s.m != nil && s.m.UnattendedMode() {
		convWait = 0
	}
	gctx := intercept.WithTargetScope(ctx, intercept.TargetScope{
		ConversationID: c.ID, Enabled: func() bool { return gate },
		WaitBound: convWait, Interceptor: s.m.interceptor,
	})
	if findingTaskID > 0 {
		ri := agent.RunInfoFrom(gctx)
		ri.TaskID = findingTaskID
		gctx = agent.WithRunInfo(gctx, ri)
		var extraSink func(llm.Usage)
		if isAutoVerify {
			extraSink = func(u llm.Usage) {
				autoVerifyInTok.Add(int64(u.InputTokens))
				autoVerifyOutTok.Add(int64(u.OutputTokens))
			}
		}
		if task, ok := s.m.Task(strconv.FormatInt(findingTaskID, 10)); ok && task != nil {
			gctx = agent.WithChatReferenceDirs(gctx, task.ReferenceDirsCopy())
			if block := agent.CharterPromptBlock(task.EngagementCharter()); block != "" {
				gctx = agent.WithChatExtraSystem(gctx, block)
			}
			gctx = s.engine.attachUsageSink(gctx, task, extraSink)
		} else if extraSink != nil {
			gctx = llmrec.WithUsageSink(gctx, extraSink)
		}
	} else if isAutoVerify {
		gctx = llmrec.WithUsageSink(gctx, func(u llm.Usage) {
			autoVerifyInTok.Add(int64(u.InputTokens))
			autoVerifyOutTok.Add(int64(u.OutputTokens))
		})
	}
	if s.deltaHub != nil {
		gctx = agent.WithDeltaSink(gctx, func(ev agent.DeltaEvent) {
			s.deltaHub.Publish(convChan, DeltaMsg{Event: "delta", Data: DeltaFrame{Worker: c.AgentKey, Kind: ev.Kind, Text: ev.Text}})
		})
	}
	runSecs := s.agentRunSeconds(c.AgentKey)
	maxTurns := s.agentMaxTurns(c.AgentKey)
	if c.AgentKey == db.FindingRetestAgentKey && activeRetest != nil && activeRetest.Mode == "auto_verify" {
		if maxTurns <= 0 {
			maxTurns = defaultAutoVerifyMaxTurns
		}
		if runSecs <= 0 {
			runSecs = defaultAutoVerifyRunSecs
		}
	}
	maxDur := time.Duration(runSecs) * time.Second
	emitFn := em.emit
	if c.AgentKey == db.FindingRetestAgentKey {
		defer s.clearRetestActiveProbes(c.ID)
		defer s.clearRetestEvidenceReads(c.ID)
		var extraMu sync.Mutex
		extraToolNames := map[string]string{}
		emitFn = func(rec db.Activity) {
			switch rec.Kind {
			case "tool_use":
				if rec.Tool == actool.ExecuteExtraToolName && rec.ToolUseID != "" {
					var inner struct {
						ToolName string `json:"tool_name"`
					}
					if json.Unmarshal([]byte(rec.Detail), &inner) == nil && inner.ToolName != "" {
						extraMu.Lock()
						extraToolNames[rec.ToolUseID] = inner.ToolName
						extraMu.Unlock()
					}
				}
			case "tool_result":
				if !rec.IsError {
					toolName := rec.Tool
					if toolName == actool.ExecuteExtraToolName && rec.ToolUseID != "" {
						extraMu.Lock()
						if innerName, ok := extraToolNames[rec.ToolUseID]; ok {
							toolName = innerName
							delete(extraToolNames, rec.ToolUseID)
						}
						extraMu.Unlock()
					}
					if isActiveRetestProbeTool(toolName) {
						s.recordRetestActiveProbe(c.ID, toolName)
					}
					if isRetestEvidenceReadTool(toolName) {
						s.recordRetestEvidenceRead(c.ID, toolName)
					}
				}
			}
			em.emit(rec)
		}
	}
	if _, err := ca.Chat(gctx, c.AgentKey, s.convBusyKey(c.ID), msg, maxTurns, maxDur, webSearch, emitFn); err != nil {
		em.flush()
		finishReason = err.Error()
		if ctx.Err() == nil {
			s.appendAndPublishConvActivity(pg, c.ID, db.Activity{Worker: c.AgentKey, Kind: "text", IsError: true, Summary: "(error: " + err.Error() + ")", Detail: err.Error()}, "")
		}
	} else {
		finishStatus, finishReason = "completed", ""
	}
	_ = pg.TouchConversation(c.ID)
}

type triggerBehavior struct {
	runMode, mergeMode string
	maxParallel        int
}

func (s *Server) readTriggerBehavior(agentKey string) triggerBehavior {
	b := triggerBehavior{"serial", "all", 5}
	if s.m.pg == nil {
		return b
	}
	if a, err := s.cachedAgentByKey(agentKey); err == nil && a != nil {
		if a.TriggerRunMode == "parallel" {
			b.runMode = "parallel"
		}
		if a.TriggerMergeMode == "by_task" || a.TriggerMergeMode == "all" || a.TriggerMergeMode == "none" {
			b.mergeMode = a.TriggerMergeMode
		}
		b.maxParallel = a.TriggerMaxParallel
	}
	return b
}

func (s *Server) StartTriggeredRun(agentKey, title, message string, taskID int64, mergeable bool, taskDesc, taskGoal string) {
	if s.m.pg == nil || s.resolveChatAgent(&db.Conversation{AgentKey: agentKey}) == nil {
		return
	}
	cfg := s.readTriggerBehavior(agentKey) // DB read BEFORE queueMu
	gated := false
	if t, ok := s.m.Task(i64s(taskID)); ok && taskID > 0 {
		gated = t.targetGate.Load()
	}
	withLock(&s.queueMu, func() {
		s.triggerCfg[agentKey] = cfg
		s.triggerQ[agentKey] = append(s.triggerQ[agentKey], triggeredRun{agentKey: agentKey, title: title, message: message, taskID: taskID, taskDesc: taskDesc, taskGoal: taskGoal, mergeable: mergeable, targetGate: gated})
		s.pumpLocked(agentKey)
	})
}
func (s *Server) pumpLocked(agentKey string) {
	if s.ctx.Err() != nil {
		return
	}
	cfg, limit := s.triggerCfg[agentKey], 1
	if cfg.runMode == "parallel" {
		if limit = cfg.maxParallel; limit <= 0 {
			limit = math.MaxInt
		}
	}
	for s.triggerActive[agentKey] < limit && len(s.triggerQ[agentKey]) > 0 {
		item := s.nextTriggerRun(agentKey, cfg)
		s.triggerActive[agentKey]++
		go s.runAndPump(agentKey, item)
	}
}
func (s *Server) runAndPump(agentKey string, item triggeredRun) {
	s.runTriggeredRun(item)
	withLock(&s.queueMu, func() {
		s.triggerActive[agentKey]--
		if s.triggerActive[agentKey] <= 0 && len(s.triggerQ[agentKey]) == 0 {
			delete(s.triggerActive, agentKey)
			delete(s.triggerQ, agentKey)
			delete(s.triggerCfg, agentKey)
		} else {
			s.pumpLocked(agentKey)
		}
	})
}
func (s *Server) nextTriggerRun(agentKey string, cfg triggerBehavior) triggeredRun {
	q := s.triggerQ[agentKey]
	if cfg.runMode == "parallel" || cfg.mergeMode == "none" {
		s.triggerQ[agentKey] = q[1:]
		return q[0]
	}
	if cfg.mergeMode == "all" {
		s.triggerQ[agentKey] = q[:0:0]
		return mergeAllRuns(q)
	}
	head := q[0]
	if !head.mergeable || head.taskID == 0 {
		s.triggerQ[agentKey] = q[1:]
		return head
	}
	group, rest := []triggeredRun{head}, q[:0:0]
	for _, it := range q[1:] {
		if it.mergeable && it.taskID == head.taskID {
			group = append(group, it)
		} else {
			rest = append(rest, it)
		}
	}
	s.triggerQ[agentKey] = rest
	return mergeTriggeredRuns(group)
}

func taskContextHeader(taskID int64, desc, goal string) string {
	if desc == "" && goal == "" {
		return ""
	}
	if goal != "" {
		return fmt.Sprintf("[Task #%d %s (goal: %s)]", taskID, trunc(desc, 200), trunc(goal, 500))
	}
	return fmt.Sprintf("[Task #%d %s]", taskID, trunc(desc, 200))
}
func finalTriggerMessage(item triggeredRun) string {
	if h := taskContextHeader(item.taskID, item.taskDesc, item.taskGoal); h != "" {
		return h + "\n" + item.message
	}
	return item.message
}
func anyTriggerGated(items []triggeredRun) bool {
	for _, it := range items {
		if it.targetGate {
			return true
		}
	}
	return false
}
func mergeTriggeredRuns(items []triggeredRun) triggeredRun {
	if len(items) == 1 {
		return items[0]
	}
	first := items[0]
	var b strings.Builder
	fmt.Fprintf(&b, "[This conversation merges task #%d's %d trigger events; handle them together]\n", first.taskID, len(items))
	if h := taskContextHeader(first.taskID, first.taskDesc, first.taskGoal); h != "" {
		b.WriteString(h + "\n")
	}
	for i, it := range items {
		fmt.Fprintf(&b, "\n── trigger %d ──\n%s\n", i+1, it.message)
	}
	return triggeredRun{agentKey: first.agentKey, title: fmt.Sprintf("Merged triggers · task#%d · %d items", first.taskID, len(items)), message: b.String(), taskID: first.taskID, mergeable: true, targetGate: anyTriggerGated(items)}
}
func mergeAllRuns(items []triggeredRun) triggeredRun {
	if len(items) == 1 {
		return items[0]
	}
	first, order, groups := items[0], []int64(nil), map[int64][]triggeredRun{}
	for _, it := range items {
		if _, seen := groups[it.taskID]; !seen {
			order = append(order, it.taskID)
		}
		groups[it.taskID] = append(groups[it.taskID], it)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[This conversation merges %d queued trigger events across %d tasks; handle them together]\n", len(items), len(order))
	seq := 0
	for _, tid := range order {
		g := groups[tid]
		if h := taskContextHeader(tid, g[0].taskDesc, g[0].taskGoal); h != "" {
			b.WriteString("\n" + h + "\n")
		}
		for _, it := range g {
			seq++
			fmt.Fprintf(&b, "\n── trigger %d (task#%d) ──\n%s\n", seq, tid, it.message)
		}
	}
	mergedTaskID := first.taskID
	if len(order) > 1 {
		mergedTaskID = 0
	}
	return triggeredRun{agentKey: first.agentKey, title: fmt.Sprintf("Merged triggers · all · %d items", len(items)), message: b.String(), taskID: mergedTaskID, mergeable: true, targetGate: anyTriggerGated(items)}
}

func (s *Server) runTriggeredRun(item triggeredRun) { s.runTriggeredRunWithContext(s.ctx, item) }
func (s *Server) runTriggeredRunWithContext(baseCtx context.Context, item triggeredRun) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[trigger] run for %s panicked: %v", item.agentKey, r)
		}
	}()
	if baseCtx != nil && baseCtx.Err() != nil {
		return
	}
	pg := s.m.pg
	c, err := pg.CreateConversationGated(item.agentKey, firstLine(item.title, 60), nil, item.targetGate)
	if err != nil {
		log.Printf("[trigger] create conversation for %s failed: %v", item.agentKey, err)
		return
	}
	msg := finalTriggerMessage(item)
	if _, err := pg.AppendConvActivity(c.ID, db.Activity{Worker: item.agentKey, Kind: "user", Summary: firstLine(msg, 200), Detail: msg}); err != nil {
		log.Printf("[trigger] append msg failed: %v", err)
	}
	busyKey := s.convBusyKey(c.ID)
	var ctx context.Context
	var cancel context.CancelCauseFunc
	withLock(&s.chatMu, func() {
		ctx, cancel = s.registerConversationCancelWithBaseLocked(baseCtx, c.ID, busyKey)
		delete(s.deferredPendingTurns, convChanName(c.ID))
	})
	if item.taskID > 0 {
		ri := agent.RunInfoFrom(ctx)
		ri.TaskID = item.taskID
		ctx = agent.WithRunInfo(ctx, ri)
	}
	s.runConversationSync(ctx, cancel, c, msg, busyKey)
}
func firstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	if r := []rune(s); len(r) > max {
		return string(r[:max]) + "…"
	}
	return s
}
