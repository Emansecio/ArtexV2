package server

import (
	"context"
	"log"
	"slices"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
)

func newLLMHealthRegistry(ctx context.Context, pg *db.DB) (*llmpool.Registry, *healthSync) {
	if pg == nil {
		return llmpool.NewRegistry(nil, nil), nil
	}
	syncer := newHealthSync(ctx, pg.SaveLLMHealth, pg.ClearLLMHealth)
	reg := llmpool.NewRegistry(
		func(id int64, st llmpool.State) { syncer.enqueue(id, healthOp{st: st}) },
		func(id int64) { syncer.enqueue(id, healthOp{clear: true}) },
	)
	if rows, err := pg.LoadLLMHealth(); err == nil {
		for _, h := range rows {
			st := llmpool.State{Fails: h.Fails, Trips: h.Trips, LastError: h.LastError, LastAt: h.LastAt}
			if h.OpenUntil != nil {
				st.OpenUntil = *h.OpenUntil
			}
			reg.Restore(h.ProfileID, st)
			log.Printf("[llmpool] restored circuit-breaker state: profile #%d cooling until %s", h.ProfileID, rfc3339(st.OpenUntil))
		}
	}
	return reg, syncer
}

type healthOp struct {
	seq   uint64
	clear bool
	st    llmpool.State
}

// healthSync coalesces circuit-breaker writes per profile. Lock order: writeMu -> mu (enqueue takes mu only).
type healthSync struct {
	save        func(db.LLMHealth) error
	clear       func(int64) error
	retryAfter  time.Duration
	mu, writeMu sync.Mutex
	pending     map[int64]healthOp
	applied     map[int64]uint64
	seq         uint64
	stopped     bool
	wake, done  chan struct{}
}

func newHealthSync(ctx context.Context, save func(db.LLMHealth) error, clear func(int64) error) *healthSync {
	if ctx == nil {
		ctx = context.Background()
	}
	h := &healthSync{
		save: save, clear: clear, pending: map[int64]healthOp{}, applied: map[int64]uint64{},
		wake: make(chan struct{}, 1), done: make(chan struct{}),
	}
	go h.loop(ctx)
	return h
}

func (s *Server) FlushLLMHealth() {
	if s == nil || s.llmHealthSync == nil {
		return
	}
	select {
	case <-s.llmHealthSync.done:
	case <-time.After(5 * time.Second):
		log.Printf("[llmpool] timed out flushing circuit-breaker state")
	}
}

func (h *healthSync) enqueue(id int64, op healthOp) {
	stopped := withLockVal(&h.mu, func() bool {
		h.seq++
		op.seq = h.seq
		if h.stopped {
			return true
		}
		if prev, ok := h.pending[id]; !ok || prev.seq <= op.seq {
			h.pending[id] = op
		}
		return false
	})
	if stopped {
		if err := h.apply(id, op); err != nil {
			log.Printf("[llmpool] write circuit-breaker profile #%d: %v", id, err)
		}
		return
	}
	trySend(h.wake, struct{}{})
}

func (h *healthSync) take() map[int64]healthOp {
	return withLockVal(&h.mu, func() map[int64]healthOp {
		if len(h.pending) == 0 {
			return nil
		}
		out := h.pending
		h.pending = map[int64]healthOp{}
		return out
	})
}

func (h *healthSync) restore(id int64, op healthOp) {
	withLock(&h.mu, func() {
		if !h.stopped && h.applied[id] < op.seq {
			if cur, ok := h.pending[id]; !ok || cur.seq < op.seq {
				h.pending[id] = op
			}
		}
	})
}

func (h *healthSync) superseded(id int64, seq uint64) bool {
	return withLockVal(&h.mu, func() bool {
		if seq > 0 && h.applied[id] >= seq {
			return true
		}
		cur, ok := h.pending[id]
		return ok && cur.seq > seq
	})
}

func (h *healthSync) apply(id int64, op healthOp) error {
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	if h.superseded(id, op.seq) {
		return nil
	}
	var err error
	if op.clear {
		if h.clear != nil {
			err = h.clear(id)
		}
	} else if h.save != nil {
		row := db.LLMHealth{ProfileID: id, Fails: op.st.Fails, Trips: op.st.Trips, LastError: op.st.LastError}
		if !op.st.OpenUntil.IsZero() {
			t := op.st.OpenUntil
			row.OpenUntil = &t
		}
		err = h.save(row)
	}
	if err != nil {
		return err
	}
	withLock(&h.mu, func() { h.applied[id] = max(h.applied[id], op.seq) })
	return nil
}

func (h *healthSync) write(batch map[int64]healthOp) (failed bool) {
	for id, op := range batch {
		if err := h.apply(id, op); err != nil {
			log.Printf("[llmpool] write circuit-breaker profile #%d: %v", id, err)
			h.restore(id, op)
			failed = true
		}
	}
	return failed
}

func (h *healthSync) finish() {
	batch := withLockVal(&h.mu, func() map[int64]healthOp {
		h.stopped = true
		b := h.pending
		h.pending = map[int64]healthOp{}
		return b
	})
	h.write(batch)
}

func (h *healthSync) setRetryAfter(d time.Duration) { withLock(&h.mu, func() { h.retryAfter = d }) }

func (h *healthSync) loop(ctx context.Context) {
	defer close(h.done)
	for {
		var retry <-chan time.Time
		if h.write(h.take()) {
			delay := withLockVal(&h.mu, func() time.Duration { return h.retryAfter })
			if delay <= 0 {
				delay = time.Second
			}
			retry = time.After(delay)
		}
		select {
		case <-ctx.Done():
			h.finish()
			return
		case <-h.wake:
		case <-retry:
		}
	}
}

func configUsesThinking(cfg agent.Config) bool {
	return cfg.ThinkingType == "enabled" || cfg.ThinkingType == "adaptive" || (cfg.ThinkingType != "disabled" && cfg.ReasoningEffort != "" && cfg.ReasoningEffort != "none")
}
func newPoolMember(p *db.LLMProfile, rank int, prov llm.Provider, cfg agent.Config) *llmpool.Member {
	return &llmpool.Member{
		ID: p.ID, Name: p.Name, Model: p.Model, Format: p.Format, Priority: p.Priority,
		Active: p.IsDefault, Rank: rank, WindowTokens: cfg.ContextWindowTokens(), Thinking: configUsesThinking(cfg), Prov: prov,
	}
}
func (s *Server) poolMember(p *db.LLMProfile, rank int) *llmpool.Member {
	if prov, cfg, ok := s.providerForProfile(p.ID); ok {
		return newPoolMember(p, rank, prov, cfg)
	}
	return nil
}

func (s *Server) poolChain(headID int64, headProv llm.Provider, headCfg agent.Config) *llmpool.Pool {
	if s.m == nil || s.m.pg == nil || !s.m.LLMPoolEnabled() {
		return nil
	}
	profs, err := s.m.pg.PoolProfiles()
	if err != nil {
		log.Printf("[llmpool] failed to read the pool chain: %v", err)
		return nil
	}
	var head *db.LLMProfile
	for _, p := range profs {
		if p.ID == headID {
			head = p
			break
		}
	}
	if head == nil {
		if head, err = s.m.pg.ProfileByID(headID); err != nil || head == nil {
			return nil
		}
	}
	members := []*llmpool.Member{newPoolMember(head, llmpool.RankActive, headProv, headCfg)}
	for _, p := range profs {
		if p.ID == headID {
			continue
		}
		rank := p.Priority
		if p.IsDefault {
			rank = llmpool.RankActive - 1
		}
		if m := s.poolMember(p, rank); m != nil {
			members = append(members, m)
		}
	}
	if len(members) < 2 {
		return nil
	}
	return llmpool.New(members, s.llmHealth)
}

func (s *Server) poolForActive(activeID int64, prov llm.Provider, cfg agent.Config) llm.Provider {
	pool := s.poolChain(activeID, prov, cfg)
	if pool == nil {
		return prov
	}
	names := mapSlice(pool.Members(), func(m *llmpool.Member) string { return m.Name + "/" + m.Model })
	log.Printf("[llmpool] LLM pooling enabled, chain (%d): %v", len(names), names)
	return pool
}

func (s *Server) poolForBinding(id int64, prov llm.Provider, cfg agent.Config) llm.Provider {
	if s.m != nil && s.m.LLMPoolEnabled() && s.m.LLMPoolBindFallback() {
		if pool := s.poolChain(id, prov, cfg); pool != nil {
			return pool
		}
	}
	return prov
}

func (s *Server) poolForTaskChain(orderedIDs []int64, headProv llm.Provider, headCfg agent.Config) llm.Provider {
	if s == nil || s.m == nil || s.m.pg == nil || len(orderedIDs) == 0 {
		return headProv
	}
	headID := orderedIDs[0]
	headProfile, err := s.m.pg.ProfileByID(headID)
	if err != nil || headProfile == nil {
		return headProv
	}
	headTier := classifyModelTier(headProfile.Model, headProfile.Format)
	members := []*llmpool.Member{newPoolMember(headProfile, llmpool.RankActive, headProv, headCfg)}
	seen, rankOffset := map[int64]bool{headID: true}, 1
	addProfile := func(p *db.LLMProfile, allowPeerRank bool) {
		if p == nil || seen[p.ID] {
			return
		}
		seen[p.ID] = true
		rank := llmpool.RankActive - rankOffset
		if allowPeerRank && classifyModelTier(p.Model, p.Format) == headTier {
			rank = llmpool.RankActive
		} else {
			rankOffset++
		}
		if m := s.poolMember(p, rank); m != nil {
			members = append(members, m)
		}
	}
	for _, id := range orderedIDs[1:] {
		if id > 0 && !seen[id] {
			if p, perr := s.m.pg.ProfileByID(id); perr == nil && p != nil {
				addProfile(p, true)
			} else {
				seen[id] = true
			}
		}
	}
	if s.m.LLMPoolEnabled() && s.m.LLMPoolBindFallback() {
		if profs, perr := s.m.pg.PoolProfiles(); perr == nil {
			for _, p := range profs {
				if p != nil && p.IsDefault {
					addProfile(p, false)
				}
			}
			for _, p := range profs {
				addProfile(p, false)
			}
		}
	}
	if len(members) < 2 {
		return headProv
	}
	return llmpool.New(members, s.llmHealth)
}

type LLMPoolMemberStatus struct {
	ProfileID         string `json:"profile_id"`
	Name              string `json:"name"`
	Model             string `json:"model"`
	Format            string `json:"format"`
	Priority          int    `json:"priority"`
	Active            bool   `json:"active"`
	Excluded          bool   `json:"excluded"`
	State             string `json:"state"`
	Fails             int    `json:"fails"`
	Trips             int    `json:"trips"`
	CooldownSecs      int    `json:"cooldown_secs"`
	LastError         string `json:"last_error,omitempty"`
	LastAt            string `json:"last_at,omitempty"`
	SafeguardRefusals int    `json:"safeguard_refusals,omitempty"`
	LastSafeguardErr  string `json:"last_safeguard_error,omitempty"`
	LastSafeguardAt   string `json:"last_safeguard_at,omitempty"`
}

func (s *Server) llmPoolStatus() map[string]any {
	out := map[string]any{"enabled": false, "bind_fallback": true, "chain": []LLMPoolMemberStatus{}}
	if s.m == nil || s.m.pg == nil {
		return out
	}
	out["enabled"], out["bind_fallback"] = s.m.LLMPoolEnabled(), s.m.LLMPoolBindFallback()
	all, err := s.m.pg.ListProfiles()
	if err != nil {
		return out
	}
	health, now := s.llmHealth.Snapshot(), time.Now()
	chain := mapSlice(all, func(p *db.LLMProfile) LLMPoolMemberStatus {
		st := health[p.ID]
		m := LLMPoolMemberStatus{
			ProfileID: i64s(p.ID), Name: p.Name, Model: p.Model, Format: p.Format, Priority: p.Priority,
			Active: p.IsDefault, Excluded: p.PoolExclude, State: "ok", Fails: st.Fails, Trips: st.Trips, LastError: st.LastError,
		}
		if st.Open() {
			m.State, m.CooldownSecs = "tripped", int(st.OpenUntil.Sub(now).Seconds())+1
		} else if st.Fails > 0 {
			m.State = "degraded"
		}
		if !st.LastAt.IsZero() {
			m.LastAt = rfc3339(st.LastAt)
		}
		if st.SafeguardRefusals > 0 {
			m.SafeguardRefusals, m.LastSafeguardErr = st.SafeguardRefusals, st.LastSafeguardErr
			if !st.LastSafeguardAt.IsZero() {
				m.LastSafeguardAt = rfc3339(st.LastSafeguardAt)
			}
		}
		return m
	})
	sortPoolStatus(chain)
	out["chain"] = chain
	return out
}

func sortPoolStatus(in []LLMPoolMemberStatus) {
	slices.SortStableFunc(in, func(a, b LLMPoolMemberStatus) int {
		if poolLess(a, b) {
			return -1
		}
		if poolLess(b, a) {
			return 1
		}
		return 0
	})
}
func poolLess(a, b LLMPoolMemberStatus) bool {
	if a.Active != b.Active {
		return a.Active
	}
	return a.Priority > b.Priority
}
