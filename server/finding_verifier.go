package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/llmpool"
)

type serverFindingRecorder struct {
	s     *Server
	store *evidence.Store
}

func (r *serverFindingRecorder) Record(ctx context.Context, input db.RecordFindingInput, refs []db.TrafficRef) (*db.RecordedFinding, error) {
	rec, _, err := r.RecordWithFastOracle(ctx, input, refs)
	return rec, err
}

func (r *serverFindingRecorder) RecordWithFastOracle(ctx context.Context, input db.RecordFindingInput, refs []db.TrafficRef) (*db.RecordedFinding, *agent.FastOracleFeedback, error) {
	// Commit finding and evidence bindings first (releasing WithEvidenceTx advisory lock 7337741004).
	rec, err := r.store.Record(ctx, input, refs)
	if err != nil || r.s == nil || rec == nil {
		return rec, nil, err
	}
	if rec.MergedIntoFindingID > 0 {
		r.s.recordFindingKBOutcomes(ctx, input, rec.FindingID)
		if len(refs) > 0 && hasProofOrVerificationRef(refs) {
			r.s.enqueueFindingReverificationOnBind(rec.FindingID)
		}
		return rec, nil, nil
	}
	r.s.recordFindingKBOutcomes(ctx, input, rec.FindingID)
	if input.InitialVerificationStatus != db.VerificationCandidate {
		return rec, nil, nil
	}
	fb, handled := r.s.runPostCommitFastOracle(ctx, rec.FindingID)
	if !handled {
		r.s.enqueueFindingVerification(rec.FindingID)
	}
	return rec, fb, nil
}

func (s *Server) runPostCommitFastOracle(ctx context.Context, findingID int64) (*agent.FastOracleFeedback, bool) {
	if s == nil || s.m == nil || s.m.pg == nil || findingID <= 0 {
		return nil, false
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil || f.VerificationStatus != db.VerificationCandidate {
		return nil, false
	}
	var bindings []db.FindingTrafficBinding
	if ft, ftErr := s.m.pg.GetFindingTraffic(ctx, f.ID); ftErr == nil && ft != nil {
		bindings = ft.Bindings
	}
	res, ran := s.runFastReadOnlyOracle(ctx, f, bindings)
	if !ran {
		return nil, false
	}
	_, res, oracleRaw, handled, applyErr := s.applyOracleResultDecision(ctx, f, bindings, res, []string{db.VerificationCandidate}, false)
	if applyErr != nil {
		log.Printf("[fast-oracle #%d] apply %s: %v", findingID, res.Verdict, applyErr)
		return nil, false
	}
	if handled {
		switch {
		case res.Verdict == OracleProven:
			return &agent.FastOracleFeedback{
				Verdict: string(OracleProven),
				Note:    fmt.Sprintf("Verified immediately by deterministic oracle (%s, PoE L%d): %s", res.Oracle, res.PoE, res.Summary),
			}, true
		case res.Verdict == OracleDisproved:
			return &agent.FastOracleFeedback{
				Verdict: string(OracleDisproved),
				Note:    fmt.Sprintf("Disproved immediately by deterministic oracle (%s): %s. Marked false_positive; do not chain or re-report without distinct proof.", res.Oracle, res.Summary),
			}, true
		case isOracleBlockedResult(res):
			return &agent.FastOracleFeedback{
				Verdict: db.VerificationBlocked,
				Note:    fmt.Sprintf("Verification blocked by target_gate/scope (%s): %s", res.Oracle, res.Summary),
			}, true
		}
	}
	if res.FastPathCompleted {
		_ = s.m.pg.SetFindingOracleResultFrom(ctx, f.ID, []string{db.VerificationCandidate}, oracleRaw)
	}
	return &agent.FastOracleFeedback{
		Verdict: string(res.Verdict),
		Note:    fmt.Sprintf("Fast oracle (%s) was inconclusive: %s. Blind verification queued asynchronously.", res.Oracle, res.Summary),
	}, false
}

func (s *Server) findingRecorder() agent.FindingRecorder {
	return &serverFindingRecorder{s: s, store: s.evidenceStore()}
}

const (
	oracleSemSlots            = 6
	xssDomSemSlots            = 2
	autoVerifySemSlots        = 3
	defaultAutoVerifyMaxTurns = 16
	defaultAutoVerifyRunSecs  = 300
)

type autoVerifySlotCtxKey struct{}

func withAutoVerifySlotRelease(ctx context.Context, release func()) context.Context {
	if release == nil {
		return ctx
	}
	return context.WithValue(ctx, autoVerifySlotCtxKey{}, release)
}

func takeAutoVerifySlotRelease(ctx context.Context) func() {
	if ctx == nil {
		return nil
	}
	fn, _ := ctx.Value(autoVerifySlotCtxKey{}).(func())
	return fn
}

func (s *Server) initVerifySemaphores() {
	s.verifySemOnce.Do(func() {
		if s.oracleSem == nil {
			s.oracleSem = make(chan struct{}, oracleSemSlots)
		}
		if s.xssDomSem == nil {
			s.xssDomSem = make(chan struct{}, xssDomSemSlots)
		}
		if s.autoVerifySem == nil {
			s.autoVerifySem = make(chan struct{}, autoVerifySemSlots)
		}
	})
}

func (s *Server) withOracleSlot(ctx context.Context, fn func()) bool {
	s.initVerifySemaphores()
	select {
	case s.oracleSem <- struct{}{}:
		defer func() { <-s.oracleSem }()
		fn()
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *Server) withXSSDomSlot(ctx context.Context, fn func()) bool {
	s.initVerifySemaphores()
	select {
	case s.xssDomSem <- struct{}{}:
		defer func() { <-s.xssDomSem }()
		fn()
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *Server) acquireAutoVerifySlot(ctx context.Context) (func(), bool) {
	s.initVerifySemaphores()
	select {
	case s.autoVerifySem <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-s.autoVerifySem }) }, true
	case <-ctx.Done():
		return nil, false
	}
}

func (s *Server) withVerifySlot(ctx context.Context, fn func()) bool {
	return s.withOracleSlot(ctx, fn)
}

func mergeAllowedStatuses(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range append(append([]string(nil), a...), b...) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func (s *Server) enqueueFindingVerification(findingID int64) {
	s.enqueueFindingVerificationFrom(findingID, []string{db.VerificationCandidate})
}

func (s *Server) enqueueFindingReverificationOnBind(findingID int64) {
	s.recordFindingKBOutcomes(context.Background(), db.RecordFindingInput{}, findingID)
	s.enqueueFindingVerificationFrom(findingID, []string{
		db.VerificationCandidate,
		db.VerificationNeedsReview,
		db.VerificationUnverified,
		db.VerificationNotAssessed,
	})
}

var errTaskStoppedForVerify = errors.New("task stopped or deleted")

func (s *Server) enqueueFindingVerificationFrom(findingID int64, allowedFrom []string) {
	if s == nil || s.m == nil || s.m.pg == nil || findingID <= 0 || len(allowedFrom) == 0 {
		return
	}
	baseCtx := s.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	var taskID int64
	if f, err := s.m.pg.GetFinding(findingID); err == nil && f != nil && f.TaskID != nil {
		taskID = *f.TaskID
	}
	s.verifyMu.Lock()
	if s.verifyInFlight == nil {
		s.verifyInFlight = map[int64]bool{}
	}
	if s.verifyRerun == nil {
		s.verifyRerun = map[int64][]string{}
	}
	if s.verifyTaskIDs == nil {
		s.verifyTaskIDs = map[int64]int64{}
	}
	if s.verifyCancels == nil {
		s.verifyCancels = map[int64]context.CancelCauseFunc{}
	}
	if s.verifyInFlight[findingID] {
		s.verifyRerun[findingID] = mergeAllowedStatuses(s.verifyRerun[findingID], allowedFrom)
		s.verifyMu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancelCause(baseCtx)
	s.verifyInFlight[findingID] = true
	s.verifyTaskIDs[findingID] = taskID
	s.verifyCancels[findingID] = cancel
	s.verifyWG.Add(1)
	s.verifyMu.Unlock()

	go func(initialAllowed []string) {
		defer s.verifyWG.Done()
		defer cancel(nil)
		curAllowed := slices.Clone(initialAllowed)
		for {
			s.verifyFindingGuarded(runCtx, findingID, curAllowed)
			s.verifyMu.Lock()
			if errors.Is(context.Cause(runCtx), errTaskStoppedForVerify) {
				delete(s.verifyRerun, findingID)
				delete(s.verifyInFlight, findingID)
				delete(s.verifyTaskIDs, findingID)
				delete(s.verifyCancels, findingID)
				s.verifyMu.Unlock()
				return
			}
			nextAllowed := s.verifyRerun[findingID]
			if len(nextAllowed) == 0 {
				delete(s.verifyInFlight, findingID)
				delete(s.verifyTaskIDs, findingID)
				delete(s.verifyCancels, findingID)
				s.verifyMu.Unlock()
				return
			}
			delete(s.verifyRerun, findingID)
			s.verifyMu.Unlock()
			curAllowed = nextAllowed
		}
	}(allowedFrom)
}

func (s *Server) cancelTaskFindingsWork(taskIDStr string) {
	if s == nil {
		return
	}
	tid, err := strconv.ParseInt(strings.TrimSpace(taskIDStr), 10, 64)
	if err != nil || tid <= 0 {
		return
	}
	var cancels []context.CancelCauseFunc
	s.verifyMu.Lock()
	for fid, ftid := range s.verifyTaskIDs {
		if ftid == tid {
			if c := s.verifyCancels[fid]; c != nil {
				cancels = append(cancels, c)
			}
		}
	}
	s.verifyMu.Unlock()
	for _, c := range cancels {
		c(errTaskStoppedForVerify)
	}
	if s.m != nil && s.m.pg != nil {
		rows, qerr := s.m.pg.Query(`
SELECT r.conversation_id
  FROM finding_retests r
  JOIN findings f ON f.id = r.finding_id
 WHERE f.task_id = $1 AND r.mode = 'auto_verify' AND r.status = 'running' AND r.conversation_id IS NOT NULL`, tid)
		if qerr == nil {
			defer rows.Close()
			var convKeys []string
			for rows.Next() {
				var convID int64
				if rows.Scan(&convID) == nil && convID > 0 {
					convKeys = append(convKeys, s.convBusyKey(convID))
				}
			}
			if len(convKeys) > 0 {
				var chatCancels []context.CancelCauseFunc
				s.chatMu.Lock()
				for _, key := range convKeys {
					if c := s.chatCancel[key]; c != nil {
						chatCancels = append(chatCancels, c)
					}
				}
				s.chatMu.Unlock()
				for _, c := range chatCancels {
					c(agent.AbortTaskDeleted)
				}
			}
		}
	}
}

func (s *Server) hasTaskFindingsWork(taskIDStr string) bool {
	if s == nil {
		return false
	}
	tid, err := strconv.ParseInt(strings.TrimSpace(taskIDStr), 10, 64)
	if err != nil || tid <= 0 {
		return false
	}
	s.verifyMu.Lock()
	defer s.verifyMu.Unlock()
	for fid, ftid := range s.verifyTaskIDs {
		if ftid == tid && s.verifyInFlight[fid] {
			return true
		}
	}
	return false
}

func (s *Server) evaluateFindingOracle(ctx context.Context, f *db.DBFinding, force bool) ([]db.FindingTrafficBinding, OracleResult, json.RawMessage, bool, error) {
	return s.evaluateFindingOracleWith(ctx, f, []string{db.VerificationCandidate}, force)
}

func (s *Server) evaluateFindingOracleFrom(ctx context.Context, f *db.DBFinding, allowedFrom []string) ([]db.FindingTrafficBinding, OracleResult, json.RawMessage, bool, error) {
	return s.evaluateFindingOracleWith(ctx, f, allowedFrom, false)
}

func isOracleBlockedResult(res OracleResult) bool {
	if res.Verdict != OracleInconclusive {
		return false
	}
	if res.Oracle == "target_gate" {
		return true
	}
	if isTargetGateOracleSummary(context.Background(), res.Summary) {
		return true
	}
	low := strings.ToLower(strings.TrimSpace(res.Summary))
	return strings.Contains(low, "out of scope") ||
		strings.Contains(low, "out_of_scope") ||
		strings.Contains(low, "blocked non-public")
}

func (s *Server) evaluateFindingOracleWith(ctx context.Context, f *db.DBFinding, allowedFrom []string, force bool) ([]db.FindingTrafficBinding, OracleResult, json.RawMessage, bool, error) {
	var bindings []db.FindingTrafficBinding
	if ft, err := s.m.pg.GetFindingTraffic(ctx, f.ID); err == nil && ft != nil {
		bindings = ft.Bindings
	}
	res := s.runDeterministicOracle(ctx, f, bindings)
	return s.applyOracleResultDecision(ctx, f, bindings, res, allowedFrom, force)
}

func (s *Server) applyOracleResultDecision(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding, res OracleResult, allowedFrom []string, force bool) ([]db.FindingTrafficBinding, OracleResult, json.RawMessage, bool, error) {
	if res.Oracle != "" && res.Oracle != "none" && f != nil && s != nil && s.m != nil && s.m.pg != nil {
		verdict := string(res.Verdict)
		if isOracleBlockedResult(res) {
			verdict = db.VerificationBlocked
		}
		var taskID int64
		if f.TaskID != nil {
			taskID = *f.TaskID
		}
		_ = s.m.pg.RecordVerificationPipelineEvent(context.Background(), db.VerificationPipelineEvent{
			TaskID:     taskID,
			FindingID:  f.ID,
			Stage:      "oracle",
			OracleName: res.Oracle,
			VulnClass:  firstNonEmpty(res.Class, strings.ToLower(strings.TrimSpace(f.VulnClass))),
			Verdict:    verdict,
			Reason:     res.Summary,
			DurationMS: res.DurationMS,
		})
	}
	oracleRaw := res.RawJSON()
	apply := func(verifStatus string, poe int, note, findingStatusOverride string) (bool, error) {
		if force {
			return s.m.pg.ApplyFindingVerificationDecisionForce(ctx, f.ID, verifStatus, poe, note, oracleRaw, findingStatusOverride)
		}
		return s.m.pg.ApplyFindingVerificationDecisionFrom(ctx, f.ID, allowedFrom, verifStatus, poe, note, oracleRaw, findingStatusOverride)
	}
	switch res.Verdict {
	case OracleProven:
		promoted, err := apply(db.VerificationVerified, res.PoE, res.Summary, "")
		if err == nil && promoted {
			s.recordFindingCoverageAuto(f, bindings, db.OutcomeReported, fmt.Sprintf("finding #%d oracle %s", f.ID, res.Oracle), res.Summary, "oracle")
			s.triggerReporterForVerifiedFinding(f.ID)
			s.notifyTaskFindingVerified(f)
			if f.TaskID != nil && *f.TaskID > 0 {
				s.extractTaskLessonsAsync(*f.TaskID)
			}
			s.m.wakeNotifier()
		}
		return bindings, res, oracleRaw, true, err
	case OracleDisproved:
		_, err := apply(db.VerificationFalsePositive, 0, res.Summary, db.FindingFalsePositive)
		if err == nil {
			reasonText := res.Summary
			if strings.TrimSpace(reasonText) == "" {
				reasonText = "deterministic oracle disproved"
			}
			s.recordFindingCoverageAuto(f, bindings, db.OutcomeRuledOut, fmt.Sprintf("finding #%d oracle %s", f.ID, res.Oracle), reasonText, "oracle")
			if f.TaskID != nil && *f.TaskID > 0 {
				s.extractTaskLessonsAsync(*f.TaskID)
			}
		}
		return bindings, res, oracleRaw, true, err
	default:
		if isOracleBlockedResult(res) {
			_, err := apply(db.VerificationBlocked, 0, res.Summary, "")
			return bindings, res, oracleRaw, true, err
		}
		if res.Verdict == OracleInconclusive && res.OOBCorrID != "" && s != nil && s.m != nil && s.m.pg != nil && f != nil {
			_ = s.m.pg.SetFindingOracleResultFrom(ctx, f.ID, allowedFrom, oracleRaw)
		}
		return bindings, res, oracleRaw, false, nil
	}
}

func truncateCoverageRunes(s string, max int) string {
	s = db.NormalizeCoverageField(s)
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}

func (s *Server) recordFindingCoverageAuto(f *db.DBFinding, bindings []db.FindingTrafficBinding, outcome, evidenceText, reasonText, worker string) {
	if s == nil || s.m == nil || s.m.assets == nil || f == nil || f.TaskID == nil || *f.TaskID <= 0 {
		return
	}
	surface := ""
	if req, ok := s.buildProofRequest(f, bindings); ok && strings.TrimSpace(req.URL) != "" {
		if m := strings.TrimSpace(req.Method); m != "" {
			surface = m + " " + strings.TrimSpace(req.URL)
		} else {
			surface = strings.TrimSpace(req.URL)
		}
	}
	if surface == "" {
		surface = strings.TrimSpace(f.Name)
	}
	if surface == "" {
		surface = fmt.Sprintf("finding:%d", f.ID)
	}
	riskArea := normalizeOracleClass(f.VulnClass, f.Name)
	if riskArea == "" {
		riskArea = strings.ToLower(strings.TrimSpace(f.VulnClass))
	}
	if riskArea == "" {
		riskArea = "general"
	}
	entry := db.CoverageEntry{
		Surface:  truncateCoverageRunes(surface, 200),
		RiskArea: truncateCoverageRunes(riskArea, 64),
		Outcome:  outcome,
		Evidence: truncateCoverageRunes(evidenceText, 500),
		Reason:   truncateCoverageRunes(reasonText, 500),
		Worker:   worker,
	}
	if _, err := s.m.assets.RecordCoverageAutoBatch(*f.TaskID, []db.CoverageEntry{entry}); err != nil {
		log.Printf("[coverage #%d] auto record: %v", f.ID, err)
	}
}

func (s *Server) resolveFinderProfileID(f *db.DBFinding) int64 {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0
	}
	if f != nil && f.TaskID != nil && *f.TaskID > 0 {
		if pt, err := s.m.pg.GetTask(*f.TaskID); err == nil && pt != nil {
			if roleID, ok := taskRoleOverrideProfileID(pt.RoleLLMProfiles, "worker"); ok && roleID > 0 {
				return roleID
			}
			if pt.ActiveLLMProfileID != nil && *pt.ActiveLLMProfileID > 0 {
				return *pt.ActiveLLMProfileID
			}
			for _, id := range pt.LLMProfileIDs {
				if id > 0 {
					return id
				}
			}
		}
	}
	if eff := s.effectiveProfileForAgent("worker", nil); eff != nil && *eff > 0 {
		return *eff
	}
	if active, err := s.m.pg.ActiveProfile(); err == nil && active != nil && active.ID > 0 {
		return active.ID
	}
	return 0
}

// distinctVerifierModelFamilies returns the number of distinct LLM model
// families available in the task chain and pool profiles for f.
func (s *Server) distinctVerifierModelFamilies(f *db.DBFinding) int {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0
	}
	families := map[string]bool{}
	addProf := func(p *db.LLMProfile) {
		if p == nil || p.ID <= 0 {
			return
		}
		if s.llmHealth != nil && s.llmHealth.IsOpen(p.ID) {
			return
		}
		if fam := llmpool.ModelFamily(p.Format, p.Model); fam != "" {
			families[fam] = true
		}
	}
	if f != nil && f.TaskID != nil && *f.TaskID > 0 {
		if pt, err := s.m.pg.GetTask(*f.TaskID); err == nil && pt != nil {
			for _, id := range pt.LLMProfileIDs {
				if id > 0 {
					if p, perr := s.m.pg.ProfileByID(id); perr == nil && p != nil {
						addProf(p)
					}
				}
			}
		}
	}
	if poolProfs, err := s.m.pg.PoolProfiles(); err == nil {
		for _, p := range poolProfs {
			addProf(p)
		}
	}
	return len(families)
}

func (s *Server) selectVerifierProfileID(f *db.DBFinding, extraExcludeIDs ...int64) *int64 {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	// When a unit test injects a mock chatAgent directly without starting the LLM runtime,
	// keep conv.LLMProfileID unset so resolveChatAgent uses the mock chatAgent.
	if !s.llmOn && s.chatAgentRef() != nil {
		return nil
	}
	excluded := map[int64]bool{}
	if finderID := s.resolveFinderProfileID(f); finderID > 0 {
		excluded[finderID] = true
	}
	extraEx := map[int64]bool{}
	for _, id := range extraExcludeIDs {
		if id > 0 {
			excluded[id] = true
			extraEx[id] = true
		}
	}
	candidates := make([]*db.LLMProfile, 0, 8)
	seen := map[int64]bool{}
	addProf := func(p *db.LLMProfile) {
		if p == nil || p.ID <= 0 || seen[p.ID] {
			return
		}
		seen[p.ID] = true
		candidates = append(candidates, p)
	}
	if f != nil && f.TaskID != nil && *f.TaskID > 0 {
		if pt, err := s.m.pg.GetTask(*f.TaskID); err == nil && pt != nil {
			for _, id := range pt.LLMProfileIDs {
				if id > 0 {
					if p, perr := s.m.pg.ProfileByID(id); perr == nil && p != nil {
						addProf(p)
					}
				}
			}
		}
	}
	if poolProfs, err := s.m.pg.PoolProfiles(); err == nil {
		for _, p := range poolProfs {
			addProf(p)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	byID := make(map[int64]*db.LLMProfile, len(candidates))
	for _, p := range candidates {
		byID[p.ID] = p
	}
	excludedFamilies := map[string]bool{}
	for id := range excluded {
		p := byID[id]
		if p == nil {
			p, _ = s.m.pg.ProfileByID(id)
		}
		if p != nil {
			if fam := llmpool.ModelFamily(p.Format, p.Model); fam != "" {
				excludedFamilies[fam] = true
			}
		}
	}
	healthy := make([]*db.LLMProfile, 0, len(candidates))
	for _, p := range candidates {
		if s.llmHealth == nil || !s.llmHealth.IsOpen(p.ID) {
			healthy = append(healthy, p)
		}
	}
	if len(healthy) == 0 {
		healthy = candidates
	}
	// Tier 1: healthy profile from a different model family and not in excluded IDs.
	for _, p := range healthy {
		if !excluded[p.ID] && !excludedFamilies[llmpool.ModelFamily(p.Format, p.Model)] {
			id := p.ID
			return &id
		}
	}
	// Tier 2: healthy profile with a different profile ID (same family fallback).
	for _, p := range healthy {
		if !excluded[p.ID] {
			id := p.ID
			return &id
		}
	}
	// Tier 3: on Round 2 with only 2 profiles, still prefer != Round 1 verifier.
	if len(extraEx) > 0 {
		for _, p := range healthy {
			if !extraEx[p.ID] {
				id := p.ID
				return &id
			}
		}
	}
	// Tier 4: single-provider fallback.
	id := healthy[0].ID
	return &id
}

func (s *Server) launchAutoVerifyConv(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding, oracle OracleResult, oracleRaw json.RawMessage) (*db.FindingRetest, error) {
	return s.launchAutoVerifyConvExcluding(ctx, f, bindings, oracle, oracleRaw)
}

func (s *Server) launchAutoVerifyConvExcluding(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding, oracle OracleResult, oracleRaw json.RawMessage, extraExcludeProfileIDs ...int64) (*db.FindingRetest, error) {
	releaseSlot, ok := s.acquireAutoVerifySlot(ctx)
	if !ok {
		return nil, ctx.Err()
	}
	verifierProfileID := s.selectVerifierProfileID(f, extraExcludeProfileIDs...)
	retest, conv, created, err := s.m.pg.CreateAutoVerificationRunWithProfile(ctx, f.ID, oracleRaw, s.buildBlindVerificationNotes(f, bindings, oracle), verifierProfileID)
	if err != nil {
		releaseSlot()
		return nil, err
	}
	if !created || conv == nil || retest == nil {
		releaseSlot()
		if len(oracleRaw) > 0 {
			_, _ = s.m.pg.Exec(`UPDATE findings SET oracle_result=$2::jsonb WHERE id=$1`, f.ID, string(oracleRaw))
		}
		return retest, nil
	}
	_, _ = s.m.pg.Exec(`UPDATE findings SET oracle_result=$2::jsonb WHERE id=$1`, f.ID, string(oracleRaw))
	busyKey := s.convBusyKey(conv.ID)
	s.chatMu.Lock()
	turnCtx, cancel := s.registerConversationCancelLocked(conv.ID, busyKey)
	delete(s.deferredPendingTurns, "conv:"+strconv.FormatInt(conv.ID, 10))
	s.chatMu.Unlock()
	turnCtx = withAutoVerifySlotRelease(turnCtx, releaseSlot)
	if f != nil && f.TaskID != nil && *f.TaskID > 0 {
		ri := agent.RunInfoFrom(turnCtx)
		ri.TaskID = *f.TaskID
		turnCtx = agent.WithRunInfo(turnCtx, ri)
	}
	msg := retest.InitialMessage()
	s.launchConversationTurn(turnCtx, cancel, conv, msg, agent.AutoVerifierPrompt+"\n\n"+msg, busyKey)
	return retest, nil
}

func (s *Server) verifyCandidateFinding(ctx context.Context, findingID int64) {
	s.verifyFindingGuarded(ctx, findingID, []string{db.VerificationCandidate})
}

func (s *Server) verifyFindingGuarded(ctx context.Context, findingID int64, allowedFrom []string) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil || !slices.Contains(allowedFrom, f.VerificationStatus) {
		if err != nil {
			log.Printf("[verifier #%d] load finding: %v", findingID, err)
		}
		return
	}
	if f.Status != db.FindingPending && f.Status != db.FindingInProgress {
		return
	}
	var (
		bindings  []db.FindingTrafficBinding
		res       OracleResult
		oracleRaw json.RawMessage
		handled   bool
	)
	// Skip duplicate oracle execution when the post-commit fast-path already ran
	// against the exact same evidence version and returned inconclusive.
	var cachedOracle OracleResult
	reuseFastPath := len(f.OracleResult) > 0 &&
		json.Unmarshal(f.OracleResult, &cachedOracle) == nil &&
		cachedOracle.FastPathCompleted &&
		cachedOracle.EvidenceVersion == f.EvidenceVersion &&
		cachedOracle.Verdict == OracleInconclusive &&
		!isOracleBlockedResult(cachedOracle)
	if reuseFastPath {
		if ft, ftErr := s.m.pg.GetFindingTraffic(ctx, f.ID); ftErr == nil && ft != nil {
			bindings = ft.Bindings
		}
		res = cachedOracle
		oracleRaw = f.OracleResult
	} else {
		if !s.withOracleSlot(ctx, func() {
			bindings, res, oracleRaw, handled, err = s.evaluateFindingOracleFrom(ctx, f, allowedFrom)
		}) {
			if !errors.Is(context.Cause(ctx), errTaskStoppedForVerify) {
				s.fallbackFindingNeedsReview(findingID, nil, "verification skipped during server shutdown")
			}
			return
		}
	}
	if handled {
		if err != nil {
			log.Printf("[verifier #%d] apply %s: %v", findingID, res.Verdict, err)
		}
		return
	}
	shuttingDown := s.ctx != nil && s.ctx.Err() != nil
	unavailReason := s.autoVerifyUnavailableReason()
	if f.VerificationStatus != db.VerificationCandidate && (shuttingDown || unavailReason != "") {
		if f.VerificationStatus == db.VerificationNeedsReview {
			_ = s.m.pg.SetFindingOracleResultFrom(context.Background(), f.ID, allowedFrom, oracleRaw)
		} else {
			note := unavailReason + "; " + res.Summary
			if shuttingDown {
				note = "server shutting down before blind verification; " + res.Summary
			}
			_, _ = s.m.pg.ApplyFindingVerificationDecisionFrom(context.Background(), f.ID, allowedFrom, db.VerificationNeedsReview, f.PoELevel, note, oracleRaw, "")
		}
		return
	}
	if shuttingDown {
		s.fallbackFindingNeedsReview(f.ID, oracleRaw, "server shutting down before blind verification; "+res.Summary)
	} else if unavailReason != "" {
		s.fallbackFindingNeedsReview(f.ID, oracleRaw, unavailReason+"; "+res.Summary)
	} else if _, err := s.launchAutoVerifyConv(ctx, f, bindings, res, oracleRaw); err != nil {
		log.Printf("[verifier #%d] CreateAutoVerificationRun: %v", f.ID, err)
		if f.VerificationStatus == db.VerificationCandidate {
			s.fallbackFindingNeedsReview(f.ID, oracleRaw, "auto-verify initialization failed; "+res.Summary)
		} else {
			_ = s.m.pg.SetFindingOracleResultFrom(context.Background(), f.ID, allowedFrom, oracleRaw)
		}
	}
}

func (s *Server) autoVerifyUnavailableReason() string {
	pg := s.m.pg
	if pg == nil {
		return "database unavailable"
	}
	a, err := pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil || a == nil || !a.Enabled {
		return "blind verifier unavailable (retester disabled)"
	}
	for _, key := range []string{"get_finding_retest_context", "record_finding_retest_result"} {
		if t, err := pg.GetTool(key); err != nil || t == nil || !t.Enabled || !slices.Contains(t.Agents, a.Key) {
			return "blind verifier tool unavailable (" + key + ")"
		}
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: a.Key}) == nil {
		return "blind verifier unavailable (no active LLM profile)"
	}
	return ""
}

func (s *Server) fallbackFindingNeedsReview(findingID int64, oracleRaw json.RawMessage, note string) {
	if s == nil || s.m == nil || s.m.pg == nil || findingID <= 0 {
		return
	}
	if note = strings.TrimSpace(note); note == "" {
		note = "deferred to manual review"
	}
	if _, err := s.m.pg.ApplyFindingVerificationDecision(context.Background(), findingID, db.VerificationNeedsReview, 0, note, oracleRaw, ""); err != nil {
		log.Printf("[verifier #%d] fallback needs_review: %v", findingID, err)
	}
}

func (s *Server) recordFindingKBOutcomes(ctx context.Context, input db.RecordFindingInput, findingID int64) {
	if s == nil || s.m == nil || s.m.pg == nil || findingID <= 0 {
		return
	}
	f, _ := s.m.pg.GetFinding(findingID)

	type expIntent struct {
		expID    int64
		intentID int64
	}
	var sources []expIntent
	seenSource := map[expIntent]bool{}
	addSource := func(expID, intentID int64) {
		if expID <= 0 || intentID <= 0 {
			return
		}
		k := expIntent{expID: expID, intentID: intentID}
		if !seenSource[k] {
			seenSource[k] = true
			sources = append(sources, k)
		}
	}

	expID, intentID := input.ExplorationID, input.IntentID
	if expID <= 0 || intentID <= 0 {
		ri := agent.RunInfoFrom(ctx)
		if expID <= 0 {
			expID = ri.ExplorationID
		}
		if intentID <= 0 {
			intentID = ri.IntentID
		}
	}
	addSource(expID, intentID)
	if f != nil && f.NodeID != nil && *f.NodeID > 0 {
		if rows, qErr := s.m.pg.QueryContext(ctx, `
SELECT n.exploration_id, n.id
  FROM exploration_edges e
  JOIN exploration_nodes n ON n.id = e.src_id
 WHERE e.dst_id = $1 AND n.kind = 'intent'`, *f.NodeID); qErr == nil {
			for rows.Next() {
				var eID, iID int64
				if rows.Scan(&eID, &iID) == nil {
					addSource(eID, iID)
				}
			}
			_ = rows.Close()
		}
	}
	if len(sources) == 0 {
		return
	}

	status := ""
	if f != nil {
		status = strings.TrimSpace(f.VerificationStatus)
	}
	if status == "" {
		status = strings.TrimSpace(input.InitialVerificationStatus)
	}
	if status == "" {
		status = db.VerificationUnverified
	}
	var taskIDPtr *int64
	if input.TaskID > 0 {
		tid := input.TaskID
		taskIDPtr = &tid
	} else if f != nil && f.TaskID != nil && *f.TaskID > 0 {
		tid := *f.TaskID
		taskIDPtr = &tid
	}

	existing := map[string]bool{}
	if rows, qErr := s.m.pg.QueryContext(ctx, `SELECT kb_doc_id, COALESCE(section_id,'') FROM kb_outcomes WHERE finding_id=$1`, findingID); qErr == nil {
		for rows.Next() {
			var docID, secID string
			if rows.Scan(&docID, &secID) == nil {
				existing[strings.TrimSpace(docID)+":"+strings.TrimSpace(secID)] = true
			}
		}
		_ = rows.Close()
	}

	fid := findingID
	for _, src := range sources {
		node, err := s.m.pg.Exploration(src.expID).GetNode(src.intentID)
		if err != nil || node == nil || len(node.Payload) == 0 {
			continue
		}
		var payload struct {
			KBRefs []string `json:"kb_refs"`
		}
		if json.Unmarshal(node.Payload, &payload) != nil || len(payload.KBRefs) == 0 {
			continue
		}
		curIntentID := src.intentID
		for _, ref := range payload.KBRefs {
			docID, secID, _ := strings.Cut(strings.TrimSpace(ref), ":")
			docID = strings.TrimSpace(docID)
			secID = strings.TrimSpace(secID)
			if docID == "" {
				continue
			}
			key := docID + ":" + secID
			if existing[key] {
				continue
			}
			existing[key] = true
			_, _ = s.m.pg.RecordKBOutcome(ctx, db.KBOutcome{
				KBDocID:            docID,
				SectionID:          secID,
				TaskID:             taskIDPtr,
				IntentID:           &curIntentID,
				FindingID:          &fid,
				VerificationStatus: status,
			})
		}
	}
}

func (s *Server) findingAssetTechnologies(f *db.DBFinding) []string {
	if s == nil || s.m == nil || s.m.assets == nil || f == nil || len(f.AssetIDs) == 0 {
		return nil
	}
	assets, err := s.m.assets.GetByIDs(f.AssetIDs)
	if err != nil || len(assets) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var techs []string
	for _, a := range assets {
		if a == nil {
			continue
		}
		for _, t := range a.Technologies {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			low := strings.ToLower(t)
			if seen[low] {
				continue
			}
			seen[low] = true
			techs = append(techs, t)
		}
	}
	return techs
}

func (s *Server) buildBlindVerificationNotes(f *db.DBFinding, bindings []db.FindingTrafficBinding, oracle OracleResult) string {
	var b strings.Builder
	b.WriteString(buildBlindVerificationNotes(f, bindings, oracle))
	if s != nil && s.m != nil && len(bindings) > 0 {
		repros := RenderFindingReproducers(s.evidenceStore(), bindings, 2)
		if len(repros) > 0 {
			b.WriteString("- Deterministic sanitized reproducers:\n")
			for _, rp := range repros {
				fmt.Fprintf(&b, "  * [%s] %s %s\n```sh\n%s\n```\n", rp.Role, rp.Method, rp.URL, rp.Curl)
			}
		}
	}
	if s != nil && f != nil && s.isSecragEnabled() {
		refs := BuildBlindVerifierKBRefs(f.VulnClass, s.findingAssetTechnologies(f), true)
		if kbNote := FormatBlindVerifierKBRefsNote(refs); kbNote != "" {
			b.WriteString(kbNote)
		}
	}
	return b.String()
}

func buildBlindVerificationNotes(f *db.DBFinding, bindings []db.FindingTrafficBinding, oracle OracleResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Blind verification snapshot (worker chain-of-thought stripped):\n- Class: %s\n- Name: %s\n- Severity: %s\n", f.VulnClass, f.Name, f.Severity)
	if oracle.Oracle != "" {
		fmt.Fprintf(&b, "- Deterministic oracle (%s): %s (controls=%d, %dms) — %s\n", oracle.Oracle, oracle.Verdict, oracle.ControlsUsed, oracle.DurationMS, oracle.Summary)
		if oracle.AuthStale {
			b.WriteString("- WARNING (AUTH STALE): The deterministic oracle detected an expired session or login redirect. Re-authenticate or obtain fresh session credentials before concluding false_positive.\n")
		}
		if d := strings.TrimSpace(oracle.Details); d != "" {
			if len(d) > 600 {
				d = d[:600] + "..."
			}
			fmt.Fprintf(&b, "- Oracle details: %s\n", d)
		}
	}
	if len(bindings) > 0 {
		b.WriteString("- Bound HTTP traffic:\n")
		for _, bd := range bindings {
			fmt.Fprintf(&b, "  * [%s] %s %s (HTTP %d, Content-Type: %s)\n", bd.Role, bd.Snapshot.Method, bd.Snapshot.URL, bd.Snapshot.Status, bd.Snapshot.ContentType)
		}
	}
	for _, sec := range []struct {
		lbl, val string
		cap      int
	}{{"Recorded counterevidence / caveats", f.Counterevidence, 0}, {"Confidence rationale", f.ConfidenceRationale, 0}, {"Reproducer/Evidence", f.Evidence, 4000}} {
		if v := strings.TrimSpace(sec.val); v != "" {
			if sec.cap > 0 && len(v) > sec.cap {
				v = v[:sec.cap] + "..."
			}
			fmt.Fprintf(&b, "- %s:\n%s\n", sec.lbl, v)
		}
	}
	return b.String()
}

func (s *Server) runManualFindingVerification(ctx context.Context, findingID int64, mode string) (*db.DBFinding, OracleResult, *db.FindingRetest, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, OracleResult{}, nil, fmt.Errorf("database unavailable")
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil {
		return nil, OracleResult{}, nil, err
	}
	if f == nil {
		return nil, OracleResult{}, nil, db.ErrFindingNotFound
	}
	var (
		bindings  []db.FindingTrafficBinding
		res       OracleResult
		oracleRaw json.RawMessage
		handled   bool
		aErr      error
	)
	if !s.withOracleSlot(ctx, func() {
		bindings, res, oracleRaw, handled, aErr = s.evaluateFindingOracle(ctx, f, true)
	}) {
		return nil, OracleResult{}, nil, ctx.Err()
	}
	if aErr != nil {
		return nil, res, nil, aErr
	}
	var startedRetest *db.FindingRetest
	if !handled {
		if mode == "full" && s.autoVerifyUnavailableReason() == "" {
			retest, cErr := s.launchAutoVerifyConv(ctx, f, bindings, res, oracleRaw)
			if cErr != nil {
				log.Printf("[verifier #%d] launchAutoVerifyConv: %v", findingID, cErr)
				next := f.VerificationStatus
				if next == "" || next == db.VerificationCandidate || next == db.VerificationUnverified {
					next = db.VerificationNeedsReview
				}
				_, _ = s.m.pg.ApplyFindingVerificationDecisionForce(context.Background(), findingID, next, f.PoELevel, "auto-verify initialization failed: "+cErr.Error(), oracleRaw, "")
				updated, _ := s.m.pg.GetFinding(findingID)
				return updated, res, nil, cErr
			}
			startedRetest = retest
		} else {
			next := f.VerificationStatus
			if next == "" || next == db.VerificationCandidate || next == db.VerificationUnverified {
				next = db.VerificationNeedsReview
			}
			_, _ = s.m.pg.ApplyFindingVerificationDecisionForce(ctx, findingID, next, f.PoELevel, res.Summary, oracleRaw, "")
		}
	}
	updated, _ := s.m.pg.GetFinding(findingID)
	return updated, res, startedRetest, nil
}

func (s *Server) beginManualVerify(ctx context.Context, findingID int64) (context.Context, func(), bool) {
	var taskID int64
	if s != nil && s.m != nil && s.m.pg != nil {
		if f, err := s.m.pg.GetFinding(findingID); err == nil && f != nil && f.TaskID != nil {
			taskID = *f.TaskID
		}
	}
	s.verifyMu.Lock()
	if s.verifyInFlight == nil {
		s.verifyInFlight = map[int64]bool{}
	}
	if s.verifyRerun == nil {
		s.verifyRerun = map[int64][]string{}
	}
	if s.verifyTaskIDs == nil {
		s.verifyTaskIDs = map[int64]int64{}
	}
	if s.verifyCancels == nil {
		s.verifyCancels = map[int64]context.CancelCauseFunc{}
	}
	if s.verifyInFlight[findingID] {
		s.verifyMu.Unlock()
		return nil, nil, false
	}
	runCtx, cancel := context.WithCancelCause(ctx)
	var stopAfter func() bool
	if s.ctx != nil {
		stopAfter = context.AfterFunc(s.ctx, func() { cancel(errTaskStoppedForVerify) })
	}
	s.verifyInFlight[findingID] = true
	s.verifyTaskIDs[findingID] = taskID
	s.verifyCancels[findingID] = cancel
	s.verifyMu.Unlock()

	finish := func() {
		if stopAfter != nil {
			stopAfter()
		}
		cancel(nil)
		s.verifyMu.Lock()
		nextAllowed := s.verifyRerun[findingID]
		stopped := errors.Is(context.Cause(runCtx), errTaskStoppedForVerify) || (s.ctx != nil && s.ctx.Err() != nil)
		delete(s.verifyRerun, findingID)
		delete(s.verifyInFlight, findingID)
		delete(s.verifyTaskIDs, findingID)
		delete(s.verifyCancels, findingID)
		s.verifyMu.Unlock()
		if !stopped && len(nextAllowed) > 0 {
			s.enqueueFindingVerificationFrom(findingID, nextAllowed)
		}
	}
	return runCtx, finish, true
}

func parseVerifyMode(w http.ResponseWriter, raw string) (string, bool) {
	if mode := strings.ToLower(strings.TrimSpace(raw)); mode == "" {
		return "oracle", true
	} else if mode != "oracle" && mode != "full" {
		writeErr(w, 400, "mode must be oracle or full")
		return "", false
	} else {
		return mode, true
	}
}

func (s *Server) verifyFinding(w http.ResponseWriter, r *http.Request) {
	id, ok := requirePathID(w, r, "id", "finding id")
	if !ok {
		return
	}
	var req struct {
		Mode string `json:"mode"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	mode, ok := parseVerifyMode(w, req.Mode)
	if !ok {
		return
	}
	runCtx, finish, acquired := s.beginManualVerify(r.Context(), id)
	if !acquired {
		writeErr(w, http.StatusConflict, "verification already in flight")
		return
	}
	defer finish()

	updated, res, retest, err := s.runManualFindingVerification(runCtx, id, mode)
	if err != nil {
		if err == db.ErrFindingNotFound {
			writeErr(w, 404, "finding not found")
		} else if errors.Is(err, context.Canceled) || errors.Is(context.Cause(runCtx), errTaskStoppedForVerify) {
			writeErr(w, 503, "verification cancelled")
		} else {
			writeErr(w, 500, err.Error())
		}
		return
	}
	resp := map[string]any{
		"oracle":        res,
		"oracle_result": res,
		"retest":        retest,
		"retest_queued": retest != nil,
		"mode":          mode,
	}
	if updated != nil {
		resp["finding"] = findingFromDB(updated, s.resolveAssetIDs(updated.AssetIDs))
	}
	writeJSON(w, 200, resp)
}

func (s *Server) bulkVerifyFindings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs              []int64 `json:"ids"`
		Mode             string  `json:"mode"`
		IncludeDismissed bool    `json:"include_dismissed"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if len(req.IDs) == 0 {
		writeErr(w, 400, "ids must not be empty")
		return
	}
	if len(req.IDs) > 25 {
		req.IDs = req.IDs[:25]
	}
	mode, ok := parseVerifyMode(w, req.Mode)
	if !ok {
		return
	}
	type bulkResult struct {
		ID                 int64         `json:"id"`
		FindingID          int64         `json:"finding_id"`
		OK                 bool          `json:"ok"`
		Skipped            bool          `json:"skipped,omitempty"`
		VerificationStatus string        `json:"verification_status,omitempty"`
		Verdict            OracleVerdict `json:"verdict,omitempty"`
		OracleResult       *OracleResult `json:"oracle_result,omitempty"`
		Error              string        `json:"error,omitempty"`
	}
	results := make([]bulkResult, len(req.IDs))
	var wg sync.WaitGroup
	for i, fid := range req.IDs {
		wg.Add(1)
		go func(idx int, id int64) {
			defer wg.Done()
			runCtx, finish, acquired := s.beginManualVerify(r.Context(), id)
			if !acquired {
				results[idx] = bulkResult{ID: id, FindingID: id, OK: false, Error: "verification already in flight"}
				return
			}
			defer finish()

			if !req.IncludeDismissed && s.m != nil && s.m.pg != nil {
				if existing, gErr := s.m.pg.GetFinding(id); gErr == nil && existing != nil &&
					(existing.VerificationStatus == db.VerificationFalsePositive || existing.Status == db.FindingFalsePositive) {
					results[idx] = bulkResult{
						ID:                 id,
						FindingID:          id,
						OK:                 true,
						Skipped:            true,
						VerificationStatus: existing.VerificationStatus,
					}
					return
				}
			}

			updated, res, _, err := s.runManualFindingVerification(runCtx, id, mode)
			if err != nil {
				errText := err.Error()
				if errors.Is(err, context.Canceled) || errors.Is(context.Cause(runCtx), errTaskStoppedForVerify) {
					errText = "cancelled"
				}
				results[idx] = bulkResult{ID: id, FindingID: id, OK: false, Error: errText}
				return
			}
			br := bulkResult{ID: id, FindingID: id, OK: true, Verdict: res.Verdict, OracleResult: &res}
			if updated != nil {
				br.VerificationStatus = updated.VerificationStatus
			}
			results[idx] = br
		}(i, fid)
	}
	wg.Wait()
	var verified, needsReview, falsePositive, blocked, skipped, failed int
	for _, br := range results {
		if !br.OK {
			failed++
			continue
		}
		if br.Skipped {
			skipped++
			continue
		}
		switch br.VerificationStatus {
		case db.VerificationVerified:
			verified++
		case db.VerificationFalsePositive:
			falsePositive++
		case db.VerificationNeedsReview:
			needsReview++
		case db.VerificationBlocked:
			blocked++
		}
	}
	writeJSON(w, 200, map[string]any{
		"verified":       verified,
		"needs_review":   needsReview,
		"false_positive": falsePositive,
		"blocked":        blocked,
		"skipped":        skipped,
		"failed":         failed,
		"results":        results,
	})
}

func (s *Server) triggerReporterForVerifiedFinding(findingID int64) {
	if s == nil || s.m == nil || s.m.pg == nil || findingID <= 0 {
		return
	}
	triggers, err := s.m.pg.ListTriggersFor("reporter")
	if err != nil {
		return
	}
	idx := slices.IndexFunc(triggers, func(tr *db.AgentTrigger) bool { return tr.OnToolCall && containsFold(tr.ToolNames, "report_finding") })
	if idx < 0 {
		return
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil || f.TaskID == nil || f.VerificationStatus != db.VerificationVerified {
		return
	}
	if f.Report != "" && f.EvidenceVersion == f.ReportEvidenceVersion {
		return
	}
	taskDesc, taskGoal := "", ""
	if t, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); ok {
		taskDesc, taskGoal = t.Description, t.Goal
	} else if dt, err := s.m.pg.GetTask(*f.TaskID); err == nil && dt != nil {
		taskDesc, taskGoal = dt.Description, dt.Goal
	}
	var repros []DeterministicReproducer
	if ft, ftErr := s.m.pg.GetFindingTraffic(context.Background(), f.ID); ftErr == nil && ft != nil && len(ft.Bindings) > 0 {
		repros = RenderFindingReproducers(s.evidenceStore(), ft.Bindings, 2)
	}
	inputRaw, _ := json.Marshal(map[string]any{"vulnclass": f.VulnClass, "name": f.Name, "severity": f.Severity, "summary": f.Summary, "evidence": trunc(f.Evidence, 800)})
	outMap := map[string]any{"finding_id": f.ID, "finding_node_id": f.NodeID, "verification_status": f.VerificationStatus, "poe_level": f.PoELevel, "oracle_result": json.RawMessage(f.OracleResult)}
	if len(repros) > 0 {
		outMap["reproducers"] = repros
	}
	outputPayload, _ := json.Marshal(outMap)
	var nodeID int64
	if f.NodeID != nil {
		nodeID = *f.NodeID
	}
	msgCtx := fmt.Sprintf("\n\n[This run was triggered by a verified finding]\nTool: report_finding\nInput: %s\nOutput: finding recorded: %d\n%s",
		trunc(string(inputRaw), 1500), nodeID, trunc(string(outputPayload), 1500))
	if snippets := s.PreloadReporterKBSnippets(context.Background(), f.VulnClass, s.findingAssetTechnologies(f)); len(snippets) > 0 {
		if kbNote := FormatReporterKBSnippetsNote(snippets); kbNote != "" {
			msgCtx += "\n" + kbNote
		}
	}
	s.StartTriggeredRun("reporter", fmt.Sprintf("Verified finding · task#%d · #%d", *f.TaskID, f.ID), triggers[idx].ToolCallMessage+msgCtx, *f.TaskID, true, taskDesc, taskGoal)
}

func (s *Server) notifyTaskFindingVerified(f *db.DBFinding) {
	if s == nil || s.m == nil || f == nil || f.TaskID == nil || *f.TaskID <= 0 {
		return
	}
	taskKey := strconv.FormatInt(*f.TaskID, 10)
	if s.engine != nil && (s.engine.IsPaused(taskKey) || s.engine.IsDeleting(taskKey)) {
		return
	}
	if t, ok := s.m.Task(taskKey); ok && t != nil && !isTerminalStatus(t.lifecycleSnapshot().Status) {
		summary := fmt.Sprintf("[%s] %s (%s)", f.Severity, f.Name, f.VulnClass)
		t.NotifyFindingVerified(f.ID, summary)
	}
}
