package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

type AuthVerdict string

const (
	VerdictEnforced     AuthVerdict = "enforced"
	VerdictLikelyBypass AuthVerdict = "likely_bypass"
	VerdictUncertain    AuthVerdict = "uncertain"
	VerdictAuthStale    AuthVerdict = "auth_stale"

	authMatrixMaxRequests       = 20
	authMatrixMaxProfiles       = 5
	authMatrixConcurrency       = 4
	authMatrixHardCap           = 45 * time.Second
	authMatrixPerReqTimeout     = 10 * time.Second
	authMatrixCircuitThreshold  = 5
	authMatrixDefaultCandidates = 15
	authMatrixMaxCandidates     = 25
)

var defaultDenyBodyRE = regexp.MustCompile(`(?i)\b(unauthorized|forbidden|access denied|permission denied|not authorized|insufficient permissions|login required|authentication required)\b`)

// AuthMatrixSpec defines a batch cross-role access-control verification run.
type AuthMatrixSpec struct {
	RequestIDs       []string          `json:"request_ids"`
	OwnerProfile     string            `json:"owner_profile,omitempty"`
	TestProfiles     []string          `json:"test_profiles"`
	ObjectIDSwaps    map[string]string `json:"object_id_swaps,omitempty"`
	SafeMethodsOnly  *bool             `json:"safe_methods_only,omitempty"` // default true
	DeniedBaselineID string            `json:"denied_baseline_id,omitempty"`
	AllowRegex       string            `json:"allow_regex,omitempty"`
	DenyRegex        string            `json:"deny_regex,omitempty"`
	MaxCandidates    int               `json:"max_candidates,omitempty"` // default 15
}

// AuthMatrixCandidate describes one anomalous (non-enforced) request/profile replay.
type AuthMatrixCandidate struct {
	BaseID         string      `json:"base_id"`
	ReplayID       string      `json:"replay_id,omitempty"`
	Method         string      `json:"method"`
	URL            string      `json:"url"`
	Profile        string      `json:"profile"`
	OperationName  string      `json:"operation_name,omitempty"`
	Verdict        AuthVerdict `json:"verdict"`
	BaseStatus     int         `json:"base_status"`
	TestStatus     int         `json:"test_status"`
	Similarity     float64     `json:"similarity"`
	SharedJSONKeys []string    `json:"shared_json_keys,omitempty"`
	Rationale      string      `json:"rationale"`
}

// AuthMatrixReport summarizes a completed or partial access-control matrix run.
type AuthMatrixReport struct {
	TestedPairs        int                   `json:"tested_pairs"`
	SkippedMutating    int                   `json:"skipped_mutating,omitempty"`
	EnforcedCount      int                   `json:"enforced_count"`
	Partial            bool                  `json:"partial,omitempty"`
	AbortedReason      string                `json:"aborted_reason,omitempty"`
	AnomalousCandidate []AuthMatrixCandidate `json:"anomalous_candidates"`
	ArtifactPath       string                `json:"artifact_path,omitempty"`
}

const trafficAuthMatrixDescription = "Verify access control (IDOR/BOLA/BFLA) across named traffic_session profiles in batch, with GraphQL awareness (extracts operation_name and treats GraphQL error/null-data denials as enforced) and recursive JSON key-path diffing (shared_json_keys across nested objects up to 4 levels + normalized similarity). Replays up to 20 captured request_ids against up to 5 test_profiles (e.g. ['unauth', 'user_b']), optionally applying object_id_swaps. Enforces safe_methods_only=true by default (when false, executes unauth/lower-privilege profiles BEFORE owner_profile). Filters enforced responses server-side and returns up to 15 anomalous candidates with recorded replay traffic_ids."

func (s *Server) toolTrafficAuthMatrix() actool.CoreTool {
	return wrTool("traffic_auth_matrix", trafficAuthMatrixDescription,
		objSchema(map[string]any{
			"request_ids":        arrParam("string", "Up to 20 captured exchange IDs to verify"),
			"owner_profile":      strParam("Optional owner/privileged baseline profile name"),
			"test_profiles":      arrParam("string", "Up to 5 profile names to test (e.g. ['unauth', 'user_b'])"),
			"object_id_swaps":    map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "Optional map of old_id -> new_id replacements applied to URL/body"},
			"safe_methods_only":  boolParam("Skip POST/PUT/PATCH/DELETE unless set to false (default true)"),
			"denied_baseline_id": strParam("Optional exchange ID of a known 403/login response for soft-200 detection"),
			"allow_regex":        strParam("Optional regex indicating allowed/sensitive payload content"),
			"deny_regex":         strParam("Optional regex indicating access denial"),
			"max_candidates":     intParam("Maximum anomalous candidates returned (default 15, max 25)"),
			"task_id":            strParam("Optional fallback task ID when invoked outside a task worker"),
		}, "request_ids", "test_profiles"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				AuthMatrixSpec
				TaskID json.RawMessage `json:"task_id"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid traffic_auth_matrix input: %v", err)), nil
			}
			taskID := resolveToolTaskID(ctx, in.TaskID)
			if taskID <= 0 {
				return actool.Errorf("task_id is required for traffic_auth_matrix"), nil
			}
			if dl, ok := ctx.Deadline(); ok && time.Until(dl)-5*time.Second < 5*time.Second {
				return actool.Text(`{"status":"budget_insufficient","hint":"wrap up and persist collected facts/findings"}`), nil
			}
			rep, err := s.RunAuthMatrix(ctx, taskID, in.AuthMatrixSpec)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(rep)
		})
}

func authRolePrivilegeRank(role, name string) int {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "unauth":
		return 0
	case "user":
		return 1
	case "staff":
		return 2
	case "service":
		return 3
	case "admin":
		return 4
	}
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "unauth", "anon", "anonymous":
		return 0
	case "admin", "superadmin", "root":
		return 4
	default:
		return 1
	}
}

func (s *Server) orderAuthMatrixProfiles(taskID int64, profiles []string, ownerProfile string) ([]string, map[string]string) {
	roles := map[string]string{}
	if s != nil && s.m != nil && s.m.pg != nil && taskID > 0 {
		if list, err := s.m.pg.ListTaskAuthProfileSummaries(taskID); err == nil {
			for _, p := range list {
				roles[p.Name] = p.Role
			}
		}
	}
	ordered := append([]string(nil), profiles...)
	sort.SliceStable(ordered, func(i, j int) bool {
		a, b := ordered[i], ordered[j]
		aOwner := ownerProfile != "" && strings.EqualFold(a, ownerProfile)
		bOwner := ownerProfile != "" && strings.EqualFold(b, ownerProfile)
		if aOwner != bOwner {
			return !aOwner // non-owner MUST run before owner on mutating endpoints
		}
		return authRolePrivilegeRank(roles[a], a) < authRolePrivilegeRank(roles[b], b)
	})
	return ordered, roles
}

// RunAuthMatrix executes a bounded, paced cross-role access-control matrix check.
func (s *Server) RunAuthMatrix(ctx context.Context, taskID int64, spec AuthMatrixSpec) (AuthMatrixReport, error) {
	rep := AuthMatrixReport{AnomalousCandidate: []AuthMatrixCandidate{}}
	if s == nil || s.m == nil || s.m.pg == nil {
		return rep, errors.New("server unavailable")
	}
	sm := s.m.Sessions()
	if sm == nil {
		return rep, errors.New("session manager unavailable")
	}
	reqIDs := dedupeStrings(spec.RequestIDs, authMatrixMaxRequests)
	profiles := dedupeStrings(spec.TestProfiles, authMatrixMaxProfiles)
	if len(reqIDs) == 0 || len(profiles) == 0 {
		return rep, errors.New("request_ids and test_profiles must be non-empty")
	}
	safeOnly := true
	if spec.SafeMethodsOnly != nil {
		safeOnly = *spec.SafeMethodsOnly
	}
	maxCand := spec.MaxCandidates
	if maxCand <= 0 {
		maxCand = authMatrixDefaultCandidates
	}
	if maxCand > authMatrixMaxCandidates {
		maxCand = authMatrixMaxCandidates
	}

	var allowRE, denyRE *regexp.Regexp
	var err error
	if strings.TrimSpace(spec.AllowRegex) != "" {
		if allowRE, err = regexp.Compile(strings.TrimSpace(spec.AllowRegex)); err != nil {
			return rep, fmt.Errorf("invalid allow_regex: %w", err)
		}
	}
	if strings.TrimSpace(spec.DenyRegex) != "" {
		if denyRE, err = regexp.Compile(strings.TrimSpace(spec.DenyRegex)); err != nil {
			return rep, fmt.Errorf("invalid deny_regex: %w", err)
		}
	}

	var deniedBaseline *traffic.ExchangeSnapshot
	if strings.TrimSpace(spec.DeniedBaselineID) != "" && s.m.traffic != nil {
		if _, dResp, derr := loadTrafficExchange(s.m.traffic, spec.DeniedBaselineID); derr == nil {
			deniedBaseline = &dResp
		}
	}

	effectiveTimeout := authMatrixHardCap
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl) - 5*time.Second; rem > 0 && rem < effectiveTimeout {
			effectiveTimeout = rem
		}
	}
	runCtx, cancel := context.WithTimeout(ctx, effectiveTimeout)
	defer cancel()

	orderedProfiles, profileRoles := s.orderAuthMatrixProfiles(taskID, profiles, strings.TrimSpace(spec.OwnerProfile))

	var items []authMatrixLoadedItem
	for _, id := range reqIDs {
		reqSnap, respSnap, lerr := loadTrafficExchange(s.m.traffic, id)
		if lerr != nil {
			continue
		}
		mutating := isMutatingOracleMethod(reqSnap.Method)
		if safeOnly && mutating {
			rep.SkippedMutating++
			continue
		}
		items = append(items, authMatrixLoadedItem{id: id, reqSnap: reqSnap, respSnap: respSnap, mutating: mutating})
	}
	if len(items) == 0 {
		return rep, nil
	}

	var (
		mu             sync.Mutex
		allResults     []AuthMatrixCandidate
		consecInfraErr atomic.Int32
		abortedReason  atomic.Value
	)
	recordPair := func(cand AuthMatrixCandidate) {
		mu.Lock()
		defer mu.Unlock()
		rep.TestedPairs++
		if cand.Verdict == VerdictEnforced {
			rep.EnforcedCount++
		} else {
			allResults = append(allResults, cand)
		}
	}

	execOne := func(item authMatrixLoadedItem, profile string) {
		if runCtx.Err() != nil {
			return
		}
		hostKey := item.reqSnap.URL
		if u, uerr := url.Parse(item.reqSnap.URL); uerr == nil && u.Host != "" {
			hostKey = egress.HostKey(u)
		}
		// Real Traffic.Replay already performs egress admission and observation;
		// only admit here when running through a mock/custom replayFn.
		usesInnerTraffic := sm.replayFn == nil && sm.tr != nil
		if !usesInnerTraffic {
			rel, aerr := egress.Current().Admit(runCtx, egress.AdmitReq{
				Host:   hostKey,
				TaskID: taskID,
				Lane:   egress.LaneActive,
			})
			if aerr != nil {
				return
			}
			defer rel()
		}
		req := traffic.ReplayRequest{
			Method:      item.reqSnap.Method,
			URL:         applyURLObjectIDSwaps(item.reqSnap.URL, spec.ObjectIDSwaps),
			TaskID:      strconv.FormatInt(taskID, 10),
			SourceTool:  "traffic_auth_matrix",
			Headers:     append([]traffic.ReplayHeader(nil), item.reqSnap.Headers...),
			Body:        applyBodyObjectIDSwaps(item.reqSnap.Body, headerValue(item.reqSnap.Headers, "Content-Type"), spec.ObjectIDSwaps),
			DialContext: intercept.PinnedDialer("traffic_auth_matrix", false),
			CheckURL:    targetGateURLChecker("traffic_auth_matrix"),
		}
		appliedGen := sm.ProfileGeneration(taskID, profile)
		if err := sm.ApplyProfile(runCtx, taskID, profile, &req); err != nil {
			recordPair(AuthMatrixCandidate{
				BaseID: item.id, Method: req.Method, URL: req.URL, Profile: profile,
				Verdict: VerdictUncertain, BaseStatus: item.respSnap.Status,
				Rationale: "profile apply error: " + err.Error(),
			})
			return
		}
		perCtx, perCancel := context.WithTimeout(runCtx, authMatrixPerReqTimeout)
		reqStart := time.Now()
		res, rerr := sm.doReplay(perCtx, req)
		reqDur := time.Since(reqStart)
		perCancel()
		if !usesInnerTraffic || rerr != nil {
			hdr := replayHeadersToHTTP(res.Headers)
			egress.Current().ObserveResponseWithBody(hostKey, res.Status, hdr, egress.DecodeWAFBodyPreview(hdr, res.Body), reqDur, isAuthMatrixTimeoutErr(rerr))
		}

		if rerr != nil {
			if isAuthMatrixInfraError(rerr, 0) {
				if consecInfraErr.Add(1) >= authMatrixCircuitThreshold {
					abortedReason.Store("rate_limited_or_waf_circuit_open")
					cancel()
				}
			}
			return
		}
		if isAuthMatrixInfraError(nil, res.Status) {
			if consecInfraErr.Add(1) >= authMatrixCircuitThreshold {
				abortedReason.Store("rate_limited_or_waf_circuit_open")
				cancel()
			}
		} else {
			consecInfraErr.Store(0)
		}

		isUnauth := strings.EqualFold(profileRoles[profile], "unauth") || strings.EqualFold(profile, "unauth")
		// Auto-refresh once if profile became stale.
		if res.AuthStale && !isUnauth {
			if refreshed, _ := sm.RefreshIfStaleSince(runCtx, taskID, profile, appliedGen, res.Status, res.Headers, res.Body); refreshed {
				if sm.ApplyProfile(runCtx, taskID, profile, &req) == nil {
					retryCtx, retryCancel := context.WithTimeout(runCtx, authMatrixPerReqTimeout)
					if retryRes, retryErr := sm.doReplay(retryCtx, req); retryErr == nil {
						res = retryRes
					}
					retryCancel()
				}
			}
		}

		verdict, sim, sharedKeys, rationale := evaluateAuthEnforcement(
			item.respSnap, res, deniedBaseline, allowRE, denyRE, isUnauth,
		)
		recordPair(AuthMatrixCandidate{
			BaseID:         item.id,
			ReplayID:       res.ExchangeID,
			Method:         req.Method,
			URL:            req.URL,
			Profile:        profile,
			OperationName:  extractGraphQLOperationName(req.URL, req.Body),
			Verdict:        verdict,
			BaseStatus:     item.respSnap.Status,
			TestStatus:     res.Status,
			Similarity:     sim,
			SharedJSONKeys: sharedKeys,
			Rationale:      rationale,
		})
	}

	// Safe requests run concurrently across a bounded worker pool; mutating requests
	// execute profiles strictly in ordered sequence (unauth/low-priv BEFORE owner).
	type pairJob struct {
		item    authMatrixLoadedItem
		profile string
	}
	var safeJobs []pairJob
	var mutatingItems []authMatrixLoadedItem
	for _, it := range items {
		if it.mutating {
			mutatingItems = append(mutatingItems, it)
			continue
		}
		for _, prof := range orderedProfiles {
			safeJobs = append(safeJobs, pairJob{item: it, profile: prof})
		}
	}

	if len(safeJobs) > 0 {
		jobsCh := make(chan pairJob, len(safeJobs))
		for _, j := range safeJobs {
			jobsCh <- j
		}
		close(jobsCh)
		workers := authMatrixConcurrency
		if len(safeJobs) < workers {
			workers = len(safeJobs)
		}
		var wg sync.WaitGroup
		wg.Add(workers)
		for range workers {
			go func() {
				defer wg.Done()
				for j := range jobsCh {
					if runCtx.Err() != nil {
						return
					}
					execOne(j.item, j.profile)
				}
			}()
		}
		wg.Wait()
	}

	for _, it := range mutatingItems {
		for _, prof := range orderedProfiles {
			if runCtx.Err() != nil {
				break
			}
			execOne(it, prof)
		}
	}

	if v := abortedReason.Load(); v != nil {
		rep.Partial = true
		rep.AbortedReason = v.(string)
	} else if runCtx.Err() != nil {
		rep.Partial = true
		rep.AbortedReason = "deadline_reached"
	}

	sort.SliceStable(allResults, func(i, j int) bool {
		ri, rj := verdictPriority(allResults[i].Verdict), verdictPriority(allResults[j].Verdict)
		if ri != rj {
			return ri < rj
		}
		return allResults[i].Similarity > allResults[j].Similarity
	})

	if len(allResults) > maxCand {
		rep.AnomalousCandidate = allResults[:maxCand]
	} else {
		rep.AnomalousCandidate = allResults
	}

	if s.m.assets != nil && taskID > 0 && rep.TestedPairs > 0 {
		recordAuthMatrixCoverage(s.m.assets, taskID, items, allResults)
	}

	// Persist full report to TaskToolOutputDir when a data dir is configured.
	if s.m.dir != "" && len(allResults) > 0 {
		outDir := agent.TaskToolOutputDir(s.m.dir, taskID, "")
		if outDir != "" {
			if err := os.MkdirAll(outDir, 0o755); err == nil {
				artPath := filepath.Join(outDir, fmt.Sprintf("auth-matrix-%d.json", time.Now().UnixMilli()))
				if raw, err := json.MarshalIndent(map[string]any{
					"tested_pairs":   rep.TestedPairs,
					"enforced_count": rep.EnforcedCount,
					"candidates":     allResults,
				}, "", "  "); err == nil && os.WriteFile(artPath, raw, 0o600) == nil {
					agent.ShareSpillDir(outDir)
					rep.ArtifactPath = artPath
				}
			}
		}
	}
	return rep, nil
}

func verdictPriority(v AuthVerdict) int {
	switch v {
	case VerdictLikelyBypass:
		return 0
	case VerdictUncertain:
		return 1
	case VerdictAuthStale:
		return 2
	default:
		return 3
	}
}

func isAuthMatrixInfraError(err error, status int) bool {
	if status == 429 || status == 503 {
		return true
	}
	return isAuthMatrixTimeoutErr(err)
}

func isAuthMatrixTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	var netErr net.Error
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout())
}

func replayHeadersToHTTP(hdrs []traffic.ReplayHeader) http.Header {
	if len(hdrs) == 0 {
		return nil
	}
	out := make(http.Header, len(hdrs))
	for _, h := range hdrs {
		if strings.TrimSpace(h.Name) != "" {
			out.Add(h.Name, h.Value)
		}
	}
	return out
}

func evaluateAuthEnforcement(
	baseResp traffic.ExchangeSnapshot,
	testRes traffic.ReplayResult,
	deniedBaseline *traffic.ExchangeSnapshot,
	allowRE, denyRE *regexp.Regexp,
	isUnauth bool,
) (verdict AuthVerdict, sim float64, sharedKeys []string, rationale string) {
	if testRes.AuthStale && !isUnauth {
		return VerdictAuthStale, 0, nil, fmt.Sprintf("HTTP %d indicates stale profile session", testRes.Status)
	}
	if testRes.Status == 401 || testRes.Status == 403 || testRes.Status == 404 {
		return VerdictEnforced, 0, nil, fmt.Sprintf("HTTP %d access denied", testRes.Status)
	}
	if testRes.Status >= 300 && testRes.Status < 400 && isLoginRedirectLocation(testRes.Headers) {
		return VerdictEnforced, 0, nil, fmt.Sprintf("HTTP %d login redirect", testRes.Status)
	}
	if denyRE != nil && denyRE.Match(testRes.Body) {
		return VerdictEnforced, 0, nil, "matched deny_regex"
	}
	if deniedBaseline != nil {
		dSim := responseLineSimilarity(deniedBaseline.Body, testRes.Body)
		if testRes.Status == deniedBaseline.Status && dSim >= 0.85 {
			return VerdictEnforced, dSim, nil, fmt.Sprintf("soft-%d matches denied_baseline (%.0f%% similarity)", testRes.Status, dSim*100)
		}
	}
	if testRes.Status >= 400 {
		return VerdictEnforced, 0, nil, fmt.Sprintf("HTTP %d rejected", testRes.Status)
	}

	if allowRE != nil && allowRE.Match(testRes.Body) {
		return VerdictLikelyBypass, responseLineSimilarity(baseResp.Body, testRes.Body), sharedJSONObjectKeys(baseResp.Body, testRes.Body), fmt.Sprintf("HTTP %d matched allow_regex", testRes.Status)
	}

	sim = responseLineSimilarity(baseResp.Body, testRes.Body)
	sharedKeys = sharedJSONObjectKeys(baseResp.Body, testRes.Body)
	if defaultDenyBodyRE.Match(testRes.Body) && !defaultDenyBodyRE.Match(baseResp.Body) {
		return VerdictEnforced, sim, nil, fmt.Sprintf("HTTP %d body contains denial marker", testRes.Status)
	}
	if isGraphQLDeniedResponse(testRes.Body) && !isGraphQLDeniedResponse(baseResp.Body) {
		return VerdictEnforced, sim, nil, fmt.Sprintf("HTTP %d GraphQL errors with null/empty data", testRes.Status)
	}

	if testRes.Status >= 200 && testRes.Status < 300 {
		if sim >= 0.75 && (len(sharedKeys) > 0 || hasSensitiveAccountKeys(testRes.Body) || len(testRes.Body) > 32) {
			return VerdictLikelyBypass, sim, sharedKeys, fmt.Sprintf("HTTP %d with %.0f%% structural similarity to baseline", testRes.Status, sim*100)
		}
		if len(sharedKeys) > 0 && hasSensitiveAccountKeys(testRes.Body) {
			return VerdictLikelyBypass, sim, sharedKeys, fmt.Sprintf("HTTP %d returned sensitive JSON keys shared with baseline", testRes.Status)
		}
		return VerdictUncertain, sim, sharedKeys, fmt.Sprintf("HTTP %d returned differing body (%.0f%% similarity); inspect manually", testRes.Status, sim*100)
	}
	return VerdictUncertain, sim, sharedKeys, fmt.Sprintf("unexpected HTTP %d", testRes.Status)
}

func isLoginRedirectLocation(hdrs []traffic.ReplayHeader) bool {
	loc := strings.ToLower(headerValue(hdrs, "Location"))
	return loc != "" && oracleContainsAny(loc, "login", "signin", "sign-in", "auth", "sso", "oauth")
}

func responseLineSimilarity(a, b []byte) float64 {
	na, nb := normalizeDiffBody(a), normalizeDiffBody(b)
	if na == nb {
		if na == "" {
			return 1
		}
		return 1
	}
	la, lb := strings.Fields(na), strings.Fields(nb)
	if len(la) == 0 || len(lb) == 0 {
		return 0
	}
	setA := make(map[string]struct{}, len(la))
	for _, w := range la {
		setA[w] = struct{}{}
	}
	setB := make(map[string]struct{}, len(lb))
	inter := 0
	for _, w := range lb {
		if _, dup := setB[w]; dup {
			continue
		}
		setB[w] = struct{}{}
		if _, ok := setA[w]; ok {
			inter++
		}
	}
	union := len(setA) + len(setB) - inter
	if union == 0 {
		return 1
	}
	return float64(inter) / float64(union)
}

func sharedJSONObjectKeys(baseBody, testBody []byte) []string {
	var a, b map[string]any
	if json.Unmarshal(baseBody, &a) != nil || json.Unmarshal(testBody, &b) != nil {
		return nil
	}
	keysA := map[string]bool{}
	keysB := map[string]bool{}
	collectJSONKeyPaths(a, "", 0, keysA)
	collectJSONKeyPaths(b, "", 0, keysB)
	var shared []string
	for k := range keysA {
		if keysB[k] {
			shared = append(shared, k)
		}
	}
	sort.Strings(shared)
	if len(shared) > 20 {
		shared = shared[:20]
	}
	return shared
}

func collectJSONKeyPaths(obj map[string]any, prefix string, depth int, out map[string]bool) {
	if depth >= 4 || len(out) >= 64 {
		return
	}
	for _, k := range slices.Sorted(maps.Keys(obj)) {
		if len(out) >= 64 {
			return
		}
		v := obj[k]
		p := k
		if prefix != "" {
			p = prefix + "." + k
		}
		out[p] = true
		if sub, ok := v.(map[string]any); ok {
			collectJSONKeyPaths(sub, p, depth+1, out)
		}
	}
}

func isGraphQLDeniedResponse(body []byte) bool {
	var obj map[string]any
	if json.Unmarshal(body, &obj) != nil || len(obj) == 0 {
		return false
	}
	errs, ok := obj["errors"].([]any)
	if !ok || len(errs) == 0 {
		return false
	}
	data, hasData := obj["data"]
	if !hasData || data == nil {
		return true
	}
	if dataMap, ok := data.(map[string]any); ok {
		for _, v := range dataMap {
			if v != nil {
				return false
			}
		}
		return true
	}
	return false
}

func extractGraphQLOperationName(rawURL string, body []byte) string {
	if !strings.Contains(strings.ToLower(rawURL), "graphql") && !strings.Contains(string(body), `"query"`) {
		return ""
	}
	var obj struct {
		OperationName string `json:"operationName"`
	}
	if json.Unmarshal(body, &obj) == nil && strings.TrimSpace(obj.OperationName) != "" {
		return strings.TrimSpace(obj.OperationName)
	}
	return ""
}

func applyURLObjectIDSwaps(rawURL string, swaps map[string]string) string {
	if rawURL == "" || len(swaps) == 0 {
		return rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return applyObjectIDSwaps(rawURL, swaps)
	}
	if u.Path != "" {
		segs := strings.Split(u.Path, "/")
		for i, seg := range segs {
			if rep, ok := swaps[seg]; ok {
				segs[i] = rep
			}
		}
		u.Path = strings.Join(segs, "/")
	}
	if u.RawQuery != "" {
		q := u.Query()
		changed := false
		for k, vals := range q {
			for i, v := range vals {
				if rep, ok := swaps[v]; ok {
					vals[i] = rep
					changed = true
				}
			}
			q[k] = vals
		}
		if changed {
			u.RawQuery = q.Encode()
		}
	}
	return u.String()
}

func applyBodyObjectIDSwaps(body []byte, contentType string, swaps map[string]string) []byte {
	if len(body) == 0 || len(swaps) == 0 {
		return body
	}
	var parsed any
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	if dec.Decode(&parsed) == nil && parsed != nil {
		var extra any
		if dec.Decode(&extra) == io.EOF {
			switch parsed.(type) {
			case map[string]any, []any:
				mutated, changed := swapJSONValues(parsed, swaps)
				if !changed {
					return body
				}
				if out, err := json.Marshal(mutated); err == nil {
					return out
				}
			}
		}
	}
	if strings.Contains(strings.ToLower(contentType), "application/x-www-form-urlencoded") {
		if vals, err := url.ParseQuery(string(body)); err == nil {
			changed := false
			for k, vs := range vals {
				for i, v := range vs {
					if rep, ok := swaps[v]; ok {
						vs[i] = rep
						changed = true
					}
				}
				vals[k] = vs
			}
			if changed {
				return []byte(vals.Encode())
			}
			return body
		}
	}
	return []byte(applyObjectIDSwaps(string(body), swaps))
}

func swapJSONValues(v any, swaps map[string]string) (any, bool) {
	switch x := v.(type) {
	case map[string]any:
		changed := false
		for k, val := range x {
			nv, ch := swapJSONValues(val, swaps)
			if ch {
				x[k] = nv
				changed = true
			}
		}
		return x, changed
	case []any:
		changed := false
		for i, val := range x {
			nv, ch := swapJSONValues(val, swaps)
			if ch {
				x[i] = nv
				changed = true
			}
		}
		return x, changed
	case string:
		if rep, ok := swaps[x]; ok {
			return rep, true
		}
		return x, false
	case json.Number:
		if rep, ok := swaps[x.String()]; ok {
			if _, err := strconv.ParseInt(rep, 10, 64); err == nil {
				return json.Number(rep), true
			}
			return rep, true
		}
		return x, false
	default:
		return v, false
	}
}

func applyObjectIDSwaps(s string, swaps map[string]string) string {
	if s == "" || len(swaps) == 0 {
		return s
	}
	keys := make([]string, 0, len(swaps))
	for k := range swaps {
		if k != "" {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return s
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) > len(keys[j])
		}
		return keys[i] < keys[j]
	})
	pairs := make([]string, 0, len(keys)*2)
	for _, oldID := range keys {
		pairs = append(pairs, oldID, swaps[oldID])
	}
	return strings.NewReplacer(pairs...).Replace(s)
}

func dedupeStrings(in []string, capLen int) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
		if capLen > 0 && len(out) >= capLen {
			break
		}
	}
	return out
}

type authMatrixLoadedItem struct {
	id       string
	reqSnap  traffic.ExchangeSnapshot
	respSnap traffic.ExchangeSnapshot
	mutating bool
}

func recordAuthMatrixCoverage(assets *db.AssetStore, taskID int64, items []authMatrixLoadedItem, anomalous []AuthMatrixCandidate) {
	if assets == nil || taskID <= 0 || len(items) == 0 {
		return
	}
	byBase := make(map[string]AuthMatrixCandidate, len(anomalous))
	for _, c := range anomalous {
		prev, ok := byBase[c.BaseID]
		if !ok || verdictPriority(c.Verdict) < verdictPriority(prev.Verdict) {
			byBase[c.BaseID] = c
		}
	}
	entries := make([]db.CoverageEntry, 0, len(items))
	for _, it := range items {
		surface := truncateCoverageField(strings.TrimSpace(it.reqSnap.Method+" "+it.reqSnap.URL), 200)
		if surface == "" {
			continue
		}
		outcome := db.OutcomeNoIssueFound
		evidence := it.id
		reason := "traffic_auth_matrix enforced across tested profiles"
		if cand, bad := byBase[it.id]; bad {
			outcome = db.OutcomeNeedsFollowUp
			if cand.ReplayID != "" {
				evidence = cand.ReplayID
			}
			reason = fmt.Sprintf("traffic_auth_matrix %s for profile %s (%s)", cand.Verdict, cand.Profile, cand.Rationale)
		}
		entries = append(entries, db.CoverageEntry{
			Surface:  surface,
			RiskArea: "idor",
			Outcome:  outcome,
			Evidence: truncateCoverageField(evidence, 500),
			Reason:   truncateCoverageField(reason, 500),
			Worker:   "traffic_auth_matrix",
		})
	}
	if len(entries) > 0 {
		_, _ = assets.RecordCoverageAutoBatch(taskID, entries)
	}
}
