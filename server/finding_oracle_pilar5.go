package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

var (
	gitConfigSignatureRE = regexp.MustCompile(`(?is)\[\s*core\s*\].*(?:repositoryformatversion|filemode|bare\s*=)`)
	gitHeadSignatureRE   = regexp.MustCompile(`(?m)^ref:\s+refs/heads/[^\s]+`)
	dotenvLineRE         = regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]{2,40}=[^\r\n]+$`)
	dotenvSensitiveKeyRE = regexp.MustCompile(`(?i)\b(?:APP_KEY|DB_PASSWORD|DB_PASS|DB_HOST|DATABASE_URL|AWS_SECRET|JWT_SECRET|SECRET_KEY|REDIS_URL|SMTP_PASSWORD|API_KEY|PRIVATE_KEY|STRIPE_SECRET)\s*=`)
	dirListingTitleRE    = regexp.MustCompile(`(?is)(?:<title>\s*index of\s*/|<h1[^>]*>\s*index of\s*/)`)
	dirListingLinkRE     = regexp.MustCompile(`(?is)(?:parent directory|<a\s+href="[^"]+">)`)
	gqlAuthErrRE         = regexp.MustCompile(`(?i)(unauth|forbidden|denied|not allowed|not authorized|permission|must be logged in|login required|jwt|token)`)
)

func randomOracleHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// runRaceTOCTOUOracle verifies time-of-check/time-of-use race conditions using
// traffic.RunRace when an original proxy exchange is available, falling back to
// a synchronized barrier burst over oracleSend.
func (s *Server) runRaceTOCTOUOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	const oracleName = "race_toctou"
	proofReq, ok := s.buildProofRequest(f, bindings)
	if !ok {
		return oInc(oracleName, 0, "no proof HTTP request for race verification")
	}
	if err := s.validateOracleURL(ctx, proofReq.URL); err != nil {
		return oInc(oracleName, 0, err.Error())
	}
	if safety := traffic.ClassifyReplaySafety(proofReq.Method, proofReq.URL, proofReq.Headers, proofReq.Body, nil); !safety.Safe {
		return oInc(oracleName, 0, fmt.Sprintf("%s: %s", traffic.ErrReplayUnsafe, safety.Reason))
	}

	const burstSize = 6
	var (
		okCount       int
		rejectCount   int
		authStale     bool
		anomaly       bool
		controlsUsed  int
		distinct2xx   = map[string]bool{}
		usedRunRace   bool
		strategyLabel = "barrier"
	)

	// Prefer traffic.RunRace when the bound proof snapshot still exists in traffic store.
	if b := s.findBindingByRole(bindings, "proof", "verification"); b != nil && b.Snapshot.SourceTrafficID != "" && s.m != nil && s.m.Traffic() != nil {
		taskIDStr := ""
		if f.TaskID != nil && *f.TaskID > 0 {
			taskIDStr = strconv.FormatInt(*f.TaskID, 10)
		}
		opts := traffic.ToolOptions{
			DialContext: s.oraclePinnedDialContext(),
			CheckURL:    targetGateURLChecker("finding_oracle"),
		}
		if s.m.Sessions() != nil {
			opts.Session = s.m.Sessions()
		}
		rep, rErr := s.m.Traffic().RunRace(ctx, traffic.RaceSpec{
			Requests:     []traffic.StructuredReplayInput{{FromID: b.Snapshot.SourceTrafficID}},
			RepeatSingle: burstSize,
			Strategy:     traffic.RaceAuto,
			TimeoutSec:   10,
			TaskID:       taskIDStr,
		}, opts)
		if rErr != nil && isTargetGateOracleSummary(ctx, rErr.Error()) {
			return oInc("target_gate", 0, rErr.Error())
		}
		completed := rep.TotalSent - rep.Errors
		if rErr == nil && completed > 0 {
			usedRunRace = true
			strategyLabel = string(rep.StrategyUsed)
			controlsUsed = completed
			anomaly = rep.RaceAnomalyDetected
			for _, cl := range rep.Clusters {
				if cl.Status >= 200 && cl.Status < 300 {
					okCount += cl.Count
					distinct2xx[fmt.Sprintf("%d:%d-%d", cl.Status, cl.LenRange[0], cl.LenRange[1])] = true
				} else if cl.Status == 400 || cl.Status == 409 || cl.Status == 410 || cl.Status == 422 || cl.Status == 429 {
					rejectCount += cl.Count
				} else if cl.Status == 401 || cl.Status == 403 {
					authStale = true
				}
			}
		}
	}

	if !usedRunRace {
		type attempt struct {
			res traffic.ReplayResult
			err error
		}
		results := make([]attempt, burstSize)
		var readyWG, doneWG sync.WaitGroup
		gate := make(chan struct{})
		barrierCtx := context.WithValue(ctx, oracleSkipRefreshCSRFCtxKey{}, true)
		readyWG.Add(burstSize)
		doneWG.Add(burstSize)
		for i := 0; i < burstSize; i++ {
			go func(idx int) {
				defer doneWG.Done()
				readyWG.Done()
				select {
				case <-gate:
				case <-ctx.Done():
					results[idx].err = ctx.Err()
					return
				}
				r, err := s.oracleSend(barrierCtx, proofReq)
				results[idx] = attempt{res: r, err: err}
			}(i)
		}
		readyWG.Wait()
		close(gate)
		doneWG.Wait()
		var firstErr error
		for _, a := range results {
			if a.err != nil {
				if firstErr == nil {
					firstErr = a.err
				}
				continue
			}
			controlsUsed++
			if a.res.AuthStale {
				authStale = true
				continue
			}
			if a.res.Status >= 200 && a.res.Status < 300 {
				okCount++
				distinct2xx[normalizeDiffBody(a.res.Body)] = true
			} else if a.res.Status == 400 || a.res.Status == 409 || a.res.Status == 410 || a.res.Status == 422 || a.res.Status == 429 {
				rejectCount++
			}
		}
		if controlsUsed == 0 {
			if authStale {
				return oStale(oracleName, 0, "session expired during race condition burst")
			}
			if firstErr != nil {
				return oInc(oracleName, 0, firstErr.Error())
			}
			return oInc(oracleName, 0, "race burst failed to complete any requests")
		}
	}

	if authStale && okCount == 0 {
		return oStale(oracleName, controlsUsed, "session expired during race condition burst")
	}
	if controlsUsed == 0 {
		return oInc(oracleName, 0, "race burst failed to complete any requests")
	}
	if okCount == 0 {
		return oRes(oracleName, OracleDisproved, 0, controlsUsed, fmt.Sprintf("all %d concurrent race attempts were rejected", controlsUsed))
	}
	if okCount == 1 && rejectCount >= 1 {
		return oRes(oracleName, OracleDisproved, 0, controlsUsed, fmt.Sprintf("single-use atomicity enforced (%d succeeded, %d rejected via %s)", okCount, rejectCount, strategyLabel))
	}
	if okCount >= 2 && rejectCount >= 1 {
		return oRes(oracleName, OracleProven, 3, controlsUsed, fmt.Sprintf("TOCTOU race verified (%s): %d concurrent requests succeeded while %d were rejected", strategyLabel, okCount, rejectCount))
	}
	// If all burst requests returned 2xx, issue one sequential follow-up control to
	// distinguish a real consumed single-use race from a naturally idempotent endpoint.
	if okCount >= 2 {
		seqRes, seqErr := s.oracleSend(ctx, proofReq)
		if seqErr == nil {
			controlsUsed++
			if seqRes.Status == 400 || seqRes.Status == 409 || seqRes.Status == 410 || seqRes.Status == 422 {
				return oRes(oracleName, OracleProven, 3, controlsUsed, fmt.Sprintf("TOCTOU race verified (%s): %d concurrent requests succeeded before sequential replay returned HTTP %d", strategyLabel, okCount, seqRes.Status))
			}
		}
		if anomaly && len(distinct2xx) > 1 {
			return oRes(oracleName, OracleProven, 3, controlsUsed, fmt.Sprintf("race anomaly verified (%s): %d concurrent 2xx responses produced %d distinct state clusters", strategyLabel, okCount, len(distinct2xx)))
		}
	}
	return oInc(oracleName, controlsUsed, fmt.Sprintf("concurrent burst returned %d 2xx without conflict/consumption divergence (endpoint may be idempotent)", okCount))
}

var csrfHeaderNames = map[string]bool{
	"x-csrf-token":   true,
	"x-xsrf-token":   true,
	"x-csrftoken":    true,
	"csrf-token":     true,
	"x-anti-csrf":    true,
	"x-request-csrf": true,
}

var csrfFieldNames = map[string]bool{
	"csrf":                       true,
	"csrf_token":                 true,
	"csrftoken":                  true,
	"_csrf":                      true,
	"xsrf_token":                 true,
	"_xsrf":                      true,
	"authenticity_token":         true,
	"__requestverificationtoken": true,
	"anti_csrf_token":            true,
}

func mutateCSRFBody(req traffic.ReplayRequest, mode string) (traffic.ReplayRequest, bool) {
	if len(req.Body) == 0 {
		return req, false
	}
	ct := strings.ToLower(headerValue(req.Headers, "Content-Type"))
	trimmed := bytes.TrimSpace(req.Body)
	if strings.Contains(ct, "application/json") || (len(trimmed) > 0 && trimmed[0] == '{') {
		var m map[string]any
		if json.Unmarshal(trimmed, &m) == nil && m != nil {
			changed := false
			for k := range m {
				if csrfFieldNames[strings.ToLower(strings.TrimSpace(k))] {
					if mode == "strip" {
						delete(m, k)
					} else {
						m[k] = "artex-invalid-csrf-token-9999"
					}
					changed = true
				}
			}
			if changed {
				if out, err := json.Marshal(m); err == nil {
					req.Body = out
					return req, true
				}
			}
		}
	}
	if strings.Contains(ct, "application/x-www-form-urlencoded") || (ct == "" && bytes.ContainsRune(trimmed, '=') && len(trimmed) > 0 && trimmed[0] != '<') {
		if vals, err := url.ParseQuery(string(trimmed)); err == nil {
			changed := false
			for k := range vals {
				if csrfFieldNames[strings.ToLower(strings.TrimSpace(k))] {
					if mode == "strip" {
						vals.Del(k)
					} else {
						vals.Set(k, "artex-invalid-csrf-token-9999")
					}
					changed = true
				}
			}
			if changed {
				req.Body = []byte(vals.Encode())
				return req, true
			}
		}
	}
	return req, false
}

func stripOrCorruptCSRFHeaders(headers []traffic.ReplayHeader, mode string) ([]traffic.ReplayHeader, bool) {
	out := make([]traffic.ReplayHeader, 0, len(headers)+2)
	hadToken := false
	for _, h := range headers {
		low := strings.ToLower(strings.TrimSpace(h.Name))
		if low == "origin" || low == "referer" {
			continue
		}
		if csrfHeaderNames[low] {
			hadToken = true
			if mode == "strip" {
				continue
			}
			out = append(out, traffic.ReplayHeader{Name: h.Name, Value: "artex-invalid-csrf-token-9999"})
			continue
		}
		out = append(out, h)
	}
	out = append(out,
		traffic.ReplayHeader{Name: "Origin", Value: "https://artex-csrf-canary.invalid"},
		traffic.ReplayHeader{Name: "Referer", Value: "https://artex-csrf-canary.invalid/form"},
	)
	return out, hadToken
}

// runCSRFOracle performs token-aware CSRF verification comparing a valid
// RefreshReplayCSRF baseline against cross-origin missing-token and invalid-token probes.
func (s *Server) runCSRFOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	const oracleName = "csrf_token"
	proofReq, ok := s.buildProofRequest(f, bindings)
	if !ok {
		return oInc(oracleName, 0, "no proof HTTP request for CSRF verification")
	}
	if !isMutatingOracleMethod(proofReq.Method) {
		return oInc(oracleName, 0, "non-mutating HTTP method deferred to blind verifier")
	}
	if err := s.validateOracleURL(ctx, proofReq.URL); err != nil {
		return oInc(oracleName, 0, err.Error())
	}
	if safety := traffic.ClassifyReplaySafety(proofReq.Method, proofReq.URL, proofReq.Headers, proofReq.Body, nil); !safety.Safe {
		return oInc(oracleName, 0, fmt.Sprintf("%s: %s", traffic.ErrReplayUnsafe, safety.Reason))
	}
	hasCookie := strings.TrimSpace(headerValue(proofReq.Headers, "Cookie")) != ""
	hasAuthHdr := strings.TrimSpace(headerValue(proofReq.Headers, "Authorization")) != ""
	if !hasCookie && hasAuthHdr {
		return oRes(oracleName, OracleDisproved, 0, 0, "endpoint authenticates via non-cookie Authorization header without session cookies; not exploitable by browser CSRF")
	}
	if !hasCookie {
		return oInc(oracleName, 0, "no cookie-authenticated baseline available for CSRF verification")
	}

	if proofReq.TaskID == "" {
		if f != nil && f.TaskID != nil && *f.TaskID > 0 {
			proofReq.TaskID = strconv.FormatInt(*f.TaskID, 10)
		} else if ctx != nil {
			proofReq.TaskID, _ = ctx.Value(oracleTaskIDCtxKey{}).(string)
		}
	}

	// Control 1: valid request using RefreshReplayCSRF.
	validReq := proofReq
	validReq.RefreshCSRF = true
	validRes, err := s.oracleSend(ctx, validReq)
	controls := 1
	if err != nil {
		return oInc(oracleName, 0, err.Error())
	}
	if validRes.AuthStale || validRes.Status == 401 {
		return oStale(oracleName, controls, "session expired during CSRF baseline check")
	}
	if validRes.Status < 200 || validRes.Status >= 300 {
		return oInc(oracleName, controls, fmt.Sprintf("valid baseline returned HTTP %d; cannot assess CSRF enforcement", validRes.Status))
	}

	// Control 2: cross-origin request with CSRF headers and body fields stripped.
	missingReq := proofReq
	missingReq.RefreshCSRF = false
	missingHdrs, hadHdrTok := stripOrCorruptCSRFHeaders(proofReq.Headers, "strip")
	missingReq.Headers = missingHdrs
	missingReq, hadBodyTok := mutateCSRFBody(missingReq, "strip")
	missingRes, mErr := s.oracleDirectSend(ctx, missingReq)
	if mErr != nil {
		return oInc(oracleName, controls, mErr.Error())
	}
	controls++
	if missingRes.AuthStale {
		return oStale(oracleName, controls, "session expired during CSRF missing-token probe")
	}
	if missingRes.Status == 400 || missingRes.Status == 403 || missingRes.Status == 419 || missingRes.Status == 422 {
		return oRes(oracleName, OracleDisproved, 0, controls, fmt.Sprintf("CSRF protection enforced: cross-origin missing-token request rejected with HTTP %d (valid baseline HTTP %d)", missingRes.Status, validRes.Status))
	}

	// Control 3: if a CSRF token existed, also verify invalid token is rejected or accepted.
	if hadHdrTok || hadBodyTok {
		invalidReq := proofReq
		invalidReq.RefreshCSRF = false
		invalidReq.Headers, _ = stripOrCorruptCSRFHeaders(proofReq.Headers, "invalid")
		invalidReq, _ = mutateCSRFBody(invalidReq, "invalid")
		invRes, iErr := s.oracleDirectSend(ctx, invalidReq)
		if iErr != nil {
			return oInc(oracleName, controls, iErr.Error())
		}
		controls++
		if invRes.AuthStale {
			return oStale(oracleName, controls, "session expired during CSRF invalid-token probe")
		}
		if invRes.Status == 400 || invRes.Status == 403 || invRes.Status == 419 || invRes.Status == 422 {
			return oRes(oracleName, OracleDisproved, 0, controls, fmt.Sprintf("CSRF token validation enforced: invalid token rejected with HTTP %d", invRes.Status))
		}
		if missingRes.Status >= 200 && missingRes.Status < 300 && invRes.Status >= 200 && invRes.Status < 300 {
			return oRes(oracleName, OracleProven, 3, controls, fmt.Sprintf("CSRF verified: cross-origin state-changing request accepted with missing (HTTP %d) and invalid (HTTP %d) CSRF token", missingRes.Status, invRes.Status))
		}
		return oInc(oracleName, controls, fmt.Sprintf("ambiguous CSRF token responses (missing HTTP %d, invalid HTTP %d)", missingRes.Status, invRes.Status))
	}

	if missingRes.Status >= 200 && missingRes.Status < 300 {
		return oRes(oracleName, OracleProven, 3, controls, fmt.Sprintf("CSRF verified: cookie-authenticated mutating request accepted cross-origin without CSRF token (HTTP %d)", missingRes.Status))
	}
	return oInc(oracleName, controls, fmt.Sprintf("ambiguous cross-origin CSRF response (HTTP %d)", missingRes.Status))
}

func jsonValueHasNonNullLeaf(v any) bool {
	switch node := v.(type) {
	case nil:
		return false
	case map[string]any:
		for _, child := range node {
			if jsonValueHasNonNullLeaf(child) {
				return true
			}
		}
		return false
	case []any:
		for _, item := range node {
			if jsonValueHasNonNullLeaf(item) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

// extractGraphQLData parses a GraphQL JSON response and discards fake HTTP 200
// responses that carry errors with null/empty data.
func extractGraphQLData(body []byte) (hasValidData bool, dataNorm string, hasAuthErrors bool) {
	var root map[string]any
	if json.Unmarshal(body, &root) != nil || root == nil {
		return false, "", false
	}
	if errsRaw, ok := root["errors"].([]any); ok && len(errsRaw) > 0 {
		for _, e := range errsRaw {
			b, _ := json.Marshal(e)
			if gqlAuthErrRE.Match(b) {
				hasAuthErrors = true
				break
			}
		}
	}
	dataVal, hasDataKey := root["data"]
	if !hasDataKey || dataVal == nil || !jsonValueHasNonNullLeaf(dataVal) {
		return false, "", hasAuthErrors
	}
	// If GraphQL returned authorization errors alongside partial data, treat as not cleanly unauthorized.
	if hasAuthErrors {
		return false, "", true
	}
	raw, err := json.Marshal(dataVal)
	if err != nil {
		return false, "", false
	}
	return true, normalizeDiffBody(raw), false
}

// runGraphQLAuthzOracle verifies GraphQL authorization bypasses by comparing
// non-null data subgraphs across SessionManager profiles and discarding fake 200+errors.
func (s *Server) runGraphQLAuthzOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	const oracleName = "graphql_authz"
	baseReq, hasAuth, alreadyTampered := s.buildAuthBaselineRequest(ctx, f, bindings)
	if strings.TrimSpace(baseReq.URL) == "" {
		return oInc(oracleName, 0, "no proof URL or HTTP binding for GraphQL authorization verification")
	}
	if err := s.validateOracleURL(ctx, baseReq.URL); err != nil {
		return oInc(oracleName, 0, err.Error())
	}
	if safety := traffic.ClassifyReplaySafety(baseReq.Method, baseReq.URL, baseReq.Headers, baseReq.Body, nil); !safety.Safe {
		return oInc(oracleName, 0, fmt.Sprintf("%s: %s", traffic.ErrReplayUnsafe, safety.Reason))
	}

	baseRes, err := s.oracleSend(ctx, baseReq)
	controls := 1
	if err != nil {
		return oInc(oracleName, 0, err.Error())
	}
	if baseRes.AuthStale || baseRes.Status == 401 || baseRes.Status == 403 {
		return oStale(oracleName, controls, "authenticated baseline rejected or expired during GraphQL check")
	}
	baseOK, baseNorm, baseErrs := extractGraphQLData(baseRes.Body)
	if !baseOK {
		if baseErrs || baseRes.Status >= 400 {
			return oRes(oracleName, OracleDisproved, 0, controls, "GraphQL endpoint returned errors or null data on baseline request")
		}
		return oInc(oracleName, controls, "baseline response did not contain a valid non-null GraphQL data subgraph")
	}

	noRefreshCtx := context.WithValue(ctx, oracleSkipAutoRefreshCtxKey{}, true)
	unauthReq := baseReq
	unauthReq.Headers = filterReplayHeaders(baseReq.Headers, isAuthHeaderName)
	unauthRes, uErr := s.oracleSend(noRefreshCtx, unauthReq)
	if uErr != nil {
		return oInc(oracleName, controls, uErr.Error())
	}
	controls++
	unauthOK, unauthNorm, unauthAuthErr := extractGraphQLData(unauthRes.Body)
	if unauthRes.Status >= 200 && unauthRes.Status < 300 && unauthOK && unauthNorm == baseNorm {
		if hasAuth && !alreadyTampered || hasSensitiveAccountKeys(baseRes.Body) {
			return oRes(oracleName, OracleProven, 3, controls, fmt.Sprintf("GraphQL authorization bypass verified: unauthenticated query returned identical non-null data subgraph (HTTP %d)", unauthRes.Status))
		}
		return oInc(oracleName, controls, "unauthenticated GraphQL response matched baseline without sensitive fields; deferring to blind verifier")
	}
	unauthRejected := isAuthRejectedResponse(unauthRes) || unauthAuthErr || !unauthOK

	// Test lower-privilege profiles from SessionManager.
	eligible := s.selectSecondaryIDORProfiles(f, baseReq, -1, false, nil)
	baseSig := authHeaderFingerprint(baseReq.Headers)
	testedSecondary := 0
	allSecondaryRejected := true
	if s.m != nil && s.m.Sessions() != nil {
		sm := s.m.Sessions()
		for _, p := range eligible {
			if testedSecondary >= 3 {
				break
			}
			altReq := baseReq
			altReq.Headers = append([]traffic.ReplayHeader(nil), baseReq.Headers...)
			if sm.ApplyProfile(ctx, *f.TaskID, p.Name, &altReq) != nil {
				continue
			}
			if authHeaderFingerprint(altReq.Headers) == baseSig || authCredentialsOverlap(baseReq.Headers, altReq.Headers) {
				continue
			}
			testedSecondary++
			controls++
			altRes, aErr := s.oracleSend(context.WithValue(ctx, oracleProfileCtxKey{}, p.Name), altReq)
			if aErr != nil || altRes.AuthStale {
				allSecondaryRejected = false
				continue
			}
			altOK, altNorm, altAuthErr := extractGraphQLData(altRes.Body)
			if altRes.Status >= 200 && altRes.Status < 300 && altOK && altNorm == baseNorm {
				return oRes(oracleName, OracleProven, 3, controls, fmt.Sprintf("GraphQL authorization bypass verified: secondary profile %q (%s) returned identical non-null data subgraph", p.Name, p.Role))
			}
			if !isAuthRejectedResponse(altRes) && !altAuthErr && altOK {
				allSecondaryRejected = false
			}
		}
	}

	if unauthRejected && testedSecondary > 0 && allSecondaryRejected {
		return oRes(oracleName, OracleDisproved, 0, controls, fmt.Sprintf("GraphQL authorization enforced: unauthenticated and %d secondary profile(s) returned errors/null data", testedSecondary))
	}
	if unauthRejected && strings.Contains(strings.ToLower(f.Name+" "+f.Summary), "unauth") {
		return oRes(oracleName, OracleDisproved, 0, controls, "GraphQL endpoint rejected unauthenticated access (HTTP error or GraphQL errors/null data)")
	}
	return oInc(oracleName, controls, "GraphQL unauthenticated check rejected; cross-role authorization requires blind verifier or additional profiles")
}

var massAssignPrivilegedFields = map[string]bool{
	"role": true, "roles": true, "is_admin": true, "isadmin": true, "admin": true,
	"is_staff": true, "isstaff": true, "is_superuser": true, "superuser": true,
	"permissions": true, "privilege": true, "privileges": true, "plan": true,
	"tier": true, "verified": true, "email_verified": true, "balance": true,
	"credits": true, "org_role": true, "account_type": true, "subscription": true,
}

func flattenJSONMap(v any, prefix string, out map[string]any) {
	switch node := v.(type) {
	case map[string]any:
		for k, child := range node {
			key := strings.ToLower(k)
			if prefix != "" {
				key = prefix + "." + key
			}
			switch child.(type) {
			case map[string]any:
				flattenJSONMap(child, key, out)
			default:
				out[key] = child
			}
		}
	}
}

func lookupLeafFieldValue(flat map[string]any, fieldLower string) (any, bool) {
	if v, ok := flat[fieldLower]; ok {
		return v, true
	}
	suffix := "." + fieldLower
	for k, v := range flat {
		if strings.HasSuffix(k, suffix) {
			return v, true
		}
	}
	return nil, false
}

func jsonScalarEqual(a, b any) bool {
	ba, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return strings.EqualFold(strings.TrimSpace(string(ba)), strings.TrimSpace(string(bb)))
}

// runMassAssignmentOracle verifies mass assignment by removing privileged fields
// from a JSON request body to build a clean control and diffing response fields.
func (s *Server) runMassAssignmentOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	const oracleName = "mass_assignment"
	proofReq, ok := s.buildProofRequest(f, bindings)
	if !ok {
		return oInc(oracleName, 0, "no proof HTTP request for mass assignment verification")
	}
	if err := s.validateOracleURL(ctx, proofReq.URL); err != nil {
		return oInc(oracleName, 0, err.Error())
	}
	if safety := traffic.ClassifyReplaySafety(proofReq.Method, proofReq.URL, proofReq.Headers, proofReq.Body, nil); !safety.Safe {
		return oInc(oracleName, 0, fmt.Sprintf("%s: %s", traffic.ErrReplayUnsafe, safety.Reason))
	}
	var proofMap map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(proofReq.Body), &proofMap); err != nil || len(proofMap) == 0 {
		return oInc(oracleName, 0, "mass assignment oracle requires a JSON object request body")
	}
	ctrlMap := make(map[string]any, len(proofMap))
	injected := make(map[string]any)
	for k, v := range proofMap {
		if massAssignPrivilegedFields[strings.ToLower(strings.TrimSpace(k))] {
			injected[strings.ToLower(strings.TrimSpace(k))] = v
		} else {
			ctrlMap[k] = v
		}
	}
	if len(injected) == 0 {
		return oInc(oracleName, 0, "no recognized privileged candidate fields found in request body")
	}
	ctrlBody, _ := json.Marshal(ctrlMap)
	ctrlReq := proofReq
	ctrlReq.Body = ctrlBody

	ctrlRes, proofRes, fail := s.sendPair(ctx, oracleName, ctrlReq, proofReq, "session expired during mass assignment check")
	if fail != nil {
		return *fail
	}
	if proofRes.Status == 400 || proofRes.Status == 403 || proofRes.Status == 422 {
		return oRes(oracleName, OracleDisproved, 0, 2, fmt.Sprintf("server rejected privileged field payload with HTTP %d", proofRes.Status))
	}
	var ctrlJSON, proofJSON any
	if json.Unmarshal(ctrlRes.Body, &ctrlJSON) != nil || json.Unmarshal(proofRes.Body, &proofJSON) != nil {
		return oInc(oracleName, 2, "non-JSON responses require blind verifier to confirm state change")
	}
	ctrlFlat, proofFlat := map[string]any{}, map[string]any{}
	flattenJSONMap(ctrlJSON, "", ctrlFlat)
	flattenJSONMap(proofJSON, "", proofFlat)

	for _, field := range oracleSortedKeys(injected) {
		wantVal := injected[field]
		gotProof, hasProof := lookupLeafFieldValue(proofFlat, field)
		gotCtrl, hasCtrl := lookupLeafFieldValue(ctrlFlat, field)
		if proofRes.Status >= 200 && proofRes.Status < 300 && hasProof && jsonScalarEqual(gotProof, wantVal) {
			if !hasCtrl || !jsonScalarEqual(gotCtrl, wantVal) {
				return oRes(oracleName, OracleProven, 3, 2, fmt.Sprintf("mass assignment verified: injected field %q=%v reflected in response (control had %v)", field, wantVal, gotCtrl))
			}
		}
	}
	if proofRes.Status == ctrlRes.Status && normalizeDiffBody(proofRes.Body) == normalizeDiffBody(ctrlRes.Body) {
		return oRes(oracleName, OracleDisproved, 0, 2, "privileged fields were ignored; proof and clean control returned identical normalized responses")
	}
	return oInc(oracleName, 2, "response differed without confirming injected privileged field persistence")
}

// runSensitiveExposureOracle verifies .git, .env, and directory listing exposures
// against a sibling nonexistent path negative control to eliminate SPA catch-all FPs.
func (s *Server) runSensitiveExposureOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	const oracleName = "sensitive_exposure"
	proofReq, ok := s.buildProofRequest(f, bindings)
	if !ok {
		return oInc(oracleName, 0, "no proof HTTP request for sensitive exposure verification")
	}
	if !isReadOnlyOracleMethod(proofReq.Method) {
		proofReq.Method = http.MethodGet
		proofReq.Body = nil
	}
	if err := s.validateOracleURL(ctx, proofReq.URL); err != nil {
		return oInc(oracleName, 0, err.Error())
	}
	u, err := url.Parse(proofReq.URL)
	if err != nil {
		return oInc(oracleName, 0, "invalid proof URL")
	}
	ctrlURL := *u
	parentPath := u.Path
	if idx := strings.LastIndex(strings.TrimSuffix(parentPath, "/"), "/"); idx >= 0 {
		parentPath = parentPath[:idx+1]
	} else {
		parentPath = "/"
	}
	ctrlURL.Path = parentPath + "artex-nonexistent-exposure-999991"
	ctrlURL.RawQuery = ""
	ctrlReq := proofReq
	ctrlReq.URL = ctrlURL.String()

	proofRes, ctrlRes, fail := s.sendPair(ctx, oracleName, proofReq, ctrlReq, "session expired during exposure verification")
	if fail != nil {
		return *fail
	}
	if proofRes.Status >= 400 {
		return oRes(oracleName, OracleDisproved, 0, 2, fmt.Sprintf("exposure path returned HTTP %d", proofRes.Status))
	}
	if proofRes.Status == ctrlRes.Status && normalizeDiffBody(proofRes.Body) == normalizeDiffBody(ctrlRes.Body) {
		return oRes(oracleName, OracleDisproved, 0, 2, fmt.Sprintf("catch-all fallback detected: HTTP %d matched nonexistent sibling control", proofRes.Status))
	}

	proofBody, ctrlBody := string(proofRes.Body), string(ctrlRes.Body)
	checkSig := func(label string, matchedProof, matchedCtrl bool) (OracleResult, bool) {
		if matchedProof && !matchedCtrl {
			return oRes(oracleName, OracleProven, 3, 2, fmt.Sprintf("%s exposure verified (absent in nonexistent negative control)", label)), true
		}
		return OracleResult{}, false
	}

	if res, ok := checkSig(".git repository config/HEAD",
		gitConfigSignatureRE.MatchString(proofBody) || gitHeadSignatureRE.MatchString(proofBody),
		gitConfigSignatureRE.MatchString(ctrlBody) || gitHeadSignatureRE.MatchString(ctrlBody)); ok {
		return res
	}
	proofCT := strings.ToLower(headerValue(proofRes.Headers, "Content-Type"))
	looksHTML := strings.Contains(proofCT, "text/html") || strings.Contains(strings.ToLower(proofBody), "<html")
	if !looksHTML {
		dotenvLines := len(dotenvLineRE.FindAllString(proofBody, -1))
		ctrlLines := len(dotenvLineRE.FindAllString(ctrlBody, -1))
		if res, ok := checkSig(".env configuration",
			dotenvLines >= 2 && dotenvSensitiveKeyRE.MatchString(proofBody),
			ctrlLines >= 2 && dotenvSensitiveKeyRE.MatchString(ctrlBody)); ok {
			return res
		}
	}
	if res, ok := checkSig("HTTP directory listing",
		dirListingTitleRE.MatchString(proofBody) && dirListingLinkRE.MatchString(proofBody),
		dirListingTitleRE.MatchString(ctrlBody) && dirListingLinkRE.MatchString(ctrlBody)); ok {
		return res
	}
	return oInc(oracleName, 2, fmt.Sprintf("HTTP %d response did not match .git/.env/directory-listing signatures; deferring to blind verifier", proofRes.Status))
}

func hostCanaryReflected(res traffic.ReplayResult, canary string) (string, bool) {
	lowCanary := strings.ToLower(canary)
	if loc := headerValue(res.Headers, "Location"); strings.Contains(strings.ToLower(loc), lowCanary) {
		return "Location header (" + trunc(loc, 80) + ")", true
	}
	for _, h := range res.Headers {
		if strings.EqualFold(h.Name, "Set-Cookie") && strings.Contains(strings.ToLower(h.Value), lowCanary) {
			return "Set-Cookie header", true
		}
	}
	body := strings.ToLower(string(res.Body))
	for _, pat := range []string{"http://" + lowCanary, "https://" + lowCanary, "//" + lowCanary + "/"} {
		if strings.Contains(body, pat) {
			return "response body URL (" + pat + ")", true
		}
	}
	return "", false
}

// runHostHeaderOracle verifies Host / X-Forwarded-Host header injection using a
// random non-routable canary domain compared against an unmodified control request.
func (s *Server) runHostHeaderOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	const oracleName = "host_header_canary"
	proofReq, ok := s.buildProofRequest(f, bindings)
	if !ok {
		return oInc(oracleName, 0, "no proof HTTP request for host header verification")
	}
	if err := s.validateOracleURL(ctx, proofReq.URL); err != nil {
		return oInc(oracleName, 0, err.Error())
	}
	if safety := traffic.ClassifyReplaySafety(proofReq.Method, proofReq.URL, proofReq.Headers, proofReq.Body, nil); !safety.Safe {
		return oInc(oracleName, 0, fmt.Sprintf("%s: %s", traffic.ErrReplayUnsafe, safety.Reason))
	}

	canary := "artex-host-" + randomOracleHex(5) + ".invalid"
	cleanHdrs := filterReplayHeaders(proofReq.Headers, func(low string) bool {
		return low == "host" || low == "x-forwarded-host" || low == "x-host"
	})

	ctrlReq := proofReq
	ctrlReq.Headers = cleanHdrs
	ctrlRes, err := s.oracleSend(ctx, ctrlReq)
	controls := 1
	if err != nil {
		return oInc(oracleName, 0, err.Error())
	}
	if ctrlRes.AuthStale {
		return oStale(oracleName, controls, "session expired during host header control")
	}

	probes := []struct {
		header string
		req    traffic.ReplayRequest
	}{
		{
			header: "Host",
			req: func() traffic.ReplayRequest {
				r := ctrlReq
				r.Headers = append(slices.Clone(cleanHdrs), traffic.ReplayHeader{Name: "Host", Value: canary})
				return r
			}(),
		},
		{
			header: "X-Forwarded-Host",
			req: func() traffic.ReplayRequest {
				r := ctrlReq
				r.Headers = append(slices.Clone(cleanHdrs), traffic.ReplayHeader{Name: "X-Forwarded-Host", Value: canary})
				return r
			}(),
		},
	}

	completedProbes := 0
	var firstProbeErr error
	for _, p := range probes {
		res, pErr := s.oracleSend(ctx, p.req)
		if pErr != nil {
			if firstProbeErr == nil {
				firstProbeErr = pErr
			}
			if isTargetGateOracleSummary(ctx, pErr.Error()) {
				return oInc("target_gate", controls, pErr.Error())
			}
			continue
		}
		completedProbes++
		controls++
		if res.AuthStale {
			return oStale(oracleName, controls, "session expired during host header canary probe")
		}
		if where, ok := hostCanaryReflected(res, canary); ok {
			if _, inCtrl := hostCanaryReflected(ctrlRes, canary); !inCtrl {
				return oRes(oracleName, OracleProven, 3, controls, fmt.Sprintf("host header injection verified via %s: canary %s reflected in %s", p.header, canary, where))
			}
		}
	}
	if completedProbes == 0 {
		if firstProbeErr != nil {
			return oInc(oracleName, controls, firstProbeErr.Error())
		}
		return oInc(oracleName, controls, "all host header canary probes failed")
	}
	lowText := strings.ToLower(f.VulnClass + " " + f.Name + " " + f.Summary)
	if strings.Contains(lowText, "password reset") || strings.Contains(lowText, "reset poisoning") {
		return oInc(oracleName, controls, fmt.Sprintf("no synchronous canary reflection for password reset poisoning (%s may deliver poisoned link out-of-band); deferring to blind verifier", canary))
	}
	return oRes(oracleName, OracleDisproved, 0, controls, fmt.Sprintf("canary host %s was not reflected in Location or response URLs via Host or X-Forwarded-Host", canary))
}
