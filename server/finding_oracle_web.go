package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

var (
	lfiEvidenceRE = regexp.MustCompile(`(?is)(?:root:[^:\r\n]*:0:0:[^:\r\n]*:|\[\s*extensions\s*\].*\[\s*(?:fonts|boot loader)\s*\]|\[\s*fonts\s*\].*\[\s*extensions\s*\]|PATH=[^\x00\n]+\x00)`)
	lfiVectorRE   = regexp.MustCompile(`(?i)(\.\.[/\\]|%2e%2e|/etc/(?:passwd|shadow|hosts|issue)|c:[/\\]windows|/proc/(?:self|\d+)/)`)
	sstiExprREs   = []struct {
		name string
		re   *regexp.Regexp
		wrap func(expr string) string
	}{
		{"jinja_twig", regexp.MustCompile(`\{\{[^}]+\}\}`), func(expr string) string { return "{{" + expr + "}}" }},
		{"el_dollar", regexp.MustCompile(`\$\{[^}]+\}`), func(expr string) string { return "${" + expr + "}" }},
		{"erb", regexp.MustCompile(`<%=\s*[^%]+\s*%>`), func(expr string) string { return "<%=" + expr + "%>" }},
		{"ruby_hash", regexp.MustCompile(`#\{[^}]+\}`), func(expr string) string { return "#{" + expr + "}" }},
	}
	crlfSeqRE = regexp.MustCompile(`(?i)(?:%0d%0a|%0a%0d|%0d|%0a|\r\n|\r|\n)`)
)

func replaceMatchingQueryOrBodyValue(req traffic.ReplayRequest, match func(string) bool, replacer func(string) (string, bool)) (traffic.ReplayRequest, bool) {
	if u, err := url.Parse(req.URL); err == nil {
		q := u.Query()
		for _, k := range oracleSortedKeys(q) {
			for i, v := range q[k] {
				if match(v) {
					if next, ok := replacer(v); ok {
						q[k][i] = next
						u.RawQuery = q.Encode()
						req.URL = u.String()
						return req, true
					}
				}
			}
		}
		if match(u.Path) {
			if next, ok := replacer(u.Path); ok {
				u.Path = next
				req.URL = u.String()
				return req, true
			}
		}
	}
	if len(req.Body) > 0 {
		ct, trimmed := strings.ToLower(headerValue(req.Headers, "Content-Type")), bytes.TrimSpace(req.Body)
		if strings.Contains(ct, "application/json") || (len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')) {
			var root any
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			dec.UseNumber()
			if dec.Decode(&root) == nil && mutateMatchingJSONString(root, match, replacer) {
				var buf bytes.Buffer
				enc := json.NewEncoder(&buf)
				enc.SetEscapeHTML(false)
				if enc.Encode(root) == nil {
					req.Body = bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
					return req, true
				}
			}
		}
		if strings.Contains(ct, "application/x-www-form-urlencoded") || (ct == "" && bytes.ContainsRune(trimmed, '=') && len(trimmed) > 0 && trimmed[0] != '<') {
			if vals, err := url.ParseQuery(string(trimmed)); err == nil {
				for _, k := range oracleSortedKeys(vals) {
					for i, v := range vals[k] {
						if match(v) {
							if next, ok := replacer(v); ok {
								vals[k][i] = next
								req.Body = []byte(vals.Encode())
								return req, true
							}
						}
					}
				}
			}
		}
	}
	return req, false
}

func mutateMatchingJSONString(v any, match func(string) bool, replacer func(string) (string, bool)) bool {
	switch node := v.(type) {
	case map[string]any:
		keys := oracleSortedKeys(node)
		for _, k := range keys {
			if s, ok := node[k].(string); ok && match(s) {
				if next, replaced := replacer(s); replaced {
					node[k] = next
					return true
				}
			}
		}
		for _, k := range keys {
			if mutateMatchingJSONString(node[k], match, replacer) {
				return true
			}
		}
	case []any:
		for _, item := range node {
			if mutateMatchingJSONString(item, match, replacer) {
				return true
			}
		}
	}
	return false
}

func requestContainsLiteral(req traffic.ReplayRequest, snippet string) bool {
	if snippet == "" {
		return false
	}
	if strings.Contains(req.URL, snippet) || bytes.Contains(req.Body, []byte(snippet)) {
		return true
	}
	if dec, err := url.QueryUnescape(req.URL); err == nil && strings.Contains(dec, snippet) {
		return true
	}
	return false
}

func (s *Server) baselineHasMarker(bindings []db.FindingTrafficBinding, re *regexp.Regexp) bool {
	baseB := s.findBindingByRole(bindings, "baseline")
	if baseB == nil || s == nil || s.m == nil {
		return false
	}
	if bb, err := readBoundResponse(s.evidenceStore(), baseB.Snapshot); err == nil && !bb.nonText {
		return re.MatchString(bb.text)
	}
	return false
}

func (s *Server) runLFIOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	proofReq, ok := s.buildProofRequest(f, bindings)
	if !ok {
		return oInc("lfi_diff", 0, "no proof HTTP request for LFI verification")
	}
	ctrlReq, mutated := replaceMatchingQueryOrBodyValue(
		proofReq,
		lfiVectorRE.MatchString,
		func(v string) (string, bool) {
			if loc := lfiVectorRE.FindStringIndex(v); loc != nil && loc[0] > 0 && strings.HasPrefix(v, "/") {
				return v[:loc[0]] + "artex-nonexistent-file-999991.txt", true
			}
			return "artex-nonexistent-file-999991.txt", true
		},
	)
	if !mutated {
		return oInc("lfi_diff", 0, "could not isolate traversal/file parameter for negative control")
	}
	proofRes, ctrlRes, fail := s.sendPair(ctx, "lfi_diff", proofReq, ctrlReq, "session expired during LFI verification")
	if fail != nil {
		return *fail
	}
	match := lfiEvidenceRE.FindString(string(proofRes.Body))
	if match != "" && !lfiEvidenceRE.Match(ctrlRes.Body) && !s.baselineHasMarker(bindings, lfiEvidenceRE) && !requestContainsLiteral(proofReq, match) {
		return oRes("lfi_diff", OracleProven, 3, 2, fmt.Sprintf("LFI file disclosure verified (%q absent in benign control)", trunc(match, 40)))
	}
	if proofRes.Status >= 400 || (proofRes.Status == ctrlRes.Status && normalizeDiffBody(proofRes.Body) == normalizeDiffBody(ctrlRes.Body)) {
		return oRes("lfi_diff", OracleDisproved, 0, 2, fmt.Sprintf("LFI negative control matched proof response (HTTP %d)", proofRes.Status))
	}
	return oInc("lfi_diff", 2, "response differed without recognizable OS file signature; deferring to blind verifier")
}

type sstiFamily struct {
	name string
	re   *regexp.Regexp
	wrap func(expr string) string
}

func detectSSTIWrapper(req traffic.ReplayRequest) (sstiFamily, bool) {
	var matched sstiFamily
	found := false
	_, _ = replaceMatchingQueryOrBodyValue(req, func(s string) bool {
		for _, fam := range sstiExprREs {
			if fam.re.MatchString(s) {
				matched = sstiFamily{fam.name, fam.re, fam.wrap}
				found = true
				return true
			}
		}
		return false
	}, func(s string) (string, bool) { return s, true })
	return matched, found
}

func replaceSSTIRequest(req traffic.ReplayRequest, re *regexp.Regexp, replacement string) (traffic.ReplayRequest, bool) {
	return replaceMatchingQueryOrBodyValue(req, re.MatchString, func(s string) (string, bool) {
		return re.ReplaceAllString(s, replacement), true
	})
}

func (s *Server) runSSTIOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	proofReq, ok := s.buildProofRequest(f, bindings)
	if !ok {
		return oInc("ssti_canary", 0, "no proof HTTP request for SSTI verification")
	}
	fam, hasDelim := detectSSTIWrapper(proofReq)
	if !hasDelim {
		return oInc("ssti_canary", 0, "could not isolate template delimiter for SSTI verification")
	}
	const exprA, prodA = "191*197", "37627"
	const exprB, prodB = "193*199", "38407"
	ctrlReq, okCtrl := replaceSSTIRequest(proofReq, fam.re, "artexsstictrl")
	probeAReq, okA := replaceSSTIRequest(proofReq, fam.re, fam.wrap(exprA))
	probeBReq, okB := replaceSSTIRequest(proofReq, fam.re, fam.wrap(exprB))
	if !okCtrl || !okA || !okB {
		return oInc("ssti_canary", 0, "failed to synthesize dual arithmetic SSTI probes")
	}
	ctrlRes, cErr := s.oracleSend(ctx, ctrlReq)
	if cErr != nil {
		return oInc("ssti_canary", 0, cErr.Error())
	}
	if ctrlRes.AuthStale {
		return oStale("ssti_canary", 1, "session expired during SSTI control check")
	}
	resA, aErr := s.oracleSend(ctx, probeAReq)
	if aErr != nil {
		return oInc("ssti_canary", 1, aErr.Error())
	}
	if resA.AuthStale {
		return oStale("ssti_canary", 2, "session expired during SSTI probe A")
	}
	resB, bErr := s.oracleSend(ctx, probeBReq)
	if bErr != nil {
		return oInc("ssti_canary", 2, bErr.Error())
	}
	if resB.AuthStale {
		return oStale("ssti_canary", 3, "session expired during SSTI probe B")
	}
	ctrlBody, bodyA, bodyB := string(ctrlRes.Body), string(resA.Body), string(resB.Body)
	if !strings.Contains(ctrlBody, prodA) && !strings.Contains(ctrlBody, prodB) &&
		strings.Contains(bodyA, prodA) && !strings.Contains(bodyA, prodB) && !strings.Contains(bodyA, exprA) &&
		strings.Contains(bodyB, prodB) && !strings.Contains(bodyB, prodA) && !strings.Contains(bodyB, exprB) {
		return oRes("ssti_canary", OracleProven, 3, 3, fmt.Sprintf("SSTI verified via dual arithmetic evaluation (%s->%s, %s->%s)", exprA, prodA, exprB, prodB))
	}
	if strings.Contains(bodyA, exprA) && strings.Contains(bodyB, exprB) && !strings.Contains(bodyA, prodA) && !strings.Contains(bodyB, prodB) {
		return oRes("ssti_canary", OracleDisproved, 0, 3, "template expressions were echoed unevaluated across both arithmetic probes")
	}
	return oInc("ssti_canary", 3, "SSTI arithmetic differential did not conclusively evaluate")
}

func randomCRLFNonce() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func replaceCRLFInRawRequest(req traffic.ReplayRequest, replacement string, firstOnly bool) (traffic.ReplayRequest, bool) {
	replace := func(s string) (string, bool) {
		if !firstOnly {
			if !crlfSeqRE.MatchString(s) {
				return s, false
			}
			return crlfSeqRE.ReplaceAllString(s, replacement), true
		}
		loc := crlfSeqRE.FindStringIndex(s)
		if loc == nil {
			return s, false
		}
		return s[:loc[0]] + replacement + s[loc[1]:], true
	}
	if nextURL, ok := replace(req.URL); ok {
		req.URL = nextURL
		return req, true
	}
	if len(req.Body) > 0 {
		if nextBody, ok := replace(string(req.Body)); ok {
			req.Body = []byte(nextBody)
			return req, true
		}
	}
	return req, false
}

func (s *Server) runCRLFOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding) OracleResult {
	proofReq, ok := s.buildProofRequest(f, bindings)
	if !ok {
		return oInc("crlf_header", 0, "no proof HTTP request for CRLF verification")
	}
	nonce, err := randomCRLFNonce()
	if err != nil {
		return oInc("crlf_header", 0, err.Error())
	}
	const canaryHeader = "X-Artex-CRLF"
	canaryReq, mutated := replaceCRLFInRawRequest(proofReq, "%0d%0a"+canaryHeader+":%20"+nonce+"%0d%0a", true)
	if !mutated {
		return oInc("crlf_header", 0, "no CRLF sequence in URL or body (header-origin CRLF requires blind verifier)")
	}
	ctrlReq, _ := replaceCRLFInRawRequest(proofReq, "", false)
	canaryRes, ctrlRes, fail := s.sendPair(ctx, "crlf_header", canaryReq, ctrlReq, "session expired during CRLF verification")
	if fail != nil {
		return *fail
	}
	gotCanary := strings.TrimSpace(headerValue(canaryRes.Headers, canaryHeader))
	gotCtrl := strings.TrimSpace(headerValue(ctrlRes.Headers, canaryHeader))
	if gotCanary == nonce && gotCtrl == "" {
		return oRes("crlf_header", OracleProven, 3, 2, fmt.Sprintf("CRLF header injection verified (%s: %s parsed in response headers)", canaryHeader, nonce))
	}
	if canaryRes.Status != 403 && canaryRes.Status != 429 && gotCanary == "" {
		return oRes("crlf_header", OracleDisproved, 0, 2, fmt.Sprintf("injected %s header absent from HTTP %d response headers", canaryHeader, canaryRes.Status))
	}
	return oInc("crlf_header", 2, fmt.Sprintf("CRLF check blocked or inconclusive (HTTP %d)", canaryRes.Status))
}

func (s *Server) runDiagnosticDiffOracle(ctx context.Context, f *db.DBFinding, bindings []db.FindingTrafficBinding, proofReq traffic.ReplayRequest) OracleResult {
	proofRes, err := s.oracleSend(ctx, proofReq)
	if err != nil {
		return oInc("diagnostic_diff", 0, "diagnostic replay failed: "+err.Error())
	}
	if proofRes.AuthStale {
		return oStale("diagnostic_diff", 1, "session expired during diagnostic replay")
	}
	meta := map[string]any{
		"proof_status": proofRes.Status,
		"proof_len":    len(proofRes.Body),
		"auth_stale":   false,
	}
	controls := 1
	summary := fmt.Sprintf("diagnostic read-only replay returned HTTP %d (%d bytes); deferring semantic verdict to blind verifier", proofRes.Status, len(proofRes.Body))
	if baseB := s.findBindingByRole(bindings, "baseline"); baseB != nil {
		if baseReq, ok := s.bindingToReplayRequest(baseB); ok && isReadOnlyOracleMethod(baseReq.Method) &&
			(baseReq.URL != proofReq.URL || authHeaderFingerprint(baseReq.Headers) != authHeaderFingerprint(proofReq.Headers)) {
			if baseRes, bErr := s.oracleSend(ctx, baseReq); bErr == nil {
				controls++
				if baseRes.AuthStale {
					return oStale("diagnostic_diff", controls, "session expired on baseline during diagnostic replay")
				}
				changed := baseRes.Status != proofRes.Status || normalizeDiffBody(baseRes.Body) != normalizeDiffBody(proofRes.Body)
				meta["baseline_status"] = baseRes.Status
				meta["baseline_len"] = len(baseRes.Body)
				meta["body_changed"] = changed
				summary = fmt.Sprintf("diagnostic replay: proof HTTP %d (%dB) vs baseline HTTP %d (%dB), changed=%v", proofRes.Status, len(proofRes.Body), baseRes.Status, len(baseRes.Body), changed)
			}
		}
	}
	raw, _ := json.Marshal(meta)
	res := oInc("diagnostic_diff", controls, summary)
	res.Details = string(raw)
	return res
}
