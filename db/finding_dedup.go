package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	dedupURLRe     = regexp.MustCompile(`https?://[^\s"'<>)\]]+`)
	dedupRelPathRe = regexp.MustCompile(`(?:^|[\s"'` + "`" + `])(/[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]+)`)
	dedupMethodRe  = regexp.MustCompile(`(?i)\b(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(?:https?://|/)`)
	dedupNumericRe = regexp.MustCompile(`^\d+$`)
	dedupUUIDRe    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	dedupLongHexRe = regexp.MustCompile(`(?i)^[0-9a-f]{16,}$`)
)

// CanonicalVulnClass normalizes common vulnerability class synonyms for dedup
// and semantic stagnation grouping.
func CanonicalVulnClass(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	switch {
	case strings.Contains(s, "sql"):
		return "sqli"
	case strings.Contains(s, "xss") || strings.Contains(s, "cross-site scripting") || strings.Contains(s, "cross site scripting"):
		return "xss"
	case strings.Contains(s, "idor") || strings.Contains(s, "bola") || strings.Contains(s, "broken object level"):
		return "idor"
	case strings.Contains(s, "bfla") || strings.Contains(s, "broken function level"):
		return "bfla"
	case strings.Contains(s, "ssrf") || strings.Contains(s, "server-side request forgery"):
		return "ssrf"
	case strings.Contains(s, "ssti") || strings.Contains(s, "template injection"):
		return "ssti"
	case strings.Contains(s, "xxe") || strings.Contains(s, "xml external"):
		return "xxe"
	case strings.Contains(s, "csrf") || strings.Contains(s, "cross-site request forgery"):
		return "csrf"
	case strings.Contains(s, "rce") || strings.Contains(s, "command injection") || strings.Contains(s, "code execution"):
		return "rce"
	case strings.Contains(s, "lfi") || strings.Contains(s, "path traversal") || strings.Contains(s, "directory traversal") || strings.Contains(s, "arbitrary file read"):
		return "lfi"
	case strings.Contains(s, "jwt"):
		return "jwt"
	case strings.Contains(s, "auth bypass") || strings.Contains(s, "authentication bypass") || strings.Contains(s, "broken auth"):
		return "auth_bypass"
	case strings.Contains(s, "graphql"):
		return "graphql"
	case strings.Contains(s, "race") || strings.Contains(s, "toctou"):
		return "race"
	default:
		return s
	}
}

func normalizeTemplatePath(rawPath string) string {
	p := path.Clean("/" + strings.TrimSpace(rawPath))
	if p == "/" {
		return "/"
	}
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i, seg := range segs {
		if dedupNumericRe.MatchString(seg) || dedupUUIDRe.MatchString(seg) || dedupLongHexRe.MatchString(seg) {
			segs[i] = "{id}"
		} else {
			segs[i] = strings.ToLower(seg)
		}
	}
	return "/" + strings.Join(segs, "/")
}

func sortedQueryParamSet(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	seen := make(map[string]bool, len(q))
	keys := make([]string, 0, len(q))
	for k := range q {
		nk := strings.ToLower(strings.TrimSpace(k))
		if nk != "" && !seen[nk] {
			seen[nk] = true
			keys = append(keys, nk)
		}
	}
	slices.Sort(keys)
	return strings.Join(keys, ",")
}

func canonicalURLSurface(raw string) (host, tmplPath, paramSet string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return "", "", "", false
	}
	host = strings.ToLower(u.Hostname())
	if port := u.Port(); port != "" && !(u.Scheme == "http" && port == "80") && !(u.Scheme == "https" && port == "443") {
		host += ":" + port
	}
	tmplPath = normalizeTemplatePath(u.Path)
	paramSet = sortedQueryParamSet(u.Query())
	return host, tmplPath, paramSet, true
}

func extractDedupMethod(explicit string, texts ...string) string {
	if m := strings.ToUpper(strings.TrimSpace(explicit)); m != "" {
		return m
	}
	for _, text := range texts {
		if m := dedupMethodRe.FindStringSubmatch(text); len(m) > 1 {
			return strings.ToUpper(m[1])
		}
	}
	return ""
}

func dedupRolePriority(role string) int {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "proof":
		return 0
	case "verification":
		return 1
	case "supporting":
		return 2
	case "baseline":
		return 3
	default:
		return 4
	}
}

func jwtRoleClaim(bearerVal string) string {
	tok := strings.TrimSpace(bearerVal)
	if len(tok) > 7 && strings.EqualFold(tok[:7], "bearer ") {
		tok = strings.TrimSpace(tok[7:])
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 || parts[1] == "" {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims map[string]any
	if json.Unmarshal(raw, &claims) != nil {
		return ""
	}
	if role, _ := claims["role"].(string); strings.TrimSpace(role) != "" {
		return strings.ToLower(strings.TrimSpace(role))
	}
	if roles, ok := claims["roles"].([]any); ok && len(roles) > 0 {
		var rlist []string
		for _, r := range roles {
			if s, _ := r.(string); strings.TrimSpace(s) != "" {
				rlist = append(rlist, strings.ToLower(strings.TrimSpace(s)))
			}
		}
		if len(rlist) > 0 {
			slices.Sort(rlist)
			return strings.Join(rlist, ",")
		}
	}
	if isAdmin, _ := claims["is_admin"].(bool); isAdmin {
		return "admin"
	}
	if admin, _ := claims["admin"].(bool); admin {
		return "admin"
	}
	return ""
}

func inferPrivilegeTierFromReqHeads(reqHeads []string) string {
	hasHeaderBlock := false
	hasAuth := false
	roleHint := ""
	for _, head := range reqHeads {
		if strings.TrimSpace(head) == "" {
			continue
		}
		hasHeaderBlock = true
		for _, line := range strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n") {
			name, val, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			lowName := strings.ToLower(strings.TrimSpace(name))
			trimmedVal := strings.TrimSpace(val)
			if trimmedVal == "" {
				continue
			}
			switch lowName {
			case "authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token", "x-session-token", "x-access-token":
				hasAuth = true
				if lowName == "authorization" && roleHint == "" {
					roleHint = jwtRoleClaim(trimmedVal)
				}
			case "x-role", "x-user-role":
				if roleHint == "" {
					roleHint = strings.ToLower(trimmedVal)
				}
			}
		}
		if hasAuth {
			if roleHint != "" {
				return "auth:" + roleHint
			}
			return "auth"
		}
	}
	if hasHeaderBlock {
		return "unauth"
	}
	return ""
}

type dedupTrafficSnap struct {
	URL     string `json:"url"`
	Method  string `json:"method"`
	ReqHead string `json:"req_head"`
	Role    string `json:"role"`
}

func computeFindingFingerprintWithMeta(vulnClass, name, summary, evidence, method, privTier string, assetIDs []int64, urls []string) string {
	vc := CanonicalVulnClass(vulnClass)
	if vc == "" {
		return ""
	}
	var host, tmplPath, paramSet string
	for _, raw := range urls {
		if h, p, params, ok := canonicalURLSurface(raw); ok {
			host, tmplPath, paramSet = h, p, params
			break
		}
	}
	if host == "" {
		for _, text := range []string{evidence, name, summary} {
			if m := dedupURLRe.FindString(text); m != "" {
				if h, p, params, ok := canonicalURLSurface(m); ok {
					host, tmplPath, paramSet = h, p, params
					break
				}
			}
		}
	}
	if host == "" {
		if len(assetIDs) == 0 {
			return ""
		}
		sorted := append([]int64(nil), assetIDs...)
		slices.Sort(sorted)
		parts := make([]string, len(sorted))
		for i, id := range sorted {
			parts[i] = strconv.FormatInt(id, 10)
		}
		host = "assets:" + strings.Join(parts, ",")
		for _, text := range []string{name, evidence} {
			if m := dedupRelPathRe.FindStringSubmatch(text); len(m) > 1 {
				if u, err := url.Parse(m[1]); err == nil {
					tmplPath = normalizeTemplatePath(u.Path)
					paramSet = sortedQueryParamSet(u.Query())
					break
				}
			}
		}
		if tmplPath == "" {
			return ""
		}
	}
	normMethod := extractDedupMethod(method, evidence, name, summary)
	normTier := strings.ToLower(strings.TrimSpace(privTier))
	raw := vc + "\x00" + normMethod + "\x00" + normTier + "\x00" + host + "\x00" + tmplPath + "\x00" + paramSet
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}

// ComputeFindingFingerprint builds a conservative structural fingerprint for
// finding deduplication at creation time. Returns "" when there is not enough
// structural anchor (neither URL/path nor asset_ids) so unrelated findings are
// never falsely merged.
func ComputeFindingFingerprint(vulnClass, name, summary, evidence string, assetIDs []int64, urls []string) string {
	return computeFindingFingerprintWithMeta(vulnClass, name, summary, evidence, "", "", assetIDs, urls)
}

// ComputeFindingDedupKey derives the indexed deduplication key for a finding
// using its canonical vulnclass, HTTP method, privilege tier, host/template path,
// and full sorted query parameter set.
func ComputeFindingDedupKey(in RecordFindingInput, prepared []PreparedTrafficEvidence) string {
	snaps := make([]dedupTrafficSnap, 0, len(prepared))
	for _, p := range prepared {
		snaps = append(snaps, dedupTrafficSnap{
			URL:     p.Snapshot.URL,
			Method:  p.Snapshot.Method,
			ReqHead: p.Snapshot.ReqHead,
			Role:    p.Ref.Role,
		})
	}
	return computeDedupKeyFromSnaps(in.VulnClass, in.Name, in.Summary, in.Evidence, in.AssetIDs, snaps)
}

func computeDedupKeyFromSnaps(vulnClass, name, summary, evidence string, assetIDs []int64, snaps []dedupTrafficSnap) string {
	ordered := append([]dedupTrafficSnap(nil), snaps...)
	slices.SortStableFunc(ordered, func(a, b dedupTrafficSnap) int {
		pa, pb := dedupRolePriority(a.Role), dedupRolePriority(b.Role)
		if pa < pb {
			return -1
		}
		if pa > pb {
			return 1
		}
		return 0
	})
	var urls []string
	var reqHeads []string
	var method string
	for _, s := range ordered {
		if u := strings.TrimSpace(s.URL); u != "" {
			urls = append(urls, u)
		}
		if method == "" {
			if m := strings.TrimSpace(s.Method); m != "" {
				method = m
			}
		}
		if strings.TrimSpace(s.ReqHead) != "" {
			reqHeads = append(reqHeads, s.ReqHead)
		}
	}
	privTier := inferPrivilegeTierFromReqHeads(reqHeads)
	return computeFindingFingerprintWithMeta(vulnClass, name, summary, evidence, method, privTier, assetIDs, urls)
}

type activeFindingDedupRow struct {
	ID        int64
	NodeID    int64
	VulnClass string
	Name      string
	Summary   string
	Evidence  string
	AssetIDs  []int64
	URLs      []string
}

func findDuplicateActiveFindingTx(tx *sql.Tx, taskID int64, targetKey string) (*activeFindingDedupRow, error) {
	if taskID <= 0 || targetKey == "" {
		return nil, nil
	}
	var match activeFindingDedupRow
	var assetsRaw string
	err := tx.QueryRow(`
SELECT f.id, COALESCE(f.node_id, 0), COALESCE(f.vulnclass, ''), COALESCE(f.name, ''),
       COALESCE(f.summary, ''), COALESCE(f.evidence, ''), COALESCE(f.asset_ids::text, '[]')
  FROM findings f
 WHERE f.task_id = $1
   AND f.dedup_key = $2
   AND COALESCE(f.verification_status, 'unverified') IN ('unverified', 'candidate', 'verified', 'needs_review')
   AND COALESCE(f.status, 'pending') NOT IN ('resolved', 'fixed', 'risk_accepted', 'false_positive', 'duplicate', 'ignored')
 ORDER BY f.id ASC
 LIMIT 1`, taskID, targetKey).Scan(&match.ID, &match.NodeID, &match.VulnClass, &match.Name, &match.Summary, &match.Evidence, &assetsRaw)
	if err == nil {
		_ = json.Unmarshal([]byte(assetsRaw), &match.AssetIDs)
		return &match, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	// Single-query fallback for legacy rows created before 0038_finding_dedup_key.sql (dedup_key IS NULL).
	rows, err := tx.Query(`
SELECT f.id, COALESCE(f.node_id, 0), COALESCE(f.vulnclass, ''), COALESCE(f.name, ''),
       COALESCE(f.summary, ''), COALESCE(f.evidence, ''), COALESCE(f.asset_ids::text, '[]'),
       COALESCE(jsonb_agg(jsonb_build_object('url', s.url, 'method', s.method, 'req_head', s.req_head, 'role', b.role)
                ORDER BY b.position, b.id) FILTER (WHERE s.id IS NOT NULL), '[]'::jsonb)::text
  FROM findings f
  LEFT JOIN finding_traffic_bindings b ON b.finding_id = f.id
  LEFT JOIN traffic_evidence_snapshots s ON s.id = b.snapshot_id
 WHERE f.task_id = $1
   AND f.dedup_key IS NULL
   AND COALESCE(f.verification_status, 'unverified') IN ('unverified', 'candidate', 'verified', 'needs_review')
   AND COALESCE(f.status, 'pending') NOT IN ('resolved', 'fixed', 'risk_accepted', 'false_positive', 'duplicate', 'ignored')
 GROUP BY f.id
 ORDER BY f.id ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r activeFindingDedupRow
		var rAssetsRaw, snapsRaw string
		if err := rows.Scan(&r.ID, &r.NodeID, &r.VulnClass, &r.Name, &r.Summary, &r.Evidence, &rAssetsRaw, &snapsRaw); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(rAssetsRaw), &r.AssetIDs)
		var snaps []dedupTrafficSnap
		if json.Unmarshal([]byte(snapsRaw), &snaps) == nil {
			for i := range snaps {
				if opened, oerr := openSecret(colEvReqHead, snaps[i].ReqHead); oerr == nil {
					snaps[i].ReqHead = opened
				}
				if u := strings.TrimSpace(snaps[i].URL); u != "" {
					r.URLs = append(r.URLs, u)
				}
			}
		}
		if computeDedupKeyFromSnaps(r.VulnClass, r.Name, r.Summary, r.Evidence, r.AssetIDs, snaps) == targetKey {
			return &r, nil
		}
	}
	return nil, rows.Err()
}
