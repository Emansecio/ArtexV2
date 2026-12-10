package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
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

func canonicalURLSurface(raw string) (host, tmplPath, primaryParam string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return "", "", "", false
	}
	host = strings.ToLower(u.Hostname())
	if port := u.Port(); port != "" && !(u.Scheme == "http" && port == "80") && !(u.Scheme == "https" && port == "443") {
		host += ":" + port
	}
	tmplPath = normalizeTemplatePath(u.Path)
	q := u.Query()
	if len(q) > 0 {
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, strings.ToLower(strings.TrimSpace(k)))
		}
		slices.Sort(keys)
		primaryParam = keys[0]
	}
	return host, tmplPath, primaryParam, true
}

// ComputeFindingFingerprint builds a conservative structural fingerprint for
// finding deduplication at creation time. Returns "" when there is not enough
// structural anchor (neither URL/path nor asset_ids) so unrelated findings are
// never falsely merged.
func ComputeFindingFingerprint(vulnClass, name, summary, evidence string, assetIDs []int64, urls []string) string {
	vc := CanonicalVulnClass(vulnClass)
	if vc == "" {
		return ""
	}
	var host, tmplPath, primaryParam string
	for _, raw := range urls {
		if h, p, param, ok := canonicalURLSurface(raw); ok {
			host, tmplPath, primaryParam = h, p, param
			break
		}
	}
	if host == "" {
		for _, text := range []string{evidence, name, summary} {
			if m := dedupURLRe.FindString(text); m != "" {
				if h, p, param, ok := canonicalURLSurface(m); ok {
					host, tmplPath, primaryParam = h, p, param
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
					if q := u.Query(); len(q) > 0 {
						keys := make([]string, 0, len(q))
						for k := range q {
							keys = append(keys, strings.ToLower(strings.TrimSpace(k)))
						}
						slices.Sort(keys)
						primaryParam = keys[0]
					}
					break
				}
			}
		}
		if tmplPath == "" {
			return ""
		}
	}
	raw := vc + "\x00" + host + "\x00" + tmplPath + "\x00" + primaryParam
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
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

func findDuplicateActiveFindingTx(tx *sql.Tx, taskID int64, targetFP string) (*activeFindingDedupRow, error) {
	if taskID <= 0 || targetFP == "" {
		return nil, nil
	}
	rows, err := tx.Query(`
SELECT f.id, COALESCE(f.node_id, 0), COALESCE(f.vulnclass, ''), COALESCE(f.name, ''),
       COALESCE(f.summary, ''), COALESCE(f.evidence, ''), COALESCE(f.asset_ids::text, '[]')
  FROM findings f
 WHERE f.task_id = $1
   AND COALESCE(f.verification_status, 'unverified') IN ('candidate', 'verified', 'needs_review')
   AND COALESCE(f.status, 'pending') NOT IN ('false_positive', 'duplicate', 'ignored')
 ORDER BY f.id ASC`, taskID)
	if err != nil {
		return nil, err
	}
	var cands []*activeFindingDedupRow
	for rows.Next() {
		var r activeFindingDedupRow
		var assetsRaw string
		if err := rows.Scan(&r.ID, &r.NodeID, &r.VulnClass, &r.Name, &r.Summary, &r.Evidence, &assetsRaw); err != nil {
			rows.Close()
			return nil, err
		}
		_ = json.Unmarshal([]byte(assetsRaw), &r.AssetIDs)
		cands = append(cands, &r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	for _, c := range cands {
		tRows, terr := tx.Query(`
SELECT COALESCE(s.url, '')
  FROM finding_traffic_bindings b
  JOIN traffic_evidence_snapshots s ON s.id = b.snapshot_id
 WHERE b.finding_id = $1
 ORDER BY b.position, b.id`, c.ID)
		if terr != nil {
			return nil, terr
		}
		for tRows.Next() {
			var u string
			if tRows.Scan(&u) == nil && strings.TrimSpace(u) != "" {
				c.URLs = append(c.URLs, u)
			}
		}
		if err := tRows.Err(); err != nil {
			tRows.Close()
			return nil, err
		}
		tRows.Close()
		if ComputeFindingFingerprint(c.VulnClass, c.Name, c.Summary, c.Evidence, c.AssetIDs, c.URLs) == targetFP {
			return c, nil
		}
	}
	return nil, nil
}
