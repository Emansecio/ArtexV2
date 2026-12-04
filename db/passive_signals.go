package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxPassiveSignalsPerRuleHost = 5
	maxPassiveEvidencePreviewLen = 240
)

// PassiveSignal represents a deduplicated passive security signal recorded
// from MITM proxy inspection for a task.
type PassiveSignal struct {
	ID              int64          `json:"id"`
	TaskID          int64          `json:"task_id"`
	RuleID          string         `json:"rule_id"`
	Category        string         `json:"category"`
	Severity        string         `json:"severity"` // info|low|medium|high
	Host            string         `json:"host"`
	Method          string         `json:"method,omitempty"`
	URLTemplate     string         `json:"url_template,omitempty"`
	Title           string         `json:"title"`
	Detail          string         `json:"detail,omitempty"`
	EvidencePreview string         `json:"evidence_preview,omitempty"`
	ExchangeID      string         `json:"exchange_id,omitempty"`
	Metadata        map[string]any `json:"metadata,omitempty"`
	HitCount        int            `json:"hit_count"`
	FirstSeenAt     time.Time      `json:"first_seen_at"`
	LastSeenAt      time.Time      `json:"last_seen_at"`
}

// ActiveTaskScopeEntry describes one non-terminal task's scope row used for
// best-effort fallback host attribution of passive MITM traffic.
type ActiveTaskScopeEntry struct {
	TaskID int64
	Kind   string
	Domain string
	Net    string
	Value  string
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

func normalizePassiveSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return "info"
	}
}

func clampPassiveText(s string, max int) string {
	s = utf8Clean(strings.TrimSpace(s))
	if max <= 0 || len(s) <= max {
		return s
	}
	// Back off to a valid UTF-8 rune boundary so PostgreSQL never sees a truncated multibyte sequence.
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// UpsertPassiveSignalsBatch deduplicates and stores passive signals in one
// transaction, enforcing a systemic rollup (max 5 distinct endpoints per
// (task_id, rule_id, host), folding further occurrences into url_template='*').
// Bumps graphVer once only when at least one medium/high signal was inserted
// or promoted.
func (d *DB) UpsertPassiveSignalsBatch(signals []PassiveSignal) (int, error) {
	if d == nil || len(signals) == 0 {
		return 0, nil
	}
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck

	type ruleHostKey struct {
		taskID int64
		ruleID string
		host   string
	}
	distinctCounts := make(map[ruleHostKey]int)
	changedMedHigh := false
	inserted := 0

	for _, s := range signals {
		if s.TaskID <= 0 {
			continue
		}
		ruleID := clampPassiveText(s.RuleID, 120)
		host := strings.ToLower(clampPassiveText(s.Host, 255))
		title := clampPassiveText(s.Title, 240)
		if ruleID == "" || host == "" || title == "" {
			continue
		}
		cat := clampPassiveText(s.Category, 80)
		if cat == "" {
			cat = "passive"
		}
		sev := normalizePassiveSeverity(s.Severity)
		method := strings.ToUpper(clampPassiveText(s.Method, 16))
		tmpl := clampPassiveText(s.URLTemplate, 256)
		detail := clampPassiveText(s.Detail, 800)
		preview := clampPassiveText(s.EvidencePreview, maxPassiveEvidencePreviewLen)
		exID := clampPassiveText(s.ExchangeID, 64)

		rk := ruleHostKey{taskID: s.TaskID, ruleID: ruleID, host: host}
		cnt, cached := distinctCounts[rk]
		if !cached {
			if err := tx.QueryRow(`SELECT count(*) FROM passive_signals WHERE task_id=$1 AND rule_id=$2 AND host=$3 AND url_template <> '*'`,
				s.TaskID, ruleID, host).Scan(&cnt); err != nil {
				return 0, err
			}
			distinctCounts[rk] = cnt
		}

		// When rule/host already reached the cap, collapse new distinct paths into
		// a single systemic rollup entry unless this exact path already exists.
		if cnt >= maxPassiveSignalsPerRuleHost && tmpl != "*" {
			var exists int
			err := tx.QueryRow(`SELECT 1 FROM passive_signals WHERE task_id=$1 AND rule_id=$2 AND host=$3 AND method=$4 AND url_template=$5`,
				s.TaskID, ruleID, host, method, tmpl).Scan(&exists)
			if err == sql.ErrNoRows {
				method = ""
				tmpl = "*"
				if !strings.Contains(strings.ToLower(title), "systemic") {
					title = clampPassiveText(title+" (systemic across multiple endpoints)", 240)
				}
			} else if err != nil {
				return 0, err
			}
		}

		metaRaw := []byte("{}")
		if len(s.Metadata) > 0 {
			if b, merr := json.Marshal(s.Metadata); merr == nil {
				metaRaw = jsonbClean(b)
			}
		}

		var prevSev sql.NullString
		err := tx.QueryRow(`SELECT severity FROM passive_signals WHERE task_id=$1 AND rule_id=$2 AND host=$3 AND method=$4 AND url_template=$5`,
			s.TaskID, ruleID, host, method, tmpl).Scan(&prevSev)
		if err != nil && err != sql.ErrNoRows {
			return 0, err
		}

		_, err = tx.Exec(`
INSERT INTO passive_signals(
    task_id, rule_id, category, severity, host, method, url_template,
    title, detail, evidence_preview, exchange_id, metadata
)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb)
ON CONFLICT (task_id, rule_id, host, method, url_template) DO UPDATE SET
    hit_count        = passive_signals.hit_count + 1,
    last_seen_at     = now(),
    title            = EXCLUDED.title,
    detail           = CASE WHEN EXCLUDED.detail <> '' THEN EXCLUDED.detail ELSE passive_signals.detail END,
    evidence_preview = CASE WHEN EXCLUDED.evidence_preview <> '' THEN EXCLUDED.evidence_preview ELSE passive_signals.evidence_preview END,
    exchange_id      = CASE WHEN EXCLUDED.exchange_id <> '' THEN EXCLUDED.exchange_id ELSE passive_signals.exchange_id END,
    metadata         = CASE WHEN EXCLUDED.metadata <> '{}'::jsonb THEN EXCLUDED.metadata ELSE passive_signals.metadata END,
    severity         = CASE
        WHEN (CASE EXCLUDED.severity WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END)
           > (CASE passive_signals.severity WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END)
        THEN EXCLUDED.severity
        ELSE passive_signals.severity
    END`,
			s.TaskID, ruleID, cat, sev, host, method, tmpl,
			title, detail, preview, exID, string(metaRaw))
		if err != nil {
			return 0, err
		}

		isNew := !prevSev.Valid
		if isNew {
			inserted++
			if tmpl != "*" {
				distinctCounts[rk] = cnt + 1
			}
			if severityRank(sev) >= severityRank("medium") {
				changedMedHigh = true
			}
		} else if severityRank(sev) > severityRank(prevSev.String) && severityRank(sev) >= severityRank("medium") {
			changedMedHigh = true
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	if changedMedHigh {
		d.BumpGraphVersion()
	}
	return inserted, nil
}

// ListTaskPassiveSignals returns the highest-priority passive signals for a task.
func (d *DB) ListTaskPassiveSignals(taskID int64, minSeverity string, limit int) ([]PassiveSignal, error) {
	if d == nil || taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 || limit > 100 {
		limit = 15
	}
	minRank := severityRank(minSeverity)
	if minRank == 0 {
		minRank = severityRank("medium")
	}
	var allowed []string
	for _, sev := range []string{"high", "medium", "low", "info"} {
		if severityRank(sev) >= minRank {
			allowed = append(allowed, sev)
		}
	}

	rows, err := d.Query(`
SELECT id, task_id, rule_id, category, severity, host, method, url_template,
       title, detail, evidence_preview, exchange_id, metadata, hit_count, first_seen_at, last_seen_at
FROM passive_signals
WHERE task_id = $1 AND severity = ANY($2::text[])
ORDER BY (CASE severity WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END) DESC,
         hit_count DESC,
         last_seen_at DESC,
         id DESC
LIMIT $3`, taskID, fmt.Sprintf("{%s}", strings.Join(allowed, ",")), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []PassiveSignal
	for rows.Next() {
		var s PassiveSignal
		var metaRaw []byte
		if err := rows.Scan(
			&s.ID, &s.TaskID, &s.RuleID, &s.Category, &s.Severity, &s.Host, &s.Method, &s.URLTemplate,
			&s.Title, &s.Detail, &s.EvidencePreview, &s.ExchangeID, &metaRaw, &s.HitCount, &s.FirstSeenAt, &s.LastSeenAt,
		); err != nil {
			return nil, err
		}
		if len(metaRaw) > 0 && string(metaRaw) != "{}" {
			_ = json.Unmarshal(metaRaw, &s.Metadata)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ListActiveTaskScopesForRouting returns scope rows of live non-terminal tasks
// so the server's passive MITM bridge can perform fast in-memory host attribution.
func (d *DB) ListActiveTaskScopesForRouting() ([]ActiveTaskScopeEntry, error) {
	if d == nil {
		return nil, nil
	}
	rows, err := d.Query(`
SELECT ts.task_id, ts.kind, COALESCE(ts.domain, ''), COALESCE(ts.net::text, ''), COALESCE(ts.value, '')
FROM task_scope ts
JOIN tasks t ON t.id = ts.task_id
WHERE t.deleted_at IS NULL
  AND t.status NOT IN ('done', 'failed', 'timeout')
  AND ts.kind IN ('root_domain', 'subdomain', 'ip', 'cidr')
ORDER BY ts.task_id, ts.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ActiveTaskScopeEntry
	for rows.Next() {
		var row ActiveTaskScopeEntry
		if err := rows.Scan(&row.TaskID, &row.Kind, &row.Domain, &row.Net, &row.Value); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
