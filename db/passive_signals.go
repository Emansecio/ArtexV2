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

// PassiveSignal represents a deduplicated passive security signal from MITM inspection.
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

// ActiveTaskScopeEntry describes one live task's scope row for MITM host attribution.
type ActiveTaskScopeEntry struct {
	TaskID int64
	Kind   string
	Domain string
	Net    string
	Value  string
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 5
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
	switch v := strings.ToLower(strings.TrimSpace(s)); v {
	case "high", "medium", "low":
		return v
	default:
		return "info"
	}
}

func clampPassiveText(s string, maxLen int) string {
	s = utf8Clean(strings.TrimSpace(s))
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}
	cut := maxLen
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// UpsertPassiveSignalsBatch deduplicates and stores passive signals with systemic rollup.
func (d *DB) UpsertPassiveSignalsBatch(signals []PassiveSignal) (int, error) {
	if d == nil || len(signals) == 0 {
		return 0, nil
	}
	type ruleHostKey struct {
		taskID       int64
		ruleID, host string
	}
	distinctCounts := make(map[ruleHostKey]int)
	changedMedHigh, inserted := false, 0
	if err := withTx(d, func(tx *sql.Tx) error {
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
			cat := firstNonEmpty(clampPassiveText(s.Category, 80), "passive")
			sev := normalizePassiveSeverity(s.Severity)
			method := strings.ToUpper(clampPassiveText(s.Method, 16))
			tmpl := clampPassiveText(s.URLTemplate, 256)
			detail := clampPassiveText(s.Detail, 800)
			preview := clampPassiveText(s.EvidencePreview, maxPassiveEvidencePreviewLen)
			exID := clampPassiveText(s.ExchangeID, 64)

			rk := ruleHostKey{s.TaskID, ruleID, host}
			cnt, cached := distinctCounts[rk]
			if !cached {
				var err error
				if cnt, err = queryScalar[int](tx, `SELECT count(*) FROM passive_signals WHERE task_id=$1 AND rule_id=$2 AND host=$3 AND url_template <> '*'`, s.TaskID, ruleID, host); err != nil {
					return err
				}
				distinctCounts[rk] = cnt
			}
			if cnt >= maxPassiveSignalsPerRuleHost && tmpl != "*" {
				var exists int
				err := tx.QueryRow(`SELECT 1 FROM passive_signals WHERE task_id=$1 AND rule_id=$2 AND host=$3 AND method=$4 AND url_template=$5`,
					s.TaskID, ruleID, host, method, tmpl).Scan(&exists)
				if err == sql.ErrNoRows {
					method, tmpl = "", "*"
					if !strings.Contains(strings.ToLower(title), "systemic") {
						title = clampPassiveText(title+" (systemic across multiple endpoints)", 240)
					}
				} else if err != nil {
					return err
				}
			}
			metaRaw := []byte("{}")
			if len(s.Metadata) > 0 {
				if b, err := json.Marshal(s.Metadata); err == nil {
					metaRaw = jsonbClean(b)
				}
			}
			var prevSev sql.NullString
			if err := tx.QueryRow(`SELECT severity FROM passive_signals WHERE task_id=$1 AND rule_id=$2 AND host=$3 AND method=$4 AND url_template=$5`,
				s.TaskID, ruleID, host, method, tmpl).Scan(&prevSev); err != nil && err != sql.ErrNoRows {
				return err
			}
			if err := execIgnore(tx, `
INSERT INTO passive_signals(task_id, rule_id, category, severity, host, method, url_template, title, detail, evidence_preview, exchange_id, metadata)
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
        THEN EXCLUDED.severity ELSE passive_signals.severity END`,
				s.TaskID, ruleID, cat, sev, host, method, tmpl, title, detail, preview, exID, string(metaRaw)); err != nil {
				return err
			}
			if !prevSev.Valid {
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
		return nil
	}); err != nil {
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
	if len(allowed) == 0 {
		return nil, nil
	}
	return querySlice(d, func(r rowScanner) (PassiveSignal, error) {
		var s PassiveSignal
		var metaRaw []byte
		if err := r.Scan(&s.ID, &s.TaskID, &s.RuleID, &s.Category, &s.Severity, &s.Host, &s.Method, &s.URLTemplate,
			&s.Title, &s.Detail, &s.EvidencePreview, &s.ExchangeID, &metaRaw, &s.HitCount, &s.FirstSeenAt, &s.LastSeenAt); err != nil {
			return s, err
		}
		if len(metaRaw) > 0 && string(metaRaw) != "{}" {
			_ = json.Unmarshal(metaRaw, &s.Metadata)
		}
		return s, nil
	}, `
SELECT id, task_id, rule_id, category, severity, host, method, url_template,
       title, detail, evidence_preview, exchange_id, metadata, hit_count, first_seen_at, last_seen_at
FROM passive_signals WHERE task_id = $1 AND severity = ANY($2::text[])
ORDER BY (CASE severity WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END) DESC,
         hit_count DESC, last_seen_at DESC, id DESC LIMIT $3`, taskID, fmt.Sprintf("{%s}", strings.Join(allowed, ",")), limit)
}

// ListTaskPassiveSignalsFiltered returns passive signals for a task filtered by
// optional host substring, category, and minimum severity.
func (d *DB) ListTaskPassiveSignalsFiltered(taskID int64, host, category, minSeverity string, limit int) ([]PassiveSignal, error) {
	if d == nil || taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	minRank := severityRank(minSeverity)
	if minRank == 0 {
		minRank = severityRank("low")
	}
	var allowed []string
	for _, sev := range []string{"high", "medium", "low", "info"} {
		if severityRank(sev) >= minRank {
			allowed = append(allowed, sev)
		}
	}
	if len(allowed) == 0 {
		return nil, nil
	}
	args := []any{taskID, fmt.Sprintf("{%s}", strings.Join(allowed, ","))}
	var where strings.Builder
	where.WriteString(`task_id = $1 AND severity = ANY($2::text[])`)
	if h := strings.TrimSpace(host); h != "" {
		args = append(args, "%"+strings.ToLower(h)+"%")
		where.WriteString(fmt.Sprintf(` AND LOWER(host) LIKE $%d`, len(args)))
	}
	if c := strings.TrimSpace(category); c != "" {
		args = append(args, strings.ToLower(c))
		where.WriteString(fmt.Sprintf(` AND LOWER(category) = $%d`, len(args)))
	}
	args = append(args, limit)
	query := fmt.Sprintf(`
SELECT id, task_id, rule_id, category, severity, host, method, url_template,
       title, detail, evidence_preview, exchange_id, metadata, hit_count, first_seen_at, last_seen_at
FROM passive_signals WHERE %s
ORDER BY (CASE severity WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END) DESC,
         hit_count DESC, last_seen_at DESC, id DESC LIMIT $%d`, where.String(), len(args))
	return querySlice(d, func(r rowScanner) (PassiveSignal, error) {
		var s PassiveSignal
		var metaRaw []byte
		if err := r.Scan(&s.ID, &s.TaskID, &s.RuleID, &s.Category, &s.Severity, &s.Host, &s.Method, &s.URLTemplate,
			&s.Title, &s.Detail, &s.EvidencePreview, &s.ExchangeID, &metaRaw, &s.HitCount, &s.FirstSeenAt, &s.LastSeenAt); err != nil {
			return s, err
		}
		if len(metaRaw) > 0 && string(metaRaw) != "{}" {
			_ = json.Unmarshal(metaRaw, &s.Metadata)
		}
		return s, nil
	}, query, args...)
}

// ListActiveTaskScopesForRouting returns scope rows of live non-terminal tasks.
func (d *DB) ListActiveTaskScopesForRouting() ([]ActiveTaskScopeEntry, error) {
	if d == nil {
		return nil, nil
	}
	return querySlice(d, func(r rowScanner) (ActiveTaskScopeEntry, error) {
		var row ActiveTaskScopeEntry
		return row, r.Scan(&row.TaskID, &row.Kind, &row.Domain, &row.Net, &row.Value)
	}, `
SELECT ts.task_id, ts.kind, COALESCE(ts.domain, ''), COALESCE(ts.net::text, ''), COALESCE(ts.value, '')
FROM task_scope ts JOIN tasks t ON t.id = ts.task_id
WHERE t.deleted_at IS NULL AND t.status NOT IN ('done', 'failed', 'timeout')
  AND ts.kind IN ('root_domain', 'subdomain', 'ip', 'cidr')
ORDER BY ts.task_id, ts.id`)
}
