package db

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DBFinding is a row in the standalone findings table.
type DBFinding struct {
	TrafficCount          int
	EvidenceVersion       int64
	ReportEvidenceVersion int64
	TrafficBindings       []FindingTrafficBinding

	ID                  int64
	TaskID              *int64
	NodeID              *int64
	VulnClass           string
	Name                string
	Severity            string
	Summary             string
	Evidence            string
	Worker              string
	AssetIDs            []int64
	Status              string
	ReportState         string
	PoELevel            int
	VerificationStatus  string
	VerificationNote    string
	Report              string
	CreatedAt           time.Time
	TaskDescription     string
	Counterevidence     string
	ConfidenceRationale string
	PlaybookDocID       *int64
	PlaybookExportedAt  *time.Time
	PlaybookContentHash string
	OracleResult        json.RawMessage
}

const (
	FindingPending       = "pending"
	FindingInProgress    = "in_progress"
	FindingConfirmed     = "confirmed"
	FindingResolved      = "resolved"
	FindingFixed         = "fixed"
	FindingFalsePositive = "false_positive"
	FindingIgnored       = "ignored"
	FindingDuplicate     = "duplicate"
	FindingRiskAccepted  = "risk_accepted"
)

func ValidFindingStatus(s string) bool {
	switch s {
	case FindingPending, FindingInProgress, FindingConfirmed, FindingResolved, FindingFixed,
		FindingFalsePositive, FindingIgnored, FindingDuplicate, FindingRiskAccepted:
		return true
	}
	return false
}

const (
	FindingReportNone      = "none"
	FindingReportSubmitted = "submitted"
	FindingReportAccepted  = "accepted"
	FindingReportRejected  = "rejected"
	FindingReportDuplicate = "duplicate"
)

func ValidFindingReportState(s string) bool {
	switch s {
	case FindingReportNone, FindingReportSubmitted, FindingReportAccepted, FindingReportRejected, FindingReportDuplicate:
		return true
	}
	return false
}

const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
)

func ValidSeverity(s string) bool {
	switch s {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow:
		return true
	}
	return false
}

// AddFinding inserts a finding into the standalone findings table.
func (d *DB) AddFinding(taskID, nodeID int64, vulnclass, name, severity, summary, evidence, worker string, assetIDs []int64) (int64, error) {
	aidsJSON, _ := json.Marshal(assetIDs)
	if assetIDs == nil {
		aidsJSON = []byte("[]")
	}
	dedupKey := ComputeFindingFingerprint(vulnclass, name, summary, evidence, assetIDs, nil)
	return queryScalar[int64](d, `INSERT INTO findings (task_id, node_id, vulnclass, name, severity, summary, evidence, worker, asset_ids, dedup_key)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULLIF($10, '')) RETURNING id`,
		nullInt64(taskID), nullInt64(nodeID), vulnclass, name, severity, summary, evidence, worker, string(aidsJSON), dedupKey)
}

const findingSelectCols = `f.id, f.task_id, f.node_id, f.vulnclass, COALESCE(f.name, ''), f.severity, f.summary,
	f.evidence, f.worker, f.asset_ids, COALESCE(f.status, 'pending'), COALESCE(f.report_state, 'none'), f.created_at,
	COALESCE(t.description, '') AS task_description, f.evidence_version, f.report_evidence_version,
	f.poe_level, COALESCE(f.verification_status, 'unverified'), COALESCE(f.verification_note, ''),
	f.counterevidence, f.confidence_rationale,
	(SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id),
	f.playbook_doc_id, f.playbook_exported_at, COALESCE(f.playbook_content_hash, ''), COALESCE(f.oracle_result, '{}'::jsonb)`

func scanFindingRow(r rowScanner, withReport bool) (*DBFinding, error) {
	f := &DBFinding{}
	var aidsJSON string
	var oracleRaw []byte
	dest := []any{
		&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity,
		&f.Summary, &f.Evidence, &f.Worker, &aidsJSON, &f.Status, &f.ReportState, &f.CreatedAt,
		&f.TaskDescription, &f.EvidenceVersion, &f.ReportEvidenceVersion, &f.PoELevel,
		&f.VerificationStatus, &f.VerificationNote, &f.Counterevidence, &f.ConfidenceRationale,
		&f.TrafficCount, &f.PlaybookDocID, &f.PlaybookExportedAt, &f.PlaybookContentHash, &oracleRaw,
	}
	if withReport {
		dest = append(dest, &f.Report)
	}
	if err := r.Scan(dest...); err != nil {
		return nil, err
	}
	f.OracleResult = json.RawMessage(oracleRaw)
	_ = json.Unmarshal([]byte(aidsJSON), &f.AssetIDs)
	return f, nil
}

func scanFinding(r rowScanner) (*DBFinding, error)       { return scanFindingRow(r, false) }
func scanFindingReport(r rowScanner) (*DBFinding, error) { return scanFindingRow(r, true) }

// ListFindings returns findings newest-first, joined with task description.
func (d *DB) ListFindings(limit int) ([]*DBFinding, error) {
	if limit <= 0 {
		limit = 500
	}
	return querySlice(d, scanFinding, `SELECT `+findingSelectCols+` FROM findings f LEFT JOIN tasks t ON f.task_id = t.id ORDER BY f.created_at DESC LIMIT $1`, limit)
}

// FindingFilter narrows paginated findings queries.
type FindingFilter struct {
	Severity           string
	Status             string
	ReportState        string
	VerificationStatus string
	VulnClass          string
	TaskID             string
	Query              string
	Sort               string
	ExcludeQuarantined bool
	AssetScope         string

	assetIDs  []int64
	assetNone bool
	assetMiss bool
}

const FindingUnassignedTask = "__unassigned__"

func (f FindingFilter) where() (string, []any) {
	var conds []string
	var args []any
	add := func(col, val string) {
		if val != "" {
			args = append(args, val)
			conds = append(conds, fmt.Sprintf("f.%s = $%d", col, len(args)))
		}
	}
	add("severity", f.Severity)
	add("status", f.Status)
	add("report_state", f.ReportState)
	switch f.VerificationStatus {
	case "":
	case VerificationUnverified:
		conds = append(conds, "COALESCE(f.verification_status, 'unverified') IN ('unverified', 'not_assessed', 'blocked', '')")
	case VerificationFalsePositive:
		conds = append(conds, "(f.verification_status = 'false_positive' OR f.status = 'false_positive')")
	default:
		add("verification_status", f.VerificationStatus)
	}
	if f.ExcludeQuarantined && f.VerificationStatus == "" {
		conds = append(conds, "COALESCE(f.verification_status, 'unverified') NOT IN ('candidate', 'false_positive') AND COALESCE(f.status, 'pending') <> 'false_positive'")
	}
	add("vulnclass", f.VulnClass)
	if f.TaskID == FindingUnassignedTask {
		conds = append(conds, "(f.task_id IS NULL OR t.id IS NULL)")
	} else if tid, err := strconv.ParseInt(f.TaskID, 10, 64); err == nil && tid > 0 {
		args = append(args, tid)
		conds = append(conds, fmt.Sprintf("f.task_id = $%d", len(args)))
	}
	switch {
	case f.assetMiss:
		conds = append(conds, "FALSE")
	case f.assetNone:
		conds = append(conds, `(jsonb_array_length(COALESCE(f.asset_ids, '[]'::jsonb)) = 0 OR NOT EXISTS (SELECT 1 FROM jsonb_array_elements_text(f.asset_ids) e(v) JOIN assets a ON a.id = e.v::bigint))`)
	case len(f.assetIDs) > 0:
		args = append(args, assetIDContainments(f.assetIDs))
		conds = append(conds, fmt.Sprintf("f.asset_ids @> ANY($%d::jsonb[])", len(args)))
	}
	if query := strings.TrimSpace(f.Query); query != "" {
		escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(query)
		args = append(args, "%"+escaped+"%")
		p := fmt.Sprintf("$%d", len(args))
		conds = append(conds, fmt.Sprintf(`(COALESCE(f.name, '') ILIKE %s ESCAPE '\' OR f.vulnclass ILIKE %s ESCAPE '\' OR f.summary ILIKE %s ESCAPE '\' OR f.evidence ILIKE %s ESCAPE '\' OR COALESCE(f.report, '') ILIKE %s ESCAPE '\')`, p, p, p, p, p))
	}
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// ListFindingsPage returns one 1-based page of findings plus total count.
func (d *DB) ListFindingsPage(f FindingFilter, page, pageSize int) ([]*DBFinding, int, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	f, err := d.applyAssetScope(f)
	if err != nil {
		return nil, 0, err
	}
	where, args := f.where()
	total, err := queryScalar[int](d, `SELECT COUNT(*) FROM findings f LEFT JOIN tasks t ON f.task_id=t.id`+where, args...)
	if err != nil {
		return nil, 0, err
	}
	if total == 0 || page > (total-1)/pageSize+1 {
		return []*DBFinding{}, total, nil
	}
	order := "f.created_at DESC, f.id DESC"
	if f.Sort == "severity" {
		order = `CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.created_at DESC, f.id DESC`
	}
	pageArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	out, err := querySlice(d, scanFinding, fmt.Sprintf(`SELECT %s FROM findings f LEFT JOIN tasks t ON f.task_id = t.id%s ORDER BY %s LIMIT $%d OFFSET $%d`, findingSelectCols, where, order, len(args)+1, len(args)+2), pageArgs...)
	return out, total, err
}

// FindingGroup is one task-level bucket in the global findings view.
type FindingGroup struct {
	TaskID          *int64    `json:"task_id"`
	TaskName        string    `json:"task_name"`
	TaskDescription string    `json:"task_description"`
	TaskStatus      string    `json:"task_status"`
	Count           int       `json:"count"`
	Critical        int       `json:"critical"`
	High            int       `json:"high"`
	Medium          int       `json:"medium"`
	Low             int       `json:"low"`
	LastFoundAt     time.Time `json:"last_found_at"`
}

// ListFindingGroups returns a page of task groups plus groupTotal and findingTotal.
func (d *DB) ListFindingGroups(f FindingFilter, page, pageSize int) ([]FindingGroup, int, int, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 10
	}
	f, err := d.applyAssetScope(f)
	if err != nil {
		return nil, 0, 0, err
	}
	where, args := f.where()
	grouped := ` FROM findings f LEFT JOIN tasks t ON f.task_id=t.id` + where + ` GROUP BY t.id, t.name, t.description, t.status, t.paused, t.queued`
	var groupTotal, findingTotal int
	if err := d.QueryRow(`SELECT COUNT(*), COALESCE(SUM(finding_count),0) FROM (SELECT COUNT(*) AS finding_count`+grouped+`) grouped_findings`, args...).Scan(&groupTotal, &findingTotal); err != nil {
		return nil, 0, 0, err
	}
	if groupTotal == 0 || page > (groupTotal-1)/pageSize+1 {
		return []FindingGroup{}, groupTotal, findingTotal, nil
	}
	order := "MAX(f.created_at) DESC, t.id DESC NULLS LAST"
	if f.Sort == "severity" {
		order = `MAX(CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) DESC, MAX(f.created_at) DESC, t.id DESC NULLS LAST`
	}
	pageArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	groups, err := querySlice(d, func(r rowScanner) (FindingGroup, error) {
		var g FindingGroup
		var taskID sql.NullInt64
		err := r.Scan(&taskID, &g.TaskName, &g.TaskDescription, &g.TaskStatus, &g.Count, &g.Critical, &g.High, &g.Medium, &g.Low, &g.LastFoundAt)
		g.TaskID = nullPtrInt64(taskID)
		return g, err
	}, fmt.Sprintf(`SELECT t.id, COALESCE(t.name,''), COALESCE(t.description,''), COALESCE(
		CASE WHEN t.status IN ('done','failed','timeout') THEN t.status WHEN t.queued THEN 'queued' WHEN t.paused THEN 'paused' ELSE t.status END, ''),
		COUNT(*), COUNT(*) FILTER (WHERE f.severity='critical'), COUNT(*) FILTER (WHERE f.severity='high'),
		COUNT(*) FILTER (WHERE f.severity='medium'), COUNT(*) FILTER (WHERE f.severity='low'), MAX(f.created_at)%s
		ORDER BY %s LIMIT $%d OFFSET $%d`, grouped, order, len(args)+1, len(args)+2), pageArgs...)
	return nonNil(groups), groupTotal, findingTotal, err
}

var ErrFindingOriginUnavailable = errors.New("finding origin is no longer available")

// AddFindingFollowUpIntent atomically creates a priority-10 human intent from a live finding node.
func (s *ExplorationStore) AddFindingFollowUpIntent(findingID, findingNodeID int64, description string, audit Activity) (int64, Activity, error) {
	var intentID int64
	err := withTx(s.db, func(tx *sql.Tx) error {
		// Lock order: exploration_anchors -> tasks -> findings -> exploration_nodes.
		if err := execIgnore(tx, `LOCK TABLE exploration_anchors IN ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
		taskID, err := queryScalar[int64](tx, `SELECT id FROM tasks WHERE exploration_id=$1 FOR SHARE`, s.expID)
		if err == sql.ErrNoRows {
			return ErrFindingOriginUnavailable
		}
		if err != nil {
			return err
		}
		liveNodeID, err := queryScalar[int64](tx, `SELECT n.id FROM findings f
			JOIN exploration_nodes n ON n.id=f.node_id AND n.exploration_id=$3
			WHERE f.id=$1 AND f.node_id=$2 AND f.task_id=$4 AND n.kind='finding' FOR SHARE OF f, n`, findingID, findingNodeID, s.expID, taskID)
		if err == sql.ErrNoRows {
			return ErrFindingOriginUnavailable
		}
		if err != nil {
			return err
		}
		anchors, err := queryScalars[int64](tx, `SELECT asset_id FROM exploration_anchors WHERE node_id=$1 ORDER BY asset_id`, liveNodeID)
		if err != nil {
			return err
		}
		payload := map[string]any{"summary": description, "source_finding_id": findingID, "source_finding_node_id": liveNodeID}
		if len(anchors) > 0 {
			payload["asset_ids"] = anchors
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		if intentID, err = queryScalar[int64](tx, `INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin) VALUES ($1,'intent',$2,10,'open','human') RETURNING id`, s.expID, raw); err != nil {
			return err
		}
		if err := execIgnore(tx, `INSERT INTO exploration_anchors(node_id,asset_id) SELECT $1, asset_id FROM exploration_anchors WHERE node_id=$2 ON CONFLICT DO NOTHING`, intentID, liveNodeID); err != nil {
			return err
		}
		if err := execIgnore(tx, `INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) VALUES ($1,$2,$3,$4)`, s.expID, liveNodeID, RelDerivedFrom, intentID); err != nil {
			return err
		}
		audit.NodeID = &intentID
		if summary := strings.TrimSpace(audit.Summary); summary != "" {
			audit.Summary = fmt.Sprintf("%s #%d", summary, intentID)
		} else {
			audit.Summary = ""
		}
		if len(audit.Metadata) == 0 {
			audit.Metadata = json.RawMessage(`{}`)
		}
		return tx.QueryRow(`INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)
			VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),$7,NULLIF($8,''),NULLIF($9,''),$10,$11,$12,$13,$14) RETURNING id, created_at`,
			s.expID, audit.NodeID, utf8Clean(audit.Worker), utf8Clean(audit.Kind), utf8Clean(audit.Tool), utf8Clean(audit.ToolUseID), audit.IsError,
			utf8Clean(audit.Summary), utf8Clean(audit.Detail), audit.Metadata, audit.InputTokens, audit.OutputTokens, audit.CacheReadTokens, audit.CacheWriteTokens).
			Scan(&audit.ID, &audit.CreatedAt)
	})
	if err != nil {
		return 0, Activity{}, err
	}
	s.db.BumpGraphVersion()
	return intentID, audit, nil
}

// ListFindingsForExport returns full findings (including report) by ids or filter.
func (d *DB) ListFindingsForExport(f FindingFilter, ids []int64) ([]*DBFinding, error) {
	const order = `ORDER BY CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.created_at DESC`
	cols := findingSelectCols + `, COALESCE(f.report, '')`
	if len(ids) > 0 {
		return querySlice(d, scanFindingReport, `SELECT `+cols+` FROM findings f LEFT JOIN tasks t ON f.task_id = t.id WHERE f.id = ANY($1::bigint[]) `+order, ids)
	}
	scoped, err := d.applyAssetScope(f)
	if err != nil {
		return nil, err
	}
	where, args := scoped.where()
	return querySlice(d, scanFindingReport, `SELECT `+cols+` FROM findings f LEFT JOIN tasks t ON f.task_id = t.id`+where+` `+order, args...)
}

// FindingStats holds whole-table counts and filter options for the findings page.
type FindingStats struct {
	Total         int                 `json:"total"`
	Pending       int                 `json:"pending"`
	Submitted     int                 `json:"submitted"`
	Accepted      int                 `json:"accepted"`
	Critical      int                 `json:"critical"`
	High          int                 `json:"high"`
	Medium        int                 `json:"medium"`
	Low           int                 `json:"low"`
	Verified      int                 `json:"verified"`
	Candidate     int                 `json:"candidate"`
	NeedsReview   int                 `json:"needs_review"`
	Unverified    int                 `json:"unverified"`
	FalsePositive int                 `json:"false_positive"`
	VulnClasses   []string            `json:"vulnclasses"`
	Tasks         []FindingTaskOption `json:"tasks"`
}

// FindingTaskOption is one task entry in the findings page task filter.
type FindingTaskOption struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Count       int    `json:"count"`
}

func (d *DB) FindingStats() (*FindingStats, error) {
	st := &FindingStats{VulnClasses: []string{}, Tasks: []FindingTaskOption{}}
	if err := d.QueryRow(`SELECT COUNT(*),
		COUNT(*) FILTER (WHERE status = 'pending'), COUNT(*) FILTER (WHERE report_state = 'submitted'), COUNT(*) FILTER (WHERE report_state = 'accepted'),
		COUNT(*) FILTER (WHERE severity = 'critical'), COUNT(*) FILTER (WHERE severity = 'high'), COUNT(*) FILTER (WHERE severity = 'medium'), COUNT(*) FILTER (WHERE severity = 'low'),
		COUNT(*) FILTER (WHERE verification_status = 'verified'), COUNT(*) FILTER (WHERE verification_status = 'candidate'), COUNT(*) FILTER (WHERE verification_status = 'needs_review'),
		COUNT(*) FILTER (WHERE COALESCE(verification_status, 'unverified') IN ('unverified', 'not_assessed', 'blocked', '')),
		COUNT(*) FILTER (WHERE verification_status = 'false_positive' OR status = 'false_positive')
		FROM findings`).Scan(&st.Total, &st.Pending, &st.Submitted, &st.Accepted, &st.Critical, &st.High, &st.Medium, &st.Low,
		&st.Verified, &st.Candidate, &st.NeedsReview, &st.Unverified, &st.FalsePositive); err != nil {
		return nil, err
	}
	vcs, err := queryScalars[string](d, `SELECT DISTINCT vulnclass FROM findings WHERE vulnclass <> '' ORDER BY vulnclass`)
	if err != nil {
		return nil, err
	}
	tasks, err := querySlice(d, func(r rowScanner) (FindingTaskOption, error) {
		var opt FindingTaskOption
		return opt, r.Scan(&opt.ID, &opt.Name, &opt.Description, &opt.Count)
	}, `SELECT f.task_id, COALESCE(t.name, ''), COALESCE(t.description, ''), COUNT(*)
		FROM findings f LEFT JOIN tasks t ON f.task_id = t.id WHERE f.task_id IS NOT NULL
		GROUP BY f.task_id, t.name, t.description ORDER BY MAX(f.created_at) DESC`)
	if err != nil {
		return nil, err
	}
	st.Tasks = nonNil(tasks)
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	vcSet := make(map[string]bool, len(vcs))
	for _, vc := range vcs {
		vcSet[vc] = true
	}
	for _, agg := range archived {
		c := agg.FindingStats
		st.Total += c.Total
		st.Pending += c.Pending
		st.Submitted += c.Submitted
		st.Accepted += c.Accepted
		st.Critical += c.Critical
		st.High += c.High
		st.Medium += c.Medium
		st.Low += c.Low
		st.Verified += c.Verified
		st.Candidate += c.Candidate
		st.NeedsReview += c.NeedsReview
		st.Unverified += c.Unverified
		st.FalsePositive += c.FalsePositive
		for _, vc := range c.VulnClasses {
			if vc != "" {
				vcSet[vc] = true
			}
		}
	}
	for vc := range vcSet {
		st.VulnClasses = append(st.VulnClasses, vc)
	}
	sort.Strings(st.VulnClasses)
	return st, nil
}

// GetFinding returns a single finding row (with report), or nil if not found.
func (d *DB) GetFinding(id int64) (*DBFinding, error) {
	f, err := scanFindingReport(d.QueryRow(`SELECT `+findingSelectCols+`, COALESCE(f.report, '') FROM findings f LEFT JOIN tasks t ON f.task_id = t.id WHERE f.id = $1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return f, err
}

// DeleteFinding removes a finding row and its originating finding node.
func (d *DB) DeleteFinding(id int64) (n int64, err error) {
	err = d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		// Lock order: exploration_anchors -> tasks -> findings -> exploration_nodes.
		if err := execIgnore(tx, `LOCK TABLE exploration_anchors IN ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
		if err := LockFindingEvidenceTx(tx, id, nil); err != nil {
			if errors.Is(err, ErrFindingNotFound) {
				return nil
			}
			return err
		}
		nodeID, err := queryScalar[sql.NullInt64](tx, `DELETE FROM findings WHERE id=$1 RETURNING node_id`, id)
		if err != nil {
			return err
		}
		if nodeID.Valid {
			if err := execIgnore(tx, `DELETE FROM exploration_nodes WHERE id=$1 AND kind='finding'`, nodeID.Int64); err != nil {
				return err
			}
		}
		n = 1
		return nil
	})
	return
}

func (d *DB) DeleteFindingsByTask(taskID int64) (int64, error) {
	return execAffected(d, `DELETE FROM findings WHERE task_id=$1`, taskID)
}

func (d *DB) SetFindingStatus(id int64, status string) (int64, error) {
	return d.setFindingCol(id, "status", "status", status)
}

func (d *DB) SetFindingReportState(id int64, state string) (int64, error) {
	return d.setFindingCol(id, "report_state", "report_state", state)
}

func (d *DB) SetFindingPlaybookState(id int64, docID int64, exportedAt time.Time, contentHash string) error {
	return execIgnore(d, `UPDATE findings SET playbook_doc_id = $2, playbook_exported_at = $3, playbook_content_hash = $4 WHERE id = $1`, id, docID, exportedAt, contentHash)
}

func (d *DB) ClearFindingPlaybookState(id int64) error {
	return execIgnore(d, `UPDATE findings SET playbook_doc_id = NULL, playbook_exported_at = NULL, playbook_content_hash = '' WHERE id = $1`, id)
}

type FindingReportStateBatchResult struct {
	ID      int64  `json:"id"`
	From    string `json:"from,omitempty"`
	Found   bool   `json:"found"`
	Changed bool   `json:"changed"`
}

func (d *DB) SetFindingReportStates(ctx context.Context, ids []int64, state string) ([]FindingReportStateBatchResult, error) {
	out := make([]FindingReportStateBatchResult, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	order := sortedFindingIDIndices(ids)
	err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := lockFindingTasksShareTx(ctx, tx, ids); err != nil {
			return err
		}
		for _, idx := range order {
			id := ids[idx]
			from, found, changed, err := setFindingReportStateTx(ctx, tx, id, state)
			if err != nil {
				return err
			}
			out[idx] = FindingReportStateBatchResult{ID: id, From: from, Found: found, Changed: changed}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// lockFindingTasksShareTx enforces tasks -> findings -> exploration_nodes lock order.
func lockFindingTasksShareTx(ctx context.Context, tx *sql.Tx, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := querySliceCtx(ctx, tx, func(r rowScanner) (int64, error) {
		var id int64
		return id, r.Scan(&id)
	}, `SELECT id FROM tasks WHERE id IN (SELECT DISTINCT task_id FROM findings WHERE id = ANY($1::bigint[]) AND task_id IS NOT NULL) ORDER BY id FOR SHARE`, ids)
	return err
}

func sortedFindingIDIndices(ids []int64) []int {
	order := make([]int, len(ids))
	for i := range ids {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int {
		if c := cmp.Compare(ids[a], ids[b]); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	return order
}

func setFindingReportStateTx(ctx context.Context, tx *sql.Tx, id int64, state string) (from string, found, changed bool, err error) {
	var nodeID sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(report_state,'none'), node_id FROM findings WHERE id=$1 FOR UPDATE`, id).Scan(&from, &nodeID); err == sql.ErrNoRows {
		return "", false, false, nil
	} else if err != nil {
		return "", false, false, err
	}
	if from == state {
		return from, true, false, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET report_state=$2 WHERE id=$1`, id, state); err != nil {
		return from, true, false, err
	}
	if nodeID.Valid {
		if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET payload = jsonb_set(payload, '{report_state}', to_jsonb($1::text)) WHERE id = $2`, state, nodeID.Int64); err != nil {
			return from, true, false, err
		}
	}
	return from, true, true, nil
}

func (d *DB) SetFindingReportByNodeID(nodeID int64, report string) (int64, error) {
	return d.SetFindingReportVersionByNodeID(context.Background(), nodeID, report, nil)
}

func (d *DB) setFindingCol(id int64, col, jsonKey, val string) (int64, error) {
	nodeID, err := queryScalar[*int64](d, `UPDATE findings SET `+col+`=$1 WHERE id=$2 RETURNING node_id`, val, id)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if nodeID != nil {
		_, _ = d.Exec(`UPDATE exploration_nodes SET payload = jsonb_set(payload, '{`+jsonKey+`}', to_jsonb($1::text)) WHERE id = $2`, val, *nodeID)
	}
	return 1, nil
}

func (d *DB) SetFindingSeverity(id int64, severity string) (int64, error) {
	return d.setFindingCol(id, "severity", "severity", severity)
}

func (d *DB) SetFindingName(id int64, name string) (int64, error) {
	return d.setFindingCol(id, "name", "name", name)
}

func (d *DB) SetFindingVulnClass(id int64, vulnclass string) (int64, error) {
	return d.setFindingCol(id, "vulnclass", "vulnclass", vulnclass)
}

type FindingMeta struct {
	TrafficCount int
	ID           int64
	Status       string
	AssetIDs     []int64
}

type FindingQuality struct {
	FindingMeta
	PoeLevel              int
	VerificationStatus    string
	VerificationNote      string
	Counterevidence       string
	ConfidenceRationale   string
	Report                string
	EvidenceVersion       int64
	ReportEvidenceVersion int64
}

func (q FindingQuality) ReportStale() bool {
	return q.Report != "" && q.EvidenceVersion != q.ReportEvidenceVersion
}

func (a *AssetStore) FindingMetaByNodeID(taskID int64) (map[int64]FindingMeta, error) {
	return a.db.FindingMetaByNodeID(taskID)
}

const findingTrafficCountCol = `(SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=findings.id)`

func (d *DB) FindingMetaByNodeID(taskID int64) (map[int64]FindingMeta, error) {
	out := map[int64]FindingMeta{}
	if taskID <= 0 {
		return out, nil
	}
	type row struct {
		nid int64
		m   FindingMeta
	}
	items, err := querySlice(d, func(r rowScanner) (row, error) {
		var it row
		var aidsJSON string
		if err := r.Scan(&it.nid, &it.m.ID, &it.m.Status, &aidsJSON, &it.m.TrafficCount); err != nil {
			return it, err
		}
		_ = json.Unmarshal([]byte(aidsJSON), &it.m.AssetIDs)
		return it, nil
	}, `SELECT node_id, id, COALESCE(status,'pending'), asset_ids, `+findingTrafficCountCol+` FROM findings WHERE task_id=$1 AND node_id IS NOT NULL`, taskID)
	if err != nil {
		return out, err
	}
	for _, it := range items {
		out[it.nid] = it.m
	}
	return out, nil
}

func (d *DB) FindingQualityByNodeID(taskID int64) (map[int64]FindingQuality, error) {
	out := map[int64]FindingQuality{}
	if taskID <= 0 {
		return out, nil
	}
	type row struct {
		nid int64
		q   FindingQuality
	}
	items, err := querySlice(d, func(r rowScanner) (row, error) {
		var it row
		var aidsJSON string
		if err := r.Scan(&it.nid, &it.q.ID, &it.q.Status, &aidsJSON, &it.q.TrafficCount,
			&it.q.PoeLevel, &it.q.VerificationStatus, &it.q.VerificationNote, &it.q.Counterevidence, &it.q.ConfidenceRationale,
			&it.q.EvidenceVersion, &it.q.ReportEvidenceVersion, &it.q.Report); err != nil {
			return it, err
		}
		_ = json.Unmarshal([]byte(aidsJSON), &it.q.AssetIDs)
		return it, nil
	}, `SELECT node_id, id, COALESCE(status,'pending'), asset_ids, `+findingTrafficCountCol+`,
		COALESCE(poe_level,0), COALESCE(verification_status,'unverified'), COALESCE(verification_note,''), COALESCE(counterevidence,''), COALESCE(confidence_rationale,''),
		evidence_version, report_evidence_version, COALESCE(report,'')
		FROM findings WHERE task_id=$1 AND node_id IS NOT NULL`, taskID)
	if err != nil {
		return out, err
	}
	for _, it := range items {
		out[it.nid] = it.q
	}
	return out, nil
}
