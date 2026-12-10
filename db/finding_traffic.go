package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/notify"
)

var (
	ErrEvidenceConflict = errors.New("traffic evidence has changed, please refresh and retry")
	ErrFindingNotFound  = errors.New("finding does not exist")
	ErrEvidenceNotFound = errors.New("traffic evidence does not exist")
)

const findingEvidenceLockKey int64 = 7337741004

func (d *DB) WithEvidenceTx(ctx context.Context, fn func(*sql.Tx) error) error {
	err := withTxCtx(ctx, d, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, findingEvidenceLockKey); err != nil {
			return err
		}
		return fn(tx)
	})
	if err == nil {
		d.BumpGraphVersion()
	}
	return err
}

func (d *DB) WithEvidenceReadTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := d.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock_shared($1)`, findingEvidenceLockKey); err != nil {
		return err
	}
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

type TrafficRef struct {
	TrafficID string `json:"traffic_id"`
	Role      string `json:"role"`
	Note      string `json:"note"`
}

func NormalizeTrafficRefs(refs []TrafficRef) ([]TrafficRef, error) {
	out, seen := make([]TrafficRef, 0, len(refs)), map[string]bool{}
	for _, ref := range refs {
		if ref.TrafficID = strings.TrimSpace(ref.TrafficID); ref.TrafficID == "" {
			return nil, errors.New("traffic_id must not be empty")
		}
		if ref.Role == "" {
			ref.Role = "supporting"
		}
		if !ValidTrafficRole(ref.Role) {
			return nil, fmt.Errorf("invalid traffic role %q", ref.Role)
		}
		if !seen[ref.TrafficID] {
			out, seen[ref.TrafficID] = append(out, ref), true
		}
	}
	return out, nil
}

func ValidTrafficRole(role string) bool {
	return role == "baseline" || role == "proof" || role == "verification" || role == "supporting"
}

type TrafficEvidenceSnapshot struct {
	ID              string    `json:"id"`
	SourceTrafficID string    `json:"source_traffic_id"`
	CapturedAt      int64     `json:"captured_at"`
	URL             string    `json:"url"`
	Method          string    `json:"method"`
	Status          int       `json:"status"`
	ContentType     string    `json:"content_type"`
	ReqHead         string    `json:"req_head,omitempty"`
	RespHead        string    `json:"resp_head,omitempty"`
	ReqHash         string    `json:"req_hash"`
	RespHash        string    `json:"resp_hash"`
	ReqLen          int64     `json:"req_len"`
	RespLen         int64     `json:"resp_len"`
	Rewritten       bool      `json:"rewritten,omitempty"`
	RewriteRuleIDs  []int64   `json:"rewrite_rule_ids,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

type FindingTrafficBinding struct {
	ID         int64                   `json:"id,string"`
	FindingID  int64                   `json:"finding_id,string"`
	SnapshotID string                  `json:"snapshot_id"`
	Role       string                  `json:"role"`
	Note       string                  `json:"note"`
	Position   int                     `json:"position"`
	CreatedAt  time.Time               `json:"created_at"`
	Snapshot   TrafficEvidenceSnapshot `json:"snapshot"`
}

type FindingTraffic struct {
	FindingID     int64                   `json:"finding_id,string"`
	Version       int64                   `json:"version"`
	ReportVersion int64                   `json:"report_version"`
	Bindings      []FindingTrafficBinding `json:"bindings"`
}

type PreparedTrafficEvidence struct {
	Ref      TrafficRef
	Snapshot TrafficEvidenceSnapshot
}

func (s TrafficEvidenceSnapshot) Normalize() TrafficEvidenceSnapshot {
	s.SourceTrafficID, s.URL, s.Method = utf8Clean(s.SourceTrafficID), utf8Clean(s.URL), utf8Clean(s.Method)
	s.ContentType, s.ReqHead, s.RespHead = utf8Clean(s.ContentType), utf8Clean(s.ReqHead), utf8Clean(s.RespHead)
	return s
}

func TrafficSnapshotID(snapshot TrafficEvidenceSnapshot) string {
	snapshot = snapshot.Normalize()
	snapshot.ID, snapshot.CreatedAt, snapshot.Rewritten, snapshot.RewriteRuleIDs = "", time.Time{}, false, nil
	raw, _ := json.Marshal(snapshot)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func sortedUniqueInt64(ids []int64) []int64 {
	if len(ids) == 0 {
		return nil
	}
	out := slices.Clone(ids)
	slices.Sort(out)
	return slices.Compact(out)
}

func formatBigintArray(ids []int64) string {
	ids = sortedUniqueInt64(ids)
	if len(ids) == 0 {
		return "{}"
	}
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = strconv.FormatInt(id, 10)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// LockTaskEvidenceTx serializes evidence writes with archive queueing in exploration_anchors -> tasks lock order.
func LockTaskEvidenceTx(tx *sql.Tx, taskID int64) error {
	if taskID == 0 {
		return nil
	}
	if err := execIgnore(tx, `LOCK TABLE exploration_anchors IN ROW EXCLUSIVE MODE`); err != nil {
		return err
	}
	deleted, err := queryScalar[sql.NullTime](tx, `SELECT deleted_at FROM tasks WHERE id=$1 FOR UPDATE`, taskID)
	if err != nil {
		return err
	}
	if deleted.Valid {
		return ErrTaskArchiveState
	}
	state, err := queryScalar[string](tx, `SELECT state FROM task_archives WHERE task_id=$1`, taskID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil && state != ArchiveFailed {
		return ErrTaskArchiveState
	}
	return nil
}

func LockFindingEvidenceTx(tx *sql.Tx, findingID int64, version *int64) error {
	taskID, err := queryScalar[sql.NullInt64](tx, `SELECT task_id FROM findings WHERE id=$1`, findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrFindingNotFound
	}
	if err != nil {
		return err
	}
	if err := LockTaskEvidenceTx(tx, taskID.Int64); err != nil {
		return err
	}
	current, err := queryScalar[int64](tx, `SELECT evidence_version FROM findings WHERE id=$1 FOR UPDATE`, findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrFindingNotFound
	}
	if err != nil {
		return err
	}
	if version != nil && *version != current {
		return ErrEvidenceConflict
	}
	return nil
}

func InsertEvidenceSnapshotTx(tx *sql.Tx, s TrafficEvidenceSnapshot) error {
	if s.ID != TrafficSnapshotID(s) {
		return errors.New("evidence snapshot metadata hash mismatch")
	}
	id := s.ID
	s = s.Normalize()
	s.ID = id
	if s.CreatedAt.IsZero() {
		s.CreatedAt = time.Now().UTC()
	}
	reqHead, err := sealSecret(colEvReqHead, s.ReqHead)
	if err != nil {
		return err
	}
	respHead, err := sealSecret(colEvRespHead, s.RespHead)
	if err != nil {
		return err
	}
	return execIgnore(tx, `INSERT INTO traffic_evidence_snapshots(id,source_traffic_id,captured_at,url,method,status,content_type,req_head,resp_head,req_hash,resp_hash,req_len,resp_len,created_at,rewritten,rewrite_rule_ids)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16::bigint[]) ON CONFLICT(id) DO NOTHING`,
		s.ID, s.SourceTrafficID, s.CapturedAt, s.URL, s.Method, s.Status, s.ContentType, reqHead, respHead, s.ReqHash, s.RespHash, s.ReqLen, s.RespLen, s.CreatedAt, s.Rewritten, formatBigintArray(s.RewriteRuleIDs))
}

func (s *TrafficEvidenceSnapshot) openHeads() (err error) {
	if s.ReqHead, err = openSecret(colEvReqHead, s.ReqHead); err != nil {
		return err
	}
	s.RespHead, err = openSecret(colEvRespHead, s.RespHead)
	return err
}

func AddFindingTrafficTx(tx *sql.Tx, findingID int64, prepared []PreparedTrafficEvidence) error {
	position, err := queryScalar[int](tx, `SELECT COALESCE(MAX(position)+1,0) FROM finding_traffic_bindings WHERE finding_id=$1`, findingID)
	if err != nil {
		return err
	}
	changed := false
	for _, item := range prepared {
		if err := InsertEvidenceSnapshotTx(tx, item.Snapshot); err != nil {
			return err
		}
		if err := execIgnore(tx, `UPDATE traffic_evidence_snapshots SET unreferenced_at=NULL WHERE id=$1`, item.Snapshot.ID); err != nil {
			return err
		}
		n, err := execAffected(tx, `INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,note,position) VALUES($1,$2,$3,$4,$5) ON CONFLICT(finding_id,snapshot_id) DO NOTHING`,
			findingID, item.Snapshot.ID, item.Ref.Role, item.Ref.Note, position)
		if err != nil {
			return err
		}
		if n > 0 {
			changed = true
			position++
		}
	}
	if changed {
		return bumpEvidenceVersionTx(tx, findingID)
	}
	return nil
}

func bumpEvidenceVersionTx(tx *sql.Tx, findingID int64) error {
	return execIgnore(tx, `UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, findingID)
}

func FindingTrafficTx(tx *sql.Tx, findingID int64) (*FindingTraffic, error) {
	out := &FindingTraffic{FindingID: findingID}
	if err := tx.QueryRow(`SELECT evidence_version,report_evidence_version FROM findings WHERE id=$1`, findingID).Scan(&out.Version, &out.ReportVersion); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrFindingNotFound
	} else if err != nil {
		return nil, err
	}
	bindings, err := querySlice(tx, func(r rowScanner) (FindingTrafficBinding, error) {
		var b FindingTrafficBinding
		var raw []byte
		if err := r.Scan(&b.ID, &b.FindingID, &b.SnapshotID, &b.Role, &b.Note, &b.Position, &b.CreatedAt, &raw); err != nil {
			return b, err
		}
		if err := json.Unmarshal(raw, &b.Snapshot); err != nil {
			return b, err
		}
		return b, b.Snapshot.openHeads()
	}, `SELECT b.id,b.finding_id,b.snapshot_id,b.role,b.note,b.position,b.created_at,to_jsonb(s)
		FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=$1 ORDER BY b.position,b.id`, findingID)
	if err != nil {
		return nil, err
	}
	out.Bindings = nonNil(bindings)
	return out, nil
}

func (d *DB) GetFindingTraffic(ctx context.Context, findingID int64) (out *FindingTraffic, err error) {
	err = d.WithEvidenceReadTx(ctx, func(tx *sql.Tx) error { var e error; out, e = FindingTrafficTx(tx, findingID); return e })
	return
}

// FindingWithTraffic pairs a task finding with its anchored assets and decrypted traffic bindings.
type FindingWithTraffic struct {
	ID                 int64                   `json:"id"`
	NodeID             *int64                  `json:"node_id,omitempty"`
	TaskID             int64                   `json:"task_id"`
	VulnClass          string                  `json:"vulnclass"`
	Name               string                  `json:"name"`
	Severity           string                  `json:"severity"`
	Status             string                  `json:"status"`
	ReportState        string                  `json:"report_state"`
	VerificationStatus string                  `json:"verification_status"`
	Summary            string                  `json:"summary"`
	Evidence           string                  `json:"evidence"`
	AssetIDs           []int64                 `json:"asset_ids"`
	Bindings           []FindingTrafficBinding `json:"bindings"`
}

// ListTaskFindingsWithTraffic loads all non-false_positive/non-duplicate verified or
// needs_review findings for taskID along with their AssetIDs and decrypted
// TrafficEvidenceSnapshots in two queries.
func (d *DB) ListTaskFindingsWithTraffic(ctx context.Context, taskID int64) ([]FindingWithTraffic, error) {
	if taskID <= 0 {
		return []FindingWithTraffic{}, nil
	}
	var out []FindingWithTraffic
	err := d.WithEvidenceReadTx(ctx, func(tx *sql.Tx) error {
		items, err := querySliceCtx(ctx, tx, func(r rowScanner) (FindingWithTraffic, error) {
			var f FindingWithTraffic
			var nodeID sql.NullInt64
			var aidsJSON string
			if err := r.Scan(
				&f.ID, &nodeID, &f.TaskID, &f.VulnClass, &f.Name, &f.Severity,
				&f.Status, &f.ReportState, &f.VerificationStatus, &f.Summary, &f.Evidence, &aidsJSON,
			); err != nil {
				return f, err
			}
			if nodeID.Valid {
				v := nodeID.Int64
				f.NodeID = &v
			}
			_ = json.Unmarshal([]byte(aidsJSON), &f.AssetIDs)
			f.AssetIDs = nonNil(f.AssetIDs)
			f.Bindings = []FindingTrafficBinding{}
			return f, nil
		}, `SELECT f.id, f.node_id, COALESCE(f.task_id,0), f.vulnclass, COALESCE(f.name,''), f.severity,
			COALESCE(f.status,'pending'), COALESCE(f.report_state,'none'), COALESCE(f.verification_status,'unverified'),
			f.summary, f.evidence, COALESCE(f.asset_ids::text,'[]')
		FROM findings f
		WHERE f.task_id=$1
		  AND COALESCE(f.status,'pending') NOT IN ('false_positive','duplicate')
		  AND COALESCE(f.report_state,'none') <> 'duplicate'
		  AND COALESCE(f.verification_status,'unverified') IN ('verified','needs_review')
		ORDER BY f.id ASC`, taskID)
		if err != nil {
			return err
		}
		if len(items) == 0 {
			out = []FindingWithTraffic{}
			return nil
		}
		ids := make([]int64, len(items))
		byID := make(map[int64]int, len(items))
		for i := range items {
			ids[i] = items[i].ID
			byID[items[i].ID] = i
		}
		bindings, err := querySliceCtx(ctx, tx, func(r rowScanner) (FindingTrafficBinding, error) {
			var b FindingTrafficBinding
			var raw []byte
			if err := r.Scan(&b.ID, &b.FindingID, &b.SnapshotID, &b.Role, &b.Note, &b.Position, &b.CreatedAt, &raw); err != nil {
				return b, err
			}
			if err := json.Unmarshal(raw, &b.Snapshot); err != nil {
				return b, err
			}
			return b, b.Snapshot.openHeads()
		}, `SELECT b.id, b.finding_id, b.snapshot_id, b.role, b.note, b.position, b.created_at, to_jsonb(s)
		FROM finding_traffic_bindings b
		JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id
		WHERE b.finding_id = ANY($1::bigint[])
		ORDER BY b.finding_id, b.position, b.id`, formatBigintArray(ids))
		if err != nil {
			return err
		}
		for _, b := range bindings {
			if idx, ok := byID[b.FindingID]; ok {
				items[idx].Bindings = append(items[idx].Bindings, b)
			}
		}
		out = items
		return nil
	})
	if err != nil {
		return nil, err
	}
	return nonNil(out), nil
}

func (d *DB) EditFindingTraffic(ctx context.Context, findingID, bindingID, version int64, role, note *string, remove bool, order []int64) error {
	if role != nil && !ValidTrafficRole(*role) {
		return errors.New("invalid traffic role")
	}
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockFindingEvidenceTx(tx, findingID, &version); err != nil {
			return err
		}
		if order != nil {
			current, err := FindingTrafficTx(tx, findingID)
			if err != nil {
				return err
			}
			if len(order) != len(current.Bindings) {
				return ErrEvidenceConflict
			}
			ids := make(map[int64]bool, len(current.Bindings))
			for _, b := range current.Bindings {
				ids[b.ID] = true
			}
			for pos, id := range order {
				if !ids[id] {
					return ErrEvidenceConflict
				}
				delete(ids, id)
				if err := execIgnore(tx, `UPDATE finding_traffic_bindings SET position=$1 WHERE finding_id=$2 AND id=$3`, pos, findingID, id); err != nil {
					return err
				}
			}
		} else {
			var n int64
			var err error
			if remove {
				n, err = execAffected(tx, `DELETE FROM finding_traffic_bindings WHERE finding_id=$1 AND id=$2`, findingID, bindingID)
			} else {
				n, err = execAffected(tx, `UPDATE finding_traffic_bindings SET role=COALESCE($3,role),note=COALESCE($4,note) WHERE finding_id=$1 AND id=$2`, findingID, bindingID, role, note)
			}
			if err != nil {
				return err
			}
			if n == 0 {
				return ErrEvidenceNotFound
			}
		}
		return bumpEvidenceVersionTx(tx, findingID)
	})
}

type RecordFindingInput struct {
	TaskID, ExplorationID, IntentID                      int64
	VulnClass, Name, Severity, Summary, Evidence, Worker string
	Counterevidence, ConfidenceRationale                 string
	InitialVerificationStatus                            string
	AssetIDs                                             []int64
}

type RecordedFinding struct {
	FindingID           int64           `json:"finding_id,string"`
	NodeID              int64           `json:"finding_node_id,string"`
	MergedIntoFindingID int64           `json:"merged_into_finding_id,omitempty,string"`
	Traffic             *FindingTraffic `json:"traffic"`
}

func RecordFindingTx(ctx context.Context, tx *sql.Tx, in RecordFindingInput, prepared []PreparedTrafficEvidence) (*RecordedFinding, error) {
	in.VulnClass, in.Name, in.Severity = utf8Clean(in.VulnClass), utf8Clean(in.Name), utf8Clean(in.Severity)
	in.Summary, in.Evidence, in.Worker = utf8Clean(in.Summary), utf8Clean(in.Evidence), utf8Clean(in.Worker)
	in.Counterevidence, in.ConfidenceRationale = utf8Clean(in.Counterevidence), utf8Clean(in.ConfidenceRationale)

	// Lock order: exploration_anchors ROW EXCLUSIVE before tasks FOR UPDATE.
	if len(in.AssetIDs) > 0 {
		if err := execIgnore(tx, `LOCK TABLE exploration_anchors IN ROW EXCLUSIVE MODE`); err != nil {
			return nil, err
		}
	}
	if err := LockTaskEvidenceTx(tx, in.TaskID); err != nil {
		return nil, err
	}
	if in.TaskID > 0 {
		expID, err := queryScalar[int64](tx, `SELECT exploration_id FROM tasks WHERE id=$1`, in.TaskID)
		if err != nil {
			return nil, err
		}
		if expID != in.ExplorationID {
			return nil, errors.New("the finding's task does not match the exploration record")
		}
	}
	if in.IntentID > 0 {
		ok, err := queryScalar[bool](tx, `SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent')`, in.IntentID, in.ExplorationID)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, errors.New("intent_id must be an intent of this task (intents of associated tasks are read-only)")
		}
	}
	// Structural deduplication at creation time: if an active finding in this task
	// shares the same canonical fingerprint (vulnclass + host/template path + param),
	// merge new evidence and traffic refs into the existing finding instead of
	// spawning duplicate candidates and redundant verifiers.
	if in.TaskID > 0 {
		var prepURLs []string
		for _, p := range prepared {
			if u := strings.TrimSpace(p.Snapshot.URL); u != "" {
				prepURLs = append(prepURLs, u)
			}
		}
		if fp := ComputeFindingFingerprint(in.VulnClass, in.Name, in.Summary, in.Evidence, in.AssetIDs, prepURLs); fp != "" {
			dup, derr := findDuplicateActiveFindingTx(tx, in.TaskID, fp)
			if derr != nil {
				return nil, derr
			}
			if dup != nil {
				if err := AddFindingTrafficTx(tx, dup.ID, prepared); err != nil {
					return nil, err
				}
				newEv := strings.TrimSpace(in.Evidence)
				if newEv != "" && !strings.Contains(dup.Evidence, newEv) {
					mergedEv := dup.Evidence
					if strings.TrimSpace(mergedEv) != "" {
						mergedEv += "\n\n---\n[Merged additional evidence by " + in.Worker + "]:\n" + newEv
					} else {
						mergedEv = newEv
					}
					if err := execIgnore(tx, `UPDATE findings SET evidence=$2, evidence_version=evidence_version+1 WHERE id=$1`, dup.ID, mergedEv); err != nil {
						return nil, err
					}
				} else if len(prepared) > 0 {
					_ = execIgnore(tx, `UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, dup.ID)
				}
				if in.IntentID > 0 && dup.NodeID > 0 {
					_ = execIgnore(tx, `INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, in.ExplorationID, in.IntentID, RelYields, dup.NodeID)
				}
				tr, terr := FindingTrafficTx(tx, dup.ID)
				if terr != nil {
					return nil, terr
				}
				return &RecordedFinding{
					FindingID:           dup.ID,
					NodeID:              dup.NodeID,
					MergedIntoFindingID: dup.ID,
					Traffic:             tr,
				}, nil
			}
		}
	}
	payload, _ := json.Marshal(map[string]any{"vulnclass": in.VulnClass, "name": in.Name, "severity": in.Severity, "summary": in.Summary, "evidence": map[string]any{"by": in.Worker, "poc": in.Evidence}})
	out := &RecordedFinding{}
	var err error
	if out.NodeID, err = queryScalar[int64](tx, `INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin) VALUES($1,'finding',$2,9,'confirmed',$3) RETURNING id`, in.ExplorationID, string(jsonbClean(payload)), in.Worker); err != nil {
		return nil, err
	}
	for _, asset := range in.AssetIDs {
		if err := execIgnore(tx, `INSERT INTO exploration_anchors(node_id,asset_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, out.NodeID, asset); err != nil {
			return nil, err
		}
	}
	if in.IntentID > 0 {
		if err := execIgnore(tx, `INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) VALUES($1,$2,$3,$4)`, in.ExplorationID, in.IntentID, RelYields, out.NodeID); err != nil {
			return nil, err
		}
	}
	assets := nonNil(in.AssetIDs)
	raw, _ := json.Marshal(assets)
	initialVerif := strings.TrimSpace(in.InitialVerificationStatus)
	if initialVerif == "" {
		initialVerif = VerificationUnverified
	}
	if !ValidVerificationStatus(initialVerif) {
		return nil, fmt.Errorf("invalid initial verification status %q", initialVerif)
	}
	if out.FindingID, err = queryScalar[int64](tx, `INSERT INTO findings(task_id,node_id,vulnclass,name,severity,summary,evidence,worker,asset_ids,counterevidence,confidence_rationale,verification_status)
		VALUES(NULLIF($1,0),$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id`,
		in.TaskID, out.NodeID, in.VulnClass, in.Name, in.Severity, in.Summary, in.Evidence, in.Worker, string(raw), in.Counterevidence, in.ConfidenceRationale, initialVerif); err != nil {
		return nil, err
	}
	if initialVerif != VerificationCandidate {
		RecordNotificationEventTx(ctx, tx, notify.EventFindingCreated, out.FindingID, notify.Snapshot{
			Kind: notify.EventFindingCreated, FindingID: out.FindingID, TaskID: in.TaskID,
			VulnClass: in.VulnClass, Name: in.Name, Severity: in.Severity, Summary: in.Summary, AssetIDs: assets,
		})
	}
	if err := AddFindingTrafficTx(tx, out.FindingID, prepared); err != nil {
		return nil, err
	}
	out.Traffic, err = FindingTrafficTx(tx, out.FindingID)
	return out, err
}

func (s *ExplorationStore) RecordFinding(ctx context.Context, in RecordFindingInput) (out *RecordedFinding, err error) {
	in.ExplorationID = s.expID
	err = s.db.WithEvidenceTx(ctx, func(tx *sql.Tx) error { var e error; out, e = RecordFindingTx(ctx, tx, in, nil); return e })
	return
}

func (d *DB) FindingIDByNodeID(nodeID int64) (int64, error) {
	return queryScalar[int64](d, `SELECT id FROM findings WHERE node_id=$1`, nodeID)
}

func (s *ExplorationStore) PopulateFindingTrafficIDs(nodes []*Node) error {
	byID := map[int64]*Node{}
	var ids []int64
	for _, n := range nodes {
		if n != nil && n.Kind == KindFinding && byID[n.ID] == nil {
			byID[n.ID] = n
			ids = append(ids, n.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	type row struct {
		findingID, nodeID int64
		count             int
	}
	items, err := querySlice(s.db, func(r rowScanner) (row, error) {
		var x row
		return x, r.Scan(&x.findingID, &x.nodeID, &x.count)
	}, `SELECT f.id,f.node_id,(SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id) FROM findings f WHERE f.node_id = ANY($1::bigint[])`, ids)
	if err != nil {
		return err
	}
	for _, x := range items {
		n := byID[x.nodeID]
		n.FindingID, n.FindingNodeID, n.TrafficCount = x.findingID, x.nodeID, x.count
	}
	return nil
}

func (d *DB) SetFindingReportVersionByNodeID(ctx context.Context, nodeID int64, report string, version *int64) (n int64, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		id, err := queryScalar[int64](tx, `SELECT id FROM findings WHERE node_id=$1`, nodeID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := LockFindingEvidenceTx(tx, id, version); err != nil {
			return err
		}
		n, err = execAffected(tx, `UPDATE findings SET report=$2,report_evidence_version=COALESCE($3::bigint,CASE WHEN evidence_version=0 THEN 0 ELSE -1 END) WHERE id=$1`, id, report, version)
		return err
	})
	return
}
