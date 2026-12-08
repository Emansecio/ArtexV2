package db

import (
	"database/sql"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	MaxTaskAssetMutationCount = 100
	MaxTaskAssetSummaryRunes  = 500
	defaultTaskAssetSource    = "system"
	manualTaskScopeSummary    = "manually added on the test assets page"
)

var (
	ErrTaskAssetInvalid       = errors.New("invalid task asset association")
	ErrTaskAssetTaskNotFound  = errors.New("task not found")
	ErrTaskAssetAssetNotFound = errors.New("asset not found")
)

type TaskAssetMutation struct {
	Requested int `json:"requested"`
	Attached  int `json:"attached"`
	Existing  int `json:"existing"`
}

type TaskAssetScopeMutation struct {
	Requested      int `json:"requested"`
	AssetsLinked   int `json:"assets_linked"`
	AssetsExisting int `json:"assets_existing"`
	ScopesAdded    int `json:"scopes_added"`
	ScopesExisting int `json:"scopes_existing"`
}

type IntentAsset struct {
	IntentID      int64  `json:"intent_id"`
	AssetID       int64  `json:"asset_id"`
	Type          string `json:"type"`
	Label         string `json:"label"`
	Source        string `json:"source"`
	SourceSummary string `json:"source_summary"`
	SourceNodeID  *int64 `json:"source_node_id,omitempty"`
	SourceTaskID  int64  `json:"source_task_id"`
	Inherited     bool   `json:"inherited"`
}

func normalizeTaskAssetIDs(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, fmt.Errorf("%w: asset_ids is required", ErrTaskAssetInvalid)
	}
	seen, out := make(map[int64]struct{}, len(ids)), make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("%w: asset id must be positive", ErrTaskAssetInvalid)
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
			if len(out) > MaxTaskAssetMutationCount {
				return nil, fmt.Errorf("%w: at most %d assets per request", ErrTaskAssetInvalid, MaxTaskAssetMutationCount)
			}
		}
	}
	return out, nil
}

func normalizeTaskAssetSource(source, summary string) (string, string, error) {
	if source = strings.TrimSpace(strings.ToLower(source)); source == "" {
		source = defaultTaskAssetSource
	}
	if summary = strings.TrimSpace(summary); utf8.RuneCountInString(summary) > MaxTaskAssetSummaryRunes {
		return "", "", fmt.Errorf("%w: source summary exceeds %d characters", ErrTaskAssetInvalid, MaxTaskAssetSummaryRunes)
	}
	return source, summary, nil
}

func (s *AssetStore) SetTaskAssetSource(taskID, assetID int64, source, summary string, sourceNodeID *int64) error {
	if taskID <= 0 || assetID <= 0 {
		return fmt.Errorf("%w: task and asset ids must be positive", ErrTaskAssetInvalid)
	}
	source, summary, err := normalizeTaskAssetSource(source, summary)
	if err != nil {
		return err
	}
	var q execer = s.db
	if s.tx != nil {
		q = s.tx
	}
	n, err := execAffected(q, `INSERT INTO task_asset_links(task_id, asset_id, source, source_summary, source_node_id)
		SELECT task.id, asset.id, $3, $4, $5 FROM tasks task JOIN assets asset ON asset.id=$2 AND task.id=ANY(asset.task_ids)
		WHERE task.id=$1 AND task.deleted_at IS NULL
		ON CONFLICT (task_id, asset_id) DO UPDATE SET source=EXCLUDED.source, source_summary=EXCLUDED.source_summary, source_node_id=COALESCE(EXCLUDED.source_node_id, task_asset_links.source_node_id)`,
		taskID, assetID, source, summary, sourceNodeID)
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%w: task or asset association does not exist", ErrTaskAssetInvalid)
	}
	return nil
}

func (s *AssetStore) RegisterTaskAssetScopes(taskID int64, inputs []ScopeInput) (TaskAssetScopeMutation, error) {
	mutation := TaskAssetScopeMutation{Requested: len(inputs)}
	if taskID <= 0 {
		return mutation, fmt.Errorf("%w: task id must be positive", ErrTaskAssetInvalid)
	}
	if len(inputs) == 0 {
		return mutation, fmt.Errorf("%w: scope is required", ErrTaskAssetInvalid)
	}
	if err := ValidateCompanyScopeInputBounds(inputs); err != nil {
		return mutation, fmt.Errorf("%w: %v", ErrTaskAssetInvalid, err)
	}
	parsed := make([]ParsedScope, 0, len(inputs))
	for i, input := range inputs {
		rule, err := ParseScopeInput(input)
		if err != nil {
			return mutation, fmt.Errorf("%w: scope entry %d is invalid: %v", ErrTaskAssetInvalid, i+1, err)
		}
		parsed = append(parsed, rule)
	}
	if err := validateParsedScopeBounds(parsed); err != nil {
		return mutation, fmt.Errorf("%w: %v", ErrTaskAssetInvalid, err)
	}
	// Canonical lock order: domain -> ip -> other kinds, then normalized key.
	kindOrd := map[string]int{"domain": 0, "ip": 1, "cidr": 2, "icp": 3, "keyword": 4}
	sortKey := func(r ParsedScope) string {
		switch r.Kind {
		case "domain":
			return r.Domain
		case "ip":
			if ip, _, err := net.ParseCIDR(r.Net); err == nil {
				return ip.String()
			}
			return r.Net
		case "cidr":
			return r.Net
		default:
			return r.Value
		}
	}
	sort.SliceStable(parsed, func(i, j int) bool {
		oi, okI := kindOrd[parsed[i].Kind]
		if !okI {
			oi = 5
		}
		oj, okJ := kindOrd[parsed[j].Kind]
		if !okJ {
			oj = 5
		}
		if oi != oj {
			return oi < oj
		}
		if ki, kj := sortKey(parsed[i]), sortKey(parsed[j]); ki != kj {
			return ki < kj
		}
		return parsed[i].Raw < parsed[j].Raw
	})

	err := withTx(s.db, func(tx *sql.Tx) error {
		if err := lockCompanyScopeRead(tx); err != nil {
			return err
		}
		exists, err := queryScalar[bool](tx, `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, taskID)
		if err != nil {
			return err
		}
		if !exists {
			return ErrTaskAssetTaskNotFound
		}
		scoped := &AssetStore{db: s.db, company: s.company, tx: tx}
		for _, rule := range parsed {
			taskScope := TaskScope{TaskID: taskID, Source: "manual", Reason: manualTaskScopeSummary}
			var assetID int64
			switch rule.Kind {
			case "domain", "ip":
				var alreadyLinked bool
				if rule.Kind == "domain" {
					taskScope.Kind, taskScope.Domain = "root_domain", rule.Domain
					if err := tx.QueryRow(`SELECT id, $2=ANY(task_ids) FROM assets WHERE type='root_domain' AND domain=$1`, rule.Domain, taskID).Scan(&assetID, &alreadyLinked); err != nil && !errors.Is(err, sql.ErrNoRows) {
						return err
					}
					if assetID, err = scoped.UpsertRootDomain(UpsertRootDomainReq{Domain: rule.Domain, TaskID: taskID}); err != nil {
						return err
					}
				} else {
					taskScope.Kind, taskScope.Net = "ip", rule.Net
					ip, _, parseErr := net.ParseCIDR(rule.Net)
					if parseErr != nil {
						return fmt.Errorf("%w: invalid IP: %s", ErrTaskAssetInvalid, rule.Raw)
					}
					ipVal := ip.String()
					if err := tx.QueryRow(`SELECT id, $2=ANY(task_ids) FROM assets WHERE type='ip' AND ip=$1`, ipVal, taskID).Scan(&assetID, &alreadyLinked); err != nil && !errors.Is(err, sql.ErrNoRows) {
						return err
					}
					if assetID, err = scoped.UpsertIP(UpsertIPReq{IP: ipVal, TaskID: taskID}); err != nil {
						return err
					}
				}
				if alreadyLinked {
					mutation.AssetsExisting++
				} else {
					mutation.AssetsLinked++
				}
			case "cidr":
				taskScope.Kind, taskScope.Net = "cidr", rule.Net
			case "icp", "keyword":
				taskScope.Kind, taskScope.Value = rule.Kind, rule.Value
			default:
				return fmt.Errorf("%w: unsupported scope kind %q", ErrTaskAssetInvalid, rule.Kind)
			}
			if assetID > 0 {
				if err := scoped.SetTaskAssetSource(taskID, assetID, "manual", manualTaskScopeSummary, nil); err != nil {
					return err
				}
			}
			inserted, err := scoped.upsertTaskScopeResult(taskScope)
			if err != nil {
				return err
			}
			if inserted {
				mutation.ScopesAdded++
			} else {
				mutation.ScopesExisting++
			}
		}
		return nil
	})
	if err == nil {
		s.db.BumpGraphVersion()
	}
	return mutation, err
}

func (s *AssetStore) AttachAssetsToTask(taskID int64, assetIDs []int64, sourceSummary string) (TaskAssetMutation, error) {
	var mutation TaskAssetMutation
	assetIDs, err := normalizeTaskAssetIDs(assetIDs)
	if err != nil {
		return mutation, err
	}
	if _, sourceSummary, err = normalizeTaskAssetSource("manual", sourceSummary); err != nil {
		return mutation, err
	}
	if sourceSummary == "" {
		return mutation, fmt.Errorf("%w: source_summary is required", ErrTaskAssetInvalid)
	}
	mutation.Requested = len(assetIDs)
	err = withTx(s.db, func(tx *sql.Tx) error {
		// Exclusive advisory lock prevents AB-BA deadlocks with concurrent asset upserts.
		if err := lockCompanyScopeMutation(tx); err != nil {
			return err
		}
		exists, err := queryScalar[bool](tx, `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, taskID)
		if err != nil {
			return err
		}
		if !exists {
			return ErrTaskAssetTaskNotFound
		}
		var found, existing int
		if err := tx.QueryRow(`SELECT count(*), count(*) FILTER (WHERE $1=ANY(task_ids)) FROM assets WHERE id=ANY($2::bigint[])`, taskID, assetIDs).Scan(&found, &existing); err != nil {
			return err
		}
		if found != len(assetIDs) {
			return ErrTaskAssetAssetNotFound
		}
		// Order matters: UPDATE fires trg_assets_task_links ('system'), then INSERT overrides with 'manual'.
		if err := execIgnore(tx, `UPDATE assets SET task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1) END WHERE id=ANY($2::bigint[])`, taskID, assetIDs); err != nil {
			return err
		}
		if err := execIgnore(tx, `INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
			SELECT $1, id, 'manual', $3 FROM assets WHERE id=ANY($2::bigint[])
			ON CONFLICT (task_id, asset_id) DO UPDATE SET source='manual', source_summary=EXCLUDED.source_summary, source_node_id=NULL`, taskID, assetIDs, sourceSummary); err != nil {
			return err
		}
		mutation.Existing, mutation.Attached = existing, len(assetIDs)-existing
		return nil
	})
	if err == nil {
		s.db.BumpGraphVersion()
	}
	return mutation, err
}

func (s *AssetStore) DetachAssetFromTask(taskID, assetID int64) (bool, error) {
	if taskID <= 0 || assetID <= 0 {
		return false, fmt.Errorf("%w: task and asset ids must be positive", ErrTaskAssetInvalid)
	}
	detachedID, err := queryScalar[int64](s.db, `UPDATE assets SET task_ids=array_remove(task_ids,$1) WHERE id=$2 AND $1=ANY(task_ids) RETURNING id`, taskID, assetID)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return detachedID == assetID, err
}

func (s *AssetStore) hydrateTaskAssetSources(taskID int64, assets []*Asset) error {
	if len(assets) == 0 {
		return nil
	}
	ids, byID := make([]int64, 0, len(assets)), make(map[int64]*Asset, len(assets))
	for _, a := range assets {
		ids = append(ids, a.ID)
		byID[a.ID] = a
	}
	type linkRow struct {
		assetID         int64
		source, summary string
		sourceNodeID    sql.NullInt64
	}
	items, err := querySlice(s.db, func(r rowScanner) (linkRow, error) {
		var l linkRow
		return l, r.Scan(&l.assetID, &l.source, &l.summary, &l.sourceNodeID)
	}, `SELECT asset_id, source, source_summary, source_node_id FROM task_asset_links WHERE task_id=$1 AND asset_id=ANY($2::bigint[])`, taskID, ids)
	if err != nil {
		return err
	}
	for _, l := range items {
		if a := byID[l.assetID]; a != nil {
			a.TaskSource, a.TaskSourceSummary, a.TaskSourceNodeID = l.source, l.summary, nullPtrInt64(l.sourceNodeID)
		}
	}
	return nil
}

func (s *AssetStore) IntentAssets(taskID int64) ([]IntentAsset, error) {
	out, err := querySlice(s.db, func(r rowScanner) (IntentAsset, error) {
		var a IntentAsset
		var nodeID sql.NullInt64
		err := r.Scan(&a.IntentID, &a.AssetID, &a.Type, &a.Label, &a.Source, &a.SourceSummary, &nodeID, &a.SourceTaskID, &a.Inherited)
		a.SourceNodeID = nullPtrInt64(nodeID)
		return a, err
	}, `WITH context AS (
		SELECT task.id AS task_id, task.exploration_id, false AS inherited FROM tasks task WHERE task.id=$1 AND task.deleted_at IS NULL
		UNION ALL
		SELECT source.id, source.exploration_id, true FROM task_relations relation JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL WHERE relation.task_id=$1
	)
	SELECT intent.id, asset.id, asset.type,
		CASE asset.type
			WHEN 'root_domain' THEN COALESCE(asset.domain,'') WHEN 'subdomain' THEN COALESCE(asset.domain,'')
			WHEN 'ip' THEN COALESCE(asset.ip,'') WHEN 'app' THEN COALESCE(asset.app_name,'')
			WHEN 'service' THEN COALESCE(NULLIF(asset.url,''), NULLIF(concat_ws(':', COALESCE(NULLIF(asset.domain,''), NULLIF(asset.ip,'')), asset.port::text),''), NULLIF(asset.service_name,''), '#' || asset.id::text)
			WHEN 'endpoint' THEN COALESCE(NULLIF(asset.url,''), '#' || asset.id::text)
			ELSE '#' || asset.id::text
		END,
		COALESCE(link.source,'anchor'), COALESCE(NULLIF(link.source_summary,''), 'intent anchored this asset on the blackboard'),
		link.source_node_id, context.task_id, context.inherited
	FROM context
	JOIN exploration_nodes intent ON intent.exploration_id=context.exploration_id AND intent.kind='intent'
	JOIN exploration_anchors anchor ON anchor.node_id=intent.id
	JOIN assets asset ON asset.id=anchor.asset_id
	LEFT JOIN task_asset_links link ON link.task_id=context.task_id AND link.asset_id=asset.id
	WHERE NOT context.inherited OR intent.state IN ('done','blocked','exhausted','stopped')
	ORDER BY context.inherited, intent.id DESC, asset.id`, taskID)
	return nonNil(out), err
}
