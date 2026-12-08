package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/Autumn-27/artex/notify"
)

// Invariants: (1) RecordNotificationEventTx does only a blind SAVEPOINT-isolated INSERT so finding writes never abort.
// (2) Malformed channel filters default to hit (see notify.Match) rather than dropping deliveries.

var ErrNotificationChannelNotFound = errors.New("notification channel does not exist")

const (
	NotifyStatePending = "pending"
	NotifyStateSending = "sending"
	NotifyStateSent    = "sent"
	NotifyStateFailed  = "failed"
	NotifyStateSkipped = "skipped"
)

const (
	NotifyModeRealtime = "realtime"
	NotifyModeDigest   = "digest"
)

func ValidNotifyMode(m string) bool { return m == NotifyModeRealtime || m == NotifyModeDigest }

type NotificationChannel struct {
	ID         int64           `json:"id"`
	Name       string          `json:"name"`
	Kind       string          `json:"kind"`
	Mode       string          `json:"mode"`
	Config     json.RawMessage `json:"config"`
	Filter     json.RawMessage `json:"filter"`
	Enabled    *bool           `json:"enabled,omitempty"`
	RatePerMin int             `json:"rate_per_min"`
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
}

func (c *NotificationChannel) IsEnabled() bool { return c.Enabled == nil || *c.Enabled }

type NotificationEvent struct {
	ID        int64           `json:"id"`
	Kind      string          `json:"kind"`
	FindingID int64           `json:"finding_id"`
	Snapshot  json.RawMessage `json:"snapshot"`
	CreatedAt time.Time       `json:"created_at"`
}

const notificationChannelCols = `id, name, kind, enabled, config, mode, filter, rate_per_min, created_at, updated_at`

func scanNotificationChannel(sc rowScanner) (*NotificationChannel, error) {
	var c NotificationChannel
	var enabled bool
	if err := sc.Scan(&c.ID, &c.Name, &c.Kind, &enabled, &c.Config, &c.Mode, &c.Filter, &c.RatePerMin, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return nil, err
	}
	cfg, err := openSecret(colNotifConfig, string(c.Config))
	if err != nil {
		return nil, err
	}
	c.Config, c.Enabled = json.RawMessage(cfg), &enabled
	return &c, nil
}

func (d *DB) ListNotificationChannels(ctx context.Context) ([]*NotificationChannel, error) {
	out, err := querySliceCtx(ctx, d, scanNotificationChannel, `SELECT `+notificationChannelCols+` FROM notification_channels ORDER BY enabled DESC, id`)
	return nonNil(out), err
}

func (d *DB) NotificationChannelByID(ctx context.Context, id int64) (*NotificationChannel, error) {
	c, err := scanNotificationChannel(d.QueryRowContext(ctx, `SELECT `+notificationChannelCols+` FROM notification_channels WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, ErrNotificationChannelNotFound
	}
	return c, err
}

// SaveNotificationChannel creates or updates a channel (0 RatePerMin means unlimited).
func (d *DB) SaveNotificationChannel(ctx context.Context, c *NotificationChannel) (int64, error) {
	if c.Mode == "" {
		c.Mode = NotifyModeRealtime
	}
	if c.RatePerMin < 0 {
		return 0, errors.New("rate limit must not be negative")
	}
	if c.Config == nil {
		c.Config = json.RawMessage(`{}`)
	}
	if c.Filter == nil {
		c.Filter = json.RawMessage(`{}`)
	}
	cfg, err := sealSecret(colNotifConfig, string(c.Config))
	if err != nil {
		return 0, err
	}
	if c.ID == 0 {
		var id int64
		err := d.QueryRowContext(ctx, `INSERT INTO notification_channels(name,kind,enabled,config,mode,filter,rate_per_min) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
			c.Name, c.Kind, c.IsEnabled(), cfg, c.Mode, string(c.Filter), c.RatePerMin).Scan(&id)
		return id, err
	}
	res, err := d.ExecContext(ctx, `UPDATE notification_channels SET name=$2, kind=$3, enabled=$4, config=$5, mode=$6, filter=$7, rate_per_min=$8 WHERE id=$1`,
		c.ID, c.Name, c.Kind, c.IsEnabled(), cfg, c.Mode, string(c.Filter), c.RatePerMin)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, ErrNotificationChannelNotFound
	}
	return c.ID, nil
}

func (d *DB) SetNotificationChannelEnabled(ctx context.Context, id int64, enabled bool) error {
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE notification_channels SET enabled=$2 WHERE id=$1`, id, enabled)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotificationChannelNotFound
		}
		if !enabled {
			_, err = tx.ExecContext(ctx, `UPDATE notification_deliveries SET state=$2, last_error=$3 WHERE channel_id=$1 AND state IN ($4,$5)`,
				id, NotifyStateSkipped, "channel disabled", NotifyStatePending, NotifyStateSending)
		}
		return err
	})
}

func (d *DB) DeleteNotificationChannel(ctx context.Context, id int64) error {
	res, err := d.ExecContext(ctx, `DELETE FROM notification_channels WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotificationChannelNotFound
	}
	return nil
}

// RecordNotificationEventTx writes one delivery event inside a SAVEPOINT so failures never abort the caller's tx.
func RecordNotificationEventTx(ctx context.Context, tx *sql.Tx, kind string, findingID int64, snap notify.Snapshot) bool {
	raw, err := json.Marshal(snap)
	if err != nil {
		log.Printf("[notify] failed to serialize delivery event finding=%d: %v", findingID, err)
		return false
	}
	if _, err := tx.ExecContext(ctx, `SAVEPOINT notify_event`); err != nil {
		log.Printf("[notify] failed to create savepoint finding=%d: %v", findingID, err)
		return false
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,$2,$3)`, kind, findingID, string(raw)); err != nil {
		log.Printf("[notify] failed to write delivery event finding=%d (finding record unaffected): %v", findingID, err)
		if _, rbErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT notify_event`); rbErr != nil {
			log.Printf("[notify] failed to roll back to savepoint finding=%d: %v", findingID, rbErr)
		}
		return false
	}
	_, _ = tx.ExecContext(ctx, `RELEASE SAVEPOINT notify_event`)
	return true
}

func (d *DB) AddNotificationEvent(ctx context.Context, kind string, findingID int64, snap notify.Snapshot) (int64, error) {
	raw, err := json.Marshal(snap)
	if err != nil {
		return 0, fmt.Errorf("failed to serialize notification event snapshot: %w", err)
	}
	var id int64
	err = d.QueryRowContext(ctx, `INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,$2,$3) RETURNING id`, kind, findingID, string(raw)).Scan(&id)
	return id, err
}

// FanOutPendingEvents expands undispatched events into delivery jobs for enabled channels.
func (d *DB) FanOutPendingEvents(ctx context.Context, limit int) (eventCount, deliveryCount int, err error) {
	if limit <= 0 {
		limit = 200
	}
	err = withTxCtx(ctx, d, func(tx *sql.Tx) error {
		channels, err := listEnabledNotificationChannelsTx(ctx, tx)
		if err != nil {
			return err
		}
		events, err := querySliceCtx(ctx, tx, func(r rowScanner) (NotificationEvent, error) {
			var ev NotificationEvent
			return ev, r.Scan(&ev.ID, &ev.Kind, &ev.FindingID, &ev.Snapshot)
		}, `SELECT id, kind, finding_id, snapshot FROM notification_events WHERE NOT fanned_out ORDER BY id FOR UPDATE SKIP LOCKED LIMIT $1`, limit)
		if err != nil || len(events) == 0 {
			return err
		}
		var vals []string
		var args []any
		evIDs := make([]int64, 0, len(events))
		for _, ev := range events {
			evIDs = append(evIDs, ev.ID)
			var snap notify.Snapshot
			_ = json.Unmarshal(ev.Snapshot, &snap)
			snap.Kind = ev.Kind
			for _, ch := range channels {
				if notify.Match(notify.ParseFilter(ch.Filter), snap) {
					vals = append(vals, fmt.Sprintf("($%d,$%d)", len(args)+1, len(args)+2))
					args = append(args, ev.ID, ch.ID)
					deliveryCount++
				}
			}
		}
		if len(vals) > 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO notification_deliveries(event_id,channel_id) VALUES `+strings.Join(vals, ","), args...); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE notification_events SET fanned_out=true WHERE id = ANY($1::bigint[])`, evIDs); err != nil {
			return err
		}
		eventCount = len(events)
		return nil
	})
	return
}

func listEnabledNotificationChannelsTx(ctx context.Context, tx *sql.Tx) ([]*NotificationChannel, error) {
	out, err := querySliceCtx(ctx, tx, func(r rowScanner) (*NotificationChannel, error) {
		var c NotificationChannel
		if err := r.Scan(&c.ID, &c.Name, &c.Kind, &c.Config, &c.Mode, &c.Filter, &c.RatePerMin); err != nil {
			return nil, err
		}
		cfg, err := openSecret(colNotifConfig, string(c.Config))
		if err != nil {
			return nil, err
		}
		c.Config = json.RawMessage(cfg)
		return &c, nil
	}, `SELECT id, name, kind, config, mode, filter, rate_per_min FROM notification_channels WHERE enabled ORDER BY id`)
	return nonNil(out), err
}

// NotificationAssetNames resolves asset ids into short display names preserving input order.
func (d *DB) NotificationAssetNames(ctx context.Context, ids []int64) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	type row struct {
		id    int64
		label string
	}
	items, err := querySliceCtx(ctx, d, func(r rowScanner) (row, error) {
		var id int64
		var typ string
		var domain, ip, url, appName, bundleID sql.NullString
		err := r.Scan(&id, &typ, &domain, &ip, &url, &appName, &bundleID)
		return row{id, assetDisplayName(typ, domain.String, ip.String, url.String, appName.String, bundleID.String)}, err
	}, `SELECT id, type, domain, ip, url, app_name, bundle_id FROM assets WHERE id = ANY($1::bigint[])`, ids)
	if err != nil {
		return nil, err
	}
	labels := make(map[int64]string, len(items))
	for _, it := range items {
		labels[it.id] = it.label
	}
	out, seen := make([]string, 0, len(ids)), map[int64]bool{}
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			if label := labels[id]; label != "" {
				out = append(out, label)
			}
		}
	}
	return out, nil
}

func assetDisplayName(typ, domain, ip, url, appName, bundleID string) string {
	pick := func(vals ...string) string {
		for _, v := range vals {
			if strings.TrimSpace(v) != "" {
				return v
			}
		}
		return ""
	}
	switch typ {
	case "root_domain", "subdomain":
		return domain
	case "ip":
		return ip
	case "app":
		return pick(appName, bundleID)
	case "service", "endpoint":
		return pick(url, domain, ip)
	default:
		return pick(domain, ip, url, appName)
	}
}

func (d *DB) SetFindingStatusWithNotify(ctx context.Context, id int64, status string) (from string, found, notified bool, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var txErr error
		from, found, _, notified, txErr = SetFindingStatusTx(ctx, tx, id, status)
		return txErr
	})
	return
}

type FindingStatusBatchResult struct {
	ID       int64  `json:"id"`
	From     string `json:"from,omitempty"`
	Found    bool   `json:"found"`
	Changed  bool   `json:"changed"`
	Notified bool   `json:"notified"`
}

func (d *DB) SetFindingStatusesWithNotify(ctx context.Context, ids []int64, status string) ([]FindingStatusBatchResult, error) {
	out := make([]FindingStatusBatchResult, len(ids))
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
			from, found, changed, notified, err := SetFindingStatusTx(ctx, tx, id, status)
			if err != nil {
				return err
			}
			out[idx] = FindingStatusBatchResult{ID: id, From: from, Found: found, Changed: changed, Notified: notified}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SetFindingStatusTx updates a finding's status, syncs its node payload, and queues a notification event.
func SetFindingStatusTx(ctx context.Context, tx *sql.Tx, id int64, status string) (from string, found, changed, notified bool, err error) {
	var vulnclass, name, severity, summary, verifStatus string
	var taskID, nodeID sql.NullInt64
	var assetIDs []byte
	if scanErr := tx.QueryRowContext(ctx, `SELECT vulnclass, name, severity, summary, task_id, asset_ids, status, node_id, COALESCE(verification_status, 'unverified') FROM findings WHERE id=$1 FOR UPDATE`, id).
		Scan(&vulnclass, &name, &severity, &summary, &taskID, &assetIDs, &from, &nodeID, &verifStatus); scanErr == sql.ErrNoRows {
		return "", false, false, false, nil
	} else if scanErr != nil {
		return "", false, false, false, scanErr
	}
	if from == status {
		return from, true, false, false, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET status=$2 WHERE id=$1`, id, status); err != nil {
		return from, true, false, false, err
	}
	if nodeID.Valid {
		if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET payload = jsonb_set(payload, '{status}', to_jsonb($1::text)) WHERE id = $2`, status, nodeID.Int64); err != nil {
			return from, true, false, false, err
		}
	}
	if verifStatus == VerificationFalsePositive {
		return from, true, true, false, nil
	}
	var assets []int64
	_ = json.Unmarshal(assetIDs, &assets)
	notified = RecordNotificationEventTx(ctx, tx, notify.EventFindingStatusChanged, id, notify.Snapshot{
		Kind: notify.EventFindingStatusChanged, FindingID: id, TaskID: taskID.Int64,
		VulnClass: vulnclass, Name: name, Severity: severity, Summary: summary,
		AssetIDs: assets, FromStatus: from, ToStatus: status,
	})
	return from, true, true, notified, nil
}

type NotificationStats struct {
	Channels     int   `json:"channels"`
	ChannelsOn   int   `json:"channels_on"`
	Pending      int   `json:"pending"`
	Failed       int   `json:"failed"`
	SentToday    int   `json:"sent_today"`
	BacklogAgeMS int64 `json:"backlog_age_ms"`
}

func (d *DB) NotificationStatsSnapshot(ctx context.Context) (*NotificationStats, error) {
	var s NotificationStats
	err := d.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM notification_channels),
		(SELECT count(*) FROM notification_channels WHERE enabled),
		(SELECT count(*) FROM notification_deliveries WHERE state IN ($1,$2)),
		(SELECT count(*) FROM notification_deliveries WHERE state=$3),
		(SELECT count(*) FROM notification_deliveries WHERE state=$4 AND sent_at >= date_trunc('day', now())),
		COALESCE((SELECT EXTRACT(EPOCH FROM (now() - min(created_at))) * 1000 FROM notification_deliveries WHERE state=$1), 0)::bigint`,
		NotifyStatePending, NotifyStateSending, NotifyStateFailed, NotifyStateSent).
		Scan(&s.Channels, &s.ChannelsOn, &s.Pending, &s.Failed, &s.SentToday, &s.BacklogAgeMS)
	if err != nil {
		return nil, err
	}
	return &s, nil
}
