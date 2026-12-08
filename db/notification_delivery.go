package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	MaxNotifyAttempts  = 3
	MaxDigestBatchSize = 500
)

type NotificationDelivery struct {
	ID            int64                `json:"id"`
	EventID       int64                `json:"event_id"`
	ChannelID     int64                `json:"channel_id"`
	State         string               `json:"state"`
	Attempts      int                  `json:"attempts"`
	NextAttemptAt time.Time            `json:"next_attempt_at"`
	LastError     string               `json:"last_error"`
	BatchID       *int64               `json:"batch_id,omitempty"`
	CreatedAt     time.Time            `json:"created_at"`
	SentAt        *time.Time           `json:"sent_at,omitempty"`
	Snapshot      json.RawMessage      `json:"snapshot,omitempty"`
	Channel       *NotificationChannel `json:"-"`
	FindingID     int64                `json:"finding_id,string"`
	EventKind     string               `json:"event_kind"`
	ChannelName   string               `json:"channel_name"`
	ChannelKind   string               `json:"channel_kind"`
}

const (
	notificationDeliveryCols = `d.id, d.event_id, d.channel_id, d.state, d.attempts, d.next_attempt_at, d.last_error, d.batch_id, d.created_at, d.sent_at`
	joinedDeliveryQuery      = `SELECT ` + notificationDeliveryCols + `,
		e.snapshot, e.kind, e.finding_id,
		c.id, c.name, c.kind, c.enabled, c.config, c.mode, c.filter, c.rate_per_min
	FROM notification_deliveries d
	JOIN notification_events e ON e.id = d.event_id
	JOIN notification_channels c ON c.id = d.channel_id`
)

func scanNotificationDelivery(sc rowScanner) (*NotificationDelivery, error) {
	var (
		dl        NotificationDelivery
		lastErr   sql.NullString
		batchID   sql.NullInt64
		sentAt    sql.NullTime
		snapshot  []byte
		eventKind string
		channel   NotificationChannel
		chEnabled bool
	)
	if err := sc.Scan(&dl.ID, &dl.EventID, &dl.ChannelID, &dl.State, &dl.Attempts, &dl.NextAttemptAt,
		&lastErr, &batchID, &dl.CreatedAt, &sentAt, &snapshot, &eventKind, &dl.FindingID,
		&channel.ID, &channel.Name, &channel.Kind, &chEnabled, &channel.Config, &channel.Mode, &channel.Filter, &channel.RatePerMin); err != nil {
		return nil, err
	}
	cfg, err := openSecret(colNotifConfig, string(channel.Config))
	if err != nil {
		return nil, err
	}
	channel.Config, channel.Enabled = json.RawMessage(cfg), &chEnabled
	dl.LastError, dl.BatchID, dl.SentAt = lastErr.String, nullPtrInt64(batchID), nullPtrTime(sentAt)
	dl.Snapshot, dl.EventKind, dl.ChannelName, dl.ChannelKind, dl.Channel = json.RawMessage(snapshot), eventKind, channel.Name, channel.Kind, &channel
	return &dl, nil
}

type claimQuery struct {
	sql  string
	args []any
}

// ClaimRealtimeDeliveries claims due realtime deliveries for one channel under a lease.
func (d *DB) ClaimRealtimeDeliveries(ctx context.Context, channelID int64, limit int, lease time.Duration) ([]*NotificationDelivery, error) {
	if limit <= 0 {
		return nil, nil
	}
	return d.claimDeliveries(ctx, lease, claimQuery{
		sql: `SELECT dd.id FROM notification_deliveries dd JOIN notification_channels c ON c.id = dd.channel_id
			WHERE dd.channel_id = $1 AND dd.state IN ('pending','sending') AND dd.next_attempt_at <= now() AND c.enabled AND c.mode = $2
			ORDER BY dd.next_attempt_at, dd.id FOR UPDATE OF dd SKIP LOCKED LIMIT $3`,
		args: []any{channelID, NotifyModeRealtime, limit},
	}, nil)
}

func (d *DB) DigestBatchDue(ctx context.Context, channelID int64, minAge time.Duration) (bool, error) {
	var due bool
	err := d.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM notification_deliveries d JOIN notification_channels c ON c.id = d.channel_id
		WHERE d.channel_id = $1 AND d.state IN ('pending','sending') AND d.next_attempt_at <= now() AND c.enabled AND c.mode = $2
		GROUP BY d.channel_id HAVING min(d.created_at) <= now() - make_interval(secs => $3)
	)`, channelID, NotifyModeDigest, int64(minAge.Seconds())).Scan(&due)
	return due, err
}

func (d *DB) ClaimDigestBatch(ctx context.Context, channelID int64, limit int, lease time.Duration) ([]*NotificationDelivery, error) {
	if limit <= 0 {
		return nil, nil
	}
	limit = min(limit, MaxDigestBatchSize)
	return d.claimDeliveries(ctx, lease, claimQuery{
		sql: `SELECT dd.id FROM notification_deliveries dd JOIN notification_channels c ON c.id = dd.channel_id
			WHERE dd.channel_id = $1 AND dd.state IN ('pending','sending') AND dd.next_attempt_at <= now() AND c.enabled AND c.mode = $2
			ORDER BY dd.id FOR UPDATE OF dd SKIP LOCKED LIMIT $3`,
		args: []any{channelID, NotifyModeDigest, limit},
	}, func(tx *sql.Tx, ids []int64) error {
		_, err := tx.ExecContext(ctx, `UPDATE notification_deliveries SET batch_id = COALESCE(batch_id, $1) WHERE id = ANY($2::bigint[])`, slices.Min(ids), ids)
		return err
	})
}

func (d *DB) claimDeliveries(ctx context.Context, lease time.Duration, cq claimQuery, postClaim func(*sql.Tx, []int64) error) ([]*NotificationDelivery, error) {
	var out []*NotificationDelivery
	err := withTxCtx(ctx, d, func(tx *sql.Tx) error {
		ids, err := querySliceCtx(ctx, tx, func(r rowScanner) (int64, error) {
			var id int64
			return id, r.Scan(&id)
		}, cq.sql, cq.args...)
		if err != nil || len(ids) == 0 {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE notification_deliveries SET state=$1, attempts=attempts+1, next_attempt_at=now()+make_interval(secs => $2) WHERE id = ANY($3::bigint[])`,
			NotifyStateSending, lease.Seconds(), ids); err != nil {
			return err
		}
		if postClaim != nil {
			if err := postClaim(tx, ids); err != nil {
				return err
			}
		}
		out, err = querySliceCtx(ctx, tx, scanNotificationDelivery, joinedDeliveryQuery+` WHERE d.id = ANY($1::bigint[]) ORDER BY d.id`, ids)
		out = nonNil(out)
		return err
	})
	return out, err
}

func (d *DB) MarkDeliveriesSent(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := d.ExecContext(ctx, `UPDATE notification_deliveries SET state=$1, sent_at=now(), last_error='' WHERE id = ANY($2::bigint[])`, NotifyStateSent, ids)
	return err
}

func (d *DB) RescheduleDeliveries(ctx context.Context, ids []int64, delay time.Duration, errMsg string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := d.ExecContext(ctx, `UPDATE notification_deliveries SET state=$1, next_attempt_at=now()+make_interval(secs => $2), last_error=$3 WHERE id = ANY($4::bigint[])`,
		NotifyStatePending, delay.Seconds(), truncateNotifyError(errMsg), ids)
	return err
}

func (d *DB) DeferDeliveries(ctx context.Context, ids []int64, reason string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := d.ExecContext(ctx, `UPDATE notification_deliveries SET state=$1, attempts=GREATEST(attempts-1, 0), next_attempt_at=now(), last_error=$2 WHERE id = ANY($3::bigint[])`,
		NotifyStatePending, truncateNotifyError(reason), ids)
	return err
}

func (d *DB) FailDeliveries(ctx context.Context, ids []int64, errMsg string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := d.ExecContext(ctx, `UPDATE notification_deliveries SET state=$1, last_error=$2 WHERE id = ANY($3::bigint[])`,
		NotifyStateFailed, truncateNotifyError(errMsg), ids)
	return err
}

func (d *DB) RetryNotificationDelivery(ctx context.Context, id int64) error {
	res, err := d.ExecContext(ctx, `UPDATE notification_deliveries SET state=$2, attempts=0, next_attempt_at=now(), last_error='' WHERE id=$1 AND state IN ($3,$4)`,
		id, NotifyStatePending, NotifyStateFailed, NotifyStateSkipped)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("delivery %d does not exist or its current state does not allow resending", id)
	}
	return nil
}

type NotificationDeliveryFilter struct {
	ChannelID int64
	State     string
	EventKind string
}

func (f NotificationDeliveryFilter) where() (string, []any) {
	var conds []string
	var args []any
	if f.ChannelID > 0 {
		args = append(args, f.ChannelID)
		conds = append(conds, fmt.Sprintf("d.channel_id=$%d", len(args)))
	}
	if f.State != "" {
		args = append(args, f.State)
		conds = append(conds, fmt.Sprintf("d.state=$%d", len(args)))
	}
	if f.EventKind != "" {
		args = append(args, f.EventKind)
		conds = append(conds, fmt.Sprintf("e.kind=$%d", len(args)))
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

func (d *DB) ListNotificationDeliveries(ctx context.Context, f NotificationDeliveryFilter, page, pageSize int) ([]*NotificationDelivery, int, error) {
	if page < 1 {
		page = 1
	}
	if pageSize <= 0 || pageSize > 200 {
		pageSize = 50
	}
	where, args := f.where()
	var total int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM notification_deliveries d JOIN notification_events e ON e.id = d.event_id`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	out, err := querySliceCtx(ctx, d, scanNotificationDelivery, fmt.Sprintf("%s%s ORDER BY d.id DESC LIMIT $%d OFFSET $%d", joinedDeliveryQuery, where, len(args)+1, len(args)+2), append(args, pageSize, (page-1)*pageSize)...)
	return nonNil(out), total, err
}

func truncateNotifyError(msg string) string {
	msg = utf8Clean(msg)
	if len(msg) <= 500 {
		return msg
	}
	return truncateUTF8(msg, 500) + "…"
}
