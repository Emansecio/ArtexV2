package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

const (
	settingNotifyEnabled         = "notify_enabled"
	settingNotifyPublicBaseURL   = "notify_public_base_url"
	settingNotifyDigestMinutes   = "notify_digest_interval_min"
	settingNotifySummaryMaxRunes = "notify_summary_max_runes"
	settingNotifyAssetsMaxShown  = "notify_assets_max_shown"
)

const (
	notifyTick                      = 30 * time.Second
	notifyLease                     = 3 * time.Minute // must exceed notifyMaxSendsPerChannelPerTick * notifySendTimeout
	notifyFanOutPerTick             = 200
	notifyDefaultDigestMinutes      = 30
	notifySummaryMaxRunesCap        = 4000
	notifyAssetsMaxShownCap         = 50
	notifyUnlimitedBurstPerTick     = 50
	notifyMaxSendsPerChannelPerTick = 5 // pinned by TestNotifyTickBudgetFitsWithinLease (5*30s=150s < 3m)
	notifySendTimeout               = 30 * time.Second
)

var notifyBackoff = []time.Duration{time.Second, 5 * time.Second, 30 * time.Second}

type Notifier struct {
	s           *Server
	pg          *db.DB
	wake        chan struct{}
	mu          sync.Mutex // guards buckets and config cache
	buckets     map[int64]*notifyBucket
	cfgAt       time.Time
	cfgEnabled  bool
	cfgChannels []*db.NotificationChannel
	cfgBaseURL  string
}

type notifyBucket struct {
	tokens   float64
	lastFill time.Time
}

func newNotifier(s *Server) *Notifier {
	return &Notifier{s: s, pg: s.m.pg, wake: make(chan struct{}, 1), buckets: map[int64]*notifyBucket{}}
}

func (n *Notifier) Wake() {
	if n == nil {
		return
	}
	n.mu.Lock()
	n.cfgAt = time.Time{}
	n.mu.Unlock()
	select {
	case n.wake <- struct{}{}:
	default:
	}
}

func (n *Notifier) Run(ctx context.Context) {
	if n.pg == nil {
		return
	}
	t := time.NewTicker(notifyTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.wake:
			n.step(ctx)
		case <-t.C:
			n.mu.Lock()
			n.cfgAt = time.Time{}
			n.mu.Unlock()
			n.step(ctx)
		}
	}
}

func (n *Notifier) loadConfig(ctx context.Context) (bool, []*db.NotificationChannel, string, error) {
	n.mu.Lock()
	if !n.cfgAt.IsZero() && time.Since(n.cfgAt) < 25*time.Second {
		en, chs, base := n.cfgEnabled, n.cfgChannels, n.cfgBaseURL
		n.mu.Unlock()
		return en, chs, base, nil
	}
	n.mu.Unlock()
	en := n.enabled()
	var chs []*db.NotificationChannel
	var base string
	if en {
		var err error
		if chs, err = n.pg.ListNotificationChannels(ctx); err != nil {
			return false, nil, "", err
		}
		if hasEnabledChannel(chs) {
			base = n.publicBaseURL()
		}
	}
	n.mu.Lock()
	n.cfgAt, n.cfgEnabled, n.cfgChannels, n.cfgBaseURL = time.Now(), en, chs, base
	n.mu.Unlock()
	return en, chs, base, nil
}

func hasEnabledChannel(chs []*db.NotificationChannel) bool {
	for _, ch := range chs {
		if ch.IsEnabled() {
			return true
		}
	}
	return false
}

func (n *Notifier) step(ctx context.Context) {
	enabled, channels, baseURL, err := n.loadConfig(ctx)
	if err != nil {
		log.Printf("[notify] failed to read channels: %v", err)
		return
	}
	if !enabled || !hasEnabledChannel(channels) {
		return
	}
	if _, _, err := n.pg.FanOutPendingEvents(ctx, notifyFanOutPerTick); err != nil {
		log.Printf("[notify] failed to fan out events: %v", err)
		return
	}
	for _, ch := range channels {
		if !ch.IsEnabled() {
			continue
		}
		// Consume rate-limit tokens BEFORE claiming so rate-limited rows keep their retry budget,
		// then refund tokens that were not consumed by actual sends.
		now := time.Now()
		if ch.Mode == db.NotifyModeDigest {
			if tokens, claimLimit := digestTickPlan(); n.takeTokens(ch.ID, ch.RatePerMin, tokens, now) > 0 {
				if used := n.stepDigest(ctx, ch, claimLimit, baseURL); used < tokens {
					n.refundTokens(ch.ID, ch.RatePerMin, tokens-used)
				}
			}
			continue
		}
		if allow := n.takeTokens(ch.ID, ch.RatePerMin, notifyMaxSendsPerChannelPerTick, now); allow > 0 {
			if used := n.stepRealtime(ctx, ch, allow, baseURL); used < allow {
				n.refundTokens(ch.ID, ch.RatePerMin, allow-used)
			}
		}
	}
}

func digestTickPlan() (tokens, claimLimit int) { return 1, db.MaxDigestBatchSize }

func (n *Notifier) adaptOrFail(ctx context.Context, ch *db.NotificationChannel, deliveries []*db.NotificationDelivery) (notify.Channel, map[string]any, bool) {
	channel, cfg, ok := n.adapt(ch)
	if !ok {
		_ = n.pg.FailDeliveries(ctx, deliveryIDs(deliveries), fmt.Sprintf("channel type %q is not registered", ch.Kind))
	}
	return channel, cfg, ok
}

func (n *Notifier) stepRealtime(ctx context.Context, ch *db.NotificationChannel, allow int, baseURL string) int {
	deliveries, err := n.pg.ClaimRealtimeDeliveries(ctx, ch.ID, allow, notifyLease)
	if err != nil {
		log.Printf("[notify] failed to claim realtime deliveries channel=%d: %v", ch.ID, err)
		return 0
	}
	if len(deliveries) == 0 {
		return 0
	}
	channel, cfg, ok := n.adaptOrFail(ctx, ch, deliveries)
	if !ok {
		return 0
	}
	limits := notifyLimits(n.pg)
	sent := 0
	for _, dl := range deliveries {
		msg, err := n.renderSingle(ctx, dl, baseURL, limits)
		if err != nil {
			_ = n.pg.FailDeliveries(ctx, []int64{dl.ID}, err.Error())
			continue
		}
		n.send(ctx, channel, cfg, msg, []*db.NotificationDelivery{dl})
		sent++
	}
	return sent
}

func (n *Notifier) stepDigest(ctx context.Context, ch *db.NotificationChannel, allow int, baseURL string) int {
	window := n.digestInterval()
	if due, err := n.pg.DigestBatchDue(ctx, ch.ID, window); err != nil {
		log.Printf("[notify] failed to check digest batch channel=%d: %v", ch.ID, err)
		return 0
	} else if !due {
		return 0
	}
	deliveries, err := n.pg.ClaimDigestBatch(ctx, ch.ID, allow, notifyLease)
	if err != nil {
		log.Printf("[notify] failed to claim digest batch channel=%d: %v", ch.ID, err)
		return 0
	}
	if len(deliveries) == 0 {
		return 0
	}
	channel, cfg, ok := n.adaptOrFail(ctx, ch, deliveries)
	if !ok {
		return 0
	}
	msg, included, err := n.renderBatch(ctx, deliveries, baseURL, int(window.Minutes()), notifyLimits(n.pg))
	if err != nil {
		_ = n.pg.FailDeliveries(ctx, deliveryIDs(deliveries), err.Error())
		return 0
	}
	if skipped := excludeDeliveries(deliveries, included); len(skipped) > 0 {
		if fErr := n.pg.FailDeliveries(ctx, deliveryIDs(skipped), "event snapshot could not be parsed; this vulnerability cannot be rendered into a message"); fErr != nil {
			log.Printf("[notify] failed to mark broken-snapshot deliveries failed channel=%s ids=%v: %v", ch.Kind, deliveryIDs(skipped), fErr)
		}
		log.Printf("[notify] skipped %d deliveries with unparseable snapshots channel=%d", len(skipped), ch.ID)
	}
	// included[i] matches msg.Items[i] strictly so partial length-limit sends attribute accurately.
	n.send(ctx, channel, cfg, msg, included)
	return 1
}

func (n *Notifier) send(ctx context.Context, channel notify.Channel, cfg map[string]any, msg notify.Message, deliveries []*db.NotificationDelivery) {
	sendCtx, cancel := context.WithTimeout(ctx, notifySendTimeout)
	defer cancel()
	delivered, err := channel.Send(sendCtx, cfg, msg)
	if err == nil && delivered > 0 {
		if delivered > len(deliveries) {
			log.Printf("[notify] channel reported %d delivered entries, more than the %d deliveries channel=%s; treating as fully delivered",
				delivered, len(deliveries), channel.Kind())
			delivered = len(deliveries)
		}
		sent, rest := deliveries[:delivered], deliveries[delivered:]
		if err := n.pg.MarkDeliveriesSent(ctx, deliveryIDs(sent)); err != nil {
			log.Printf("[notify] failed to mark as sent channel=%s ids=%v: %v", channel.Kind(), deliveryIDs(sent), err)
		}
		if len(rest) > 0 {
			reason := fmt.Sprintf("this message reached the channel length limit; only the first %d entries were delivered, the rest are left for the next batch", delivered)
			if err := n.pg.DeferDeliveries(ctx, deliveryIDs(rest), reason); err != nil {
				log.Printf("[notify] failed to queue segmented continuation channel=%s ids=%v: %v", channel.Kind(), deliveryIDs(rest), err)
			}
		}
		return
	}
	if err == nil {
		err = fmt.Errorf("channel did not report a delivered count (delivered=%d)", delivered)
	}
	permanent := notify.IsPermanent(err)
	var failIDs, exhaustedIDs []int64
	byDelay := map[time.Duration][]int64{}
	for _, dl := range deliveries {
		switch {
		case permanent:
			failIDs = append(failIDs, dl.ID)
		case dl.Attempts >= db.MaxNotifyAttempts:
			exhaustedIDs = append(exhaustedIDs, dl.ID)
		default:
			delay := notifyBackoff[min(dl.Attempts, len(notifyBackoff)-1)]
			byDelay[delay] = append(byDelay[delay], dl.ID)
		}
	}
	failBatch := func(ids []int64, reason string) {
		if len(ids) > 0 {
			if fErr := n.pg.FailDeliveries(ctx, ids, reason); fErr != nil {
				log.Printf("[notify] error marking failed state channel=%s ids=%v: %v", channel.Kind(), ids, fErr)
			}
		}
	}
	failBatch(failIDs, err.Error())
	failBatch(exhaustedIDs, fmt.Sprintf("still failing after %d retries: %s", db.MaxNotifyAttempts, err))
	for delay, group := range byDelay {
		if rErr := n.pg.RescheduleDeliveries(ctx, group, delay, err.Error()); rErr != nil {
			log.Printf("[notify] failed to reschedule deliveries channel=%s ids=%v: %v", channel.Kind(), group, rErr)
		}
	}
	if len(failIDs)+len(exhaustedIDs) > 0 {
		log.Printf("[notify] delivery failed channel=%d kind=%s permanent=%d retries-exhausted=%d pending-retry=%d: %s",
			deliveries[0].ChannelID, channel.Kind(), len(failIDs), len(exhaustedIDs), len(byDelay), err)
	}
}

func excludeDeliveries(all, keep []*db.NotificationDelivery) []*db.NotificationDelivery {
	inKeep := make(map[*db.NotificationDelivery]bool, len(keep))
	for _, dl := range keep {
		inKeep[dl] = true
	}
	var out []*db.NotificationDelivery
	for _, dl := range all {
		if !inKeep[dl] {
			out = append(out, dl)
		}
	}
	return out
}

func (n *Notifier) adapt(ch *db.NotificationChannel) (notify.Channel, map[string]any, bool) {
	channel, ok := notify.Get(ch.Kind)
	if !ok {
		return nil, nil, false
	}
	var cfg map[string]any
	if len(ch.Config) > 0 {
		_ = json.Unmarshal(ch.Config, &cfg)
	}
	if cfg == nil {
		cfg = map[string]any{}
	}
	return channel, cfg, true
}

func (n *Notifier) renderSingle(ctx context.Context, dl *db.NotificationDelivery, baseURL string, limits notify.Limits) (notify.Message, error) {
	snap, err := parseSnapshot(dl)
	if err != nil {
		return notify.Message{}, err
	}
	item, err := n.itemFor(ctx, snap, baseURL)
	if err != nil {
		return notify.Message{}, err
	}
	return notify.Message{Items: []notify.Item{item}, HomeURL: baseURL, Limits: &limits}, nil
}

func (n *Notifier) renderBatch(ctx context.Context, deliveries []*db.NotificationDelivery, baseURL string, windowMinutes int, limits notify.Limits) (notify.Message, []*db.NotificationDelivery, error) {
	items, included := make([]notify.Item, 0, len(deliveries)), make([]*db.NotificationDelivery, 0, len(deliveries))
	for _, dl := range deliveries {
		snap, err := parseSnapshot(dl)
		if err != nil {
			log.Printf("[notify] skipping unparseable snapshot in digest batch delivery=%d: %v", dl.ID, err)
			continue
		}
		item, err := n.itemFor(ctx, snap, baseURL)
		if err != nil {
			return notify.Message{}, nil, err
		}
		items, included = append(items, item), append(included, dl)
	}
	if len(items) == 0 {
		return notify.Message{}, nil, fmt.Errorf("all %d deliveries in the digest batch failed to parse", len(deliveries))
	}
	return notify.Message{Items: items, Batch: true, WindowMinutes: windowMinutes, HomeURL: baseURL, Limits: &limits}, included, nil
}

func (n *Notifier) itemFor(ctx context.Context, snap notify.Snapshot, baseURL string) (notify.Item, error) {
	assets, err := n.pg.NotificationAssetNames(ctx, snap.AssetIDs)
	if err != nil {
		log.Printf("[notify] failed to resolve asset names finding=%d: %v", snap.FindingID, err)
	}
	item := notify.Item{
		FindingID: snap.FindingID, Name: snap.Name, VulnClass: snap.VulnClass, Severity: snap.Severity,
		Summary: snap.Summary, Assets: assets, FromStatus: snap.FromStatus, ToStatus: snap.ToStatus,
	}
	if baseURL != "" {
		item.DetailURL = fmt.Sprintf("%s/function/findings/detail?id=%d", baseURL, snap.FindingID)
	}
	return item, nil
}

func (n *Notifier) takeTokens(channelID int64, ratePerMin, want int, now time.Time) int {
	if want <= 0 {
		return 0
	}
	if ratePerMin <= 0 {
		return min(want, notifyUnlimitedBurstPerTick)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	b := n.buckets[channelID]
	if b == nil {
		b = &notifyBucket{tokens: float64(ratePerMin), lastFill: now}
		n.buckets[channelID] = b
	}
	if elapsed := now.Sub(b.lastFill).Seconds(); elapsed > 0 {
		b.tokens, b.lastFill = minF(float64(ratePerMin), b.tokens+elapsed*float64(ratePerMin)/60), now
	}
	take := min(int(b.tokens+1e-9), want)
	if take > 0 {
		b.tokens -= float64(take)
	}
	return take
}

func (n *Notifier) refundTokens(channelID int64, ratePerMin, count int) {
	if count <= 0 || ratePerMin <= 0 {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if b := n.buckets[channelID]; b != nil {
		b.tokens = minF(float64(ratePerMin), b.tokens+float64(count))
	}
}

func (n *Notifier) enabled() bool { return n.pg.GetBool(settingNotifyEnabled, true) }
func (n *Notifier) publicBaseURL() string {
	if v, ok, err := n.pg.GetSetting(settingNotifyPublicBaseURL); err == nil && ok {
		return trimTrailingSlash(v)
	}
	return ""
}
func (n *Notifier) digestInterval() time.Duration {
	if v, ok, err := n.pg.GetSetting(settingNotifyDigestMinutes); err == nil && ok {
		if m := 0; func() bool { _, e := fmt.Sscanf(v, "%d", &m); return e == nil && m > 0 }() {
			return time.Duration(m) * time.Minute
		}
	}
	return time.Duration(notifyDefaultDigestMinutes) * time.Minute
}

func notifyLimits(pg *db.DB) notify.Limits {
	summary, sOK, _ := pg.GetSetting(settingNotifySummaryMaxRunes)
	assets, aOK, _ := pg.GetSetting(settingNotifyAssetsMaxShown)
	return notify.Limits{
		SummaryRunes: notifyLimitValue(summary, sOK, notify.DefaultMaxSummaryRunes, notifySummaryMaxRunesCap),
		AssetsShown:  notifyLimitValue(assets, aOK, notify.DefaultMaxAssetsShown, notifyAssetsMaxShownCap),
	}
}
func notifyLimitValue(v string, ok bool, def, max int) int {
	if ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 && n <= max {
			return n
		}
	}
	return def
}
func parseSnapshot(dl *db.NotificationDelivery) (notify.Snapshot, error) {
	var snap notify.Snapshot
	if len(dl.Snapshot) == 0 {
		return snap, fmt.Errorf("event snapshot of delivery %d is empty", dl.ID)
	}
	if err := json.Unmarshal(dl.Snapshot, &snap); err != nil {
		return snap, fmt.Errorf("failed to parse event snapshot of delivery %d: %w", dl.ID, err)
	}
	if snap.Kind == "" {
		snap.Kind = dl.EventKind
	}
	return snap, nil
}
func deliveryIDs(deliveries []*db.NotificationDelivery) []int64 {
	out := make([]int64, len(deliveries))
	for i, dl := range deliveries {
		out[i] = dl.ID
	}
	return out
}
func trimTrailingSlash(s string) string { return strings.TrimRight(s, "/") }
func minF(a, b float64) float64         { return min(a, b) }
