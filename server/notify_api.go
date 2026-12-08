package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

// notifyChannelDTO masks credentials via notify.MaskedPrefix; unchanged masked values keep DB secrets.
type notifyChannelDTO struct {
	ID         int64          `json:"id"`
	Name       string         `json:"name"`
	Kind       string         `json:"kind"`
	Enabled    bool           `json:"enabled"`
	Mode       string         `json:"mode"`
	Config     map[string]any `json:"config"`
	Filter     notify.Filter  `json:"filter"`
	RatePerMin int            `json:"rate_per_min"`
	CreatedAt  time.Time      `json:"created_at"`
	UpdatedAt  time.Time      `json:"updated_at"`
	SecretKeys []string       `json:"secret_keys"`
}
type notifyDeliveryDTO struct {
	ID          int64      `json:"id"`
	FindingID   int64      `json:"finding_id,string"`
	EventKind   string     `json:"event_kind"`
	ChannelID   int64      `json:"channel_id"`
	ChannelName string     `json:"channel_name"`
	ChannelKind string     `json:"channel_kind"`
	State       string     `json:"state"`
	Attempts    int        `json:"attempts"`
	LastError   string     `json:"last_error"`
	BatchID     *int64     `json:"batch_id,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	SentAt      *time.Time `json:"sent_at,omitempty"`
	NextAttempt time.Time  `json:"next_attempt_at"`
	Title       string     `json:"title"`
	Severity    string     `json:"severity"`
}
type notifyChannelRequest struct {
	Name       *string        `json:"name"`
	Kind       *string        `json:"kind"`
	Enabled    *bool          `json:"enabled"`
	Mode       *string        `json:"mode"`
	Config     map[string]any `json:"config"`
	Filter     *notify.Filter `json:"filter"`
	RatePerMin *int           `json:"rate_per_min"`
}

func unmarshalConfigMap(raw []byte) map[string]any {
	var cfg map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &cfg)
	}
	if cfg == nil {
		cfg = map[string]any{}
	}
	return cfg
}
func toNotifyChannelDTO(ch *db.NotificationChannel) notifyChannelDTO {
	secrets := []string{}
	if c, ok := notify.Get(ch.Kind); ok {
		secrets = c.SecretKeys()
	}
	return notifyChannelDTO{
		ID: ch.ID, Name: ch.Name, Kind: ch.Kind, Enabled: ch.IsEnabled(), Mode: ch.Mode,
		Config: notify.MaskConfig(ch.Kind, unmarshalConfigMap(ch.Config)), Filter: notify.ParseFilter(ch.Filter),
		RatePerMin: ch.RatePerMin, CreatedAt: ch.CreatedAt, UpdatedAt: ch.UpdatedAt, SecretKeys: secrets,
	}
}
func toNotifyDeliveryDTO(dl *db.NotificationDelivery) notifyDeliveryDTO {
	snap, _ := parseSnapshot(dl)
	return notifyDeliveryDTO{
		ID: dl.ID, FindingID: dl.FindingID, EventKind: dl.EventKind, ChannelID: dl.ChannelID,
		ChannelName: dl.ChannelName, ChannelKind: dl.ChannelKind, State: dl.State, Attempts: dl.Attempts,
		LastError: dl.LastError, BatchID: dl.BatchID, CreatedAt: dl.CreatedAt, SentAt: dl.SentAt,
		NextAttempt: dl.NextAttemptAt, Title: firstNonEmpty(snap.Name, snap.VulnClass), Severity: snap.Severity,
	}
}

func (s *Server) notifyMeta(w http.ResponseWriter, r *http.Request) {
	if pg := s.pg(w); pg != nil {
		kinds := mapSlice(notify.Kinds(), func(k string) map[string]any {
			ch, _ := notify.Get(k)
			return map[string]any{"kind": k, "default_rate_per_min": ch.DefaultRatePerMin(), "secret_keys": ch.SecretKeys()}
		})
		baseURL, _, _ := pg.GetSetting(settingNotifyPublicBaseURL)
		digest, _, _ := pg.GetSetting(settingNotifyDigestMinutes)
		stats, err := pg.NotificationStatsSnapshot(r.Context())
		writeJSONOrErr(w, 200, map[string]any{
			"kinds": kinds, "enabled": pg.GetBool(settingNotifyEnabled, true), "public_base_url": baseURL,
			"digest_interval_min": digest, "defaults": map[string]any{"digest_interval_min": notifyDefaultDigestMinutes}, "stats": stats,
		}, err)
	}
}
func (s *Server) notifyListChannels(w http.ResponseWriter, r *http.Request) {
	if pg := s.pg(w); pg != nil {
		if channels, err := pg.ListNotificationChannels(r.Context()); !checkErr(w, err) {
			writeJSON(w, 200, map[string]any{"channels": mapSlice(channels, toNotifyChannelDTO)})
		}
	}
}

func validateNotifyKind(w http.ResponseWriter, kind string) (notify.Channel, bool) {
	if checkCond(w, 400, !notify.ValidKind(kind), fmt.Sprintf("invalid channel type, available: %s", strings.Join(notify.Kinds(), " / "))) {
		return nil, false
	}
	ch, _ := notify.Get(kind)
	return ch, true
}
func applyNotifyChannelOpts(w http.ResponseWriter, ch *db.NotificationChannel, req notifyChannelRequest) bool {
	if req.Mode != nil {
		if checkCond(w, 400, !db.ValidNotifyMode(*req.Mode), "invalid delivery mode, available: realtime / digest") {
			return false
		}
		ch.Mode = *req.Mode
	}
	if req.RatePerMin != nil {
		if checkCond(w, 400, *req.RatePerMin < 0, "rate limit must not be negative") {
			return false
		}
		ch.RatePerMin = *req.RatePerMin
	}
	if req.Filter != nil {
		if checkStatusErr(w, 400, req.Filter.Validate()) {
			return false
		}
		ch.Filter, _ = json.Marshal(req.Filter)
	}
	return true
}

func (s *Server) notifyCreateChannel(w http.ResponseWriter, r *http.Request) {
	pg, req, ok := pgDecode[notifyChannelRequest](s, w, r, 0)
	if !ok {
		return
	}
	channel, ok := validateNotifyKind(w, stringValue(req.Kind))
	if !ok {
		return
	}
	name := strings.TrimSpace(stringValue(req.Name))
	if checkCond(w, 400, name == "", "channel name is required") || checkStatusErr(w, 400, channel.Validate(req.Config)) {
		return
	}
	// Absent rate_per_min uses channel default; explicit 0 means unlimited.
	ch := &db.NotificationChannel{Name: name, Kind: *req.Kind, Enabled: req.Enabled, Mode: db.NotifyModeRealtime, RatePerMin: channel.DefaultRatePerMin()}
	if !applyNotifyChannelOpts(w, ch, req) {
		return
	}
	ch.Config, _ = json.Marshal(req.Config)
	if id, err := pg.SaveNotificationChannel(r.Context(), ch); !checkErr(w, err) {
		s.notifier.Wake()
		writeJSON(w, 200, map[string]any{"id": id})
	}
}

func (s *Server) notifyUpdateChannel(w http.ResponseWriter, r *http.Request) {
	pg, id, ok := s.pgAndID(w, r, "id", "invalid channel id", false)
	if !ok {
		return
	}
	current, err := pg.NotificationChannelByID(r.Context(), id)
	if err != nil {
		notifyChannelLookupErr(w, err)
		return
	}
	req, ok := decodeJSON[notifyChannelRequest](w, r, 0)
	if !ok {
		return
	}
	kind := current.Kind
	if req.Kind != nil {
		kind = *req.Kind
	}
	channel, ok := validateNotifyKind(w, kind)
	if !ok {
		return
	}
	stored := map[string]any{}
	if kind == current.Kind {
		stored = unmarshalConfigMap(current.Config)
	}
	// PrepareConfigUpdate forces re-affirming credentials whenever the target address changes.
	merged, err := notify.PrepareConfigUpdate(kind, stored, req.Config)
	if checkStatusErr(w, 400, err) || checkStatusErr(w, 400, channel.Validate(merged)) {
		return
	}
	rawCfg, _ := json.Marshal(merged)
	ch := &db.NotificationChannel{ID: id, Name: current.Name, Kind: kind, Enabled: current.Enabled, Mode: current.Mode, Config: rawCfg, Filter: current.Filter, RatePerMin: current.RatePerMin}
	if req.Name != nil {
		if ch.Name = strings.TrimSpace(*req.Name); checkCond(w, 400, ch.Name == "", "channel name must not be empty") {
			return
		}
	}
	if req.Enabled != nil {
		ch.Enabled = req.Enabled
	}
	if !applyNotifyChannelOpts(w, ch, req) {
		return
	}
	// Persist config first, then flip enabled so disabling marks pending deliveries skipped.
	enabledChanged := ch.Enabled != nil && current.Enabled != nil && *ch.Enabled != *current.Enabled
	var nextEnabled bool
	if enabledChanged {
		nextEnabled, ch.Enabled = *ch.Enabled, current.Enabled
	}
	if _, err := pg.SaveNotificationChannel(r.Context(), ch); checkErr(w, err) || (enabledChanged && checkErr(w, pg.SetNotificationChannelEnabled(r.Context(), id, nextEnabled))) {
		return
	}
	s.notifier.Wake()
	writeJSON(w, 200, map[string]any{"id": id})
}

func (s *Server) notifyDeleteChannel(w http.ResponseWriter, r *http.Request) {
	if pg, id, ok := s.pgAndID(w, r, "id", "invalid channel id", false); ok {
		if err := pg.DeleteNotificationChannel(r.Context(), id); err != nil {
			notifyChannelLookupErr(w, err)
		} else {
			s.notifier.Wake()
			writeOK(w)
		}
	}
}

func (s *Server) notifyTestChannel(w http.ResponseWriter, r *http.Request) {
	pg, id, ok := s.pgAndID(w, r, "id", "invalid channel id", false)
	if !ok {
		return
	}
	ch, err := pg.NotificationChannelByID(r.Context(), id)
	if err != nil {
		notifyChannelLookupErr(w, err)
		return
	}
	channel, ok := notify.Get(ch.Kind)
	if checkCond(w, 400, !ok, fmt.Sprintf("channel type %q is not registered", ch.Kind)) {
		return
	}
	var cfg map[string]any
	if len(ch.Config) > 0 {
		_ = json.Unmarshal(ch.Config, &cfg)
	}
	if checkStatusErr(w, 400, channel.Validate(cfg)) {
		return
	}
	msg, limits := notifyTestMessage(s.notifierBaseURL(pg)), notifyLimits(pg)
	msg.Limits = &limits
	start := time.Now()
	if _, err := channel.Send(r.Context(), cfg, msg); !checkStatusErr(w, 502, err) {
		writeJSON(w, 200, map[string]any{"ok": true, "latency_ms": time.Since(start).Milliseconds()})
	}
}

func notifyTestMessage(baseURL string) notify.Message {
	return notify.Message{
		Items: []notify.Item{{
			Name: "Test message · channel configuration OK", VulnClass: "Connectivity test", Severity: "low",
			Summary: "This is a test message for an ARTEX notification channel; receiving it means the channel is configured correctly.",
			Assets:  []string{"artex.example.com"}, DetailURL: baseURL,
		}},
		HomeURL: baseURL,
	}
}
func (s *Server) notifierBaseURL(pg *db.DB) string {
	v, _, _ := pg.GetSetting(settingNotifyPublicBaseURL)
	return trimTrailingSlash(v)
}
func (s *Server) notifyListDeliveries(w http.ResponseWriter, r *http.Request) {
	if pg := s.pg(w); pg != nil {
		q := r.URL.Query()
		f := db.NotificationDeliveryFilter{State: q.Get("state"), EventKind: q.Get("event_kind"), ChannelID: int64(atoiDefault(q.Get("channel_id"), 0))}
		page, pageSize := queryInt(r, "page", 1), queryInt(r, "page_size", 50)
		if items, total, err := pg.ListNotificationDeliveries(r.Context(), f, page, pageSize); !checkErr(w, err) {
			writeJSON(w, 200, map[string]any{"deliveries": mapSlice(items, toNotifyDeliveryDTO), "total": total, "page": page, "page_size": pageSize})
		}
	}
}
func (s *Server) notifyRetryDelivery(w http.ResponseWriter, r *http.Request) {
	if pg, id, ok := s.pgAndID(w, r, "id", "invalid delivery id", false); ok && !checkStatusErr(w, 400, pg.RetryNotificationDelivery(r.Context(), id)) {
		s.notifier.Wake()
		writeOK(w)
	}
}
func notifyChannelLookupErr(w http.ResponseWriter, err error) {
	writeMappedErr(w, err, 500, errRule{db.ErrNotificationChannelNotFound, 404, "notification channel does not exist"})
}
