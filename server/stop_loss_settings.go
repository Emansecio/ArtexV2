package server

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	settingStopLossSeconds         = "stop_loss_seconds"
	settingStopLossTokens          = "stop_loss_tokens"
	settingStopLossMinFindings     = "stop_loss_min_findings"
	settingStopLossMinSeverity     = "stop_loss_min_severity"
	settingStopLossRequireVerified = "stop_loss_require_verified"
	settingStopLossAction          = "stop_loss_action"
)

func applyStopLossSetting(cfg *db.StopLossConfig, key, raw string) {
	v := strings.TrimSpace(raw)
	switch key {
	case settingStopLossSeconds:
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Seconds = n
		}
	case settingStopLossTokens:
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			cfg.Tokens = n
		}
	case settingStopLossMinFindings:
		if n, err := strconv.Atoi(v); err == nil {
			cfg.MinFindings = n
		}
	case settingStopLossMinSeverity:
		cfg.MinSeverity = raw
	case settingStopLossRequireVerified:
		cfg.RequireVerified = parseBoolText(raw)
	case settingStopLossAction:
		cfg.Action = raw
	}
}

// StopLossDefaults returns global stop-loss defaults; DB settings override ARTEX_STOP_LOSS_* env vars.
func (m *Manager) StopLossDefaults() db.StopLossConfig {
	cfg := db.StopLossConfig{MinFindings: 1, Action: db.StopLossActionStop}
	keys := []string{settingStopLossSeconds, settingStopLossTokens, settingStopLossMinFindings, settingStopLossMinSeverity, settingStopLossRequireVerified, settingStopLossAction}
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv("ARTEX_" + strings.ToUpper(k))); v != "" {
			applyStopLossSetting(&cfg, k, v)
		}
	}
	if m != nil && m.pg != nil {
		for _, k := range keys {
			if v, ok, err := m.pg.GetSetting(k); err == nil && ok {
				applyStopLossSetting(&cfg, k, v)
			}
		}
	}
	if norm, err := db.NormalizeStopLossConfig(cfg); err == nil {
		return norm
	}
	return db.StopLossConfig{MinFindings: 1, Action: db.StopLossActionStop}
}

func parseBoolText(s string) bool {
	return slices.Contains([]string{"1", "true", "yes", "on"}, strings.ToLower(strings.TrimSpace(s)))
}

func (m *Manager) SetStopLossDefaults(cfg db.StopLossConfig) (db.StopLossConfig, error) {
	norm, err := db.NormalizeStopLossConfig(cfg)
	if err != nil {
		return cfg, err
	}
	if m == nil || m.pg == nil {
		return norm, fmt.Errorf("database unavailable")
	}
	for _, kv := range [][2]string{
		{settingStopLossSeconds, strconv.Itoa(norm.Seconds)}, {settingStopLossTokens, strconv.FormatInt(norm.Tokens, 10)},
		{settingStopLossMinFindings, strconv.Itoa(norm.MinFindings)}, {settingStopLossMinSeverity, norm.MinSeverity}, {settingStopLossAction, norm.Action},
	} {
		if err := m.pg.SetSetting(kv[0], kv[1]); err != nil {
			return norm, err
		}
	}
	return norm, m.pg.SetBool(settingStopLossRequireVerified, norm.RequireVerified)
}

func (m *Manager) UpdateTaskStopLoss(id string, cfg db.StopLossConfig, resetWindow bool) (*Task, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid task id %q", id)
	}
	var baseSeconds, baseTokens int64
	if resetWindow {
		if t, ok := m.Task(id); ok && t != nil {
			baseSeconds = t.lifecycleSnapshot().activeRunSecondsAt(time.Now().Unix())
		} else if row, gErr := m.pg.GetTask(n); gErr == nil && row != nil {
			baseSeconds = row.ActiveRunSeconds
		}
		if tok, _, sErr := m.pg.TaskLLMSpend(id); sErr == nil {
			baseTokens = tok
		}
		if fn := m.liveTokenSpendFn.Load(); fn != nil && *fn != nil {
			baseTokens = max(baseTokens, (*fn)(id))
		}
	}
	m.taskStateMu.Lock()
	row, err := m.pg.UpdateTaskStopLoss(n, cfg, resetWindow, baseSeconds, baseTokens)
	if err != nil {
		m.taskStateMu.Unlock()
		return nil, err
	}
	m.mu.Lock()
	t := m.tasks[id]
	if t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.StopLoss, state.StopLossBaseSeconds, state.StopLossBaseTokens = row.StopLoss, row.StopLossBaseSeconds, row.StopLossBaseTokens
			state.StopLossCheckedAt, state.StopLossTriggerMetric = unixOrZero(row.StopLossCheckedAt), row.StopLossTriggerMetric
		})
	}
	m.mu.Unlock()
	m.taskStateMu.Unlock()
	if t != nil {
		t.WakeStopLoss()
	}
	return t, nil
}
