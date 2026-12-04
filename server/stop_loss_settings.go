package server

import (
	"fmt"
	"os"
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

// StopLossDefaults returns the global default result-based stop-loss policy.
// Persisted settings win over ARTEX_STOP_LOSS_* environment variables; unset
// means disabled (seconds=0, tokens=0).
func (m *Manager) StopLossDefaults() db.StopLossConfig {
	cfg := db.StopLossConfig{
		MinFindings: 1,
		Action:      db.StopLossActionStop,
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_STOP_LOSS_SECONDS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Seconds = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_STOP_LOSS_TOKENS")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			cfg.Tokens = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_STOP_LOSS_MIN_FINDINGS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.MinFindings = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_STOP_LOSS_MIN_SEVERITY")); v != "" {
		cfg.MinSeverity = v
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_STOP_LOSS_REQUIRE_VERIFIED")); v != "" {
		cfg.RequireVerified = parseBoolText(v)
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_STOP_LOSS_ACTION")); v != "" {
		cfg.Action = v
	}

	if m != nil && m.pg != nil {
		if v, ok, err := m.pg.GetSetting(settingStopLossSeconds); err == nil && ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				cfg.Seconds = n
			}
		}
		if v, ok, err := m.pg.GetSetting(settingStopLossTokens); err == nil && ok {
			if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
				cfg.Tokens = n
			}
		}
		if v, ok, err := m.pg.GetSetting(settingStopLossMinFindings); err == nil && ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				cfg.MinFindings = n
			}
		}
		if v, ok, err := m.pg.GetSetting(settingStopLossMinSeverity); err == nil && ok {
			cfg.MinSeverity = v
		}
		if v, ok, err := m.pg.GetSetting(settingStopLossRequireVerified); err == nil && ok {
			cfg.RequireVerified = parseBoolText(v)
		}
		if v, ok, err := m.pg.GetSetting(settingStopLossAction); err == nil && ok {
			cfg.Action = v
		}
	}

	norm, err := db.NormalizeStopLossConfig(cfg)
	if err != nil {
		return db.StopLossConfig{MinFindings: 1, Action: db.StopLossActionStop}
	}
	return norm
}

func parseBoolText(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// SetStopLossDefaults validates and persists global stop-loss defaults.
func (m *Manager) SetStopLossDefaults(cfg db.StopLossConfig) (db.StopLossConfig, error) {
	norm, err := db.NormalizeStopLossConfig(cfg)
	if err != nil {
		return cfg, err
	}
	if m == nil || m.pg == nil {
		return norm, fmt.Errorf("database unavailable")
	}
	if err := m.pg.SetSetting(settingStopLossSeconds, strconv.Itoa(norm.Seconds)); err != nil {
		return norm, err
	}
	if err := m.pg.SetSetting(settingStopLossTokens, strconv.FormatInt(norm.Tokens, 10)); err != nil {
		return norm, err
	}
	if err := m.pg.SetSetting(settingStopLossMinFindings, strconv.Itoa(norm.MinFindings)); err != nil {
		return norm, err
	}
	if err := m.pg.SetSetting(settingStopLossMinSeverity, norm.MinSeverity); err != nil {
		return norm, err
	}
	if err := m.pg.SetBool(settingStopLossRequireVerified, norm.RequireVerified); err != nil {
		return norm, err
	}
	if err := m.pg.SetSetting(settingStopLossAction, norm.Action); err != nil {
		return norm, err
	}
	return norm, nil
}

// UpdateTaskStopLoss updates per-task stop-loss configuration and syncs the
// live Task handle. When resetWindow is true, base_seconds/base_tokens are
// rebased to current spend and stop_loss_checked_at is cleared.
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
			if live := (*fn)(id); live > baseTokens {
				baseTokens = live
			}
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
			state.StopLoss = row.StopLoss
			state.StopLossBaseSeconds = row.StopLossBaseSeconds
			state.StopLossBaseTokens = row.StopLossBaseTokens
			state.StopLossCheckedAt = unixOrZero(row.StopLossCheckedAt)
			state.StopLossTriggerMetric = row.StopLossTriggerMetric
		})
	}
	m.mu.Unlock()
	m.taskStateMu.Unlock()
	if t != nil {
		t.WakeStopLoss()
	}
	return t, nil
}
