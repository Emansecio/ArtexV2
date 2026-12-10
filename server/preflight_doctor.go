package server

import (
	"context"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/toolbox"
)

const preflightDoctorTimeout = 2 * time.Second

// RunTaskPreflightDoctor runs fast, local-only environment readiness checks for a
// task and records at most one compact Origin="preflight" fact node. It never
// performs external network calls (safe under target_gate).
func RunTaskPreflightDoctor(ctx context.Context, m *Manager, t *Task) {
	if m == nil || t == nil || t.Store == nil {
		return
	}
	if ctx != nil && ctx.Err() != nil {
		return
	}
	docCtx, cancel := context.WithTimeout(ctxOrBg(ctx), preflightDoctorTimeout)
	defer cancel()
	if docCtx.Err() != nil {
		return
	}

	if existing, err := t.Store.FindLatestNodeByOrigin(db.KindFact, "preflight"); err == nil && existing != nil {
		return
	}

	tools := toolbox.ActiveTools()
	wordlists := toolbox.WordlistNames()
	wordlistsDir := toolbox.WordlistsDir()
	wordlistsReadable := len(wordlists) > 0
	if wordlistsDir != "" {
		if info, err := os.Stat(wordlistsDir); err != nil || !info.IsDir() {
			wordlistsReadable = false
		}
	}

	proxyOn := m.TrafficEnabled() && strings.TrimSpace(m.ProxyAddrForTask(t.ID)) != ""
	caPath := strings.TrimSpace(m.ProxyCACert())
	caReadable := false
	if caPath != "" {
		if raw, err := os.ReadFile(caPath); err == nil && len(raw) > 0 && strings.Contains(string(raw), "BEGIN CERTIFICATE") {
			caReadable = true
		}
	}

	targetGate := t.targetScope(0).Enabled()
	unattended := m.UnattendedMode()

	oob := m.OOB()
	oobReady := oob != nil && !oob.closedFlag.Load()

	var sessionNames []string
	if taskID, err := strconv.ParseInt(t.ID, 10, 64); err == nil && taskID > 0 && m.pg != nil {
		if profs, serr := m.pg.ListTaskAuthProfileSummaries(taskID); serr == nil {
			for _, p := range profs {
				sessionNames = append(sessionNames, fmt.Sprintf("%s(%s:%s)", p.Name, p.Role, p.Status))
			}
		}
	}

	var secragStatus db.SecragPreflightStatus
	if m.pg != nil {
		healSecrag := unattended || parseEnvBoolFlag(os.Getenv("ARTEX_SECRAG_AUTOHEAL"))
		secragStatus = m.pg.CheckSecragPreflight(healSecrag)
		if len(secragStatus.HealedRoles) > 0 {
			log.Printf("[preflight] task %s healed secrag visibility for roles: %s", t.ID, strings.Join(secragStatus.HealedRoles, ","))
		}
	}

	var issues []string
	if m.TrafficEnabled() && (!proxyOn || !caReadable) {
		issues = append(issues, fmt.Sprintf("proxy_on=%v ca_readable=%v", proxyOn, caReadable))
	}
	if !wordlistsReadable {
		issues = append(issues, "wordlists_unavailable")
	}
	if secragStatus.Present && !secragStatus.Enabled {
		issues = append(issues, "secrag_disabled")
	} else if secragStatus.Present && len(secragStatus.MissingRoles) > 0 {
		issues = append(issues, "secrag_missing_roles="+strings.Join(secragStatus.MissingRoles, ","))
	}

	summary := fmt.Sprintf(
		"Preflight: tools=%d wordlists=%d proxy=%v ca_ok=%v target_gate=%v unattended=%v oob=%v secrag=%v sessions=%d",
		len(tools), len(wordlists), proxyOn, caReadable, targetGate, unattended, oobReady, secragStatus.Enabled, len(sessionNames),
	)
	if len(issues) > 0 {
		summary += " warnings=[" + strings.Join(issues, "; ") + "]"
	}

	payload := map[string]any{
		"summary":              summary,
		"source":               "preflight_doctor_v1",
		"tools_count":          len(tools),
		"wordlists":            wordlists,
		"wordlists_readable":   wordlistsReadable,
		"proxy_on":             proxyOn,
		"ca_readable":          caReadable,
		"target_gate":          targetGate,
		"unattended":           unattended,
		"oob_ready":            oobReady,
		"secrag_present":       secragStatus.Present,
		"secrag_enabled":       secragStatus.Enabled,
		"secrag_roles":         secragStatus.VisibleRoles,
		"secrag_missing_roles": secragStatus.MissingRoles,
		"secrag_healed_roles":  secragStatus.HealedRoles,
		"sessions":             sessionNames,
	}
	if docCtx.Err() != nil {
		return
	}
	if _, err := t.Store.AddNode(db.KindFact, payload, 7, "confirmed", "preflight", nil); err != nil {
		log.Printf("[preflight] task %s persist fact: %v", t.ID, err)
	}
}

func ctxOrBg(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}
