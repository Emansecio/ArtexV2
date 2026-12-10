package server

import (
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
)

// startupNoiseProfile is the noise profile to apply at startup: the stored
// noise_profile setting when there is a valid one, else ARTEX_NOISE_PROFILE.
func startupNoiseProfile(pg *db.DB) egress.Profile {
	v, ok, err := pg.GetSetting(settingNoiseProfile)
	if err != nil {
		log.Printf("[egress] read %s setting: %v; using ARTEX_NOISE_PROFILE", settingNoiseProfile, err)
	}
	if ok {
		if p, valid := egress.ProfileByName(v); valid {
			return p
		}
		log.Printf("[egress] stored %s=%q is not off, quiet, balanced or aggressive; using ARTEX_NOISE_PROFILE", settingNoiseProfile, v)
	}
	return egress.ProfileFromEnv()
}

// ensureAutonomousNoiseProfile promotes the active egress profile from "off" to
// "balanced" when unattended mode starts a task, unless the operator explicitly
// pinned noise_profile=off in DB settings or ARTEX_NOISE_PROFILE=off.
func ensureAutonomousNoiseProfile(pg *db.DB) {
	if egress.CurrentProfile().Name != "off" {
		return
	}
	if pg != nil {
		if v, ok, err := pg.GetSetting(settingNoiseProfile); err == nil && ok && strings.EqualFold(strings.TrimSpace(v), "off") {
			return
		}
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("ARTEX_NOISE_PROFILE")), "off") {
		return
	}
	if p, ok := egress.ProfileByName("balanced"); ok {
		egress.SetProfile(p)
		log.Printf("[egress] unattended mode active with default off profile: promoted noise profile to %s", p.Name)
	}
}

func egressSnapshotPayload(g *egress.Governor) map[string]any {
	hosts := g.Snapshot()
	quarantined := 0
	for _, h := range hosts {
		if h.Quarantined {
			quarantined++
		}
	}
	return map[string]any{
		"profile":           g.Profile().Name,
		"adaptive":          egress.AdaptiveEnabled(),
		"quarantined_count": quarantined,
		"hosts":             hosts,
	}
}

// noiseStatus returns the current noise profile and the per-host counters and
// adaptive egress state (dynamic limit, backoff, quarantine) of its governor,
// read without starting a new minute.
func (s *Server) noiseStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, egressSnapshotPayload(egress.Current()))
}

// taskEgressTelemetry exposes the current egress governor state (dynamic host
// limits, backoff windows, and quarantined hosts) for a task's telemetry view.
func (s *Server) taskEgressTelemetry(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	payload := egressSnapshotPayload(egress.Current())
	payload["task_id"] = t.ID
	writeJSON(w, 200, payload)
}
