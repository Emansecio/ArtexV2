package server

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	// SurfaceMemoryAdvisoryPolicy explicitly documents that cross-task surface
	// memory is advisory read-only and must never suppress security tests.
	SurfaceMemoryAdvisoryPolicy = "advisory_read_only_never_suppress_tests"
	// SurfaceMemoryAdvisoryNotice warns agents against treating historical memory
	// as clean or skipping re-testing due to target drift or role changes.
	SurfaceMemoryAdvisoryNotice = "ADVISORY READ-ONLY PRIOR SURFACE MEMORY (single-company scoped, 7-day TTL): historical endpoints may have drifted or behave differently across auth roles. NEVER mark any endpoint as clean or skip/suppress security testing based on this advisory context."
	defaultSurfaceAdvisoryLimit = 32
)

// SurfaceMemoryAdvisoryItem is one historical surface observation for a single company.
type SurfaceMemoryAdvisoryItem struct {
	Host       string `json:"host"`
	Endpoint   string `json:"endpoint"`
	Method     string `json:"method"`
	AuthRole   string `json:"auth_role"`
	Summary    string `json:"summary,omitempty"`
	LastSeenAt string `json:"last_seen_at"`
}

// SurfaceMemoryAdvisory is the structured read-only advisory payload exposed to
// planner/worker context helpers. SuppressTests and MarksClean are always false.
type SurfaceMemoryAdvisory struct {
	CompanyID     int64                       `json:"company_id"`
	ReadOnly      bool                        `json:"read_only"`
	AdvisoryOnly  bool                        `json:"advisory_only"`
	SuppressTests bool                        `json:"suppress_tests"`
	MarksClean    bool                        `json:"marks_clean"`
	Policy        string                      `json:"policy"`
	Notice        string                      `json:"notice"`
	TTLDays       int                         `json:"ttl_days"`
	Entries       []SurfaceMemoryAdvisoryItem `json:"entries"`
}

// AdvisoryCompanySurfaceMemoryForTask returns non-expired (7-day TTL) advisory
// read-only surface memory strictly isolated to taskID's sole company.
// Returns (nil, nil) when the task has no single unambiguous company or no active entries.
func (s *Server) AdvisoryCompanySurfaceMemoryForTask(ctx context.Context, taskID int64, limit int) (*SurfaceMemoryAdvisory, error) {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = defaultSurfaceAdvisoryLimit
	}
	return AdvisoryCompanySurfaceMemoryAt(ctx, s.m.pg, taskID, time.Now().UTC(), limit)
}

// AdvisoryCompanySurfaceMemoryAt is the deterministic time-parameterized helper
// backing AdvisoryCompanySurfaceMemoryForTask.
func AdvisoryCompanySurfaceMemoryAt(ctx context.Context, pg *db.DB, taskID int64, now time.Time, limit int) (*SurfaceMemoryAdvisory, error) {
	if pg == nil || taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = defaultSurfaceAdvisoryLimit
	}
	companyID, rows, err := pg.ListTaskCompanySurfaceMemory(ctx, taskID, now, limit)
	if err != nil || companyID <= 0 || len(rows) == 0 {
		return nil, err
	}
	items := make([]SurfaceMemoryAdvisoryItem, 0, len(rows))
	for _, r := range rows {
		items = append(items, SurfaceMemoryAdvisoryItem{
			Host:       r.Host,
			Endpoint:   r.Endpoint,
			Method:     r.Method,
			AuthRole:   r.AuthRole,
			Summary:    sanitizeAdvisorySummary(r.Summary),
			LastSeenAt: r.LastSeenAt.UTC().Format(time.RFC3339),
		})
	}
	return &SurfaceMemoryAdvisory{
		CompanyID:     companyID,
		ReadOnly:      true,
		AdvisoryOnly:  true,
		SuppressTests: false,
		MarksClean:    false,
		Policy:        SurfaceMemoryAdvisoryPolicy,
		Notice:        SurfaceMemoryAdvisoryNotice,
		TTLDays:       int(db.CompanySurfaceMemoryTTL / (24 * time.Hour)),
		Entries:       items,
	}, nil
}

func sanitizeAdvisorySummary(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > 200 {
		return string(r[:200]) + "..."
	}
	return s
}

// RecordTaskCompanySurfaceMemory persists advisory single-company HTTP/endpoint/auth
// surface observations for taskID when the task belongs to a single company.
// Recorded entries are advisory only and never mark targets or endpoints clean.
func RecordTaskCompanySurfaceMemory(ctx context.Context, pg *db.DB, assets *db.AssetStore, taskID int64) int {
	if pg == nil || assets == nil || taskID <= 0 {
		return 0
	}
	if ctx == nil {
		ctx = context.Background()
	}
	companyID, err := pg.ResolveTaskSingleCompanyID(ctx, taskID)
	if err != nil || companyID <= 0 {
		return 0
	}
	httpAssets, err := assets.QueryByTask(taskID, "service", 200, 0)
	if err != nil {
		return 0
	}
	endpointAssets, _ := assets.QueryByTask(taskID, "endpoint", 200, 0)
	now := time.Now().UTC()
	seen := make(map[string]bool)
	recorded := 0
	record := func(rawURL, domain, method string, auth []map[string]any, status *int, title string, techs []string, params []map[string]any) {
		host, endpoint := parseSurfaceHostAndEndpoint(rawURL, domain)
		if host == "" {
			return
		}
		m := strings.ToUpper(strings.TrimSpace(method))
		if m == "" {
			m = "GET"
		}
		role := extractSurfaceAuthRole(auth)
		key := host + "\x00" + endpoint + "\x00" + m + "\x00" + role
		if seen[key] {
			return
		}
		seen[key] = true
		summary := buildSurfaceMemorySummary(status, title, techs, params)
		if _, uerr := pg.UpsertCompanySurfaceMemory(ctx, db.SurfaceMemoryEntry{
			CompanyID:  companyID,
			TaskID:     &taskID,
			Host:       host,
			Endpoint:   endpoint,
			Method:     m,
			AuthRole:   role,
			Summary:    summary,
			LastSeenAt: now,
		}); uerr == nil {
			recorded++
		}
	}
	for _, a := range httpAssets {
		if a == nil || strings.TrimSpace(a.URL) == "" {
			continue
		}
		record(a.URL, a.Domain, a.Method, a.Auth, a.StatusCode, a.PageTitle, a.Technologies, a.Params)
	}
	for _, a := range endpointAssets {
		if a == nil {
			continue
		}
		record(a.URL, a.Domain, a.Method, a.Auth, a.StatusCode, a.PageTitle, a.Technologies, a.Params)
	}
	return recorded
}

func parseSurfaceHostAndEndpoint(rawURL, fallbackDomain string) (string, string) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL != "" {
		if u, err := url.Parse(rawURL); err == nil {
			if h := strings.ToLower(strings.TrimSpace(u.Hostname())); h != "" {
				ep := u.EscapedPath()
				if ep == "" {
					ep = "/"
				}
				return h, ep
			}
		}
	}
	host := strings.ToLower(strings.TrimSpace(fallbackDomain))
	return host, "/"
}

func extractSurfaceAuthRole(auth []map[string]any) string {
	for _, item := range auth {
		for _, k := range []string{"role", "username", "type"} {
			if raw, ok := item[k]; ok {
				if s := strings.TrimSpace(fmt.Sprint(raw)); s != "" && s != "<nil>" {
					return strings.ToLower(s)
				}
			}
		}
	}
	return "anon"
}

func buildSurfaceMemorySummary(status *int, title string, techs []string, params []map[string]any) string {
	var parts []string
	if status != nil && *status > 0 {
		parts = append(parts, fmt.Sprintf("status=%d", *status))
	}
	if t := strings.TrimSpace(title); t != "" {
		parts = append(parts, "title="+t)
	}
	if len(techs) > 0 {
		limit := min(len(techs), 4)
		parts = append(parts, "tech="+strings.Join(techs[:limit], ","))
	}
	if len(params) > 0 {
		var pnames []string
		for _, p := range params {
			if n := strings.TrimSpace(fmt.Sprint(p["name"])); n != "" && n != "<nil>" {
				pnames = append(pnames, n)
				if len(pnames) >= 4 {
					break
				}
			}
		}
		if len(pnames) > 0 {
			parts = append(parts, "params="+strings.Join(pnames, ","))
		}
	}
	return sanitizeAdvisorySummary(strings.Join(parts, "; "))
}
