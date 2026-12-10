package server

import (
	"context"
	"fmt"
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

// RenderSurfaceMemoryAdvisoryBlock renders a compact read-only advisory text block
// for injection inside an untrusted nonce data envelope.
func RenderSurfaceMemoryAdvisoryBlock(adv *SurfaceMemoryAdvisory) string {
	if adv == nil || len(adv.Entries) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString(adv.Notice)
	sb.WriteByte('\n')
	for _, item := range adv.Entries {
		fmt.Fprintf(&sb, "- %s %s%s [role=%s, last_seen=%s]", item.Method, item.Host, item.Endpoint, item.AuthRole, item.LastSeenAt)
		if item.Summary != "" {
			sb.WriteString(": ")
			sb.WriteString(item.Summary)
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}
