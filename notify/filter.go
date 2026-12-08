package notify

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Filter is the JSONB filter contract in notification_channels.filter.
// Absent or empty fields impose no restriction.
type Filter struct {
	MinSeverity      string   `json:"min_severity"`
	TaskIDs          []int64  `json:"task_ids"`
	AssetIDs         []int64  `json:"asset_ids"`
	VulnClassInclude []string `json:"vulnclass_include"`
	VulnClassExclude []string `json:"vulnclass_exclude"`
	OnStatusChange   bool     `json:"on_status_change"`
}

// ParseFilter parses raw filter JSON, failing open to a zero-value Filter
// (match everything) on malformed input so alerts are never silently dropped.
func ParseFilter(raw []byte) Filter {
	var f Filter
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &f)
	}
	return f
}

// ValidMinSeverity reports whether s is a valid severity threshold (empty = none).
func ValidMinSeverity(s string) bool {
	if s == "" {
		return true
	}
	_, ok := severityRank[s]
	return ok
}

// Validate checks value-restricted filter fields on the write path so typos do
// not silently degrade into matching every event.
func (f Filter) Validate() error {
	if !ValidMinSeverity(f.MinSeverity) {
		return fmt.Errorf("invalid min_severity %q; valid values: low / medium / high / critical, or empty for no threshold", f.MinSeverity)
	}
	return nil
}

// Match reports whether s satisfies f (event kind, severity, scope, vulnclass).
func Match(f Filter, s Snapshot) bool {
	if s.Kind == EventFindingStatusChanged && !f.OnStatusChange {
		return false
	}
	if !AtLeast(s.Severity, f.MinSeverity) {
		return false
	}
	if len(f.TaskIDs) > 0 && !slices.Contains(f.TaskIDs, s.TaskID) {
		return false
	}
	if len(f.AssetIDs) > 0 && !intersectsInt(f.AssetIDs, s.AssetIDs) {
		return false
	}
	// Exclusion takes precedence over inclusion.
	if len(f.VulnClassExclude) > 0 && containsAnyFold(s.VulnClass, f.VulnClassExclude) {
		return false
	}
	if len(f.VulnClassInclude) > 0 && !containsAnyFold(s.VulnClass, f.VulnClassInclude) {
		return false
	}
	return true
}

func intersectsInt(a, b []int64) bool {
	for _, v := range b {
		if slices.Contains(a, v) {
			return true
		}
	}
	return false
}

func containsAnyFold(s string, keywords []string) bool {
	lower := strings.ToLower(s)
	for _, kw := range keywords {
		if kw = strings.ToLower(strings.TrimSpace(kw)); kw != "" && strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}
