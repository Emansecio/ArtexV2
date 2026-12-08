// Package notify implements stateless IM and email notification channel
// adapters for vulnerability findings. It depends only on the standard library;
// channel configs are passed per call as map[string]any.
package notify

// Channel kind identifiers (valid notification_channels.kind values).
const (
	KindDingTalk = "dingtalk"
	KindFeishu   = "feishu"
	KindWeCom    = "wecom"
	KindWebhook  = "webhook"
	KindTelegram = "telegram"
	KindEmail    = "email"
)

// Event kinds (notification_events.kind values).
const (
	EventFindingCreated       = "finding_created"
	EventFindingStatusChanged = "finding_status_changed"
)

// InitKind is the fallback value for an empty kind in config.
const InitKind = KindDingTalk

// severityRank maps known severities to ordinals; unknown severities rank 0.
var severityRank = map[string]int{
	"low":      1,
	"medium":   2,
	"high":     3,
	"critical": 4,
}

var severityLabels = map[string]string{
	"critical": "🔴 Critical",
	"high":     "🟠 High",
	"medium":   "🟡 Medium",
	"low":      "🔵 Low",
}

var statusLabels = map[string]string{
	"pending":        "Pending",
	"in_progress":    "In progress",
	"confirmed":      "Confirmed",
	"resolved":       "Resolved",
	"fixed":          "Fixed",
	"false_positive": "False positive",
	"ignored":        "Ignored",
	"duplicate":      "Duplicate",
	"risk_accepted":  "Risk accepted",
}

// SeverityRank returns the ordinal of a severity; unknown severities return 0.
func SeverityRank(severity string) int { return severityRank[severity] }

// SeverityLabel returns the severity display label with emoji, or severity as-is if unknown.
func SeverityLabel(severity string) string {
	if s, ok := severityLabels[severity]; ok {
		return s
	}
	return severity
}

// StatusLabel maps a finding status to a human-readable label, or status as-is if unknown.
func StatusLabel(status string) string {
	if s, ok := statusLabels[status]; ok {
		return s
	}
	return status
}

// AtLeast reports whether severity meets the min threshold (empty min always passes).
func AtLeast(severity, min string) bool {
	return min == "" || SeverityRank(severity) >= SeverityRank(min)
}
