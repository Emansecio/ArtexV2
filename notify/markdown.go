package notify

import (
	"fmt"
	"strings"
)

// Default truncation limits for IM notifications.
const (
	DefaultMaxAssetsShown  = 3
	DefaultMaxSummaryRunes = 120
	markdownReservedBytes  = 320
)

var markdownReplacer = strings.NewReplacer(
	`\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`,
	"[", `\[`, "]", `\]`, "(", `\(`, ")", `\)`,
	"!", `\!`, "#", `\#`, ">", `\>`, "|", `\|`, "~", `\~`,
)

// markdownEscape escapes markdown metacharacters in untrusted content.
func markdownEscape(s string) string { return markdownReplacer.Replace(s) }

func markdownText(s string, maxRunes int) string { return markdownEscape(OneLine(s, maxRunes)) }

// markdownTitle returns the unescaped message title; each channel escapes it for its own format.
func markdownTitle(m Message) string {
	if m.Batch {
		return fmt.Sprintf("Vulnerability digest · %d total", len(m.Items))
	}
	if len(m.Items) == 0 {
		return "Vulnerability notification"
	}
	it := m.Items[0]
	return fmt.Sprintf("[%s] %s", SeverityLabel(it.Severity), OneLine(it.Title(), 0))
}

// markdownBody renders the markdown body and returns (text, keptItems). maxBytes<=0 is unlimited.
func markdownBody(m Message, maxBytes int) (string, int) {
	if !m.Batch {
		if len(m.Items) == 0 {
			return "", 0
		}
		var b strings.Builder
		writeItem(&b, m.Items[0], "", true, m.limits())
		return TruncateBytes(b.String(), maxBytes), 1
	}

	footer := ""
	if m.HomeURL != "" {
		footer = fmt.Sprintf("\n[View all on the platform](%s)\n", m.HomeURL)
	}
	lim := m.limits()
	kept := packItemCount(m.Items, maxBytes, markdownReservedBytes, footer, byteSize, func(it Item, idx int) string {
		var b strings.Builder
		writeItem(&b, it, fmt.Sprintf("%d. ", idx+1), false, lim)
		return b.String()
	})

	items := m.Items[:kept]
	var b strings.Builder
	b.WriteString(markdownBatchIntro(m, items, len(m.Items)))
	for i, it := range items {
		writeItem(&b, it, fmt.Sprintf("%d. ", i+1), false, lim)
	}
	b.WriteString(footer)
	return TruncateBytes(b.String(), maxBytes), kept
}

func markdownBatchIntro(m Message, items []Item, total int) string {
	var b strings.Builder
	if m.WindowMinutes > 0 {
		fmt.Fprintf(&b, "**%d new vulnerabilities in the last %d minutes**", total, m.WindowMinutes)
	} else {
		fmt.Fprintf(&b, "**%d new vulnerabilities**", total)
	}
	if extra := total - len(items); extra > 0 {
		fmt.Fprintf(&b, " (this message shows the first %d, the remaining %d will continue in the next message)", len(items), extra)
	}
	if summary := severitySummary(items, func(_, label string, n int) string {
		return fmt.Sprintf("%s %d", label, n)
	}, " · "); summary != "" {
		b.WriteString("\n" + summary)
	}
	b.WriteString("\n\n")
	return b.String()
}

func writeMarkdownFields(b *strings.Builder, it Item, lim Limits, prefix, suffix string) {
	if it.IsStatusChange() {
		fmt.Fprintf(b, "%s**Status change**: %s → %s%s", prefix,
			markdownText(StatusLabel(it.FromStatus), 0), markdownText(StatusLabel(it.ToStatus), 0), suffix)
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		fmt.Fprintf(b, "%s**Type**: %s%s", prefix, markdownText(it.VulnClass, 0), suffix)
	}
	if a := assetLine(it.Assets, lim.AssetsShown); a != "" {
		fmt.Fprintf(b, "%s**Assets**: %s%s", prefix, markdownText(a, 0), suffix)
	}
	if it.Summary != "" {
		if s := markdownText(it.Summary, lim.SummaryRunes); s != "" {
			fmt.Fprintf(b, "%s**Summary**: %s%s", prefix, s, suffix)
		}
	}
}

func writeItem(b *strings.Builder, it Item, prefix string, single bool, lim Limits) {
	line := fmt.Sprintf("%s**%s · %s**", prefix, SeverityLabel(it.Severity), markdownText(it.Title(), 0))
	if !single {
		var extras []string
		if a := assetLine(it.Assets, lim.AssetsShown); a != "" {
			extras = append(extras, markdownText(a, 0))
		}
		if it.Summary != "" {
			extras = append(extras, markdownText(it.Summary, 60))
		}
		if len(extras) > 0 {
			line += " — " + strings.Join(extras, " · ")
		}
		b.WriteString(line + "\n")
		return
	}
	b.WriteString(line + "\n")
	writeMarkdownFields(b, it, lim, "", "\n")
	if it.DetailURL != "" {
		fmt.Fprintf(b, "[View details](%s)\n", it.DetailURL)
	}
}
