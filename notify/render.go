package notify

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

const ellipsis = "…"

// TruncateBytes truncates s to at most max bytes on a valid UTF-8 rune boundary,
// appending an ellipsis when space allows. max<=0 means unlimited.
func TruncateBytes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	budget, suffix := max-len(ellipsis), ellipsis
	if budget < 0 {
		budget, suffix = max, ""
	}
	cut := budget
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + suffix
}

// OneLine collapses whitespace to single spaces and truncates by rune count.
func OneLine(s string, max int) string {
	return TruncateRunes(strings.Join(strings.Fields(s), " "), max)
}

// TruncateRunes truncates s to at most max runes with an ellipsis. max<=0 means unlimited.
func TruncateRunes(s string, max int) string {
	if max <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max <= 1 {
		return string(runes[:max])
	}
	return string(runes[:max-1]) + ellipsis
}

// TruncateHTML truncates an HTML fragment by rune count without leaving an
// unclosed tag (`<...`) or cut HTML entity (`&...`) at the tail.
func TruncateHTML(s string, max int) string {
	if max <= 0 || len([]rune(s)) <= max {
		return s
	}
	cut := TruncateRunes(s, max)
	if lt := strings.LastIndex(cut, "<"); lt >= 0 && !strings.Contains(cut[lt:], ">") {
		cut = cut[:lt]
	}
	if amp := strings.LastIndex(cut, "&"); amp >= 0 && !strings.Contains(cut[amp:], ";") {
		cut = cut[:amp]
	}
	return cut
}

// packItemCount returns how many whole items fit within maxSize (always >=1 if
// items is non-empty, so an oversized item never jams a batch).
func packItemCount(items []Item, maxSize, reserve int, footer string, size func(string) int, render func(Item, int) string) int {
	if maxSize <= 0 {
		return len(items)
	}
	budget := max(maxSize-reserve-size(footer), 0)
	used := 0
	for i, it := range items {
		used += size(render(it, i))
		if used > budget && i > 0 {
			return i
		}
	}
	return len(items)
}

func byteSize(s string) int { return len(s) }
func runeSize(s string) int { return utf8.RuneCountInString(s) }

func assetLine(assets []string, limit int) string {
	if len(assets) == 0 {
		return ""
	}
	if limit <= 0 || len(assets) <= limit {
		return strings.Join(assets, ", ")
	}
	return strings.Join(assets[:limit], ", ") + " and " + itoa(len(assets)-limit) + " more"
}

func itoa(n int) string { return strconv.Itoa(n) }

func severitySummary(items []Item, fmtPart func(sev, label string, n int) string, sep string) string {
	counts := map[string]int{}
	for _, it := range items {
		counts[it.Severity]++
	}
	var parts []string
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmtPart(sev, SeverityLabel(sev), n))
		}
	}
	return strings.Join(parts, sep)
}
