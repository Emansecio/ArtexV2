package notify

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const (
	telegramTextLimit     = 4096 // character limit for sendMessage
	telegramReservedRunes = 160
)

type telegramChannel struct{}

func (telegramChannel) Kind() string              { return KindTelegram }
func (telegramChannel) DefaultRatePerMin() int    { return 20 }
func (telegramChannel) SecretKeys() []string      { return []string{"bot_token"} }
func (telegramChannel) DestinationKeys() []string { return []string{"base_url"} }

func (telegramChannel) Validate(cfg map[string]any) error {
	if cfgString(cfg, "bot_token") == "" {
		return errors.New("missing Bot Token")
	}
	if cfgString(cfg, "chat_id") == "" {
		return errors.New("missing Chat ID")
	}
	if base := cfgString(cfg, "base_url"); base != "" {
		if err := validateHTTPURL(base); err != nil {
			return fmt.Errorf("invalid API URL: %w", err)
		}
	}
	return nil
}

func (c telegramChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	endpoint, err := telegramEndpoint(cfg)
	if err != nil {
		return 0, Permanent(err)
	}
	text, kept := telegramHTML(m)
	payload := map[string]any{
		"chat_id":                  cfgString(cfg, "chat_id"),
		"text":                     text,
		"parse_mode":               "HTML",
		"disable_web_page_preview": false,
	}
	var res struct {
		OK          bool   `json:"ok"`
		ErrorCode   int    `json:"error_code"`
		Description string `json:"description"`
	}
	if err := postJSONResult(ctx, endpoint, payload, "Telegram", &res); err != nil {
		return 0, err
	}
	if res.OK {
		return kept, nil
	}
	if res.ErrorCode == 429 {
		return 0, fmt.Errorf("Telegram rate limit: %s", res.Description)
	}
	return 0, Permanent(fmt.Errorf("Telegram returned error %d: %s", res.ErrorCode, res.Description))
}

func telegramEndpoint(cfg map[string]any) (string, error) {
	base := strings.TrimSuffix(cfgString(cfg, "base_url"), "/")
	if base == "" {
		base = "https://api.telegram.org"
	}
	u, err := url.Parse(base + "/bot" + cfgString(cfg, "bot_token") + "/sendMessage")
	if err != nil {
		return "", fmt.Errorf("failed to build API URL (base URL: %s)", redactRequestTarget(base))
	}
	return u.String(), nil
}

func telegramHTML(m Message) (string, int) {
	lim := m.limits()
	var b strings.Builder
	if m.Batch {
		footer := ""
		if m.HomeURL != "" {
			footer = fmt.Sprintf("\n\n<a href=\"%s\">View all on the platform</a>", htmlEscapeAttr(m.HomeURL))
		}
		kept := packItemCount(m.Items, telegramTextLimit, telegramReservedRunes, footer, runeSize, func(it Item, idx int) string {
			return telegramBatchLine(it, idx+1, lim)
		})
		items := m.Items[:kept]
		b.WriteString("<b>" + htmlEscape(telegramBatchTitle(m, items, len(m.Items))) + "</b>")
		for i, it := range items {
			b.WriteString("\n" + htmlEscape(telegramBatchLine(it, i+1, lim)))
		}
		b.WriteString(footer)
		return TruncateHTML(b.String(), telegramTextLimit), kept
	}
	b.WriteString("<b>" + htmlEscape(markdownTitle(m)) + "</b>\n")
	if len(m.Items) == 0 {
		return b.String(), 0
	}
	it := m.Items[0]
	if it.IsStatusChange() {
		fmt.Fprintf(&b, "\n<b>Status change</b>: %s → %s",
			htmlEscape(StatusLabel(it.FromStatus)), htmlEscape(StatusLabel(it.ToStatus)))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		b.WriteString("\n<b>Type</b>: " + htmlEscape(it.VulnClass))
	}
	if a := assetLine(it.Assets, lim.AssetsShown); a != "" {
		b.WriteString("\n<b>Assets</b>: " + htmlEscape(a))
	}
	if s := OneLine(it.Summary, lim.SummaryRunes); s != "" {
		b.WriteString("\n<b>Summary</b>: " + htmlEscape(s))
	}
	if it.DetailURL != "" {
		fmt.Fprintf(&b, "\n\n<a href=\"%s\">View details</a>", htmlEscapeAttr(it.DetailURL))
	}
	return TruncateHTML(b.String(), telegramTextLimit), 1
}

func telegramBatchLine(it Item, idx int, lim Limits) string {
	if a := assetLine(it.Assets, lim.AssetsShown); a != "" {
		return fmt.Sprintf("%d. %s · %s — %s", idx, SeverityLabel(it.Severity), it.Title(), a)
	}
	return fmt.Sprintf("%d. %s · %s", idx, SeverityLabel(it.Severity), it.Title())
}

func telegramBatchTitle(m Message, items []Item, total int) string {
	title := fmt.Sprintf("Vulnerability digest · %d total", total)
	if extra := total - len(items); extra > 0 {
		title += fmt.Sprintf(" (showing the first %d, %d more in the next message)", len(items), extra)
	}
	if m.WindowMinutes > 0 {
		title = fmt.Sprintf("Last %d min · %s", m.WindowMinutes, title)
	}
	return title
}
