package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	feishuMaxCardBytes  = 16000 // below Feishu's 20 KB hard request cap
	feishuEnvelopeBytes = 113   // signed outer JSON envelope overhead
)

type feishuChannel struct{}

func (feishuChannel) Kind() string              { return KindFeishu }
func (feishuChannel) DefaultRatePerMin() int    { return 100 }
func (feishuChannel) SecretKeys() []string      { return []string{"webhook", "secret"} }
func (feishuChannel) DestinationKeys() []string { return []string{"webhook"} }

func (feishuChannel) Validate(cfg map[string]any) error {
	return validateRequiredURL(cfg, "webhook", "Webhook URL")
}

func (c feishuChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	card, kept := feishuCard(m)
	payload := map[string]any{"msg_type": "interactive", "card": card}
	if secret := cfgString(cfg, "secret"); secret != "" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		payload["timestamp"] = ts
		payload["sign"] = feishuSign(ts, secret)
	}

	var res struct {
		Code          int    `json:"code"`
		Msg           string `json:"msg"`
		StatusCode    int    `json:"StatusCode"`
		StatusMessage string `json:"StatusMessage"`
	}
	if err := postJSONResult(ctx, cfgString(cfg, "webhook"), payload, "Feishu", &res); err != nil {
		return 0, err
	}
	if res.Code != 0 {
		return 0, Permanent(fmt.Errorf("Feishu returned error %d: %s", res.Code, res.Msg))
	}
	if res.StatusCode != 0 {
		return 0, Permanent(fmt.Errorf("Feishu returned error %d: %s", res.StatusCode, res.StatusMessage))
	}
	return kept, nil
}

// feishuSign computes HMAC-SHA256(key=timestamp+"\n"+secret, msg="") per Feishu's spec.
func feishuSign(timestamp, secret string) string {
	return hmacSHA256Base64(timestamp+"\n"+secret, "")
}

var feishuSeverityTemplates = map[string]string{
	"critical": "red",
	"high":     "orange",
	"medium":   "yellow",
	"low":      "blue",
}

func feishuSeverityTemplate(severity string) string {
	if t, ok := feishuSeverityTemplates[severity]; ok {
		return t
	}
	return "grey"
}

// feishuCard builds an interactive card and returns (card, keptItems) within feishuMaxCardBytes.
func feishuCard(m Message) (map[string]any, int) {
	lim := m.limits()
	budget := feishuMaxCardBytes - markdownReservedBytes
	header := map[string]any{"title": map[string]any{"tag": "plain_text", "content": markdownTitle(m)}}
	if len(m.Items) > 0 {
		header["template"] = feishuSeverityTemplate(m.Items[0].Severity)
	}
	card := map[string]any{
		"config": map[string]any{"wide_screen_mode": true},
		"header": header,
	}

	elements, kept := []any{}, 0
	if m.Batch {
		digest := func(n int, lines []any) []any {
			out := append([]any{feishuMarkdownDiv(markdownBatchIntro(m, m.Items[:n], len(m.Items)))}, lines...)
			if m.HomeURL != "" {
				out = append(out, feishuButton("View all on the platform", m.HomeURL))
			}
			return out
		}
		var lines []any
		used := 0
		for i, it := range m.Items {
			line := feishuMarkdownDiv(TruncateBytes(feishuBatchLine(it, i+1, lim), budget))
			used += feishuJSONSize(line) + 1
			card["elements"] = digest(i+1, nil)
			if i > 0 && feishuEnvelopeBytes+feishuJSONSize(card)+used > feishuMaxCardBytes {
				break
			}
			lines = append(lines, line)
		}
		kept = len(lines)
		elements = digest(kept, lines)
	} else if len(m.Items) > 0 {
		kept = 1
		it := m.Items[0]
		elements = append(elements, feishuMarkdownDiv(TruncateBytes(feishuItemLines(it, lim), budget)))
		if it.DetailURL != "" {
			elements = append(elements, feishuButton("View details", it.DetailURL))
		}
	}
	card["elements"] = elements
	return card, kept
}

func feishuJSONSize(v any) int {
	raw, _ := json.Marshal(v)
	return len(raw)
}

func feishuMarkdownDiv(content string) map[string]any {
	return map[string]any{"tag": "div", "text": map[string]any{"tag": "lark_md", "content": content}}
}

func feishuButton(label, targetURL string) map[string]any {
	return map[string]any{
		"tag": "action",
		"actions": []any{map[string]any{
			"tag": "button", "type": "primary", "url": targetURL,
			"text": map[string]any{"tag": "lark_md", "content": label},
		}},
	}
}

func feishuItemLines(it Item, lim Limits) string {
	var b strings.Builder
	fmt.Fprintf(&b, "**%s · %s**", SeverityLabel(it.Severity), markdownText(it.Title(), 0))
	writeMarkdownFields(&b, it, lim, "\n", "")
	return b.String()
}

func feishuBatchLine(it Item, index int, lim Limits) string {
	line := fmt.Sprintf("**%d. %s · %s**", index, SeverityLabel(it.Severity), markdownText(it.Title(), 0))
	if a := assetLine(it.Assets, lim.AssetsShown); a != "" {
		line += " — " + markdownText(a, 0)
	}
	return line
}
