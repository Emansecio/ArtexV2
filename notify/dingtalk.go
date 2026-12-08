package notify

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"time"
)

type dingTalkChannel struct{}

func (dingTalkChannel) Kind() string              { return KindDingTalk }
func (dingTalkChannel) DefaultRatePerMin() int    { return 20 }
func (dingTalkChannel) SecretKeys() []string      { return []string{"webhook", "secret"} }
func (dingTalkChannel) DestinationKeys() []string { return []string{"webhook"} }

func (dingTalkChannel) Validate(cfg map[string]any) error {
	return validateRequiredURL(cfg, "webhook", "Webhook address")
}

func (c dingTalkChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	endpoint, err := dingTalkSignedURL(cfgString(cfg, "webhook"), cfgString(cfg, "secret"), time.Now())
	if err != nil {
		return 0, Permanent(err)
	}

	title := markdownTitle(m)
	text, kept := markdownBody(m, 20000)
	var payload any
	if !m.Batch && len(m.Items) == 1 && m.Items[0].DetailURL != "" {
		payload = map[string]any{
			"msgtype": "actionCard",
			"actionCard": map[string]any{
				"title": title, "text": text, "btnOrientation": "0",
				"singleTitle": "View details", "singleURL": m.Items[0].DetailURL,
			},
		}
	} else {
		payload = map[string]any{
			"msgtype":  "markdown",
			"markdown": map[string]any{"title": title, "text": text},
		}
	}

	var res botErrResp
	if err := postJSONResult(ctx, endpoint, payload, "DingTalk", &res); err != nil {
		return 0, err
	}
	if res.ErrCode != 0 {
		return 0, Permanent(fmt.Errorf("DingTalk returned error %d: %s", res.ErrCode, res.ErrMsg))
	}
	return kept, nil
}

// dingTalkSignedURL signs hook with HMAC-SHA256(key=secret, msg=ms+"\n"+secret).
func dingTalkSignedURL(hook, secret string, now time.Time) (string, error) {
	if secret == "" {
		return hook, nil
	}
	ts := strconv.FormatInt(now.UnixMilli(), 10)
	u, err := url.Parse(hook)
	if err != nil {
		return "", fmt.Errorf("failed to parse Webhook address: %s", redactRequestTarget(hook))
	}
	q := u.Query()
	q.Set("timestamp", ts)
	q.Set("sign", hmacSHA256Base64(secret, ts+"\n"+secret))
	u.RawQuery = q.Encode()
	return u.String(), nil
}
