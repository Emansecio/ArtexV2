package notify

import (
	"context"
	"fmt"
)

const weComMarkdownLimit = 4096 // hard byte limit for WeCom group bot markdown

type weComChannel struct{}

func (weComChannel) Kind() string              { return KindWeCom }
func (weComChannel) DefaultRatePerMin() int    { return 20 }
func (weComChannel) SecretKeys() []string      { return []string{"webhook"} }
func (weComChannel) DestinationKeys() []string { return []string{"webhook"} }

func (weComChannel) Validate(cfg map[string]any) error {
	return validateRequiredURL(cfg, "webhook", "Webhook address")
}

func (c weComChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	content, kept := markdownBody(m, weComMarkdownLimit)
	payload := map[string]any{
		"msgtype":  "markdown",
		"markdown": map[string]any{"content": content},
	}
	var res botErrResp
	if err := postJSONResult(ctx, cfgString(cfg, "webhook"), payload, "WeCom", &res); err != nil {
		return 0, err
	}
	if res.ErrCode == 45009 {
		return 0, fmt.Errorf("WeCom rate limited %d: %s", res.ErrCode, res.ErrMsg)
	}
	if res.ErrCode != 0 {
		return 0, Permanent(fmt.Errorf("WeCom returned error %d: %s", res.ErrCode, res.ErrMsg))
	}
	return kept, nil
}
