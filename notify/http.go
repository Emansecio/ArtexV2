package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
)

// AllowLocalTargetsEnv permits delivering to loopback/link-local targets when
// set to "1" or "true" (disabled by default to prevent SSRF / metadata access).
const AllowLocalTargetsEnv = "ARTEX_NOTIFY_ALLOW_LOCAL"

func allowLocalTargets() bool {
	v := strings.TrimSpace(os.Getenv(AllowLocalTargetsEnv))
	return v == "1" || strings.EqualFold(v, "true")
}

// isBlockedDialIP rejects loopback, link-local (incl. 169.254.169.254),
// unspecified, and multicast IPs while allowing RFC1918 intranet relays.
func isBlockedDialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4 // unwrap ::ffff:127.0.0.1
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// blockInternalDial enforces the IP allow-policy at dial time (covering DNS rebinding).
func blockInternalDial(_, address string, _ syscall.RawConn) error {
	if allowLocalTargets() {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("cannot parse target address %q", host)
	}
	if isBlockedDialIP(ip) {
		return fmt.Errorf("refusing to deliver to loopback/link-local address %s (if you really need to deliver to a local service, set %s=1)", ip, AllowLocalTargetsEnv)
	}
	return nil
}

// validateHTTPURL checks scheme/host and blocks literal loopback/link-local IPs.
// Parse errors are redacted so URL-embedded credentials never leak into error text.
func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("address cannot be parsed (%s)", redactRequestTarget(raw))
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("only http/https are supported, got %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("missing host name")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && isBlockedDialIP(ip) && !allowLocalTargets() {
		return fmt.Errorf("refusing to deliver to loopback/link-local address %s (if you really need to deliver to a local service, set %s=1)", ip, AllowLocalTargetsEnv)
	}
	return nil
}

func validateRequiredURL(cfg map[string]any, key, label string) error {
	raw := cfgString(cfg, key)
	if raw == "" {
		return errors.New("missing " + label)
	}
	if err := validateHTTPURL(raw); err != nil {
		return fmt.Errorf("invalid %s: %w", label, err)
	}
	return nil
}

func newNotifyTransport(base http.RoundTripper) *http.Transport {
	dialContext := (&net.Dialer{Timeout: 10 * time.Second, Control: blockInternalDial}).DialContext
	if t, ok := base.(*http.Transport); ok && t != nil {
		clone := t.Clone()
		clone.Proxy = nil
		clone.DialContext = dialContext
		return clone
	}
	return &http.Transport{
		Proxy:       nil,
		DialContext: dialContext,
	}
}

var notifyTransport = newNotifyTransport(http.DefaultTransport)

// httpClient sends direct notifications (bypassing target egress proxy) and
// refuses cross-host redirects so URL-embedded credentials are never leaked.
var httpClient = &http.Client{
	Timeout:   15 * time.Second,
	Transport: notifyTransport,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if len(via) > 0 && req.URL.Host != via[0].URL.Host {
			return fmt.Errorf("refusing cross-host redirect (%s → %s)", via[0].URL.Host, req.URL.Host)
		}
		return nil
	},
}

const respBodyLimit = 8 << 10

// doJSON sends an HTTP request with an optional JSON payload and returns the
// capped response body. Network errors, 408, 429, and 5xx are retryable; other
// 4xx and local URL/JSON errors are marked Permanent. Transport errors are redacted.
func doJSON(ctx context.Context, method, rawURL string, headers map[string]string, payload any) ([]byte, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, Permanent(fmt.Errorf("failed to build request body: %w", err))
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, Permanent(fmt.Errorf("invalid request URL: %s", redactRequestTarget(rawURL)))
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %s", redactTransportError(err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, respBodyLimit))
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return raw, nil
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout {
		return nil, fmt.Errorf("peer rate limit or timeout (HTTP %d): %s", resp.StatusCode, snippet(raw))
	}
	if resp.StatusCode >= 500 {
		return nil, fmt.Errorf("peer server error (HTTP %d): %s", resp.StatusCode, snippet(raw))
	}
	return nil, Permanent(fmt.Errorf("peer rejected the request (HTTP %d): %s", resp.StatusCode, snippet(raw)))
}

type botErrResp struct {
	ErrCode int    `json:"errcode"`
	ErrMsg  string `json:"errmsg"`
}

// postJSONResult POSTs payload to endpoint and unmarshals the JSON response into out.
func postJSONResult(ctx context.Context, endpoint string, payload any, channelName string, out any) error {
	raw, err := doJSON(ctx, http.MethodPost, endpoint, nil, payload)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("failed to parse %s response: %w (%s)", channelName, err, snippet(raw))
	}
	return nil
}

func hmacSHA256Base64(key, msg string) string {
	mac := hmac.New(sha256.New, []byte(key))
	if msg != "" {
		mac.Write([]byte(msg))
	}
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func snippet(raw []byte) string { return OneLine(string(raw), 200) }

// redactRequestTarget strips path/query/credentials, keeping only "scheme://host/…".
func redactRequestTarget(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(unparseable address)"
	}
	return u.Scheme + "://" + u.Host + "/…"
}

// redactTransportError strips URL credentials from *url.Error and fallback error strings.
func redactTransportError(err error) string {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		host := ""
		if u, parseErr := url.Parse(uerr.URL); parseErr == nil {
			host = u.Host
		}
		if uerr.Err != nil {
			return fmt.Sprintf("%s %s: %s", uerr.Op, host, uerr.Err)
		}
		return fmt.Sprintf("%s %s: unknown error", uerr.Op, host)
	}
	return redactURLsInText(err.Error())
}

func redactURLsInText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		rest := s[i:]
		if strings.HasPrefix(rest, "http://") || strings.HasPrefix(rest, "https://") {
			end := len(rest)
			if j := strings.IndexAny(rest, " \t\n\"'"); j >= 0 {
				end = j
			}
			b.WriteString(redactRequestTarget(rest[:end]))
			i += end
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}
