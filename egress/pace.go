package egress

import (
	"context"
	"encoding/base64"
	"net/url"
	"strings"
	"time"
)

// Bash commands reach targets through the recording proxy, outside the clients
// this package governs. With traffic capture on, the proxy URL in their
// environment carries a marker userinfo (MarkProxyURL). The proxy paces each
// request of a marked client connection with Wait, and leaves unmarked
// connections alone: WebFetch, the http custom tools and the enrich probe use
// the plain proxy URL and are already paced by their governor, so no request
// is paced twice. Best effort, not a security boundary: a command that ignores
// the proxy, or drops the marker, is not paced.

// PaceUser is the user and password of the marker userinfo.
const (
	PaceUser   = "artex-pace"
	TaskUser   = "artex-task"
	ReplayUser = "artex-replay"
)

func isValidTaskAttr(taskID string) bool {
	if len(taskID) == 0 || len(taskID) > 24 {
		return false
	}
	for i := 0; i < len(taskID); i++ {
		if taskID[i] < '0' || taskID[i] > '9' {
			return false
		}
	}
	return true
}

func isInternalProxyUser(user string) bool {
	return user == PaceUser || user == TaskUser || user == ReplayUser
}

// MarkProxyURLForTask attaches task attribution (and optionally the pace marker)
// to a proxy URL without clobbering non-Artex proxy credentials.
func MarkProxyURLForTask(raw, taskID string, pace bool) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	if u.User != nil && !isInternalProxyUser(u.User.Username()) {
		return raw
	}
	pass := ""
	if isValidTaskAttr(taskID) {
		pass = "task-" + taskID
	} else if u.User != nil {
		if existingPass, _ := u.User.Password(); strings.HasPrefix(existingPass, "task-") {
			if candidate := strings.TrimPrefix(existingPass, "task-"); isValidTaskAttr(candidate) {
				pass = existingPass
			}
		}
	}
	if pace {
		if pass == "" {
			pass = PaceUser
		}
		u.User = url.UserPassword(PaceUser, pass)
		return u.String()
	}
	if pass != "" {
		u.User = url.UserPassword(TaskUser, pass)
		return u.String()
	}
	return raw
}

// MarkProxyURL returns raw with the marker userinfo. raw is returned unchanged
// when it does not parse or carries non-Artex credentials. When raw already carries
// TaskUser attribution (e.g. artex-task:task-42), it upgrades the username to
// PaceUser while preserving the task-<id> password so both pacing and task attribution work.
func MarkProxyURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	if u.User != nil {
		if u.User.Username() == TaskUser {
			return MarkProxyURLForTask(raw, "", true)
		}
		return raw
	}
	u.User = url.UserPassword(PaceUser, PaceUser)
	return u.String()
}

// MarkProxyURLReplay marks a proxy URL as synthetic replay traffic while preserving
// optional task attribution.
func MarkProxyURLReplay(raw, taskID string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	if u.User != nil && !isInternalProxyUser(u.User.Username()) {
		return raw
	}
	pass := ReplayUser
	if isValidTaskAttr(taskID) {
		pass = "task-" + taskID
	} else if u.User != nil {
		if existingPass, _ := u.User.Password(); strings.HasPrefix(existingPass, "task-") {
			if candidate := strings.TrimPrefix(existingPass, "task-"); isValidTaskAttr(candidate) {
				pass = existingPass
			}
		}
	}
	u.User = url.UserPassword(ReplayUser, pass)
	return u.String()
}

// ParseProxyAttribution extracts Artex internal proxy markers (pacing, synthetic
// replay, and optional numeric taskID) from a Proxy-Authorization header value.
func ParseProxyAttribution(proxyAuthorization string) (paced, isReplay bool, taskID string) {
	scheme, enc, ok := strings.Cut(strings.TrimSpace(proxyAuthorization), " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return false, false, ""
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return false, false, ""
	}
	user, pass, _ := strings.Cut(string(dec), ":")
	if !isInternalProxyUser(user) {
		return false, false, ""
	}
	paced = user == PaceUser
	isReplay = user == ReplayUser
	if strings.HasPrefix(pass, "task-") {
		candidate := strings.TrimPrefix(pass, "task-")
		if isValidTaskAttr(candidate) {
			taskID = candidate
		}
	}
	return paced, isReplay, taskID
}

// IsPaceMarker reports whether a Proxy-Authorization value is Basic
// credentials for PaceUser.
func IsPaceMarker(proxyAuthorization string) bool {
	paced, _, _ := ParseProxyAttribution(proxyAuthorization)
	return paced
}

// Wait paces one request to hostKey under the current profile. See
// Governor.Wait.
func Wait(ctx context.Context, hostKey string) error { return Current().Wait(ctx, hostKey) }

// Wait takes a token of the host's bucket plus the jitter, as a governed request
// does, and counts the request in the host's noise counter. It takes no
// in-flight slot, and nothing is cached, coalesced or retried. Off, it returns
// at once and counts nothing. An error means ctx ended first; the request is
// counted either way, since the caller sends it regardless.
func (g *Governor) Wait(ctx context.Context, hostKey string) error {
	norm := normalizeHost(hostKey)
	if g.off() {
		g.mu.Lock()
		h := g.hosts[norm]
		var quarantineUntil, notBefore time.Time
		if h != nil {
			quarantineUntil = h.quarantineUntil
			notBefore = h.notBefore
		}
		g.mu.Unlock()
		now := g.now()
		if quarantineUntil.After(now) {
			return ErrHostQuarantined
		}
		if g.adaptiveEnabled() {
			if wait := notBefore.Sub(now); wait > 0 {
				return g.sleep(ctx, wait)
			}
		}
		return nil
	}
	h := g.host(norm)
	g.mu.Lock()
	quarantined := h.quarantineUntil.After(g.now())
	g.mu.Unlock()
	if quarantined {
		return ErrHostQuarantined
	}
	err := g.sleep(ctx, g.reserve(h)+g.jitter())
	if err == nil {
		g.mu.Lock()
		if h.quarantineUntil.After(g.now()) {
			g.mu.Unlock()
			return ErrHostQuarantined
		}
		h.sent++
		g.mu.Unlock()
		return nil
	}
	g.mu.Lock()
	h.sent++
	g.mu.Unlock()
	return err
}
