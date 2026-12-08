package analyzer

import (
	"net/url"
	"path"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
)

const (
	adaptiveSlugFanoutLimit = 8
	maxTrieNodesPerHost     = 4096
)

type routeTrieNode struct {
	children  map[string]*routeTrieNode
	collapsed bool
}

func newTrieNode() *routeTrieNode { return &routeTrieNode{children: make(map[string]*routeTrieNode)} }

func isPlaceholderSeg(seg string) bool {
	return strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}")
}

// HostPathNormalizer combines static template normalization with a bounded
// per-host prefix trie that collapses >8 distinct dynamic siblings into {slug}.
type HostPathNormalizer struct {
	mu    sync.Mutex
	hosts map[string]*hostTrie
}

type hostTrie struct {
	root  *routeTrieNode
	nodes int
}

func NewHostPathNormalizer() *HostPathNormalizer {
	return &HostPathNormalizer{hosts: make(map[string]*hostTrie)}
}

func (n *HostPathNormalizer) Normalize(host, rawPath string) string {
	tmpl := db.TemplatePath(rawPath)
	if n == nil || host == "" || tmpl == "/" || tmpl == "" {
		return tmpl
	}
	host = strings.ToLower(strings.TrimSpace(host))
	parts := strings.Split(strings.Trim(tmpl, "/"), "/")
	if len(parts) == 0 {
		return "/"
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	ht := n.hosts[host]
	if ht == nil {
		if len(n.hosts) >= 256 {
			return tmpl
		}
		ht = &hostTrie{root: newTrieNode(), nodes: 1}
		n.hosts[host] = ht
	}

	cur := ht.root
	out := make([]string, 0, len(parts))
	for depth, seg := range parts {
		if cur.collapsed && depth > 0 && !isProtectedStaticSegment(seg) && !isPlaceholderSeg(seg) {
			out = append(out, "{slug}")
			if cur = cur.children["{slug}"]; cur == nil {
				cur = newTrieNode()
			}
			continue
		}
		if isPlaceholderSeg(seg) {
			out = append(out, seg)
			child := cur.children[seg]
			if child == nil && ht.nodes < maxTrieNodesPerHost {
				child = newTrieNode()
				cur.children[seg] = child
				ht.nodes++
			}
			if child == nil {
				out = append(out, parts[len(out):]...)
				break
			}
			cur = child
			continue
		}
		if child, ok := cur.children[seg]; ok {
			out, cur = append(out, seg), child
			continue
		}
		if depth > 0 && !isProtectedStaticSegment(seg) && countStaticChildren(cur.children) >= adaptiveSlugFanoutLimit {
			cur.collapsed = true
			slugNode := cur.children["{slug}"]
			if slugNode == nil {
				slugNode = newTrieNode()
				nextChildren := make(map[string]*routeTrieNode, 4)
				for k, v := range cur.children {
					if isPlaceholderSeg(k) || isProtectedStaticSegment(k) {
						nextChildren[k] = v
					}
				}
				nextChildren["{slug}"] = slugNode
				cur.children = nextChildren
				ht.nodes++
			}
			out, cur = append(out, "{slug}"), slugNode
			continue
		}
		out = append(out, seg)
		if ht.nodes < maxTrieNodesPerHost {
			child := newTrieNode()
			cur.children[seg] = child
			ht.nodes++
			cur = child
		}
	}
	return "/" + strings.Join(out, "/")
}

func countStaticChildren(children map[string]*routeTrieNode) (n int) {
	for k := range children {
		if !isPlaceholderSeg(k) {
			n++
		}
	}
	return n
}

var protectedStaticSegments = map[string]bool{
	"api": true, "v1": true, "v2": true, "v3": true, "v4": true, "v5": true,
	"admin": true, "actuator": true, "graphql": true, "auth": true, "oauth": true,
	"oauth2": true, "internal": true, "debug": true, "health": true, "metrics": true,
	"swagger": true, "openapi": true, "api-docs": true,
}

func isProtectedStaticSegment(seg string) bool { return protectedStaticSegments[strings.ToLower(seg)] }

var (
	thirdPartyHosts = []string{
		"google-analytics.com", "googletagmanager.com", "doubleclick.net",
		"facebook.net", "connect.facebook.net", "sentry.io", "ingest.sentry.io",
		"segment.io", "cdn.segment.com", "hotjar.com", "mixpanel.com",
		"intercom.io", "amplitude.com", "newrelic.com", "datadoghq.com",
		"fonts.googleapis.com", "fonts.gstatic.com", "cdnjs.cloudflare.com",
		"unpkg.com", "cdn.jsdelivr.net",
	}
	staticAssetExts = map[string]bool{
		".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
		".svg": true, ".ico": true, ".bmp": true, ".avif": true,
		".css": true, ".scss": true, ".less": true,
		".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
		".mp3": true, ".mp4": true, ".webm": true, ".ogg": true, ".wav": true,
		".wasm": true, ".pdf": true, ".zip": true, ".gz": true, ".tar": true,
	}
	mimePrefixes      = []string{"application/", "text/", "image/", "audio/", "video/", "font/", "multipart/"}
	badURLPrefixes    = []string{"data:", "javascript:", "mailto:", "tel:", "blob:", "about:", "http://www.w3.org/", "https://www.w3.org/", "http://schemas."}
	highInterestPaths = []string{"/admin", "/internal", "/debug", "/graphql", "/export", "/impersonate", "/token", "/oauth", "/auth", "/billing", "/actuator", "/metrics", "/env", "/swagger", "/openapi", "/v1/", "/v2/", "/v3/", "/api/"}
)

func isThirdPartyNoiseHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	for _, suffix := range thirdPartyHosts {
		if h == suffix || strings.HasSuffix(h, "."+suffix) {
			return true
		}
	}
	return false
}

func cleanDiscoveredCandidate(baseURL, raw string) (string, string, bool) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return "", "", false
	}
	return cleanDiscoveredCandidateParsed(base, raw)
}

func cleanDiscoveredCandidateParsed(base *url.URL, raw string) (fullURL, cleanPath string, ok bool) {
	if base == nil || base.Scheme == "" || base.Host == "" {
		return "", "", false
	}
	s := strings.TrimSpace(raw)
	if len(s) < 2 || len(s) > 300 || strings.ContainsAny(s, " \t\r\n<>\"'`\\{}") {
		return "", "", false
	}
	low := strings.ToLower(s)
	if hasAnyPrefix(low, badURLPrefixes) {
		return "", "", false
	}
	for _, p := range mimePrefixes {
		if strings.HasPrefix(low, p) || strings.HasPrefix(low, "/"+p) {
			return "", "", false
		}
	}
	var u *url.URL
	var err error
	switch {
	case strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://"):
		if u, err = url.Parse(s); err != nil || u.Host == "" || !sameSiteish(base.Hostname(), u.Hostname()) || isThirdPartyNoiseHost(u.Hostname()) {
			return "", "", false
		}
	case strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//"):
		if u, err = base.Parse(s); err != nil {
			return "", "", false
		}
	default:
		return "", "", false
	}
	p := path.Clean(u.Path)
	if len(p) <= 2 || strings.Contains(s, "..") || strings.HasPrefix(p, "/node_modules") || strings.HasPrefix(p, "/assets/") || strings.HasPrefix(p, "/static/") || staticAssetExts[strings.ToLower(path.Ext(p))] {
		return "", "", false
	}
	hasLetter := false
	for i := 0; i < len(p); i++ {
		if c := p[i]; (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			hasLetter = true
			break
		}
	}
	if !hasLetter {
		return "", "", false
	}
	u.Path, u.Fragment = p, ""
	return u.String(), p, true
}

func sameSiteish(a, b string) bool {
	a, b = strings.ToLower(strings.TrimSpace(a)), strings.ToLower(strings.TrimSpace(b))
	return a != "" && b != "" && (a == b || strings.HasSuffix(b, "."+a) || strings.HasSuffix(a, "."+b))
}

func isHighInterestRoute(p string) bool { return hasAnySubstr(strings.ToLower(p), highInterestPaths) }
