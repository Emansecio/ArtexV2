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
	children map[string]*routeTrieNode
	collapsed bool
}

// HostPathNormalizer combines static template normalization ({int}/{uuid}/{hash}/{date})
// with a bounded per-host prefix trie that collapses high-cardinality dynamic slugs
// (>8 distinct segments under the same prefix) into {slug}.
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

// Normalize turns a raw path into a bounded template string for host.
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
		ht = &hostTrie{root: &routeTrieNode{children: make(map[string]*routeTrieNode)}, nodes: 1}
		n.hosts[host] = ht
	}

	cur := ht.root
	out := make([]string, 0, len(parts))
	for depth, seg := range parts {
		if cur.collapsed && depth > 0 && !isProtectedStaticSegment(seg) && !(strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}")) {
			out = append(out, "{slug}")
			cur = cur.children["{slug}"]
			if cur == nil {
				cur = &routeTrieNode{children: make(map[string]*routeTrieNode)}
			}
			continue
		}
		// Typed placeholders never trigger collapsing of unrelated static siblings.
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
			out = append(out, seg)
			child := cur.children[seg]
			if child == nil && ht.nodes < maxTrieNodesPerHost {
				child = &routeTrieNode{children: make(map[string]*routeTrieNode)}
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
			out = append(out, seg)
			cur = child
			continue
		}
		// Never collapse depth-0 root or protected API/version/admin prefixes, and
		// exclude typed placeholders from the static sibling fanout count.
		if depth > 0 && !isProtectedStaticSegment(seg) && countStaticChildren(cur.children) >= adaptiveSlugFanoutLimit {
			cur.collapsed = true
			slugNode := cur.children["{slug}"]
			if slugNode == nil {
				slugNode = &routeTrieNode{children: make(map[string]*routeTrieNode)}
				nextChildren := make(map[string]*routeTrieNode, 4)
				for k, v := range cur.children {
					if (strings.HasPrefix(k, "{") && strings.HasSuffix(k, "}")) || isProtectedStaticSegment(k) {
						nextChildren[k] = v
					}
				}
				nextChildren["{slug}"] = slugNode
				cur.children = nextChildren
				ht.nodes++
			}
			out = append(out, "{slug}")
			cur = slugNode
			continue
		}
		if ht.nodes < maxTrieNodesPerHost {
			child := &routeTrieNode{children: make(map[string]*routeTrieNode)}
			cur.children[seg] = child
			ht.nodes++
			out = append(out, seg)
			cur = child
		} else {
			out = append(out, seg)
		}
	}
	return "/" + strings.Join(out, "/")
}

func countStaticChildren(children map[string]*routeTrieNode) int {
	n := 0
	for k := range children {
		if strings.HasPrefix(k, "{") && strings.HasSuffix(k, "}") {
			continue
		}
		n++
	}
	return n
}

func isProtectedStaticSegment(seg string) bool {
	s := strings.ToLower(seg)
	switch s {
	case "api", "v1", "v2", "v3", "v4", "v5", "admin", "actuator", "graphql",
		"auth", "oauth", "oauth2", "internal", "debug", "health", "metrics",
		"swagger", "openapi", "api-docs":
		return true
	}
	return false
}

var thirdPartyHosts = []string{
	"google-analytics.com", "googletagmanager.com", "doubleclick.net",
	"facebook.net", "connect.facebook.net", "sentry.io", "ingest.sentry.io",
	"segment.io", "cdn.segment.com", "hotjar.com", "mixpanel.com",
	"intercom.io", "amplitude.com", "newrelic.com", "datadoghq.com",
	"fonts.googleapis.com", "fonts.gstatic.com", "cdnjs.cloudflare.com",
	"unpkg.com", "cdn.jsdelivr.net",
}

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

var staticAssetExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
	".svg": true, ".ico": true, ".bmp": true, ".avif": true,
	".css": true, ".scss": true, ".less": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".mp3": true, ".mp4": true, ".webm": true, ".ogg": true, ".wav": true,
	".wasm": true, ".pdf": true, ".zip": true, ".gz": true, ".tar": true,
}

var mimePrefixes = []string{
	"application/", "text/", "image/", "audio/", "video/", "font/", "multipart/",
}

// cleanDiscoveredCandidate applies a 4-layer hygiene filter to candidate URLs or
// paths extracted from JS bundles or sourcemaps:
// 1) rejects MIME types, XML/SVG namespaces, data/mailto/javascript schemes
// 2) rejects static asset extensions & i18n dotted keys
// 3) enforces same-origin host or relative / path
// 4) normalizes clean path + query string
func cleanDiscoveredCandidate(baseURL, raw string) (fullURL, cleanPath string, ok bool) {
	s := strings.TrimSpace(raw)
	if len(s) < 2 || len(s) > 300 {
		return "", "", false
	}
	if strings.ContainsAny(s, " \t\r\n<>\"'`\\{}") {
		return "", "", false
	}
	low := strings.ToLower(s)
	// Layer 1: schemes, XML/SVG namespaces, MIME strings
	for _, bad := range []string{"data:", "javascript:", "mailto:", "tel:", "blob:", "about:", "http://www.w3.org/", "https://www.w3.org/", "http://schemas."} {
		if strings.HasPrefix(low, bad) {
			return "", "", false
		}
	}
	for _, p := range mimePrefixes {
		if strings.HasPrefix(low, p) || strings.HasPrefix(low, "/"+p) {
			return "", "", false
		}
	}

	base, err := url.Parse(baseURL)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return "", "", false
	}

	var u *url.URL
	switch {
	case strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://"):
		u, err = url.Parse(s)
		if err != nil || u.Host == "" {
			return "", "", false
		}
		if !sameSiteish(base.Hostname(), u.Hostname()) || isThirdPartyNoiseHost(u.Hostname()) {
			return "", "", false
		}
	case strings.HasPrefix(s, "/"):
		if strings.HasPrefix(s, "//") {
			return "", "", false
		}
		u, err = base.Parse(s)
		if err != nil {
			return "", "", false
		}
	default:
		return "", "", false
	}

	p := path.Clean(u.Path)
	if p == "." || p == "" || p == "/" {
		return "", "", false
	}
	// Reject webpack/i18n/relative noise like "/./foo", "/../", "/en-US/messages.json"
	if strings.Contains(s, "..") || strings.HasPrefix(p, "/node_modules") || strings.HasPrefix(p, "/assets/") || strings.HasPrefix(p, "/static/") {
		return "", "", false
	}
	// Layer 2: static extensions
	ext := strings.ToLower(path.Ext(p))
	if staticAssetExts[ext] {
		return "", "", false
	}
	// Skip bare single-char paths like "/a" or "/v"
	if len(p) <= 2 {
		return "", "", false
	}
	// Layer 3: require at least one ASCII letter in path (avoid "/123/456" false URLs)
	hasLetter := false
	for i := 0; i < len(p); i++ {
		c := p[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			hasLetter = true
			break
		}
	}
	if !hasLetter {
		return "", "", false
	}
	u.Path = p
	u.Fragment = ""
	return u.String(), p, true
}

func sameSiteish(a, b string) bool {
	a = strings.ToLower(strings.TrimSpace(a))
	b = strings.ToLower(strings.TrimSpace(b))
	if a == "" || b == "" {
		return false
	}
	return a == b || strings.HasSuffix(b, "."+a) || strings.HasSuffix(a, "."+b)
}

func isHighInterestRoute(p string) bool {
	low := strings.ToLower(p)
	for _, kw := range []string{"/admin", "/internal", "/debug", "/graphql", "/export", "/impersonate", "/token", "/oauth", "/auth", "/billing", "/actuator", "/metrics", "/env", "/swagger", "/openapi", "/v1/", "/v2/", "/v3/", "/api/"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}
