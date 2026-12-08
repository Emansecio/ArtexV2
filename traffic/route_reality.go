package traffic

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
)

const (
	routeRealityMaxHosts        = 256
	routeRealityMaxNodesPerHost = 4096
	routeRealitySlugFanoutLimit = 8
)

var routeProtectedStatic = map[string]bool{
	"api": true, "v1": true, "v2": true, "v3": true, "v4": true, "v5": true,
	"admin": true, "actuator": true, "graphql": true, "auth": true, "oauth": true,
	"oauth2": true, "internal": true, "debug": true, "health": true, "metrics": true,
	"swagger": true, "openapi": true, "api-docs": true,
}

type routeRealityNode struct {
	children  map[string]*routeRealityNode
	collapsed bool
	terminal  bool
}

type hostRouteTrie struct {
	root  *routeRealityNode
	nodes int
	known map[string]struct{}
}

// RouteRealityChecker maintains a bounded per-host segment trie of observed and
// seeded HTTP routes to flag hallucinated endpoints without blocking discovery.
type RouteRealityChecker struct {
	mu    sync.RWMutex
	hosts map[string]*hostRouteTrie
}

// NewRouteRealityChecker creates an empty RouteRealityChecker.
func NewRouteRealityChecker() *RouteRealityChecker {
	return &RouteRealityChecker{hosts: make(map[string]*hostRouteTrie)}
}

// RecordObservedRoute adds an observed endpoint (by method and full URL or path)
// into the per-host segment trie.
func (c *RouteRealityChecker) RecordObservedRoute(_ string, rawURL string) {
	if c == nil {
		return
	}
	host, rawPath, ok := parseHostAndPath(rawURL)
	if !ok {
		return
	}
	c.recordHostPath(host, rawPath)
}

// SeedKnownRoutes seeds initial known routes (each formatted as "URL" or
// "METHOD URL") into the checker.
func (c *RouteRealityChecker) SeedKnownRoutes(routes []string) {
	if c == nil || len(routes) == 0 {
		return
	}
	for _, entry := range routes {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if _, rest, hasMethod := strings.Cut(entry, " "); hasMethod && !strings.Contains(entry[:strings.IndexByte(entry, ' ')], "://") {
			entry = strings.TrimSpace(rest)
		}
		if host, rawPath, ok := parseHostAndPath(entry); ok {
			c.recordHostPath(host, rawPath)
		}
	}
}

// Check verifies whether rawURL matches any known route on its host, returning
// up to 3 closest sibling routes when the endpoint appears unobserved.
// Hosts with zero recorded/seeded routes fail open (Known: true).
func (c *RouteRealityChecker) Check(_ string, rawURL string) RouteRealityWarning {
	if c == nil {
		return RouteRealityWarning{Known: true}
	}
	host, rawPath, ok := parseHostAndPath(rawURL)
	if !ok {
		return RouteRealityWarning{Known: true}
	}
	tmpl := db.TemplatePath(rawPath)
	parts := splitRouteSegments(tmpl)

	c.mu.RLock()
	defer c.mu.RUnlock()
	ht := c.hosts[host]
	if ht == nil || len(ht.known) == 0 {
		return RouteRealityWarning{Known: true}
	}
	if _, exact := ht.known[tmpl]; exact || matchRouteTrie(ht.root, parts) {
		return RouteRealityWarning{Known: true}
	}

	closest := findClosestSiblings(ht.known, parts, 3)
	msg := fmt.Sprintf("path %q has not been observed in captured traffic or discovered assets for %s", rawPath, host)
	if len(closest) > 0 {
		msg += "; closest known routes: " + strings.Join(closest, ", ")
	}
	return RouteRealityWarning{
		Known:   false,
		Closest: closest,
		Message: msg,
	}
}

func (c *RouteRealityChecker) recordHostPath(host, rawPath string) {
	tmpl := db.TemplatePath(rawPath)
	parts := splitRouteSegments(tmpl)

	c.mu.Lock()
	defer c.mu.Unlock()
	ht := c.hosts[host]
	if ht == nil {
		if len(c.hosts) >= routeRealityMaxHosts {
			return
		}
		ht = &hostRouteTrie{
			root:  &routeRealityNode{children: make(map[string]*routeRealityNode)},
			nodes: 1,
			known: make(map[string]struct{}),
		}
		c.hosts[host] = ht
	}

	cur := ht.root
	out := make([]string, 0, len(parts))
	for depth, seg := range parts {
		if cur.collapsed && depth > 0 && !routeProtectedStatic[strings.ToLower(seg)] && !isRoutePlaceholder(seg) {
			out = append(out, "{slug}")
			if next := cur.children["{slug}"]; next != nil {
				cur = next
			} else {
				cur = &routeRealityNode{children: make(map[string]*routeRealityNode)}
			}
			continue
		}
		if isRoutePlaceholder(seg) {
			out = append(out, seg)
			child := cur.children[seg]
			if child == nil && ht.nodes < routeRealityMaxNodesPerHost {
				child = &routeRealityNode{children: make(map[string]*routeRealityNode)}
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
		if child, exists := cur.children[seg]; exists {
			out = append(out, seg)
			cur = child
			continue
		}
		if depth > 0 && !routeProtectedStatic[strings.ToLower(seg)] && countStaticRouteChildren(cur.children) >= routeRealitySlugFanoutLimit {
			cur.collapsed = true
			slugNode := cur.children["{slug}"]
			if slugNode == nil {
				slugNode = &routeRealityNode{children: make(map[string]*routeRealityNode)}
				nextChildren := make(map[string]*routeRealityNode, 4)
				for k, v := range cur.children {
					if isRoutePlaceholder(k) || routeProtectedStatic[strings.ToLower(k)] {
						nextChildren[k] = v
					} else if v.terminal {
						slugNode.terminal = true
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
		out = append(out, seg)
		if ht.nodes < routeRealityMaxNodesPerHost {
			child := &routeRealityNode{children: make(map[string]*routeRealityNode)}
			cur.children[seg] = child
			ht.nodes++
			cur = child
		}
	}
	cur.terminal = true
	normTmpl := "/"
	if len(out) > 0 {
		normTmpl = "/" + strings.Join(out, "/")
	}
	ht.known[normTmpl] = struct{}{}
}

func matchRouteTrie(node *routeRealityNode, parts []string) bool {
	if node == nil {
		return false
	}
	if len(parts) == 0 {
		return node.terminal
	}
	seg := parts[0]
	if child, ok := node.children[seg]; ok {
		if matchRouteTrie(child, parts[1:]) {
			return true
		}
	}
	if node.collapsed && !routeProtectedStatic[strings.ToLower(seg)] {
		if slugChild, ok := node.children["{slug}"]; ok && matchRouteTrie(slugChild, parts[1:]) {
			return true
		}
	}
	for k, child := range node.children {
		if isRoutePlaceholder(k) && k != seg {
			if matchRouteTrie(child, parts[1:]) {
				return true
			}
		}
	}
	return false
}

func findClosestSiblings(known map[string]struct{}, targetParts []string, limit int) []string {
	type scoredRoute struct {
		route      string
		prefixLen  int
		sharedSegs int
		lenDiff    int
	}
	targetSet := make(map[string]bool, len(targetParts))
	for _, p := range targetParts {
		targetSet[strings.ToLower(p)] = true
	}

	candidates := make([]scoredRoute, 0, len(known))
	for route := range known {
		rParts := splitRouteSegments(route)
		prefix := 0
		for i := 0; i < len(rParts) && i < len(targetParts); i++ {
			if strings.EqualFold(rParts[i], targetParts[i]) || (isRoutePlaceholder(rParts[i]) && isRoutePlaceholder(targetParts[i])) {
				prefix++
			} else {
				break
			}
		}
		shared := 0
		for _, rp := range rParts {
			if targetSet[strings.ToLower(rp)] {
				shared++
			}
		}
		diff := len(rParts) - len(targetParts)
		if diff < 0 {
			diff = -diff
		}
		candidates = append(candidates, scoredRoute{
			route:      route,
			prefixLen:  prefix,
			sharedSegs: shared,
			lenDiff:    diff,
		})
	}
	slices.SortFunc(candidates, func(a, b scoredRoute) int {
		if a.prefixLen != b.prefixLen {
			return b.prefixLen - a.prefixLen
		}
		if a.sharedSegs != b.sharedSegs {
			return b.sharedSegs - a.sharedSegs
		}
		if a.lenDiff != b.lenDiff {
			return a.lenDiff - b.lenDiff
		}
		return strings.Compare(a.route, b.route)
	})
	if len(candidates) > limit {
		candidates = candidates[:limit]
	}
	out := make([]string, len(candidates))
	for i, c := range candidates {
		out[i] = c.route
	}
	return out
}

func parseHostAndPath(rawURL string) (host, rawPath string, ok bool) {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return "", "", false
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return "", "", false
	}
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	return strings.ToLower(u.Hostname()), p, true
}

func splitRouteSegments(tmpl string) []string {
	trimmed := strings.Trim(tmpl, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func isRoutePlaceholder(seg string) bool {
	return strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}")
}

func countStaticRouteChildren(children map[string]*routeRealityNode) int {
	n := 0
	for k := range children {
		if !isRoutePlaceholder(k) {
			n++
		}
	}
	return n
}
