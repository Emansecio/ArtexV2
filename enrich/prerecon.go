package enrich

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/toolbox"
)

const (
	preReconDefaultBudget           = 12 * time.Second
	preReconMaxTargets              = 8
	preReconMaxJSPerSite            = 6
	preReconMaxJSBytes              = 512 << 10
	preReconMaxHTMLBytes            = 1 << 20
	preReconMaxMetaBytes            = 256 << 10
	preReconMaxEndpoints            = 40
	preReconMaxParams               = 30
	preReconMaxSurface              = 25
	preReconSummaryMax              = 3500
	preReconConcurrency             = 4
	preReconBootstrapBudget         = 30 * time.Second
	preReconBootstrapMaxSubdomains  = 25
	preReconBootstrapMaxKatanaURLs  = 40
	preReconBootstrapMaxCIDRHosts   = 64
	preReconBootstrapMaxProbeHosts  = 96
	preReconBootstrapMaxKatanaSeeds = 8
	preReconBootstrapMaxClientHosts = 16
	preReconBootstrapSubfinderCap   = 10 * time.Second
	preReconBootstrapDNSXCap        = 6 * time.Second
	preReconBootstrapHTTPXCap       = 10 * time.Second
	preReconBootstrapKatanaCap      = 8 * time.Second
	preReconBootstrapTLSXCap        = 6 * time.Second
	preReconBootstrapMaxTLSXSANs    = 30
	preReconBootstrapNaabuCap       = 8 * time.Second
	preReconBootstrapMaxNaabuPorts  = 40
	preReconBootstrapGAUCap         = 8 * time.Second
	preReconBootstrapMaxGAUURLs     = 40
)

// PreReconTarget identifies one seed HTTP asset for deterministic pre-recon.
type PreReconTarget struct {
	AssetID int64
	URL     string
}

// BootstrapSeed describes a non-HTTP starting asset or task_scope item
// (root_domain, subdomain, ip, or cidr) used to discover live HTTP targets.
type BootstrapSeed struct {
	AssetID int64
	Kind    string // "root_domain", "subdomain", "ip", "cidr"
	Value   string
}

// BootToolRunner invokes an embedded recon CLI tool ("subfinder", "dnsx",
// "httpx", or "katana") with args and stdin lines, returning stdout lines.
type BootToolRunner func(ctx context.Context, tool string, args []string, stdinLines []string) ([]string, error)

// ScopeDecision classifies a candidate host or URL for pre-recon filtering and prioritization.
type ScopeDecision struct {
	OutOfScope        bool
	EligibleForBounty bool
	Priority          int
}

// ScopeEvaluator evaluates a candidate host or URL for taskID against an external
// scope index (such as a local bug bounty catalog). Implementations must be concurrency-safe.
type ScopeEvaluator func(taskID int64, hostOrURL string) ScopeDecision

type scopeEvalCtxKey struct{}

var engineScopeEvaluators sync.Map // *Engine -> ScopeEvaluator

// WithScopeEvaluator attaches an optional ScopeEvaluator to ctx for BootstrapPreReconTargets
// and RunPreRecon. Passing nil clears any inherited evaluator on ctx.
func WithScopeEvaluator(ctx context.Context, fn ScopeEvaluator) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, scopeEvalCtxKey{}, fn)
}

// SetScopeEvaluator registers (or clears when fn == nil) the optional ScopeEvaluator for e.
func (e *Engine) SetScopeEvaluator(fn ScopeEvaluator) {
	if e == nil {
		return
	}
	if fn == nil {
		engineScopeEvaluators.Delete(e)
		return
	}
	engineScopeEvaluators.Store(e, fn)
}

func (e *Engine) resolveScopeEvaluator(ctx context.Context) ScopeEvaluator {
	if ctx != nil {
		if v := ctx.Value(scopeEvalCtxKey{}); v != nil {
			if fn, ok := v.(ScopeEvaluator); ok && fn != nil {
				return fn
			}
		}
	}
	if e != nil {
		if v, ok := engineScopeEvaluators.Load(e); ok {
			if fn, ok := v.(ScopeEvaluator); ok && fn != nil {
				return fn
			}
		}
	}
	return nil
}

func filterAndPrioritizeCandidates(taskID int64, items []string, eval ScopeEvaluator) []string {
	if eval == nil || len(items) == 0 {
		return items
	}
	type scored struct {
		val string
		dec ScopeDecision
	}
	kept := make([]scored, 0, len(items))
	for _, item := range items {
		dec := eval(taskID, item)
		if dec.OutOfScope {
			continue
		}
		kept = append(kept, scored{val: item, dec: dec})
	}
	sort.SliceStable(kept, func(i, j int) bool {
		if kept[i].dec.EligibleForBounty != kept[j].dec.EligibleForBounty {
			return kept[i].dec.EligibleForBounty
		}
		return kept[i].dec.Priority > kept[j].dec.Priority
	})
	out := make([]string, len(kept))
	for i, k := range kept {
		out[i] = k.val
	}
	return out
}

// PreReconSurfaceItem is one prioritized entry on the ranked attack surface.
type PreReconSurfaceItem struct {
	Class    string `json:"class"`
	Priority int    `json:"priority"`
	Target   string `json:"target"`
	Signal   string `json:"signal"`
}

// PreReconSiteReport holds deterministic findings for one HTTP service root.
type PreReconSiteReport struct {
	AssetID      int64    `json:"asset_id"`
	URL          string   `json:"url"`
	StatusCode   int      `json:"status_code"`
	PageTitle    string   `json:"page_title,omitempty"`
	Technologies []string `json:"technologies,omitempty"`
	Endpoints    []string `json:"endpoints,omitempty"`
	Params       []string `json:"params,omitempty"`
	OpenAPISpecs []string `json:"openapi_specs,omitempty"`
	SecretHits   []string `json:"secret_hits,omitempty"`
}

// PreReconReport summarizes deterministic reconnaissance across a task's seed URLs.
type PreReconReport struct {
	Sites         []PreReconSiteReport  `json:"sites"`
	RankedSurface []PreReconSurfaceItem `json:"ranked_surface"`
	DurationMS    int64                 `json:"duration_ms"`
}

var (
	prScriptSrcRE = regexp.MustCompile(`(?is)<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']`)
	prFormActRE   = regexp.MustCompile(`(?is)<form\b[^>]*\baction\s*=\s*["']([^"']+)["']`)
	prHrefRE      = regexp.MustCompile(`(?is)<a\b[^>]*\bhref\s*=\s*["']([^"'#]+)["']`)
	prInputNameRE = regexp.MustCompile(`(?is)<(?:input|textarea|select)\b[^>]*\bname\s*=\s*["']([^"']+)["']`)
	prEndpointRE  = regexp.MustCompile(`["'\x60]((?:/api/|/v[1-9]\d*/|/graphql\b|/oauth2?/|/oidc/|/admin/|/internal/|/auth/|/webhook)[A-Za-z0-9._~:/?\[\]@!$&()*+,;=%{}-]{0,140})["'\x60]`)
	prParamRE     = regexp.MustCompile(`(?i)(?:^|[?&,{.\s"'])(id|user_id|userid|account_id|accountid|org_id|tenant_id|order_id|invoice_id|file|filename|path|url|uri|redirect|redirect_uri|next|return_to|callback|dest|token|api_key)(?:[=:"'\s,}])`)
	prVendorJSRE  = regexp.MustCompile(`(?i)(?:jquery|bootstrap|gtag|analytics|googletagmanager|polyfill|chunk-vendors|vendor\.[0-9a-f]+\.js)`)

	prSecretPatterns = []struct {
		kind string
		re   *regexp.Regexp
	}{
		{"aws_key", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
		{"github_token", regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b`)},
		{"google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
		{"provider_secret", regexp.MustCompile(`\b(?:sk_live_|sk_test_|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})`)},
		{"private_key", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)},
	}
)

// RunPreRecon performs bounded deterministic reconnaissance over seed HTTP URLs
// using e.client (PinnedDialer + egress governor + capture proxy when gate is off),
// updates AssetStore technologies/metadata, and returns a ranked attack-surface summary.
func (e *Engine) RunPreRecon(ctx context.Context, taskID int64, targets []PreReconTarget) PreReconReport {
	start := time.Now()
	if e == nil || e.client == nil || len(targets) == 0 {
		return PreReconReport{}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if e.ctx != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(e.ctx, cancel)
		defer stop()
	}
	if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > preReconDefaultBudget {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, preReconDefaultBudget)
		defer cancel()
	}

	scopeEval := e.resolveScopeEvaluator(ctx)
	deduped := make([]PreReconTarget, 0, min(len(targets), preReconMaxTargets))
	seenURL := make(map[string]bool, len(targets))
	for _, tgt := range targets {
		raw := strings.TrimSpace(tgt.URL)
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			continue
		}
		if scopeEval != nil && scopeEval(taskID, u.String()).OutOfScope {
			continue
		}
		key := strings.ToLower(u.Scheme+"://"+u.Host) + u.EscapedPath()
		if seenURL[key] {
			continue
		}
		seenURL[key] = true
		deduped = append(deduped, PreReconTarget{AssetID: tgt.AssetID, URL: u.String()})
	}
	if scopeEval != nil && len(deduped) > 1 {
		sort.SliceStable(deduped, func(i, j int) bool {
			di, dj := scopeEval(taskID, deduped[i].URL), scopeEval(taskID, deduped[j].URL)
			if di.EligibleForBounty != dj.EligibleForBounty {
				return di.EligibleForBounty
			}
			return di.Priority > dj.Priority
		})
	}
	if len(deduped) > preReconMaxTargets {
		deduped = deduped[:preReconMaxTargets]
	}
	if len(deduped) == 0 {
		return PreReconReport{}
	}

	sites := make([]PreReconSiteReport, len(deduped))
	valid := make([]bool, len(deduped))
	sem := make(chan struct{}, min(preReconConcurrency, len(deduped)))
	var wg sync.WaitGroup
	for i, tgt := range deduped {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(idx int, item PreReconTarget) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if rep, ok := e.scanSinglePreReconSite(ctx, taskID, item); ok {
				sites[idx] = rep
				valid[idx] = true
			}
		}(i, tgt)
	}
	wg.Wait()

	outSites := make([]PreReconSiteReport, 0, len(deduped))
	for i, ok := range valid {
		if ok {
			outSites = append(outSites, sites[i])
		}
	}
	return PreReconReport{
		Sites:         outSites,
		RankedSurface: rankPreReconSurface(outSites),
		DurationMS:    time.Since(start).Milliseconds(),
	}
}

func (e *Engine) fetchBounded(ctx context.Context, rawURL string, maxBytes int64) (int, http.Header, []byte, bool) {
	if ctx.Err() != nil {
		return 0, nil, nil, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, nil, false
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return 0, nil, nil, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	return resp.StatusCode, resp.Header, body, true
}

func sameOriginURL(base *url.URL, ref string) (string, bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.HasPrefix(ref, "javascript:") || strings.HasPrefix(ref, "mailto:") || strings.HasPrefix(ref, "data:") {
		return "", false
	}
	u, err := url.Parse(ref)
	if err != nil {
		return "", false
	}
	resolved := base.ResolveReference(u)
	if !strings.EqualFold(resolved.Scheme, base.Scheme) || !strings.EqualFold(resolved.Host, base.Host) {
		return "", false
	}
	resolved.Fragment = ""
	return resolved.String(), true
}

func (e *Engine) scanSinglePreReconSite(ctx context.Context, taskID int64, tgt PreReconTarget) (PreReconSiteReport, bool) {
	baseURL, err := url.Parse(tgt.URL)
	if err != nil {
		return PreReconSiteReport{}, false
	}
	status, hdr, body, ok := e.fetchBounded(ctx, tgt.URL, preReconMaxHTMLBytes)
	if !ok {
		return PreReconSiteReport{}, false
	}

	epSet := newCappedSet(preReconMaxEndpoints)
	paramSet := newCappedSet(preReconMaxParams)
	var scripts []string
	seenScripts := map[string]bool{}

	for _, m := range prScriptSrcRE.FindAllSubmatch(body, 24) {
		u, same := sameOriginURL(baseURL, string(m[1]))
		if !same || seenScripts[u] {
			continue
		}
		seenScripts[u] = true
		scripts = append(scripts, u)
	}
	for _, m := range prFormActRE.FindAllSubmatch(body, 20) {
		if u, same := sameOriginURL(baseURL, string(m[1])); same {
			if pu, perr := url.Parse(u); perr == nil && pu.Path != "" {
				epSet.add(pu.Path)
			}
		}
	}
	for _, m := range prHrefRE.FindAllSubmatch(body, 30) {
		if u, same := sameOriginURL(baseURL, string(m[1])); same {
			if pu, perr := url.Parse(u); perr == nil {
				if isInterestingPath(pu.Path) {
					epSet.add(pu.Path)
				}
				for k := range pu.Query() {
					paramSet.add(k)
				}
			}
		}
	}
	for _, m := range prInputNameRE.FindAllSubmatch(body, 30) {
		paramSet.add(strings.TrimSpace(string(m[1])))
	}
	extractJSAndHTMLSignals(body, epSet, paramSet)

	// Prioritize application JS bundles over known third-party vendor scripts.
	sort.SliceStable(scripts, func(i, j int) bool {
		vi, vj := prVendorJSRE.MatchString(scripts[i]), prVendorJSRE.MatchString(scripts[j])
		return !vi && vj
	})
	if len(scripts) > preReconMaxJSPerSite {
		scripts = scripts[:preReconMaxJSPerSite]
	}

	var secrets []string
	seenSecret := map[string]bool{}
	for _, sURL := range scripts {
		if ctx.Err() != nil {
			break
		}
		sStatus, _, jsBody, jOK := e.fetchBounded(ctx, sURL, preReconMaxJSBytes)
		if !jOK || sStatus >= 400 || len(jsBody) == 0 {
			continue
		}
		extractJSAndHTMLSignals(jsBody, epSet, paramSet)
		scriptPath := sURL
		if pu, perr := url.Parse(sURL); perr == nil {
			scriptPath = pu.Path
		}
		for _, hit := range detectMaskedSecrets(jsBody, scriptPath) {
			if !seenSecret[hit] {
				seenSecret[hit] = true
				secrets = append(secrets, hit)
			}
		}
	}

	// Probe /robots.txt and OpenAPI/Swagger specs on same origin if budget remains.
	if ctx.Err() == nil {
		robotsURL := baseURL.Scheme + "://" + baseURL.Host + "/robots.txt"
		if rStatus, rHdr, rBody, rOK := e.fetchBounded(ctx, robotsURL, preReconMaxMetaBytes); rOK && rStatus == http.StatusOK &&
			!strings.Contains(strings.ToLower(rHdr.Get("Content-Type")), "text/html") {
			for _, line := range strings.Split(string(rBody), "\n") {
				line = strings.TrimSpace(line)
				low := strings.ToLower(line)
				if strings.HasPrefix(low, "disallow:") || strings.HasPrefix(low, "allow:") {
					if _, val, ok := strings.Cut(line, ":"); ok {
						val = strings.TrimSpace(val)
						if strings.HasPrefix(val, "/") && val != "/" {
							epSet.add(val)
						}
					}
				}
			}
		}
	}

	var openAPISpecs []string
	for _, specPath := range []string{"/openapi.json", "/swagger.json", "/v3/api-docs"} {
		if ctx.Err() != nil {
			break
		}
		specURL := baseURL.Scheme + "://" + baseURL.Host + specPath
		sStatus, _, sBody, sOK := e.fetchBounded(ctx, specURL, preReconMaxMetaBytes)
		if !sOK || sStatus != http.StatusOK || len(sBody) == 0 {
			continue
		}
		if paths, validSpec := parseOpenAPIPaths(sBody, 30); validSpec {
			openAPISpecs = append(openAPISpecs, specPath)
			for _, p := range paths {
				epSet.add(p)
			}
			break
		}
	}

	tech := detectTechnologies(hdr, body, scripts)
	preArmEgressForHost(tgt.URL, hdr, body)
	title := extractTitle(body)
	if e.as != nil {
		bodyLen := int64(len(body))
		_, _ = e.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL:           tgt.URL,
			Technologies:  tech,
			StatusCode:    &status,
			ContentLength: &bodyLen,
			PageTitle:     title,
			TaskID:        taskID,
		})
	}

	return PreReconSiteReport{
		AssetID:      tgt.AssetID,
		URL:          tgt.URL,
		StatusCode:   status,
		PageTitle:    title,
		Technologies: tech,
		Endpoints:    epSet.items(),
		Params:       paramSet.items(),
		OpenAPISpecs: openAPISpecs,
		SecretHits:   secrets,
	}, true
}

func extractJSAndHTMLSignals(raw []byte, epSet, paramSet *cappedSet) {
	for _, m := range prEndpointRE.FindAllSubmatch(raw, preReconMaxEndpoints) {
		ep := strings.TrimSpace(string(m[1]))
		if ep != "" {
			epSet.add(ep)
		}
	}
	for _, m := range prParamRE.FindAllSubmatch(raw, preReconMaxParams) {
		p := strings.TrimSpace(string(m[1]))
		if p != "" {
			paramSet.add(p)
		}
	}
}

func detectMaskedSecrets(raw []byte, scriptPath string) []string {
	var hits []string
	for _, pat := range prSecretPatterns {
		m := pat.re.Find(raw)
		if len(m) == 0 {
			continue
		}
		prefix := string(m[:min(4, len(m))])
		hits = append(hits, fmt.Sprintf("%s in %s (%s...)", pat.kind, scriptPath, prefix))
	}
	return hits
}

func parseOpenAPIPaths(raw []byte, limit int) ([]string, bool) {
	var doc struct {
		OpenAPI string         `json:"openapi"`
		Swagger string         `json:"swagger"`
		Paths   map[string]any `json:"paths"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil, false
	}
	if (doc.OpenAPI == "" && doc.Swagger == "") || len(doc.Paths) == 0 {
		return nil, false
	}
	paths := make([]string, 0, len(doc.Paths))
	for p := range doc.Paths {
		if strings.HasPrefix(p, "/") {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	if len(paths) > limit {
		paths = paths[:limit]
	}
	return paths, true
}

func detectTechnologies(headers http.Header, body []byte, scriptURLs []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v != "" && !seen[strings.ToLower(v)] {
			seen[strings.ToLower(v)] = true
			out = append(out, v)
		}
	}
	for _, h := range []string{"Server", "X-Powered-By", "X-AspNet-Version"} {
		if v := headers.Get(h); v != "" {
			add(v)
		}
	}
	wafVendors, cdnVendors := detectProtectionVendors(headers, body)
	for _, v := range wafVendors {
		add(v)
	}
	for _, v := range cdnVendors {
		add(v)
	}
	for _, sc := range headers.Values("Set-Cookie") {
		low := strings.ToLower(sc)
		switch {
		case strings.Contains(low, "jsessionid"):
			add("Java/Servlet")
		case strings.Contains(low, "phpsessid"):
			add("PHP")
		case strings.Contains(low, "laravel_session"):
			add("Laravel")
		case strings.Contains(low, "csrftoken"):
			add("Django")
		case strings.Contains(low, "connect.sid"):
			add("Express/Node.js")
		case strings.Contains(low, "next-auth"):
			add("NextAuth")
		}
	}
	lowBody := strings.ToLower(string(body[:min(len(body), 128<<10)]))
	allScripts := strings.ToLower(strings.Join(scriptURLs, " "))
	for _, sig := range []struct {
		needle, label string
	}{
		{"/_next/", "Next.js"},
		{"__next_data__", "Next.js"},
		{"ng-version", "Angular"},
		{"wp-content", "WordPress"},
		{"swagger-ui", "Swagger UI"},
		{"/@vite/", "Vite"},
		{"__nuxt__", "Nuxt"},
		{"__svelte", "SvelteKit"},
		{"whitelabel error page", "Spring Boot"},
	} {
		if strings.Contains(lowBody, sig.needle) || strings.Contains(allScripts, sig.needle) {
			add(sig.label)
		}
	}
	return out
}

func preArmEgressForHost(rawURL string, headers http.Header, body []byte) {
	gov := egress.Current()
	if gov == nil {
		return
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return
	}
	host := egress.HostKey(u)
	if host == "" {
		return
	}
	wafVendors, cdnVendors := detectProtectionVendors(headers, body)
	// Pre-arm WAF vendors before CDN vendors because PreArm applies only on the first call per host.
	for _, v := range wafVendors {
		gov.PreArm(host, v)
	}
	for _, v := range cdnVendors {
		gov.PreArm(host, v)
	}
}

func detectProtectionVendors(headers http.Header, body []byte) (waf []string, cdn []string) {
	seenWAF := map[string]bool{}
	seenCDN := map[string]bool{}
	addWAF := func(v string) {
		k := strings.ToLower(v)
		if !seenWAF[k] {
			seenWAF[k] = true
			waf = append(waf, v)
		}
	}
	addCDN := func(v string) {
		k := strings.ToLower(v)
		if !seenCDN[k] {
			seenCDN[k] = true
			cdn = append(cdn, v)
		}
	}

	server := strings.ToLower(headers.Get("Server"))
	via := strings.ToLower(headers.Get("Via"))
	xServedBy := strings.ToLower(headers.Get("X-Served-By"))
	xCDN := strings.ToLower(headers.Get("X-CDN"))

	var headerKeys []string
	for k := range headers {
		headerKeys = append(headerKeys, strings.ToLower(k))
	}
	hasHeaderPrefix := func(prefixes ...string) bool {
		for _, k := range headerKeys {
			for _, p := range prefixes {
				if strings.HasPrefix(k, p) {
					return true
				}
			}
		}
		return false
	}
	hasHeader := func(names ...string) bool {
		for _, n := range names {
			if headers.Get(n) != "" {
				return true
			}
		}
		return false
	}

	var cookies strings.Builder
	for _, sc := range headers.Values("Set-Cookie") {
		cookies.WriteString(strings.ToLower(sc))
		cookies.WriteByte('\n')
	}
	lowCookies := cookies.String()
	lowBody := strings.ToLower(string(body[:min(len(body), 128<<10)]))

	if hasHeader("CF-Ray", "Cf-Mitigated", "CF-Cache-Status") ||
		strings.Contains(server, "cloudflare") ||
		strings.Contains(lowCookies, "__cf_bm=") ||
		strings.Contains(lowCookies, "cf_clearance=") ||
		strings.Contains(lowCookies, "__cflb=") ||
		strings.Contains(lowBody, "attention required! | cloudflare") ||
		strings.Contains(lowBody, "cloudflare ray id:") ||
		strings.Contains(lowBody, "cf-error-details") {
		addWAF("Cloudflare")
	}

	if hasHeaderPrefix("x-akamai-", "akamai-") ||
		strings.Contains(server, "akamai") ||
		strings.Contains(lowCookies, "ak_bmsc=") ||
		strings.Contains(lowCookies, "bm_sz=") ||
		strings.Contains(lowCookies, "_abck=") ||
		strings.Contains(lowBody, "errors.edgesuite.net") {
		addWAF("Akamai")
	}

	if hasHeader("X-Iinfo") ||
		hasHeaderPrefix("x-imperva-", "x-incapsula-", "x-incap-") ||
		strings.Contains(xCDN, "imperva") ||
		strings.Contains(xCDN, "incapsula") ||
		strings.Contains(lowCookies, "visid_incap_") ||
		strings.Contains(lowCookies, "incap_ses_") ||
		strings.Contains(lowCookies, "reese84=") ||
		strings.Contains(lowBody, "incapsula incident id") ||
		strings.Contains(lowBody, "_incapsula_resource") {
		addWAF("Imperva")
	}

	if hasHeader("X-Amzn-Waf-Action", "X-Amz-Waf") ||
		strings.Contains(strings.ToLower(headers.Get("X-Amzn-Errortype")), "waf") ||
		strings.Contains(lowCookies, "aws-waf-token=") ||
		strings.Contains(lowBody, "aws-waf-captcha") ||
		strings.Contains(lowBody, "awswaf") {
		addWAF("AWS WAF")
	}

	if hasHeader("X-Sucuri-ID", "X-Sucuri-Cache") ||
		strings.Contains(server, "sucuri") ||
		strings.Contains(lowCookies, "sucuri_cloudproxy_uuid_") ||
		strings.Contains(lowBody, "sucuri website firewall") ||
		strings.Contains(lowBody, "access denied - sucuri") {
		addWAF("Sucuri")
	}

	if hasHeader("X-DataDome", "X-DataDome-CID") ||
		strings.Contains(server, "datadome") ||
		strings.Contains(lowCookies, "datadome=") ||
		strings.Contains(lowBody, "geo.captcha-delivery.com") ||
		strings.Contains(lowBody, "ct.captcha-delivery.com") {
		addWAF("DataDome")
	}

	if hasHeader("X-PX", "X-PX-AUTHORIZATION") ||
		strings.Contains(lowCookies, "_pxhd=") ||
		strings.Contains(lowCookies, "_px3=") ||
		strings.Contains(lowCookies, "_px2=") {
		addWAF("PerimeterX")
	}

	if strings.Contains(server, "big-ip") || strings.Contains(lowCookies, "bigipserver") {
		addWAF("BIG-IP")
	}

	if hasHeader("X-Amz-Cf-Id", "X-Amz-Cf-Pop") ||
		strings.Contains(server, "cloudfront") ||
		strings.Contains(via, "cloudfront") {
		addCDN("CloudFront")
	}

	if hasHeader("X-Fastly-Request-ID", "Fastly-Debug-Digest", "Fastly-Stats") ||
		strings.Contains(server, "fastly") ||
		(strings.Contains(via, "varnish") && (strings.Contains(xServedBy, "cache-") || headers.Get("X-Timer") != "")) {
		addCDN("Fastly")
	}

	if hasHeader("X-Vercel-Id", "X-Vercel-Cache") || strings.Contains(server, "vercel") {
		addCDN("Vercel")
	}

	if hasHeader("X-NF-Request-ID") || strings.Contains(server, "netlify") {
		addCDN("Netlify")
	}

	if hasHeader("X-Azure-Ref", "X-FD-HealthProbe") {
		addCDN("Front Door")
	}

	return waf, cdn
}

func isInterestingPath(p string) bool {
	low := strings.ToLower(p)
	for _, marker := range []string{"/api", "/v1", "/v2", "/graphql", "/auth", "/oauth", "/admin", "/internal", "/upload", "/export", "/swagger", "/openapi"} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

func rankPreReconSurface(sites []PreReconSiteReport) []PreReconSurfaceItem {
	var items []PreReconSurfaceItem
	seen := map[string]bool{}
	add := func(class string, prio int, target, signal string) {
		k := class + "|" + target
		if seen[k] {
			return
		}
		seen[k] = true
		items = append(items, PreReconSurfaceItem{Class: class, Priority: prio, Target: target, Signal: signal})
	}
	for _, s := range sites {
		base, _ := url.Parse(s.URL)
		fullTarget := func(p string) string {
			if base == nil {
				return p
			}
			if u, ok := sameOriginURL(base, p); ok {
				return u
			}
			return s.URL + p
		}
		for _, sec := range s.SecretHits {
			add("js_secrets", 100, s.URL, sec)
		}
		for _, spec := range s.OpenAPISpecs {
			add("openapi", 55, fullTarget(spec), "exposed OpenAPI/Swagger specification")
		}
		for _, ep := range s.Endpoints {
			low := strings.ToLower(ep)
			switch {
			case containsAnyFold(low, "/admin", "/internal", "/debug", "/actuator", "/metrics"):
				add("admin_debug", 85, fullTarget(ep), "privileged/internal endpoint candidate")
			case containsAnyFold(low, "/oauth", "/oidc", "/saml", "/auth", "/login", "/sso"):
				add("auth_sso", 80, fullTarget(ep), "authentication/SSO surface")
			case containsAnyFold(low, "/graphql"):
				add("graphql", 70, fullTarget(ep), "GraphQL endpoint")
			case containsAnyFold(low, "/upload", "/import", "/export", "/download"):
				add("upload_files", 65, fullTarget(ep), "file transfer/export endpoint")
			case containsAnyFold(low, "/api/", "/v1/", "/v2/", "/v3/"):
				add("api_idor", 75, fullTarget(ep), "API endpoint discovered deterministically")
			}
		}
		for _, p := range s.Params {
			low := strings.ToLower(p)
			if containsAnyFold(low, "redirect", "next", "return_to", "callback", "url", "uri", "dest") {
				add("redirect_ssrf", 60, s.URL, "parameter "+p+" indicates redirect/SSRF sink")
			}
		}
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Priority != items[j].Priority {
			return items[i].Priority > items[j].Priority
		}
		return items[i].Target < items[j].Target
	})
	if len(items) > preReconMaxSurface {
		items = items[:preReconMaxSurface]
	}
	return items
}

func containsAnyFold(s string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

// SummaryMarkdown formats a compact, planner-ready overview capped near 3.5 KiB.
func (r PreReconReport) SummaryMarkdown() string {
	if len(r.Sites) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Deterministic pre-recon (%d site(s), %dms):\n", len(r.Sites), r.DurationMS)
	for _, s := range r.Sites {
		fmt.Fprintf(&b, "- %s [HTTP %d", s.URL, s.StatusCode)
		if s.PageTitle != "" {
			fmt.Fprintf(&b, ", title=%q", s.PageTitle)
		}
		b.WriteString("]")
		if len(s.Technologies) > 0 {
			fmt.Fprintf(&b, " tech=[%s]", strings.Join(s.Technologies, ", "))
		}
		if len(s.OpenAPISpecs) > 0 {
			fmt.Fprintf(&b, " openapi=[%s]", strings.Join(s.OpenAPISpecs, ", "))
		}
		if len(s.Endpoints) > 0 {
			epPreview := s.Endpoints
			if len(epPreview) > 8 {
				epPreview = epPreview[:8]
			}
			fmt.Fprintf(&b, " endpoints=%d(%s)", len(s.Endpoints), strings.Join(epPreview, ", "))
		}
		if len(s.Params) > 0 {
			pPreview := s.Params
			if len(pPreview) > 8 {
				pPreview = pPreview[:8]
			}
			fmt.Fprintf(&b, " params=[%s]", strings.Join(pPreview, ", "))
		}
		b.WriteByte('\n')
	}
	if len(r.RankedSurface) > 0 {
		b.WriteString("Prioritized surface leads:\n")
		for _, item := range r.RankedSurface {
			line := fmt.Sprintf("- [P%d %s] %s (%s)\n", item.Priority, item.Class, item.Target, item.Signal)
			if b.Len()+len(line) > preReconSummaryMax {
				b.WriteString("- ...(truncated)\n")
				break
			}
			b.WriteString(line)
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > preReconSummaryMax {
		out = out[:preReconSummaryMax-3] + "..."
	}
	return out
}

type cappedSet struct {
	limit int
	seen  map[string]bool
	list  []string
}

func newCappedSet(limit int) *cappedSet {
	return &cappedSet{limit: limit, seen: make(map[string]bool)}
}

func (c *cappedSet) add(v string) {
	if v == "" || len(c.list) >= c.limit || c.seen[v] {
		return
	}
	c.seen[v] = true
	c.list = append(c.list, v)
}

func (c *cappedSet) items() []string {
	return slices.Clone(c.list)
}

// BootstrapPreReconTargets expands non-HTTP seeds (root_domain, subdomain, ip,
// cidr) into normalized HTTP PreReconTargets using embedded recon binaries (or
// runTool when provided).
//
// Fail-closed: if intercept.GateOn(ctx) is true, it returns nil immediately
// with zero external binary or network invocations.
func BootstrapPreReconTargets(ctx context.Context, seeds []BootstrapSeed, runTool BootToolRunner) []PreReconTarget {
	return (*Engine)(nil).BootstrapPreReconTargets(ctx, 0, seeds, runTool)
}

// BootstrapPreReconTargets expands non-HTTP seeds into bounded live HTTP targets
// using embedded binaries (or runTool) and e.client fallback probing, persisting
// discovered subdomains, HTTP services, and endpoints into e.as when available.
//
// Fail-closed: if intercept.GateOn(ctx) is true, it returns nil immediately
// with zero external binary or network invocations.
func (e *Engine) BootstrapPreReconTargets(ctx context.Context, taskID int64, seeds []BootstrapSeed, runTool BootToolRunner) []PreReconTarget {
	if len(seeds) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// CRITICAL FAIL-CLOSED INVARIANT: check target_gate before ANY binary or network probe.
	if intercept.GateOn(ctx) || ctx.Err() != nil {
		return nil
	}
	if e != nil && e.ctx != nil {
		if e.ctx.Err() != nil {
			return nil
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(e.ctx, cancel)
		defer stop()
	}
	if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > preReconBootstrapBudget {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, preReconBootstrapBudget)
		defer cancel()
	}

	scopeEval := e.resolveScopeEvaluator(ctx)
	parsed := parseBootstrapSeeds(seeds)
	if len(parsed.rootDomains) == 0 && len(parsed.domainHosts) == 0 && len(parsed.ips) == 0 && len(parsed.seedURLs) == 0 {
		return nil
	}

	useDefaultRunner := runTool == nil
	if useDefaultRunner {
		runTool = defaultBootToolRunner
	}

	// Stage 1: subfinder for root_domain seeds (capped at 25 hosts).
	if len(parsed.rootDomains) > 0 && ctx.Err() == nil && !intercept.GateOn(ctx) {
		sCtx, sCancel := subBudgetContext(ctx, preReconBootstrapSubfinderCap)
		lines, err := runTool(sCtx, "subfinder", []string{"-silent", "-nc", "-max-time", "10"}, parsed.rootDomains)
		sCancel()
		if err == nil && len(lines) > 0 {
			added := 0
			for _, line := range lines {
				if added >= preReconBootstrapMaxSubdomains {
					break
				}
				host := normalizeBootstrapHost(line)
				if host == "" || net.ParseIP(host) != nil {
					continue
				}
				if len(parsed.rootDomains) > 0 && !matchesAnyRootDomain(host, parsed.rootDomains) {
					continue
				}
				if scopeEval != nil && scopeEval(taskID, host).OutOfScope {
					continue
				}
				if parsed.addDomain(host) {
					added++
					if e != nil && e.as != nil && taskID > 0 {
						_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
							Domain: host,
							TaskID: taskID,
						})
					}
				}
			}
		}
	}

	// Stage 2: dnsx to filter domain candidates to live DNS names.
	resolvedDomains := parsed.domainHosts
	if len(parsed.domainHosts) > 0 && ctx.Err() == nil && !intercept.GateOn(ctx) {
		dCtx, dCancel := subBudgetContext(ctx, preReconBootstrapDNSXCap)
		lines, err := runTool(dCtx, "dnsx", []string{"-silent", "-nc"}, parsed.domainHosts)
		dCancel()
		if err == nil {
			resolvedDomains = parseDNSXLines(lines)
		} else if e != nil && e.resolv != nil {
			resolvedDomains = filterResolvableDomains(ctx, e.resolv, parsed.domainHosts)
		}
	}
	resolvedDomains = filterAndPrioritizeCandidates(taskID, resolvedDomains, scopeEval)

	// Stage 1b: tlsx on resolved domains to harvest SAN/CN hostnames within rootDomains.
	if len(resolvedDomains) > 0 && len(parsed.rootDomains) > 0 && ctx.Err() == nil && !intercept.GateOn(ctx) {
		tCtx, tCancel := subBudgetContext(ctx, preReconBootstrapTLSXCap)
		lines, err := runTool(tCtx, "tlsx", []string{"-silent", "-nc", "-san", "-cn"}, resolvedDomains)
		tCancel()
		if err == nil && len(lines) > 0 {
			added := 0
			for _, line := range lines {
				if added >= preReconBootstrapMaxTLSXSANs {
					break
				}
				for _, tok := range strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ' ' || r == '[' || r == ']' }) {
					rawTok := strings.TrimSpace(tok)
					if rawTok == "" || strings.ContainsAny(rawTok, "=@:") {
						continue
					}
					host := normalizeBootstrapHost(strings.TrimPrefix(strings.ToLower(rawTok), "*."))
					if host == "" || !matchesAnyRootDomain(host, parsed.rootDomains) {
						continue
					}
					if scopeEval != nil && scopeEval(taskID, host).OutOfScope {
						continue
					}
					if parsed.addDomain(host) {
						added++
						resolvedDomains = append(resolvedDomains, host)
						if e != nil && e.as != nil && taskID > 0 {
							_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: host, TaskID: taskID})
						}
						if added >= preReconBootstrapMaxTLSXSANs {
							break
						}
					}
				}
			}
		}
	}

	// Stage 2b: naabu top-ports on IP/CIDR seeds to uncover non-default TCP services.
	var naabuHostPorts []string
	if len(parsed.ips) > 0 && ctx.Err() == nil && !intercept.GateOn(ctx) {
		nCtx, nCancel := subBudgetContext(ctx, preReconBootstrapNaabuCap)
		lines, err := runTool(nCtx, "naabu", []string{"-silent", "-nc", "-top-ports", "100"}, parsed.ips)
		nCancel()
		if err == nil && len(lines) > 0 {
			for _, line := range lines {
				if len(naabuHostPorts) >= preReconBootstrapMaxNaabuPorts {
					break
				}
				hp := strings.TrimSpace(line)
				h, portStr, splitErr := net.SplitHostPort(hp)
				if splitErr != nil {
					continue
				}
				portNum, portErr := strconv.Atoi(portStr)
				if portErr != nil || portNum <= 0 || portNum > 65535 {
					continue
				}
				addr, addrErr := netip.ParseAddr(h)
				if addrErr != nil {
					continue
				}
				inScope := parsed.seenIPs[addr.String()]
				if !inScope {
					for _, pfx := range parsed.prefixes {
						if pfx.Contains(addr) {
							inScope = true
							break
						}
					}
				}
				if inScope {
					naabuHostPorts = append(naabuHostPorts, net.JoinHostPort(addr.String(), strconv.Itoa(portNum)))
				}
			}
		}
	}

	// Stage 3: httpx on resolved domains + IP/CIDR candidates (with e.client fallback).
	probeHosts := mergeUniqueLimited(resolvedDomains, mergeUniqueLimited(parsed.ips, naabuHostPorts, preReconBootstrapMaxProbeHosts), preReconBootstrapMaxProbeHosts)
	probeHosts = filterAndPrioritizeCandidates(taskID, probeHosts, scopeEval)
	var liveRoots []string
	if len(probeHosts) > 0 && ctx.Err() == nil && !intercept.GateOn(ctx) {
		hCtx, hCancel := subBudgetContext(ctx, preReconBootstrapHTTPXCap)
		lines, err := runTool(hCtx, "httpx", []string{"-silent", "-nc", "-no-color", "-timeout", "5", "-threads", "10"}, probeHosts)
		hCancel()
		if err == nil {
			liveRoots = parseHTTPXURLs(lines)
		}
		if (err != nil || len(liveRoots) == 0) && useDefaultRunner && e != nil && e.client != nil && ctx.Err() == nil {
			liveRoots = e.probeBootstrapHTTPWithClient(ctx, probeHosts)
		}
	}
	liveRoots = mergeUniqueURLs(parsed.seedURLs, liveRoots, preReconBootstrapMaxProbeHosts)
	liveRoots = filterAndPrioritizeCandidates(taskID, liveRoots, scopeEval)

	// Stage 4: katana bounded crawl (depth 2, cap 40 URLs) over discovered live roots.
	var katanaURLs []string
	if len(liveRoots) > 0 && ctx.Err() == nil && !intercept.GateOn(ctx) {
		seedsForKatana := liveRoots
		if len(seedsForKatana) > preReconBootstrapMaxKatanaSeeds {
			seedsForKatana = seedsForKatana[:preReconBootstrapMaxKatanaSeeds]
		}
		kCtx, kCancel := subBudgetContext(ctx, preReconBootstrapKatanaCap)
		lines, err := runTool(kCtx, "katana", []string{"-silent", "-nc", "-d", "2"}, seedsForKatana)
		kCancel()
		if err == nil && len(lines) > 0 {
			for _, line := range lines {
				if len(katanaURLs) >= preReconBootstrapMaxKatanaURLs {
					break
				}
				norm, ok := normalizeHTTPTargetURL(line)
				if !ok || !parsed.inScope(norm, liveRoots) {
					continue
				}
				if scopeEval != nil && scopeEval(taskID, norm).OutOfScope {
					continue
				}
				katanaURLs = append(katanaURLs, norm)
			}
			katanaURLs = mergeUniqueURLs(nil, katanaURLs, preReconBootstrapMaxKatanaURLs)
		}
	}

	// Stage 4b: gau historical parameterized URLs within rootDomains (cap 8s / 40 URLs).
	if len(parsed.rootDomains) > 0 && ctx.Err() == nil && !intercept.GateOn(ctx) {
		gCtx, gCancel := subBudgetContext(ctx, preReconBootstrapGAUCap)
		lines, err := runTool(gCtx, "gau", []string{"--threads", "4", "--subs"}, parsed.rootDomains)
		gCancel()
		if err == nil && len(lines) > 0 {
			var gauURLs []string
			for _, line := range lines {
				if len(gauURLs) >= preReconBootstrapMaxGAUURLs {
					break
				}
				if !strings.Contains(line, "?") {
					continue
				}
				norm, ok := normalizeHTTPTargetURL(line)
				if !ok || !parsed.inScope(norm, liveRoots) {
					continue
				}
				if scopeEval != nil && scopeEval(taskID, norm).OutOfScope {
					continue
				}
				gauURLs = append(gauURLs, norm)
			}
			if len(gauURLs) > 0 {
				katanaURLs = mergeUniqueURLs(katanaURLs, gauURLs, preReconBootstrapMaxKatanaURLs+preReconBootstrapMaxGAUURLs)
			}
		}
	}

	return e.persistAndBuildBootstrapTargets(taskID, parsed.seedAssetIDs, liveRoots, katanaURLs)
}

type bootstrapParsedSeeds struct {
	rootDomains  []string
	domainHosts  []string
	ips          []string
	seedURLs     []string
	prefixes     []netip.Prefix
	seedAssetIDs map[string]int64
	seenDomains  map[string]bool
	seenIPs      map[string]bool
	seenRoots    map[string]bool
}

func parseBootstrapSeeds(seeds []BootstrapSeed) *bootstrapParsedSeeds {
	p := &bootstrapParsedSeeds{
		seedAssetIDs: make(map[string]int64),
		seenDomains:  make(map[string]bool),
		seenIPs:      make(map[string]bool),
		seenRoots:    make(map[string]bool),
	}
	recordAssetID := func(key string, id int64) {
		if id > 0 && key != "" && p.seedAssetIDs[key] == 0 {
			p.seedAssetIDs[key] = id
		}
	}
	for _, s := range seeds {
		kind := strings.ToLower(strings.TrimSpace(s.Kind))
		val := strings.TrimSpace(s.Value)
		if val == "" {
			continue
		}
		switch kind {
		case "root_domain":
			host := normalizeBootstrapHost(val)
			if host == "" {
				continue
			}
			if addr, err := netip.ParseAddr(host); err == nil {
				p.addIP(addr.String())
				recordAssetID(addr.String(), s.AssetID)
				continue
			}
			if !p.seenRoots[host] {
				p.seenRoots[host] = true
				p.rootDomains = append(p.rootDomains, host)
			}
			p.addDomain(host)
			recordAssetID(host, s.AssetID)
		case "subdomain", "domain":
			host := normalizeBootstrapHost(val)
			if host == "" {
				continue
			}
			if addr, err := netip.ParseAddr(host); err == nil {
				p.addIP(addr.String())
				recordAssetID(addr.String(), s.AssetID)
				continue
			}
			p.addDomain(host)
			recordAssetID(host, s.AssetID)
		case "ip":
			ipTarget := normalizeBootstrapHostPort(val)
			if ipTarget == "" {
				continue
			}
			p.addIP(ipTarget)
			recordAssetID(ipTarget, s.AssetID)
			if h, _, err := net.SplitHostPort(ipTarget); err == nil {
				recordAssetID(h, s.AssetID)
			}
		case "cidr":
			pfx, err := netip.ParsePrefix(val)
			if err != nil {
				continue
			}
			pfx = pfx.Masked()
			p.prefixes = append(p.prefixes, pfx)
			for _, ipStr := range expandCIDR(pfx, preReconBootstrapMaxCIDRHosts-len(p.ips)) {
				p.addIP(ipStr)
				recordAssetID(ipStr, s.AssetID)
			}
		case "url":
			if norm, ok := normalizeHTTPTargetURL(val); ok {
				p.seedURLs = append(p.seedURLs, norm)
				if u, err := url.Parse(norm); err == nil && u.Hostname() != "" {
					recordAssetID(strings.ToLower(u.Hostname()), s.AssetID)
				}
			}
		}
	}
	return p
}

func (p *bootstrapParsedSeeds) addDomain(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || p.seenDomains[host] {
		return false
	}
	p.seenDomains[host] = true
	p.domainHosts = append(p.domainHosts, host)
	return true
}

func (p *bootstrapParsedSeeds) addIP(ipTarget string) bool {
	ipTarget = strings.ToLower(strings.TrimSpace(ipTarget))
	if ipTarget == "" || p.seenIPs[ipTarget] {
		return false
	}
	p.seenIPs[ipTarget] = true
	p.ips = append(p.ips, ipTarget)
	return true
}

func (p *bootstrapParsedSeeds) inScope(rawURL string, liveRoots []string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if p.seenDomains[host] || p.seenIPs[host] || p.seenIPs[strings.ToLower(u.Host)] {
		return true
	}
	if matchesAnyRootDomain(host, p.rootDomains) {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		for _, pfx := range p.prefixes {
			if pfx.Contains(addr) {
				return true
			}
		}
	}
	for _, root := range liveRoots {
		if ru, rerr := url.Parse(root); rerr == nil && strings.EqualFold(ru.Hostname(), host) {
			return true
		}
	}
	return false
}

func matchesAnyRootDomain(host string, roots []string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, r := range roots {
		r = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r), "."))
		if r == "" {
			continue
		}
		if host == r || strings.HasSuffix(host, "."+r) {
			return true
		}
	}
	return false
}

func expandCIDR(pfx netip.Prefix, limit int) []string {
	if limit <= 0 || !pfx.IsValid() {
		return nil
	}
	addr := pfx.Addr()
	// Skip IPv4 network address for subnets larger than /31; stop before broadcast below.
	skipEdges := addr.Is4() && pfx.Bits() < 31
	if skipEdges {
		addr = addr.Next()
	}
	var out []string
	for addr.IsValid() && pfx.Contains(addr) && len(out) < limit {
		next := addr.Next()
		if skipEdges && (!next.IsValid() || !pfx.Contains(next)) {
			break
		}
		out = append(out, addr.String())
		addr = next
	}
	return out
}

func normalizeBootstrapHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	} else if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.Trim(strings.ToLower(strings.TrimSpace(s)), ".[]")
	if s == "" || strings.ContainsAny(s, " \t\r\n*?/") {
		return ""
	}
	return s
}

func normalizeBootstrapHostPort(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			s = u.Host
		}
	} else if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if h, port, err := net.SplitHostPort(s); err == nil {
		if addr, aerr := netip.ParseAddr(h); aerr == nil {
			return net.JoinHostPort(addr.String(), port)
		}
		return ""
	}
	if addr, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return addr.String()
	}
	return ""
}

func normalizeHTTPTargetURL(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", false
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Fragment = ""
	return u.String(), true
}

func parseDNSXLines(lines []string) []string {
	var out []string
	seen := make(map[string]bool, len(lines))
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		host := normalizeBootstrapHost(fields[0])
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		out = append(out, host)
	}
	return out
}

func filterResolvableDomains(ctx context.Context, resolv *dnsResolver, domains []string) []string {
	if resolv == nil {
		return nil
	}
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		if ctx.Err() != nil {
			break
		}
		data, err := resolv.QueryMultiple(ctx, d)
		if err == nil && data != nil && (len(data.A) > 0 || len(data.AAAA) > 0 || len(data.CNAME) > 0) {
			out = append(out, d)
		}
	}
	return out
}

func parseHTTPXURLs(lines []string) []string {
	var out []string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "{") {
			var doc struct {
				URL string `json:"url"`
			}
			if json.Unmarshal([]byte(line), &doc) == nil && doc.URL != "" {
				line = doc.URL
			}
		}
		if norm, ok := normalizeHTTPTargetURL(line); ok {
			out = append(out, norm)
		}
	}
	return mergeUniqueURLs(nil, out, preReconBootstrapMaxProbeHosts)
}

func (e *Engine) probeBootstrapHTTPWithClient(ctx context.Context, hosts []string) []string {
	if e == nil || e.client == nil || len(hosts) == 0 || intercept.GateOn(ctx) {
		return nil
	}
	if len(hosts) > preReconBootstrapMaxClientHosts {
		hosts = hosts[:preReconBootstrapMaxClientHosts]
	}
	results := make([]string, len(hosts))
	sem := make(chan struct{}, min(preReconConcurrency, len(hosts)))
	var wg sync.WaitGroup
	for i, host := range hosts {
		if ctx.Err() != nil || intercept.GateOn(ctx) {
			break
		}
		wg.Add(1)
		go func(idx int, target string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if intercept.GateOn(ctx) {
				return
			}
			for _, cand := range candidateURLsForHost(target) {
				if ctx.Err() != nil || intercept.GateOn(ctx) {
					return
				}
				if e.probeBootstrapURL(ctx, cand) {
					results[idx] = cand
					return
				}
			}
		}(i, host)
	}
	wg.Wait()
	var out []string
	for _, r := range results {
		if r != "" {
			out = append(out, r)
		}
	}
	return out
}

func candidateURLsForHost(host string) []string {
	if _, port, err := net.SplitHostPort(host); err == nil && port != "" {
		if port == "443" || port == "8443" {
			return []string{"https://" + host + "/", "http://" + host + "/"}
		}
		return []string{"http://" + host + "/", "https://" + host + "/"}
	}
	return []string{"https://" + host + "/", "http://" + host + "/"}
}

func (e *Engine) probeBootstrapURL(ctx context.Context, rawURL string) bool {
	pCtx, cancel := subBudgetContext(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return false
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	return resp.StatusCode > 0
}

func (e *Engine) persistAndBuildBootstrapTargets(taskID int64, seedAssetIDs map[string]int64, liveRoots, katanaURLs []string) []PreReconTarget {
	all := make([]string, 0, len(liveRoots)+len(katanaURLs))
	all = append(all, liveRoots...)
	all = append(all, katanaURLs...)
	if len(all) == 0 {
		return nil
	}

	rootSet := make(map[string]bool, len(liveRoots))
	for _, u := range liveRoots {
		rootSet[urlDedupKey(u)] = true
	}

	seen := make(map[string]bool, len(all))
	out := make([]PreReconTarget, 0, len(all))
	for _, rawURL := range all {
		norm, ok := normalizeHTTPTargetURL(rawURL)
		if !ok {
			continue
		}
		key := urlDedupKey(norm)
		if seen[key] {
			continue
		}
		seen[key] = true

		var assetID int64
		u, _ := url.Parse(norm)
		if u != nil {
			if id := seedAssetIDs[strings.ToLower(u.Host)]; id > 0 {
				assetID = id
			} else if id := seedAssetIDs[strings.ToLower(u.Hostname())]; id > 0 {
				assetID = id
			}
		}
		if e != nil && e.as != nil && taskID > 0 {
			isRoot := rootSet[key] || (u != nil && (u.Path == "" || u.Path == "/") && u.RawQuery == "")
			if isRoot {
				if id, err := e.as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: norm, TaskID: taskID}); err == nil && id > 0 {
					assetID = id
				}
			} else {
				if id, err := e.as.UpsertEndpoint(db.UpsertEndpointReq{URL: norm, Method: http.MethodGet, TaskID: taskID}); err == nil && id > 0 {
					assetID = id
				}
			}
		}
		out = append(out, PreReconTarget{AssetID: assetID, URL: norm})
	}
	return out
}

func urlDedupKey(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return strings.ToLower(rawURL)
	}
	k := strings.ToLower(u.Scheme+"://"+u.Host) + u.EscapedPath()
	if u.RawQuery != "" {
		k += "?" + u.RawQuery
	}
	return k
}

func mergeUniqueLimited(a, b []string, capN int) []string {
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, min(capN, len(a)+len(b)))
	for _, list := range [][]string{a, b} {
		for _, v := range list {
			if len(out) >= capN {
				return out
			}
			k := strings.ToLower(strings.TrimSpace(v))
			if k == "" || seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, v)
		}
	}
	return out
}

func mergeUniqueURLs(a, b []string, capN int) []string {
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, min(capN, len(a)+len(b)))
	for _, list := range [][]string{a, b} {
		for _, raw := range list {
			if len(out) >= capN {
				return out
			}
			norm, ok := normalizeHTTPTargetURL(raw)
			if !ok {
				continue
			}
			k := urlDedupKey(norm)
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, norm)
		}
	}
	return out
}

func subBudgetContext(parent context.Context, capDur time.Duration) (context.Context, context.CancelFunc) {
	if dl, ok := parent.Deadline(); ok {
		if rem := time.Until(dl); rem < capDur {
			capDur = max(rem, time.Millisecond)
		}
	}
	return context.WithTimeout(parent, capDur)
}

func resolveBootBinary(tool string) (string, error) {
	if binDir := toolbox.BinDir(); binDir != "" {
		cand := filepath.Join(binDir, tool)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand, nil
		}
	}
	return exec.LookPath(tool)
}

type limitedWriter struct {
	w      *bytes.Buffer
	remain int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	n := len(p)
	if l.remain <= 0 {
		return n, nil
	}
	if len(p) > l.remain {
		p = p[:l.remain]
	}
	_, _ = l.w.Write(p)
	l.remain -= len(p)
	return n, nil
}

func defaultBootToolRunner(ctx context.Context, tool string, args []string, stdinLines []string) ([]string, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, context.Canceled
	}
	if intercept.GateOn(ctx) {
		return nil, nil
	}
	bin, err := resolveBootBinary(tool)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	if len(stdinLines) > 0 {
		cmd.Stdin = strings.NewReader(strings.Join(stdinLines, "\n") + "\n")
	}
	var stdout bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &stdout, remain: 1 << 20}
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil && stdout.Len() == 0 {
		return nil, err
	}
	rawLines := strings.Split(stdout.String(), "\n")
	out := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out, nil
}
