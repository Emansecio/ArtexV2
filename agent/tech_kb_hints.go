package agent

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const (
	maxTechKBHints        = 8
	maxPackageVersionHint = 3
)

type TechKBHint struct {
	Technology string `json:"technology"`
	KBTool     string `json:"kb_tool"`
	Query      string `json:"query,omitempty"`
	Package    string `json:"package,omitempty"`
	Version    string `json:"version,omitempty"`
	Ecosystem  string `json:"ecosystem,omitempty"`
	Focus      string `json:"focus,omitempty"`
	Rationale  string `json:"rationale"`
}

type techKBRule struct {
	technology string
	aliases    []string
	pkgAliases []string
	kbTool     string
	query      string
	focus      string
	rationale  string
	pkgName    string
	ecosystem  string
}

type standalonePkgRule struct {
	display   string
	aliases   []string
	pkgName   string
	ecosystem string
}

const kbSearchToolName = "mcp__secrag__kb_search"

var techKBRules = []techKBRule{
	{"Next.js", []string{"next.js", "nextjs"}, nil, kbSearchToolName, "Next.js middleware bypass SSRF image optimizer _next/data", "bounty", "Check Next.js middleware auth bypass, /_next/image SSRF, and __NEXT_DATA__/RSC leakage playbooks.", "next", "npm"},
	{"Nuxt.js", []string{"nuxt.js", "nuxtjs", "nuxt"}, nil, kbSearchToolName, "Nuxt.js __NUXT__ SSR state leakage Nitro server route bypass", "bounty", "Check Nuxt SSR hydration state exposure, Nitro route traversal, and server API bypasses.", "nuxt", "npm"},
	{"Angular", []string{"angular", "angularjs"}, []string{"angular"}, kbSearchToolName, "Angular CSTI client-side template injection XSS DOM bypass", "bounty", "Check Angular template injection/sandbox bypass and DOM XSS patterns.", "@angular/core", "npm"},
	{"Laravel", []string{"laravel"}, nil, kbSearchToolName, "Laravel Ignition debug RCE mass assignment signed route bypass", "bounty", "Check Laravel debug/Ignition exposure, APP_KEY cookie deserialization, and Eloquent mass assignment.", "laravel/framework", "packagist"},
	{"Django", []string{"django"}, nil, kbSearchToolName, "Django ORM SQLi filter injection SSTI CSRF debug settings", "bounty", "Check Django ORM lookup injection, debug/admin exposure, and host/CSRF edge cases.", "django", "pypi"},
	{"Flask/FastAPI", []string{"fastapi", "flask", "werkzeug", "jinja2"}, []string{"flask"}, kbSearchToolName, "Flask Werkzeug Jinja2 SSTI debugger PIN FastAPI Pydantic bypass", "bounty", "Check Jinja2 SSTI, Werkzeug debugger exposure, and FastAPI validation/CORS misconfigurations.", "flask", "pypi"},
	{"Spring", []string{"spring boot", "spring-boot", "spring mvc", "springframework", "spring"}, []string{"spring boot", "spring-boot"}, kbSearchToolName, "Spring Boot Actuator SpEL injection path traversal matrix bypass", "bounty", "Check Spring Actuator endpoints, SpEL injection, and suffix/matrix-variable ACL bypasses.", "spring-boot", "maven"},
	{"Express", []string{"express.js", "expressjs", "express"}, nil, kbSearchToolName, "Express.js prototype pollution qs parser type confusion path bypass", "bounty", "Check Express qs nested-object/array type confusion, prototype pollution, and route middleware bypasses.", "express", "npm"},
	{"NestJS/Fastify", []string{"nestjs", "nest.js", "fastify"}, []string{"fastify"}, kbSearchToolName, "NestJS Fastify DTO validation bypass guard middleware path normalization", "bounty", "Check NestJS guard/pipe whitelist gaps, Fastify content-type parser confusion, and route prefix bypasses.", "fastify", "npm"},
	{"Go/Gin/Fiber", []string{"gin-gonic", "gofiber", "echo framework", "golang"}, nil, kbSearchToolName, "Go Gin Echo Fiber path traversal proxy header trust SSRF template", "bounty", "Check Go web router path cleaning, trusted-proxy header spoofing, and html/text template misuse.", "", ""},
	{"Strapi/Directus", []string{"strapi", "directus"}, nil, kbSearchToolName, "Strapi Directus filter query injection relational field leakage auth bypass", "bounty", "Check headless CMS deep relational filter disclosure, password/token field queries, and admin API ACL gaps.", "", ""},
	{"Rails", []string{"ruby on rails", "rails"}, nil, kbSearchToolName, "Ruby on Rails mass assignment strong_parameters SSTI Marshal cookie", "bounty", "Check Rails mass assignment/nested attributes, Marshal/cookie secrets, and path/redirect edge cases.", "rails", "rubygems"},
	{"GraphQL", []string{"graphql", "apollo", "hasura"}, nil, kbSearchToolName, "GraphQL introspection bypass batching alias DoS IDOR authorization", "bounty", "Check GraphQL introspection/field-suggestion probes, batching, and resolver-level BOLA/BFLA.", "", ""},
	{"OAuth/OIDC/SAML", []string{"oauth", "oidc", "openid", "saml", "keycloak", "auth0", "okta"}, nil, kbSearchToolName, "OAuth OIDC redirect_uri PKCE state SAML XML signature wrapping bypass", "bounty", "Check OAuth redirect_uri/state/PKCE flaws, JWT alg confusion, and SAML signature-wrapping bypasses.", "", ""},
	{"gRPC", []string{"grpc", "protobuf"}, nil, kbSearchToolName, "gRPC server reflection metadata auth bypass protobuf injection", "bounty", "Check gRPC reflection enumeration, HTTP/2 cleartext downgrades, and per-RPC authz gaps.", "", ""},
	{"WordPress", []string{"wordpress", "wp-json", "wp"}, []string{"wordpress"}, kbSearchToolName, "WordPress REST API xmlrpc wp-json plugin enumeration SSRF auth bypass", "bounty", "Check WordPress REST API disclosure, xmlrpc amplification, and plugin/nonce bypass playbooks.", "wordpress", "wordpress"},
	{"Jenkins/GitLab/CI", []string{"jenkins", "gitlab", "grafana", "confluence"}, nil, kbSearchToolName, "Jenkins GitLab Grafana Confluence pre-auth RCE SSRF path traversal CVE", "exploit", "Check known pre-auth RCE, SSRF, and path traversal playbooks on exposed CI/admin platforms.", "", ""},
	{"Kubernetes/Cloud", []string{"kubernetes", "k8s", "kubelet", "docker registry", "harbor", "istio", "envoy", "argocd", "argo cd", "minio"}, nil, kbSearchToolName, "Kubernetes kubelet API ArgoCD MinIO RBAC Envoy metadata SSRF container escape", "cloud", "Check Kubernetes control-plane/kubelet exposure, ArgoCD/MinIO authz/metadata flaws, and Envoy header normalization.", "", ""},
	{"Datastores", []string{"redis", "elasticsearch", "opensearch", "mongodb", "couchdb", "memcached"}, nil, kbSearchToolName, "Redis Elasticsearch MongoDB unauthenticated access SSRF Lua RCE", "exploit", "Check unauthenticated datastore access, internal SSRF pivoting, and query/script injection.", "", ""},
	{"PHP", []string{"php"}, nil, kbSearchToolName, "PHP type juggling LFI stream wrapper unserialize bypass", "bounty", "Check PHP loose comparison/type juggling, stream-wrapper LFI/RCE, and unserialize gadgets.", "php", ""},
	{"Java/Servlet", []string{"java/servlet", "servlet", "tomcat", "jetty", "jboss", "wildfly", "jsp", "java"}, nil, kbSearchToolName, "Java Servlet path normalization semicolon bypass deserialization JNDI", "bypass", "Check Servlet ;jsessionid; path-normalization ACL bypasses, EL/JNDI injection, and deserialization.", "", ""},
	{"nginx", []string{"nginx", "openresty"}, []string{"nginx"}, kbSearchToolName, "nginx off-by-slash alias traversal CRLF cache poisoning merge_slashes", "bypass", "Check nginx alias off-by-slash traversal, CRLF/header smuggling, and proxy normalization mismatches.", "nginx", ""},
	{"Apache", []string{"apache httpd", "apache", "httpd"}, nil, kbSearchToolName, "Apache HTTP Server path traversal mod_rewrite proxy ACL bypass", "bypass", "Check Apache mod_rewrite/mod_proxy path confusion, server-status/.htaccess exposure, and ACL bypasses.", "httpd", ""},
	{"Traefik/HAProxy", []string{"traefik", "haproxy", "caddy"}, nil, kbSearchToolName, "Traefik HAProxy reverse proxy path normalization request smuggling ACL bypass", "bypass", "Check reverse proxy router priority, path-normalization mismatches, dashboard exposure, and header smuggling.", "", ""},
	{"IIS", []string{"microsoft-iis", "iis", "asp.net"}, nil, kbSearchToolName, "Microsoft IIS tilde shortname enumeration web.config ASP.NET ViewState", "bounty", "Check IIS 8.3 shortname enumeration, handler mapping bypasses, and ASP.NET ViewState/web.config issues.", "", ""},
}

var standaloneVersionedPackages = []standalonePkgRule{
	{"jQuery", []string{"jquery"}, "jquery", "npm"},
	{"lodash", []string{"lodash"}, "lodash", "npm"},
	{"axios", []string{"axios"}, "axios", "npm"},
	{"OpenSSL", []string{"openssl"}, "openssl", ""},
	{"Log4j", []string{"log4j", "log4j2"}, "log4j-core", "maven"},
	{"Struts", []string{"struts", "struts2"}, "struts2-core", "maven"},
	{"GitLab", []string{"gitlab"}, "gitlab", ""},
	{"Grafana", []string{"grafana"}, "grafana", ""},
	{"Jenkins", []string{"jenkins"}, "jenkins", ""},
	{"Confluence", []string{"confluence"}, "confluence", ""},
	{"FastAPI", []string{"fastapi"}, "fastapi", "pypi"},
	{"Werkzeug", []string{"werkzeug"}, "werkzeug", "pypi"},
	{"Jinja2", []string{"jinja2"}, "jinja2", "pypi"},
	{"AngularJS", []string{"angularjs"}, "angular", "npm"},
	{"Strapi", []string{"strapi"}, "@strapi/strapi", "npm"},
	{"Directus", []string{"directus"}, "directus", "npm"},
	{"Keycloak", []string{"keycloak"}, "keycloak", ""},
	{"ArgoCD", []string{"argocd", "argo cd"}, "argo-cd", ""},
	{"MinIO", []string{"minio"}, "minio", ""},
	{"Traefik", []string{"traefik"}, "traefik", ""},
	{"HAProxy", []string{"haproxy"}, "haproxy", ""},
}

var techVersionAfterAliasRE = regexp.MustCompile(`^[/:@\s]+v?(\d+\.\d+(?:\.\d+)?(?:[a-z]|[.-][0-9A-Za-z]+)?)`)

func forEachTechAliasBoundary(s, alias string, fn func(end int) bool) bool {
	if s == "" || alias == "" {
		return false
	}
	for offset := 0; offset < len(s); {
		idx := strings.Index(s[offset:], alias)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(alias)
		if (start == 0 || isTechBoundaryByte(s[start-1])) && (end == len(s) || isTechBoundaryByte(s[end])) && fn(end) {
			return true
		}
		offset = start + 1
	}
	return false
}

func extractVersionAfterAlias(normalizedTechs, aliases []string) string {
	var ver string
	for _, tech := range normalizedTechs {
		for _, alias := range aliases {
			if forEachTechAliasBoundary(tech, alias, func(end int) bool {
				if end < len(tech) {
					if m := techVersionAfterAliasRE.FindStringSubmatch(tech[end:]); len(m) >= 2 {
						ver = m[1]
						return true
					}
				}
				return false
			}) {
				return ver
			}
		}
	}
	return ""
}

func formatEcoArg(eco string) string {
	if eco == "" {
		return ""
	}
	return fmt.Sprintf(", ecosystem=%q", eco)
}

func buildTechKBHints(technologies []string) []TechKBHint {
	normalized := make([]string, 0, len(technologies))
	for _, raw := range technologies {
		if low := strings.ToLower(strings.TrimSpace(raw)); low != "" {
			normalized = append(normalized, low)
		}
	}
	if len(normalized) == 0 {
		return nil
	}
	hints := make([]TechKBHint, 0, maxTechKBHints)
	coveredPkgs := map[string]bool{}
	for _, rule := range techKBRules {
		if len(hints) >= maxTechKBHints {
			break
		}
		if !matchesTechRule(normalized, rule.aliases) {
			continue
		}
		h := TechKBHint{Technology: rule.technology, KBTool: rule.kbTool, Query: rule.query, Focus: rule.focus, Rationale: rule.rationale}
		if rule.pkgName != "" {
			pkgAliases := rule.pkgAliases
			if len(pkgAliases) == 0 {
				pkgAliases = rule.aliases
			}
			if ver := extractVersionAfterAlias(normalized, pkgAliases); ver != "" {
				h.Package, h.Version, h.Ecosystem = rule.pkgName, ver, rule.ecosystem
				h.Rationale += fmt.Sprintf(" Version %s detected: run mcp__secrag__kb_check_package(package=%q, version=%q%s) first.", ver, rule.pkgName, ver, formatEcoArg(rule.ecosystem))
				coveredPkgs[rule.pkgName] = true
			}
		}
		hints = append(hints, h)
	}
	pkgHintsAdded := 0
	for _, sr := range standaloneVersionedPackages {
		if len(hints) >= maxTechKBHints || pkgHintsAdded >= maxPackageVersionHint {
			break
		}
		if coveredPkgs[sr.pkgName] {
			continue
		}
		ver := extractVersionAfterAlias(normalized, sr.aliases)
		if ver == "" {
			continue
		}
		coveredPkgs[sr.pkgName] = true
		pkgHintsAdded++
		hints = append(hints, TechKBHint{
			Technology: sr.display + " " + ver, KBTool: "mcp__secrag__kb_check_package",
			Package: sr.pkgName, Version: ver, Ecosystem: sr.ecosystem, Focus: "cve",
			Rationale: fmt.Sprintf("Exact version %s detected; call mcp__secrag__kb_check_package(package=%q, version=%q%s) for deterministic CVEs/KEV/PoC refs.", ver, sr.pkgName, ver, formatEcoArg(sr.ecosystem)),
		})
	}
	if len(hints) == 0 {
		return nil
	}
	return hints
}

// ExtractVersionedPackages returns the subset of TechKBHints that carry an
// exact package@version pair eligible for zero-turn SecRAG CVE lookups.
func ExtractVersionedPackages(technologies []string) []TechKBHint {
	all := buildTechKBHints(technologies)
	if len(all) == 0 {
		return nil
	}
	var out []TechKBHint
	for _, h := range all {
		if h.Package != "" && h.Version != "" {
			out = append(out, h)
		}
	}
	return out
}

func matchesTechRule(normalizedTechs, aliases []string) bool {
	for _, tech := range normalizedTechs {
		for _, alias := range aliases {
			if hasTechAliasBoundary(tech, alias) {
				return true
			}
		}
	}
	return false
}

func hasTechAliasBoundary(s, alias string) bool {
	return forEachTechAliasBoundary(s, alias, func(int) bool { return true })
}

func isTechBoundaryByte(b byte) bool {
	return (b < 'a' || b > 'z') && (b < '0' || b > '9')
}

func collectSignalsFromAssets(assets []*db.Asset) []string {
	var signals []string
	add := func(s string) {
		if s != "" {
			signals = append(signals, s)
		}
	}
	for _, a := range assets {
		if a == nil {
			continue
		}
		signals = append(signals, a.Technologies...)
		add(a.ServiceName)
		add(a.PageTitle)
		for _, auth := range a.Auth {
			for _, k := range []string{"type", "description"} {
				if v, ok := auth[k].(string); ok {
					add(v)
				}
			}
		}
		for _, p := range a.OpenPorts {
			if svc, ok := p["service"].(string); ok {
				add(svc)
			}
		}
		if a.Type == "endpoint" {
			add(a.URL)
		}
	}
	return signals
}

func buildTechKBHintsForAssets(assets []*db.Asset) []TechKBHint {
	if len(assets) == 0 {
		return nil
	}
	return buildTechKBHints(collectSignalsFromAssets(assets))
}

func mergeTechKBHintsFromPassiveSignals(existing []TechKBHint, sigs []db.PassiveSignal) []TechKBHint {
	if len(sigs) == 0 {
		return existing
	}
	var extraTexts []string
	for _, s := range sigs {
		for _, fld := range []string{s.Category, s.Title, s.URLTemplate, s.RuleID} {
			if fld != "" {
				extraTexts = append(extraTexts, fld)
			}
		}
	}
	extraHints := buildTechKBHints(extraTexts)
	if len(extraHints) == 0 {
		return existing
	}
	out := make([]TechKBHint, 0, maxTechKBHints)
	seen := make(map[string]bool, len(existing)+len(extraHints))
	for _, h := range append(append([]TechKBHint{}, existing...), extraHints...) {
		if seen[h.Technology] {
			continue
		}
		seen[h.Technology] = true
		out = append(out, h)
		if len(out) >= maxTechKBHints {
			break
		}
	}
	return out
}

func (t *ToolSet) collectTaskTechKBHints() []TechKBHint {
	if t == nil || t.as == nil || t.taskID <= 0 || t.kbDisabled {
		return nil
	}
	var allAssets []*db.Asset
	for _, q := range []struct {
		typ   string
		limit int
	}{{"service", 200}, {"ip", 100}, {"endpoint", 200}} {
		if list, err := t.as.QueryByTask(t.taskID, q.typ, q.limit, 0); err == nil {
			allAssets = append(allAssets, list...)
		}
	}
	return buildTechKBHintsForAssets(allAssets)
}
