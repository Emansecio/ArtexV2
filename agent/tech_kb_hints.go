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

// TechKBHint maps a fingerprinted task asset technology to a targeted secrag KB query or package check.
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

// Ordered from higher-signal application/API stacks to generic web servers so the
// 8-entry cap preserves framework-specific playbooks when a host exposes many layers.
var techKBRules = []techKBRule{
	{
		technology: "Next.js",
		aliases:    []string{"next.js", "nextjs"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "Next.js middleware bypass SSRF image optimizer _next/data",
		focus:      "bounty",
		rationale:  "Check Next.js middleware auth bypass, /_next/image SSRF, and __NEXT_DATA__/RSC leakage playbooks.",
		pkgName:    "next",
		ecosystem:  "npm",
	},
	{
		technology: "Nuxt.js",
		aliases:    []string{"nuxt.js", "nuxtjs", "nuxt"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "Nuxt.js __NUXT__ SSR state leakage Nitro server route bypass",
		focus:      "bounty",
		rationale:  "Check Nuxt SSR hydration state exposure, Nitro route traversal, and server API bypasses.",
		pkgName:    "nuxt",
		ecosystem:  "npm",
	},
	{
		technology: "Angular",
		aliases:    []string{"angular", "angularjs"},
		pkgAliases: []string{"angular"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "Angular CSTI client-side template injection XSS DOM bypass",
		focus:      "bounty",
		rationale:  "Check Angular template injection/sandbox bypass and DOM XSS patterns.",
		pkgName:    "@angular/core",
		ecosystem:  "npm",
	},
	{
		technology: "Laravel",
		aliases:    []string{"laravel"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "Laravel Ignition debug RCE mass assignment signed route bypass",
		focus:      "bounty",
		rationale:  "Check Laravel debug/Ignition exposure, APP_KEY cookie deserialization, and Eloquent mass assignment.",
		pkgName:    "laravel/framework",
		ecosystem:  "packagist",
	},
	{
		technology: "Django",
		aliases:    []string{"django"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "Django ORM SQLi filter injection SSTI CSRF debug settings",
		focus:      "bounty",
		rationale:  "Check Django ORM lookup injection, debug/admin exposure, and host/CSRF edge cases.",
		pkgName:    "django",
		ecosystem:  "pypi",
	},
	{
		technology: "Flask/FastAPI",
		aliases:    []string{"fastapi", "flask", "werkzeug", "jinja2"},
		pkgAliases: []string{"flask"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "Flask Werkzeug Jinja2 SSTI debugger PIN FastAPI Pydantic bypass",
		focus:      "bounty",
		rationale:  "Check Jinja2 SSTI, Werkzeug debugger exposure, and FastAPI validation/CORS misconfigurations.",
		pkgName:    "flask",
		ecosystem:  "pypi",
	},
	{
		technology: "Spring",
		aliases:    []string{"spring boot", "spring-boot", "spring mvc", "springframework", "spring"},
		pkgAliases: []string{"spring boot", "spring-boot"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "Spring Boot Actuator SpEL injection path traversal matrix bypass",
		focus:      "bounty",
		rationale:  "Check Spring Actuator endpoints, SpEL injection, and suffix/matrix-variable ACL bypasses.",
		pkgName:    "spring-boot",
		ecosystem:  "maven",
	},
	{
		technology: "Express",
		aliases:    []string{"express.js", "expressjs", "express"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "Express.js prototype pollution qs parser type confusion path bypass",
		focus:      "bounty",
		rationale:  "Check Express qs nested-object/array type confusion, prototype pollution, and route middleware bypasses.",
		pkgName:    "express",
		ecosystem:  "npm",
	},
	{
		technology: "NestJS/Fastify",
		aliases:    []string{"nestjs", "nest.js", "fastify"},
		pkgAliases: []string{"fastify"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "NestJS Fastify DTO validation bypass guard middleware path normalization",
		focus:      "bounty",
		rationale:  "Check NestJS guard/pipe whitelist gaps, Fastify content-type parser confusion, and route prefix bypasses.",
		pkgName:    "fastify",
		ecosystem:  "npm",
	},
	{
		technology: "Go/Gin/Fiber",
		aliases:    []string{"gin-gonic", "gofiber", "echo framework", "golang"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "Go Gin Echo Fiber path traversal proxy header trust SSRF template",
		focus:      "bounty",
		rationale:  "Check Go web router path cleaning, trusted-proxy header spoofing, and html/text template misuse.",
	},
	{
		technology: "Strapi/Directus",
		aliases:    []string{"strapi", "directus"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "Strapi Directus filter query injection relational field leakage auth bypass",
		focus:      "bounty",
		rationale:  "Check headless CMS deep relational filter disclosure, password/token field queries, and admin API ACL gaps.",
	},
	{
		technology: "Rails",
		aliases:    []string{"ruby on rails", "rails"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "Ruby on Rails mass assignment strong_parameters SSTI Marshal cookie",
		focus:      "bounty",
		rationale:  "Check Rails mass assignment/nested attributes, Marshal/cookie secrets, and path/redirect edge cases.",
		pkgName:    "rails",
		ecosystem:  "rubygems",
	},
	{
		technology: "GraphQL",
		aliases:    []string{"graphql", "apollo", "hasura"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "GraphQL introspection bypass batching alias DoS IDOR authorization",
		focus:      "bounty",
		rationale:  "Check GraphQL introspection/field-suggestion probes, batching, and resolver-level BOLA/BFLA.",
	},
	{
		technology: "OAuth/OIDC/SAML",
		aliases:    []string{"oauth", "oidc", "openid", "saml", "keycloak", "auth0", "okta"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "OAuth OIDC redirect_uri PKCE state SAML XML signature wrapping bypass",
		focus:      "bounty",
		rationale:  "Check OAuth redirect_uri/state/PKCE flaws, JWT alg confusion, and SAML signature-wrapping bypasses.",
	},
	{
		technology: "gRPC",
		aliases:    []string{"grpc", "protobuf"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "gRPC server reflection metadata auth bypass protobuf injection",
		focus:      "bounty",
		rationale:  "Check gRPC reflection enumeration, HTTP/2 cleartext downgrades, and per-RPC authz gaps.",
	},
	{
		technology: "WordPress",
		aliases:    []string{"wordpress", "wp-json", "wp"},
		pkgAliases: []string{"wordpress"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "WordPress REST API xmlrpc wp-json plugin enumeration SSRF auth bypass",
		focus:      "bounty",
		rationale:  "Check WordPress REST API disclosure, xmlrpc amplification, and plugin/nonce bypass playbooks.",
		pkgName:    "wordpress",
		ecosystem:  "wordpress",
	},
	{
		technology: "Jenkins/GitLab/CI",
		aliases:    []string{"jenkins", "gitlab", "grafana", "confluence"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "Jenkins GitLab Grafana Confluence pre-auth RCE SSRF path traversal CVE",
		focus:      "exploit",
		rationale:  "Check known pre-auth RCE, SSRF, and path traversal playbooks on exposed CI/admin platforms.",
	},
	{
		technology: "Kubernetes/Cloud",
		aliases:    []string{"kubernetes", "k8s", "kubelet", "docker registry", "harbor", "istio", "envoy", "argocd", "argo cd", "minio"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "Kubernetes kubelet API ArgoCD MinIO RBAC Envoy metadata SSRF container escape",
		focus:      "cloud",
		rationale:  "Check Kubernetes control-plane/kubelet exposure, ArgoCD/MinIO authz/metadata flaws, and Envoy header normalization.",
	},
	{
		technology: "Datastores",
		aliases:    []string{"redis", "elasticsearch", "opensearch", "mongodb", "couchdb", "memcached"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "Redis Elasticsearch MongoDB unauthenticated access SSRF Lua RCE",
		focus:      "exploit",
		rationale:  "Check unauthenticated datastore access, internal SSRF pivoting, and query/script injection.",
	},
	{
		technology: "PHP",
		aliases:    []string{"php"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "PHP type juggling LFI stream wrapper unserialize bypass",
		focus:      "bounty",
		rationale:  "Check PHP loose comparison/type juggling, stream-wrapper LFI/RCE, and unserialize gadgets.",
		pkgName:    "php",
	},
	{
		technology: "Java/Servlet",
		aliases:    []string{"java/servlet", "servlet", "tomcat", "jetty", "jboss", "wildfly", "jsp", "java"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "Java Servlet path normalization semicolon bypass deserialization JNDI",
		focus:      "bypass",
		rationale:  "Check Servlet ;jsessionid; path-normalization ACL bypasses, EL/JNDI injection, and deserialization.",
	},
	{
		technology: "nginx",
		aliases:    []string{"nginx", "openresty"},
		pkgAliases: []string{"nginx"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "nginx off-by-slash alias traversal CRLF cache poisoning merge_slashes",
		focus:      "bypass",
		rationale:  "Check nginx alias off-by-slash traversal, CRLF/header smuggling, and proxy normalization mismatches.",
		pkgName:    "nginx",
	},
	{
		technology: "Apache",
		aliases:    []string{"apache httpd", "apache", "httpd"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "Apache HTTP Server path traversal mod_rewrite proxy ACL bypass",
		focus:      "bypass",
		rationale:  "Check Apache mod_rewrite/mod_proxy path confusion, server-status/.htaccess exposure, and ACL bypasses.",
		pkgName:    "httpd",
	},
	{
		technology: "Traefik/HAProxy",
		aliases:    []string{"traefik", "haproxy", "caddy"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "Traefik HAProxy reverse proxy path normalization request smuggling ACL bypass",
		focus:      "bypass",
		rationale:  "Check reverse proxy router priority, path-normalization mismatches, dashboard exposure, and header smuggling.",
	},
	{
		technology: "IIS",
		aliases:    []string{"microsoft-iis", "iis", "asp.net"},
		kbTool:     "mcp__secrag__kb_search",
		query:      "Microsoft IIS tilde shortname enumeration web.config ASP.NET ViewState",
		focus:      "bounty",
		rationale:  "Check IIS 8.3 shortname enumeration, handler mapping bypasses, and ASP.NET ViewState/web.config issues.",
	},
}

var standaloneVersionedPackages = []standalonePkgRule{
	{display: "jQuery", aliases: []string{"jquery"}, pkgName: "jquery", ecosystem: "npm"},
	{display: "lodash", aliases: []string{"lodash"}, pkgName: "lodash", ecosystem: "npm"},
	{display: "axios", aliases: []string{"axios"}, pkgName: "axios", ecosystem: "npm"},
	{display: "OpenSSL", aliases: []string{"openssl"}, pkgName: "openssl"},
	{display: "Log4j", aliases: []string{"log4j", "log4j2"}, pkgName: "log4j-core", ecosystem: "maven"},
	{display: "Struts", aliases: []string{"struts", "struts2"}, pkgName: "struts2-core", ecosystem: "maven"},
	{display: "GitLab", aliases: []string{"gitlab"}, pkgName: "gitlab"},
	{display: "Grafana", aliases: []string{"grafana"}, pkgName: "grafana"},
	{display: "Jenkins", aliases: []string{"jenkins"}, pkgName: "jenkins"},
	{display: "Confluence", aliases: []string{"confluence"}, pkgName: "confluence"},
	{display: "FastAPI", aliases: []string{"fastapi"}, pkgName: "fastapi", ecosystem: "pypi"},
	{display: "Werkzeug", aliases: []string{"werkzeug"}, pkgName: "werkzeug", ecosystem: "pypi"},
	{display: "Jinja2", aliases: []string{"jinja2"}, pkgName: "jinja2", ecosystem: "pypi"},
	{display: "AngularJS", aliases: []string{"angularjs"}, pkgName: "angular", ecosystem: "npm"},
	{display: "Strapi", aliases: []string{"strapi"}, pkgName: "@strapi/strapi", ecosystem: "npm"},
	{display: "Directus", aliases: []string{"directus"}, pkgName: "directus", ecosystem: "npm"},
	{display: "Keycloak", aliases: []string{"keycloak"}, pkgName: "keycloak"},
	{display: "ArgoCD", aliases: []string{"argocd", "argo cd"}, pkgName: "argo-cd"},
	{display: "MinIO", aliases: []string{"minio"}, pkgName: "minio"},
	{display: "Traefik", aliases: []string{"traefik"}, pkgName: "traefik"},
	{display: "HAProxy", aliases: []string{"haproxy"}, pkgName: "haproxy"},
}

var techVersionAfterAliasRE = regexp.MustCompile(`^[/:@\s]+v?(\d+\.\d+(?:\.\d+)?(?:[a-z]|[.-][0-9A-Za-z]+)?)`)

func extractVersionAfterAlias(normalizedTechs, aliases []string) string {
	for _, tech := range normalizedTechs {
		for _, alias := range aliases {
			offset := 0
			for {
				idx := strings.Index(tech[offset:], alias)
				if idx < 0 {
					break
				}
				start := offset + idx
				end := start + len(alias)
				leftOK := start == 0 || isTechBoundaryByte(tech[start-1])
				rightOK := end == len(tech) || isTechBoundaryByte(tech[end])
				if leftOK && rightOK && end < len(tech) {
					if m := techVersionAfterAliasRE.FindStringSubmatch(tech[end:]); len(m) >= 2 {
						return m[1]
					}
				}
				offset = start + 1
				if offset >= len(tech) {
					break
				}
			}
		}
	}
	return ""
}

func buildTechKBHints(technologies []string) []TechKBHint {
	if len(technologies) == 0 {
		return nil
	}
	normalized := make([]string, 0, len(technologies))
	for _, raw := range technologies {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low != "" {
			normalized = append(normalized, low)
		}
	}
	if len(normalized) == 0 {
		return nil
	}

	hints := make([]TechKBHint, 0, maxTechKBHints)
	coveredPkgs := make(map[string]bool)
	for _, rule := range techKBRules {
		if len(hints) >= maxTechKBHints {
			break
		}
		if matchesTechRule(normalized, rule.aliases) {
			h := TechKBHint{
				Technology: rule.technology,
				KBTool:     rule.kbTool,
				Query:      rule.query,
				Focus:      rule.focus,
				Rationale:  rule.rationale,
			}
			if rule.pkgName != "" {
				pkgAliases := rule.pkgAliases
				if len(pkgAliases) == 0 {
					pkgAliases = rule.aliases
				}
				if ver := extractVersionAfterAlias(normalized, pkgAliases); ver != "" {
					h.Package = rule.pkgName
					h.Version = ver
					h.Ecosystem = rule.ecosystem
					ecoArg := ""
					if rule.ecosystem != "" {
						ecoArg = fmt.Sprintf(", ecosystem=%q", rule.ecosystem)
					}
					h.Rationale += fmt.Sprintf(" Version %s detected: run mcp__secrag__kb_check_package(package=%q, version=%q%s) first.", ver, rule.pkgName, ver, ecoArg)
					coveredPkgs[rule.pkgName] = true
				}
			}
			hints = append(hints, h)
		}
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
		ecoArg := ""
		if sr.ecosystem != "" {
			ecoArg = fmt.Sprintf(", ecosystem=%q", sr.ecosystem)
		}
		hints = append(hints, TechKBHint{
			Technology: sr.display + " " + ver,
			KBTool:     "mcp__secrag__kb_check_package",
			Package:    sr.pkgName,
			Version:    ver,
			Ecosystem:  sr.ecosystem,
			Focus:      "cve",
			Rationale:  fmt.Sprintf("Exact version %s detected; call mcp__secrag__kb_check_package(package=%q, version=%q%s) for deterministic CVEs/KEV/PoC refs.", ver, sr.pkgName, ver, ecoArg),
		})
	}

	if len(hints) == 0 {
		return nil
	}
	return hints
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
	if s == "" || alias == "" {
		return false
	}
	offset := 0
	for {
		idx := strings.Index(s[offset:], alias)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(alias)
		leftOK := start == 0 || isTechBoundaryByte(s[start-1])
		rightOK := end == len(s) || isTechBoundaryByte(s[end])
		if leftOK && rightOK {
			return true
		}
		offset = start + 1
		if offset >= len(s) {
			return false
		}
	}
}

func isTechBoundaryByte(b byte) bool {
	return (b < 'a' || b > 'z') && (b < '0' || b > '9')
}

func collectSignalsFromAssets(assets []*db.Asset) []string {
	var signals []string
	for _, a := range assets {
		if a == nil {
			continue
		}
		if len(a.Technologies) > 0 {
			signals = append(signals, a.Technologies...)
		}
		if a.ServiceName != "" {
			signals = append(signals, a.ServiceName)
		}
		if a.PageTitle != "" {
			signals = append(signals, a.PageTitle)
		}
		for _, auth := range a.Auth {
			if t, ok := auth["type"].(string); ok && t != "" {
				signals = append(signals, t)
			}
			if d, ok := auth["description"].(string); ok && d != "" {
				signals = append(signals, d)
			}
		}
		for _, p := range a.OpenPorts {
			if svc, ok := p["service"].(string); ok && svc != "" {
				signals = append(signals, svc)
			}
		}
		if a.Type == "endpoint" && a.URL != "" {
			signals = append(signals, a.URL)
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
	for _, h := range existing {
		seen[h.Technology] = true
		out = append(out, h)
		if len(out) >= maxTechKBHints {
			return out
		}
	}
	for _, h := range extraHints {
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
	if services, err := t.as.QueryByTask(t.taskID, "service", 200, 0); err == nil {
		allAssets = append(allAssets, services...)
	}
	if ips, err := t.as.QueryByTask(t.taskID, "ip", 100, 0); err == nil {
		allAssets = append(allAssets, ips...)
	}
	if endpoints, err := t.as.QueryByTask(t.taskID, "endpoint", 200, 0); err == nil {
		allAssets = append(allAssets, endpoints...)
	}
	if len(allAssets) == 0 {
		return nil
	}
	return buildTechKBHints(collectSignalsFromAssets(allAssets))
}
