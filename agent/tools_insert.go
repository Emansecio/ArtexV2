package agent

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func assetInterceptCandidates(item assetInputItem) (domains, ips, urls []string) {
	add := func(dst *[]string, s string) {
		if s = strings.TrimSpace(s); s != "" {
			*dst = append(*dst, s)
		}
	}
	add(&domains, item.Domain)
	for _, d := range item.BoundDomains {
		add(&domains, d)
	}
	add(&ips, item.IP)
	add(&ips, item.ServiceIP)
	add(&urls, item.URL)
	if item.URL != "" {
		if u, err := url.Parse(item.URL); err == nil {
			if h := u.Hostname(); h != "" {
				if net.ParseIP(h) != nil {
					add(&ips, h)
				} else {
					add(&domains, h)
				}
			}
		}
	}
	return domains, ips, urls
}

func assetInputLabel(item assetInputItem) string {
	typ := strings.TrimSpace(item.Type)
	target := "(unknown)"
	for _, cand := range []string{item.Domain, item.URL, item.IP, item.ServiceIP} {
		if s := strings.TrimSpace(cand); s != "" {
			target = s
			break
		}
	}
	if typ != "" {
		return fmt.Sprintf("[%s] %s", typ, target)
	}
	return target
}

// SetAssetStore wires the asset and company stores onto this ToolSet.
func (t *ToolSet) SetAssetStore(as *db.AssetStore, cs *db.CompanyStore) { t.as, t.cs = as, cs }

type assetInputItem struct {
	Type          string           `json:"type"`
	Domain        string           `json:"domain"`
	ICP           string           `json:"icp"`
	RecordType    string           `json:"record_type"`
	RecordValue   []string         `json:"record_value"`
	IP            string           `json:"ip"`
	BoundDomains  []string         `json:"bound_domains"`
	OpenPorts     []db.PortService `json:"open_ports"`
	AppName       string           `json:"app_name"`
	BundleID      string           `json:"bundle_id"`
	Category      string           `json:"category"`
	Description   string           `json:"description"`
	AppICP        string           `json:"app_icp"`
	CompanyID     *int64           `json:"company_id"`
	URL           string           `json:"url"`
	Technologies  []string         `json:"technologies"`
	StatusCode    *int             `json:"status_code"`
	ContentLength *int64           `json:"content_length"`
	PageTitle     string           `json:"page_title"`
	FaviconMMH3   string           `json:"favicon_mmh3"`
	Auth          []map[string]any `json:"auth"`
	ServiceName   string           `json:"service_name"`
	ServiceIP     string           `json:"service_ip"`
	Port          int              `json:"port"`
	Method        string           `json:"method"`
	Params        []map[string]any `json:"params"`
}

func insertAssetsRuleLoadFailure(err error) (actool.Result, bool) {
	if err == nil {
		return actool.Result{}, false
	}
	log.Printf("[insert_assets] intercept rules unavailable: %v", err)
	return actool.Errorf("asset intercept rules are unavailable; insertion refused"), true
}

func resolveAssetServiceIP(item assetInputItem) string {
	if s := strings.TrimSpace(item.ServiceIP); s != "" {
		return s
	}
	return strings.TrimSpace(item.IP)
}

func buildOtherServiceReq(item assetInputItem, taskID int64) db.UpsertOtherServiceReq {
	return db.UpsertOtherServiceReq{
		Domain:      item.Domain,
		IP:          resolveAssetServiceIP(item),
		Port:        item.Port,
		ServiceName: item.ServiceName,
		Auth:        item.Auth,
		TaskID:      taskID,
	}
}

func buildEndpointReq(item assetInputItem, taskID int64) db.UpsertEndpointReq {
	return db.UpsertEndpointReq{
		URL:    item.URL,
		Method: item.Method,
		Params: item.Params,
		IP:     resolveAssetServiceIP(item),
		TaskID: taskID,
	}
}

func (t *ToolSet) insertAssets() actool.CoreTool {
	type in struct {
		Assets []assetInputItem `json:"assets"`
	}
	return writeTool(
		"insert_assets",
		"Register newly discovered assets in bulk; multiple types can be mixed in one call (see the type enum).\n"+
			"Required fields per type: root_domain→domain; ip→ip (must be IPv4/IPv6, not a hostname); subdomain→domain; app→app_name; service(HTTP)→url; service(non-HTTP)→service_name+port (at least one of ip/domain); endpoint→url+method. See each field's own description for the rest.\n"+
			"auth/technologies/params are append-merged, not overwritten.\n"+
			"Returns: {results:[{index,id,type}], errors:[{index,error}]}",
		obj(map[string]any{
			"assets": arr("asset array; each element is one asset record", obj(map[string]any{
				"type":           enumStr("asset type", "root_domain", "ip", "subdomain", "app", "service", "endpoint"),
				"domain":         str("root domain or subdomain (required for root_domain/subdomain)"),
				"icp":            str("ICP registration number (optional)"),
				"record_type":    str("DNS record type: A/AAAA/CNAME/MX etc. (optional for subdomain)"),
				"record_value":   strArr("list of DNS record values (optional for subdomain, e.g. [\"1.2.3.4\",\"2.3.4.5\"])"),
				"ip":             str("IP address — must be an IPv4/IPv6 address, not a hostname (for a hostname use the domain field of type=subdomain); required for ip type; may be filled for service/endpoint types to link the IP"),
				"bound_domains":  strArr("list of domains bound to this IP (optional for ip type)"),
				"open_ports":     arr("list of open ports (optional for ip type)", obj(map[string]any{"port": intp("port number"), "service": str("service name, e.g. http/ssh/mysql (optional)")}, "port")),
				"app_name":       str("application name (required for app type)"),
				"bundle_id":      str("Bundle ID (optional for app type)"),
				"category":       str("application category (optional)"),
				"description":    str("application description (optional)"),
				"app_icp":        str("application ICP registration (optional)"),
				"company_id":     intp("owning company id (optional for app type; an app cannot be auto-attributed via scope, so specify it explicitly. The id is returned by add_company_scope)"),
				"url":            str("full URL, including scheme and port (required for HTTP service; service_type is auto-set to http)"),
				"status_code":    intp("HTTP response status code, e.g. 200/301/403/404 (optional)"),
				"content_length": intp("HTTP response body size in bytes (optional)"),
				"page_title":     str("page <title> content (optional)"),
				"favicon_mmh3":   str("favicon MMH3 hash (optional)"),
				"technologies":   strArr("fingerprint/tech-stack list, e.g. [\"Nginx\",\"Vue\",\"Bootstrap\"] (optional)"),
				"auth":           objArr("list of discovered credentials, each with fields like type/username/password (optional, appended not overwritten)"),
				"service_name":   str("service name, e.g. ssh/mysql/redis (required for non-HTTP service)"),
				"port":           intp("port number (required for non-HTTP service)"),
				"method":         str("HTTP method: GET/POST/PUT/PATCH/DELETE etc. (required for endpoint)"),
				"params":         objArr("list of request parameters, each with location(query/body/header/path)/name/value/type (optional, appended not overwritten)"),
			}, "type")),
		}, "assets"),
		strictJSONTool("invalid input: ", func(_ context.Context, a in) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("insert_assets is not enabled: AssetStore is not initialized"), nil
			}
			taskID := t.taskID
			type result struct {
				Index int    `json:"index"`
				ID    int64  `json:"id"`
				Type  string `json:"type"`
			}
			type errEntry struct {
				Index int    `json:"index"`
				Error string `json:"error"`
			}
			var results []result
			var errs []errEntry

			blockRules, err := t.as.ListAssetInterceptRules()
			if out, refused := insertAssetsRuleLoadFailure(err); refused {
				return out, nil
			}
			var allowRules []db.AssetInterceptRule
			if t.taskID > 0 {
				tb, ta, err := t.as.TaskInterceptRulesSplit(t.taskID)
				if out, refused := insertAssetsRuleLoadFailure(err); refused {
					return out, nil
				}
				blockRules, allowRules = append(blockRules, tb...), ta
			}
			for i, item := range a.Assets {
				domains, ips, urls := assetInterceptCandidates(item)
				if d := db.EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !d.Allowed {
					errs = append(errs, errEntry{i, fmt.Sprintf("asset %s %s; insertion forbidden", assetInputLabel(item), d.Reason)})
					continue
				}
				typ := strings.TrimSpace(item.Type)
				svcIP := resolveAssetServiceIP(item)
				var id int64
				var err error
				switch typ {
				case "root_domain":
					id, err = t.as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: item.Domain, ICP: item.ICP, TaskID: taskID})
				case "ip":
					id, err = t.as.UpsertIP(db.UpsertIPReq{IP: item.IP, BoundDomains: item.BoundDomains, OpenPorts: item.OpenPorts, TaskID: taskID})
				case "subdomain":
					id, err = t.as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: item.Domain, RecordType: item.RecordType, RecordValue: item.RecordValue, ICP: item.ICP, TaskID: taskID})
				case "app":
					id, err = t.as.UpsertApp(db.UpsertAppReq{Name: item.AppName, BundleID: item.BundleID, Category: item.Category, Description: item.Description, ICP: item.AppICP, CompanyID: item.CompanyID, TaskID: taskID})
				case "service":
					if item.URL != "" {
						id, err = t.as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: item.URL, Technologies: item.Technologies, StatusCode: item.StatusCode, ContentLength: item.ContentLength, PageTitle: item.PageTitle, FaviconMMH3: item.FaviconMMH3, Auth: item.Auth, IP: svcIP, TaskID: taskID})
					} else {
						id, err = t.as.UpsertOtherService(buildOtherServiceReq(item, taskID))
					}
				case "endpoint":
					id, err = t.as.UpsertEndpoint(buildEndpointReq(item, taskID))
				default:
					errs = append(errs, errEntry{i, "unknown type: " + typ})
					continue
				}
				if err != nil {
					errs = append(errs, errEntry{i, err.Error()})
					continue
				}
				results = append(results, result{i, id, typ})
				t.mu.Lock()
				t.writes.Assets++
				t.mu.Unlock()
				t.anchorOwner(id)
				if taskID > 0 {
					var sourceNodeID *int64
					summary := "registered by the agent via insert_assets"
					if t.ownerNode > 0 {
						nodeID := t.ownerNode
						sourceNodeID = &nodeID
						summary = fmt.Sprintf("registered via insert_assets by worker intent #%d", t.ownerNode)
					}
					_ = t.as.SetTaskAssetSource(taskID, id, "agent", summary, sourceNodeID)
				}
				_ = t.as.AddAutoScope(taskID, typ, item.Domain, item.URL, svcIP)
				if taskID > 0 && id > 0 && len(item.Technologies) > 0 && t.onTechDiscovered != nil {
					t.onTechDiscovered(taskID, id, item.Technologies)
				}
			}
			return jsonResult(map[string]any{"results": results, "errors": errs})
		}),
	)
}

func (t *ToolSet) addCompanyScope() actool.CoreTool {
	type in struct {
		Company string `json:"company"`
		Scope   string `json:"scope"`
		Reason  string `json:"reason"`
		Logo    string `json:"logo"`
	}
	return writeTool(
		"add_company_scope",
		"Add domains/IPs/CIDRs/ICP registrations/company keywords to a company's [asset scope] — domains, networks, and ICPs automatically claim matching assets; keywords are only provided to the agent as scope hints.\n"+
			"Company names are unique: if the company doesn't exist it is created; if it exists it is reused (the scope is just merged in).\n"+
			"scope is one entry per line; the system auto-recognizes: root domain / URL / single IP / CIDR range / ICP registration / company keyword.\n"+
			"Always give reason explaining the attribution basis (whois/certificates/ASN etc.).\n"+
			"Guardrails: bare TLDs and overly wide ranges are rejected (IPv4 prefixes must be /16-/32, IPv6 prefixes /32-/128); invalid lines are skipped and reported in errors.",
		obj(map[string]any{
			"company": str("company name (created if absent, reused if present; names are unique)"),
			"scope":   str("asset scope, one entry per line: domain / URL / IP / CIDR / ICP registration / company keyword"),
			"reason":  str("attribution basis (evidence/source; recommended)"),
			"logo":    str("company logo URL (optional; only effective when creating a new company)"),
		}, "company", "scope"),
		strictJSONTool("", func(_ context.Context, a in) (actool.Result, error) {
			if t.cs == nil {
				return actool.Errorf("add_company_scope is not enabled: CompanyStore is not initialized"), nil
			}
			if strings.TrimSpace(a.Company) == "" {
				return actool.Errorf("company must not be empty"), nil
			}
			companyID, _, err := t.cs.UpsertCompany(a.Company, a.Logo)
			if err != nil {
				return actool.Errorf("failed to create/get company: " + err.Error()), nil
			}
			added, skipped, invalid, errMsgs := t.cs.AddScope(companyID, splitLines(a.Scope), a.Reason)
			out := map[string]any{"company_id": companyID, "added": added, "skipped": skipped, "invalid": invalid}
			if len(errMsgs) > 0 {
				out["errors"] = errMsgs
			}
			return jsonResult(out)
		}),
	)
}

const taskScopeLabel = "coverage scope, not enforced"

func (t *ToolSet) addTaskScope() actool.CoreTool {
	type scopeEntry struct {
		Kind  string `json:"kind"`
		Value string `json:"value"`
	}
	type in struct {
		Entries []scopeEntry `json:"entries"`
		scopeEntry
		Reason string `json:"reason"`
	}
	return writeTool(
		"add_task_scope",
		"Add test scope to [this task] — "+taskScopeLabel+": it is the denominator of asset test coverage; nothing blocks a tool call outside it.\n"+
			"Supported kinds: company (all assets under the company) / root_domain (a whole root domain, including all subdomains) / subdomain (a single precise subdomain) / ip / cidr / icp / keyword.\n"+
			"Note: hosts a worker touches one by one are [automatically] added to the scope by the system (precise subdomains), but they count toward coverage and list_untested_assets only under a declared domain or IP root (a root_domain/subdomain/ip/cidr goal target or scope added here or manually; a company/icp/keyword entry is not such a root); this tool is for [deliberate widening] — pulling in a whole root domain / whole company, or adding a specific subdomain/IP.\n"+
			"value: for company pass the company name or id (the company must already exist); for root_domain/subdomain pass a domain; for ip/cidr pass an IP or range; for icp/keyword pass an ICP number or company keyword.\n"+
			"Always give reason explaining the basis (auditable). Use the entries array for multiple entries.",
		obj(map[string]any{
			"entries": objArr("batch: [{kind, value}]. kind ∈ company/root_domain/subdomain/ip/cidr/icp/keyword."),
			"kind":    str("[single] company / root_domain / subdomain / ip / cidr / icp / keyword"),
			"value":   str("[single] company name or id / domain / IP / CIDR / ICP / keyword"),
			"reason":  str("basis for adding (for audit); required"),
		}),
		jsonTool(func(_ context.Context, a in) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("add_task_scope is not enabled: AssetStore is not initialized"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("add_task_scope requires a task context (no current task)"), nil
			}
			items, _ := batchOrSingle(a.Entries, a.scopeEntry)
			var added []map[string]any
			errs := map[string]string{}
			for i, e := range items {
				ts, err := t.as.AddAgentScope(t.taskID, strings.TrimSpace(e.Kind), e.Value, a.Reason, "agent")
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				added = append(added, map[string]any{"kind": ts.Kind, "domain": ts.Domain, "net": ts.Net, "value": ts.Value, "company_id": ts.CompanyID})
			}
			out := map[string]any{"added": added}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		}),
	)
}

func (t *ToolSet) listUntestedAssets() actool.CoreTool {
	type in struct {
		Type     string `json:"type"`
		Page     int    `json:"page"`
		PageSize int    `json:"page_size"`
	}
	return readTool(
		"list_untested_assets",
		"Query the assets inside the scope of [this task and directly related tasks] that haven't been covered by fact anchors yet (related scopes are read-only; it informs your own judgment about supplementary testing — it doesn't decide for you).\n"+
			"Optional filter by asset type: root_domain/subdomain/service/app/endpoint/ip.\n"+
			"Pagination: page starts at 1, page_size defaults to 10. Returns {assets:[{id,type,label}], total, page, page_size}. Only available in a task context.",
		obj(map[string]any{
			"type":      str("asset type filter (optional): root_domain/subdomain/service/app/endpoint/ip"),
			"page":      intp("page number, starting at 1 (default 1)"),
			"page_size": intp("entries per page (default 10)"),
		}),
		jsonTool(func(_ context.Context, a in) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("list_untested_assets is not enabled: AssetStore is not initialized"), nil
			}
			if t.taskID <= 0 || t.ts == nil {
				return actool.Errorf("list_untested_assets requires a task context"), nil
			}
			if a.Page <= 0 {
				a.Page = 1
			}
			if a.PageSize <= 0 {
				a.PageSize = 10
			}
			assets, total, err := t.as.ListUntestedAssetsWithSources(t.taskID, strings.TrimSpace(a.Type), a.PageSize, (a.Page-1)*a.PageSize)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"assets": assets, "total": total, "page": a.Page, "page_size": a.PageSize})
		}),
	)
}

func (t *ToolSet) listAssets() actool.CoreTool {
	type in struct {
		DSL    string  `json:"dsl"`
		Type   string  `json:"type"`
		ID     int64   `json:"id"`
		IDs    []int64 `json:"ids"`
		Limit  int     `json:"limit"`
		Offset int     `json:"offset"`
	}
	return readTool(
		"list_assets",
		"Query the asset library: search by DSL expression, or fetch directly by id/ids; supports pagination. Only returns assets inside the test scope of [this task and directly related tasks].\n"+
			"DSL: field=value fuzzy (ILIKE) | field==value exact | field!=value exclusion | numeric fields support > >= < <= | a bare word = full-text fuzzy; combine with AND/OR (AND binds tighter), parentheses for grouping. The asset type uses the separate type parameter, not the DSL.\n"+
			"When neither id nor ids is passed, dsl must be non-empty (no unconditional full-table queries).\n"+
			"Available fields: domain (root/sub/service domain), root_domain, ip, url, page_title, icp, service_name, app_name, method (e.g. GET/POST), service_type (http|other), record_type (e.g. A/CNAME), technology (array, =fuzzy ==exact), port/status_code/company_id (integer).\n"+
			"Examples: status_code>=400 AND technology=shiro ; (port==80 OR port==443) AND technology=nginx",
		obj(map[string]any{
			"dsl":    str(`DSL query expression (syntax/fields in the tool description). Must be non-empty when id/ids are not passed.`),
			"type":   str("asset type filter: root_domain|ip|subdomain|app|service|endpoint (a separate field, stackable with dsl; type alone is not enough for a query — dsl is still required)"),
			"id":     intp("fetch directly by a single asset id (optional, mutually exclusive with dsl/type)"),
			"ids":    intArr("fetch directly by multiple asset ids (optional, mutually exclusive with dsl/type)"),
			"limit":  intp("return cap, default 10 (optional)"),
			"offset": intp("pagination offset, default 0 (optional)"),
		}),
		jsonTool(func(_ context.Context, a in) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("list_assets is not enabled: AssetStore is not initialized"), nil
			}
			if a.Limit <= 0 {
				a.Limit = 10
			}
			var (
				assets []*db.Asset
				err    error
			)
			switch {
			case a.ID > 0:
				assets, err = t.as.GetByIDsInScope(t.taskID, []int64{a.ID})
			case len(a.IDs) > 0:
				assets, err = t.as.GetByIDsInScope(t.taskID, a.IDs)
			case a.DSL != "":
				assets, err = t.as.QueryDSLInScope(a.DSL, a.Type, t.taskID, a.Limit, a.Offset)
			default:
				return actool.Errorf("dsl must not be empty when id/ids are not passed: unconditional queries over all assets are not allowed; please provide query conditions"), nil
			}
			if err != nil {
				return actool.Errorf("DSL error: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"count": len(assets), "assets": assets})
		}),
	)
}

func (t *ToolSet) listCompanies() actool.CoreTool {
	type in struct {
		Search string `json:"search"`
	}
	return readTool(
		"list_companies",
		"List the [companies] in the asset library with their asset scopes (scope) and attributed asset counts. Used to see which companies exist and "+
			"to get a company_id (used when insert_assets links an app, or when list_assets filters by company_id)."+
			"The optional search fuzzy-filters by company name (case-insensitive); empty returns all.",
		obj(map[string]any{"search": str("fuzzy filter by company name (optional, case-insensitive); empty returns all")}),
		jsonTool(func(_ context.Context, a in) (actool.Result, error) {
			if t.cs == nil {
				return actool.Errorf("list_companies is not enabled: CompanyStore is not initialized"), nil
			}
			cos, err := t.cs.ListCompanies()
			if err != nil {
				return actool.Errorf("failed to query companies: " + err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Search))
			type companyOut struct {
				ID         int64    `json:"id"`
				Name       string   `json:"name"`
				AssetCount int      `json:"asset_count"`
				Scope      []string `json:"scope"`
			}
			out := make([]companyOut, 0, len(cos))
			for _, c := range cos {
				if q != "" && !strings.Contains(strings.ToLower(c.Name), q) {
					continue
				}
				scope := make([]string, 0, len(c.Scope))
				for _, r := range c.Scope {
					scope = append(scope, r.Raw)
				}
				out = append(out, companyOut{c.ID, c.Name, c.AssetCount, scope})
			}
			return jsonResult(map[string]any{"count": len(out), "companies": out})
		}),
	)
}

func splitLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// WorkerTools returns the tool set for a work agent.
func (t *ToolSet) WorkerTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.expandDigest(),
		t.listFindings(), t.addFinding(), t.recordFact(), t.recordCoverage(),
		t.insertAssets(), t.listAssets(), t.ingestBbot(), t.ingestScanOutput(),
		t.saveTaskCredential(), t.listTaskCredentials(),
		t.recordPlantedArtifact(), t.listPlantedArtifacts(), t.markArtifactCleaned(),
		t.searchAllWorkerTraces(), t.getWorkerTrace(), t.nodeDetail(),
		t.cloneReferenceDir(),
	}
}

// MainAgentTools returns the human-interface tool set.
func (t *ToolSet) MainAgentTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(), t.expandDigest(),
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.addHint(), t.addIntent(),
		t.steerWorkTool(), t.setGoals(), t.setConstraints(),
		t.insertAssets(), t.addCompanyScope(), t.listAssets(),
		t.addFinding(), t.recordFact(), t.addTaskScope(), t.listUntestedAssets(),
		t.cloneReferenceDir(),
	}
}

// GlobalDomainTools returns only the task-independent domain tools backed by
// AssetStore / CompanyStore. Task-scoped tools require a live ExplorationStore
// and must never be registered in a nil-store fallback registry.
func (t *ToolSet) GlobalDomainTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.insertAssets(), t.addCompanyScope(), t.listAssets(), t.listCompanies(),
	}
}

// AllDomainTools returns the deduped union of all domain tools (mainagent order wins).
func (t *ToolSet) AllDomainTools() []actool.CoreTool {
	seen := map[string]bool{}
	var out []actool.CoreTool
	for _, tool := range append(append(t.MainAgentTools(), t.PlannerTools()...), t.WorkerTools()...) {
		if !seen[tool.Name()] {
			seen[tool.Name()] = true
			out = append(out, tool)
		}
	}
	return out
}
