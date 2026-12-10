package db

import (
	"database/sql"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// TaskScope is one row of a task's test scope — coverage scope, not enforced: it is
// the coverage denominator and the filter for asset queries, and nothing blocks a
// tool call outside it. Rows come from insertAssets / intent asset_ids (source='auto',
// conservative, one per explicitly-inserted asset), from the add_task_scope tool
// (source='agent': the goal targets the decomposer registers, or planner widening),
// or from the operator (source='manual'). An auto row counts toward coverage only
// under a declared domain or IP root (a non-auto root_domain/subdomain/ip/cidr row),
// see declaredScopeFilter.
type TaskScope struct {
	ID        int64  `json:"id"`
	TaskID    int64  `json:"task_id"`
	Kind      string `json:"kind"` // company|root_domain|subdomain|ip|cidr|icp|keyword
	CompanyID *int64 `json:"company_id,omitempty"`
	// CompanyName is resolved for kind=company so callers can label a scope row
	// without a second lookup. Empty when the row is not a company reference.
	CompanyName string `json:"company_name,omitempty"`
	Domain      string `json:"domain,omitempty"`
	Net         string `json:"net,omitempty"`
	Value       string `json:"value,omitempty"`
	Source      string `json:"source"`
	Reason      string `json:"reason,omitempty"`
}

// stripHostPort drops a trailing :port from a host:port / ip:port / [ipv6]:port
// value, returning the bare host. Bare hosts, bare IPs (v4 or v6, whose colons make
// them ambiguous), and anything not in host:port form are returned unchanged. Scope
// is host/net based, so the port from a target like "10.0.188.136:3000" or
// "api.example.com:8080" is simply discarded rather than baked into the key.
func stripHostPort(v string) string {
	v = strings.TrimSpace(v)
	if host, _, err := net.SplitHostPort(v); err == nil {
		return host
	}
	return v
}

// ipToHostCIDR turns a bare IP into its single-host CIDR (/32 or /128). "" if invalid.
func ipToHostCIDR(ip string) string {
	ip = strings.TrimSpace(ip)
	p := net.ParseIP(ip)
	if p == nil {
		return ""
	}
	if p.To4() != nil {
		return p.String() + "/32"
	}
	return p.String() + "/128"
}

// upsertTaskScope inserts one scope row idempotently (uq_task_scope). A duplicate is
// silently ignored. taskID<=0 or empty kind → no-op.
func (s *AssetStore) upsertTaskScopeResult(ts TaskScope) (bool, error) {
	if ts.TaskID <= 0 || ts.Kind == "" {
		return false, nil
	}
	var domainVal, netVal, companyVal, valueVal any
	if ts.Domain != "" {
		domainVal = ts.Domain
	}
	if ts.Net != "" {
		netVal = ts.Net
	}
	if ts.CompanyID != nil && *ts.CompanyID > 0 {
		companyVal = *ts.CompanyID
	}
	if ts.Value != "" {
		valueVal = ts.Value
	}
	src := ts.Source
	if src == "" {
		src = "auto"
	}
	query := `
INSERT INTO task_scope(task_id, kind, company_id, domain, net, value, source, reason)
VALUES ($1,$2,$3,$4,$5::cidr,$6,$7,NULLIF($8,''))
ON CONFLICT DO NOTHING`
	var (
		result sql.Result
		err    error
	)
	if s.tx != nil {
		result, err = s.tx.Exec(query, ts.TaskID, ts.Kind, companyVal, domainVal, netVal, valueVal, src, ts.Reason)
	} else {
		result, err = s.db.Exec(query, ts.TaskID, ts.Kind, companyVal, domainVal, netVal, valueVal, src, ts.Reason)
	}
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	if err == nil && rows > 0 && s.tx == nil {
		s.db.BumpGraphVersion()
	}
	return rows > 0, err
}

func (s *AssetStore) upsertTaskScope(ts TaskScope) error {
	_, err := s.upsertTaskScopeResult(ts)
	return err
}

// AddAutoScope records the conservative task scope implied by ONE explicitly-inserted
// asset item (source='auto'). MUST be called only from insertAssets' top-level loop —
// never from a db-layer side effect (linkHostAssets), so derived assets do not blindly expand the scope.
// Rule: scope granularity follows the asset's own type. taskID<=0 → no-op.
// The asset comes from target-derived content, so the row counts toward coverage and
// list_untested_assets only under a declared domain or IP root (declaredScopeFilter).
func (s *AssetStore) AddAutoScope(taskID int64, assetType, domain, rawURL, ip string) error {
	if taskID <= 0 {
		return nil
	}
	switch assetType {
	case "root_domain":
		if d := DomainKey(domain); d != "" {
			return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "root_domain", Domain: d})
		}
	case "subdomain":
		if d := DomainKey(domain); d != "" {
			return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "subdomain", Domain: d})
		}
	case "service", "endpoint":
		host := domain
		if host == "" && rawURL != "" {
			host, _, _ = parseURL(normalizeURL(rawURL))
		}
		host = DomainKey(host)
		if host != "" && net.ParseIP(host) == nil {
			return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "subdomain", Domain: host})
		}
		// IP-literal host or no host → fall back to ip scope if we have one.
		if c := ipToHostCIDR(ip); c != "" {
			return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "ip", Net: c})
		}
	case "ip":
		if c := ipToHostCIDR(ip); c != "" {
			return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "ip", Net: c})
		}
	}
	return nil
}

// AddAgentScope parses a (kind,value) pair and records it as task scope.
// source is "agent" when called from an LLM tool, "manual" from the UI.
// company: value = company name or id (must already exist). root_domain/subdomain:
// value = a domain. ip/cidr: value = an IP or CIDR (bare IP → /32,/128).
func (s *AssetStore) AddAgentScope(taskID int64, kind, value, reason, source string) (TaskScope, error) {
	if source == "" {
		source = "agent"
	}
	ts := TaskScope{TaskID: taskID, Kind: kind, Source: source, Reason: reason}
	if taskID <= 0 {
		return ts, fmt.Errorf("task_id is required")
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return ts, fmt.Errorf("value must not be empty")
	}
	switch kind {
	case "company":
		if source != "manual" {
			return ts, fmt.Errorf("company scope can only be added by an operator (source %q is not permitted for kind=company)", source)
		}
		if s.company == nil {
			return ts, fmt.Errorf("company store is not enabled")
		}
		var comp *Company
		var err error
		if id, e := strconv.ParseInt(value, 10, 64); e == nil {
			comp, err = s.company.GetCompany(id)
		} else {
			comp, err = s.company.GetCompanyByName(value)
		}
		if err != nil {
			return ts, err
		}
		if comp == nil {
			return ts, fmt.Errorf("company does not exist: %s (confirm with list_companies first, or create the company)", value)
		}
		ts.CompanyID = &comp.ID
	case "root_domain":
		d := DomainKey(stripHostPort(value))
		root, _ := RootDomain(d)
		if root == "" {
			root = d
		}
		if root == "" {
			return ts, fmt.Errorf("invalid root domain: %s", value)
		}
		ts.Domain = root
	case "subdomain":
		d := DomainKey(stripHostPort(value))
		if d == "" {
			return ts, fmt.Errorf("invalid subdomain: %s", value)
		}
		ts.Domain = d
	case "ip", "cidr":
		v := value
		if !strings.Contains(v, "/") {
			v = ipToHostCIDR(stripHostPort(v))
			ts.Kind = "ip"
		} else {
			ts.Kind = "cidr"
		}
		if v == "" {
			return ts, fmt.Errorf("invalid ip/cidr: %s", value)
		}
		_, ipnet, err := net.ParseCIDR(v)
		if err != nil {
			return ts, fmt.Errorf("invalid ip/cidr: %s", value)
		}
		ts.Net = ipnet.String()
	case "icp", "keyword":
		parsed, err := ParseScopeInput(ScopeInput{Kind: kind, Value: value})
		if err != nil {
			return ts, err
		}
		ts.Value = parsed.Value
	default:
		return ts, fmt.Errorf("unsupported kind: %s (company/root_domain/subdomain/ip/cidr/icp/keyword)", kind)
	}
	if err := s.upsertTaskScope(ts); err != nil {
		return ts, err
	}
	return ts, nil
}

// DeleteTaskScope removes a single scope row by id, scoped to the given task.
// Returns whether a row was actually deleted.
func (s *AssetStore) DeleteTaskScope(taskID, scopeID int64) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM task_scope WHERE id=$1 AND task_id=$2`, scopeID, taskID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		s.db.BumpGraphVersion()
	}
	return n > 0, nil
}

// ListTaskScope returns all scope rows for a task.
func (s *AssetStore) ListTaskScope(taskID int64) ([]TaskScope, error) {
	rows, err := s.db.Query(`
SELECT ts.id, ts.kind, COALESCE(ts.company_id,0), COALESCE(c.name,''), COALESCE(ts.domain,''),
       COALESCE(ts.net::text,''), COALESCE(ts.value,''), ts.source, COALESCE(ts.reason,'')
FROM task_scope ts
LEFT JOIN companies c ON c.id=ts.company_id
WHERE ts.task_id=$1 ORDER BY ts.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskScope{}
	for rows.Next() {
		var t TaskScope
		var cid int64
		if err := rows.Scan(&t.ID, &t.Kind, &cid, &t.CompanyName, &t.Domain, &t.Net, &t.Value, &t.Source, &t.Reason); err != nil {
			return nil, err
		}
		t.TaskID = taskID
		if cid > 0 {
			t.CompanyID = &cid
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// CoverageAsset is one in-scope asset (used for the untested backlog sample).
type CoverageAsset struct {
	ID    int64  `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

// CoverageByType is per-asset-type coverage: total in scope vs tested.
type CoverageByType struct {
	Type   string `json:"type"`
	Total  int    `json:"total"`
	Tested int    `json:"tested"`
}

// Coverage is a task's rough asset test coverage — a reference figure for the agent,
// NOT a precise metric. Denominator = assets matching a declared task_scope row or an
// auto row under a declared domain or IP root (declaredScopeFilter); Tested = those anchored to at
// least one fact node in the exploration.
type Coverage struct {
	Enabled     bool             `json:"enabled"`     // whether the asset coverage feature is on; when false the other fields are zero
	ScopeRows   int              `json:"scope_rows"`  // 0 → scope not anchored
	Denominator int              `json:"denominator"` // number of assets in scope
	Tested      int              `json:"tested"`      // tested (approximate)
	Pct         *float64         `json:"pct"`         // coverage; null when the denominator is 0
	ByType      []CoverageByType `json:"by_type"`     // total/tested per asset type
	// Coverage ledger (entries, gaps, unexamined, findings_by_class, completeness),
	// flattened into the same document; nil when the feature is off.
	*CoverageLedger
}

// CoverageEnabled reports whether a task has the asset-coverage feature turned on
// (tasks.coverage_enabled). A missing row stays enabled, which is the historical
// default for unknown and legacy tasks. taskID<=0 stays enabled. A query error is
// returned with enabled=true so a database blip does not turn the feature off.
func (s *AssetStore) CoverageEnabled(taskID int64) (bool, error) {
	if taskID <= 0 {
		return true, nil
	}
	var enabled bool
	err := s.db.QueryRow(`SELECT COALESCE(coverage_enabled,true) FROM tasks WHERE id=$1`, taskID).Scan(&enabled)
	if err == sql.ErrNoRows {
		return true, nil
	}
	if err != nil {
		return true, err
	}
	return enabled, nil
}

// declaredScopeFilter keeps a task_scope row ts in the coverage match only when it is
// declared (source<>'auto': goal targets registered through add_task_scope, or manual
// scope) or when it is an auto row under a domain or IP root the same task declared:
// the same or a deeper domain of a declared root_domain/subdomain, or a net inside a
// declared ip/cidr. A declared company, icp or keyword row is not a root here. Auto
// rows come from target-derived content (insert_assets, intent asset_ids), so
// anything else stays out of the coverage denominator and list_untested_assets.
const declaredScopeFilter = `(ts.source <> 'auto' OR EXISTS (
    SELECT 1 FROM task_scope d
    WHERE d.task_id = ts.task_id AND d.source <> 'auto' AND (
         (d.kind IN ('root_domain','subdomain') AND ts.domain IS NOT NULL
          AND (ts.domain = d.domain OR right(ts.domain, length(d.domain)+1) = '.' || d.domain))
      OR (d.kind IN ('ip','cidr') AND ts.net IS NOT NULL AND ts.net <<= d.net)
    )
  ))`

// task_scope→assets match predicate, reused by the count / by-type / untested queries. $1=taskID, $2=expID.
// Materializes eligible_scope once and UNIONs narrow indexed joins per scope kind
// instead of a 5-way disjunctive OR-join (which forced a nested-loop cross product).
const covTargetCTE = `
eligible_scope AS MATERIALIZED (
  SELECT ts.kind, ts.company_id, ts.domain, ts.net, ts.value
  FROM task_scope ts
  WHERE ts.task_id = $1 AND (ts.kind <> 'company' OR ts.source = 'manual') AND ` + declaredScopeFilter + `
),
target_ids AS (
  SELECT a.id FROM eligible_scope s JOIN assets a ON s.kind = 'company' AND a.company_id IS NOT NULL AND a.company_id = s.company_id
  UNION
  SELECT a.id FROM eligible_scope s JOIN assets a ON s.kind = 'root_domain' AND a.root_domain IS NOT NULL AND a.root_domain = s.domain
  UNION
  SELECT a.id FROM eligible_scope s JOIN assets a ON s.kind = 'subdomain' AND a.domain IS NOT NULL AND a.domain = s.domain
  UNION
  SELECT a.id FROM eligible_scope s JOIN assets a ON s.kind IN ('ip','cidr') AND a.ip IS NOT NULL AND s.net >>= try_inet(a.ip)
  UNION
  SELECT a.id FROM eligible_scope s JOIN assets a ON s.kind = 'icp'
    AND (COALESCE(a.icp,'') <> '' OR COALESCE(a.app_icp,'') <> '')
    AND (
      lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = s.value
      OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = s.value
    )
),
target AS (
  SELECT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM target_ids tid
  JOIN assets a ON a.id = tid.id
),
tested AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id = ea.node_id
  WHERE en.exploration_id = $2 AND en.kind = 'fact'
)`

// TaskCoverage computes rough per-type coverage for a task. taskID indexes
// task_scope + assets; expID indexes the fact anchors. Reference figure only.
func (s *AssetStore) TaskCoverage(taskID, expID int64) (*Coverage, error) {
	cov := &Coverage{ByType: []CoverageByType{}}
	_ = s.db.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, taskID).Scan(&cov.ScopeRows)
	rows, err := s.db.Query(`WITH `+covTargetCTE+`
SELECT t.type, count(*) AS total,
       count(*) FILTER (WHERE t.id IN (SELECT asset_id FROM tested)) AS tested
FROM target t GROUP BY t.type ORDER BY t.type`, taskID, expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var bt CoverageByType
		if err := rows.Scan(&bt.Type, &bt.Total, &bt.Tested); err != nil {
			return nil, err
		}
		cov.ByType = append(cov.ByType, bt)
		cov.Denominator += bt.Total
		cov.Tested += bt.Tested
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if cov.Denominator > 0 {
		p := float64(cov.Tested) / float64(cov.Denominator)
		cov.Pct = &p
	}
	return cov, nil
}

// ---------------------------------------------------------------------------
// Coverage graph — a force-directed view of a task's in-scope assets.
// ---------------------------------------------------------------------------

// CoverageGraphNode is one node of the asset coverage graph. Node identity is a
// string key: an asset row is "a:<id>", a company is "c:<id>", and a root domain
// with no asset row of its own is the synthetic "r:<domain>". Out-of-scope
// connector nodes (roots pulled in only to link subdomains, and the companies
// above them) carry InScope=false and are rendered gray.
type CoverageGraphNode struct {
	Key         string `json:"key"`
	Kind        string `json:"kind"` // company|root_domain|subdomain|ip|service|app|endpoint
	Label       string `json:"label"`
	Tested      bool   `json:"tested"`
	InScope     bool   `json:"in_scope"`
	AssetID     int64  `json:"asset_id,omitempty"` // 0 for company / synthetic root
	CompanyID   int64  `json:"company_id,omitempty"`
	Domain      string `json:"domain,omitempty"`
	RootDomain  string `json:"root_domain,omitempty"`
	IP          string `json:"ip,omitempty"`
	URL         string `json:"url,omitempty"`
	Port        int    `json:"port,omitempty"`
	ServiceType string `json:"service_type,omitempty"`
	AppName     string `json:"app_name,omitempty"`
	PageTitle   string `json:"page_title,omitempty"`
	StatusCode  int    `json:"status_code,omitempty"`
}

// CoverageGraphEdge is a child→parent containment link (endpoint→service→
// subdomain/ip→root_domain→company, app→company).
type CoverageGraphEdge struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
}

// CoverageGraphData is the whole graph for one task.
type CoverageGraphData struct {
	Nodes []CoverageGraphNode `json:"nodes"`
	Edges []CoverageGraphEdge `json:"edges"`
}

func assetKey(id int64) string {
	var buf [24]byte
	buf[0] = 'a'
	buf[1] = ':'
	return string(strconv.AppendInt(buf[:2], id, 10))
}

func companyKey(id int64) string {
	var buf [24]byte
	buf[0] = 'c'
	buf[1] = ':'
	return string(strconv.AppendInt(buf[:2], id, 10))
}

type coverageHostPortKey struct {
	host string
	port int
}

// hostPortOf returns the (host, port) a service / endpoint node hangs off — the
// domain if set, otherwise the URL host, otherwise the IP.
func hostPortOf(n *CoverageGraphNode) (string, int) {
	host, port := n.Domain, n.Port
	if host == "" && n.URL != "" {
		h, p, _ := parseURL(normalizeURL(n.URL))
		host = h
		if port == 0 {
			port = p
		}
	}
	if host == "" {
		host = n.IP
	}
	return host, port
}

// BuildCoverageGraph assembles the full coverage graph for a task and its direct
// read-only sources: every in-scope asset plus connector root domains/companies,
// with current-or-source fact anchors reflected in Tested. The legacy expID
// argument is retained for API compatibility; the task registry is authoritative.
func (s *AssetStore) BuildCoverageGraph(taskID, _ int64) (*CoverageGraphData, error) {
	g := &CoverageGraphData{Nodes: []CoverageGraphNode{}, Edges: []CoverageGraphEdge{}}
	if taskID <= 0 {
		return g, nil
	}
	rows, err := s.db.Query(`WITH `+contextCoverageIDsCTE+`,
in_scope_assets AS MATERIALIZED (
  SELECT a.id, a.type, COALESCE(a.company_id,0) AS company_id,
         COALESCE(a.domain,'') AS domain, COALESCE(a.root_domain,'') AS root_domain,
         COALESCE(a.ip,'') AS ip, COALESCE(a.url,'') AS url,
         COALESCE(a.port,0) AS port, COALESCE(a.service_type,'') AS service_type,
         COALESCE(a.app_name,'') AS app_name, COALESCE(a.page_title,'') AS page_title,
         COALESCE(a.status_code,0) AS status_code,
         (te.asset_id IS NOT NULL) AS tested
  FROM target_ids t
  JOIN assets a ON a.id = t.id
  LEFT JOIN tested te ON te.asset_id = t.id
),
missing_roots AS (
  SELECT DISTINCT root_domain AS domain
  FROM in_scope_assets
  WHERE type = 'subdomain' AND root_domain <> ''
  EXCEPT
  SELECT domain
  FROM in_scope_assets
  WHERE type = 'root_domain' AND domain <> ''
),
connector_roots AS MATERIALIZED (
  SELECT DISTINCT ON (a.domain) a.id, a.domain, COALESCE(a.company_id,0) AS company_id
  FROM assets a
  JOIN missing_roots mr ON a.type = 'root_domain' AND a.domain = mr.domain
  ORDER BY a.domain, a.id
),
ref_companies AS (
  SELECT company_id FROM in_scope_assets WHERE company_id > 0
  UNION
  SELECT company_id FROM connector_roots WHERE company_id > 0
)
SELECT 0 AS row_kind, id, type, company_id, domain, root_domain, ip, url, port, service_type, app_name, page_title, status_code, tested
FROM in_scope_assets
UNION ALL
SELECT 1 AS row_kind, id, 'root_domain', company_id, domain, '', '', '', 0, '', '', '', 0, false
FROM connector_roots
UNION ALL
SELECT 2 AS row_kind, 0::bigint, 'company', c.id, '', '', '', '', 0, '', c.name, '', 0, false
FROM companies c
JOIN ref_companies rc ON rc.company_id = c.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byKey := make(map[string]struct{}, 64)
	rootByDomain := make(map[string]string, 32)
	subByDomain := make(map[string]string, 64)
	ipByAddr := make(map[string]string, 32)
	svcByHostPort := make(map[coverageHostPortKey]string, 64)
	svcByHost := make(map[string]string, 64)

	add := func(n CoverageGraphNode) {
		if _, ok := byKey[n.Key]; ok {
			return
		}
		g.Nodes = append(g.Nodes, n)
		byKey[n.Key] = struct{}{}
	}

	var missingRoots map[string]struct{}
	var rowKind int
	var n CoverageGraphNode
	var companyID int64

	for rows.Next() {
		n = CoverageGraphNode{}
		companyID = 0
		if err := rows.Scan(&rowKind, &n.AssetID, &n.Kind, &companyID,
			&n.Domain, &n.RootDomain, &n.IP, &n.URL, &n.Port, &n.ServiceType,
			&n.AppName, &n.PageTitle, &n.StatusCode, &n.Tested); err != nil {
			return nil, err
		}
		switch rowKind {
		case 0:
			n.Key = assetKey(n.AssetID)
			n.CompanyID = companyID
			n.InScope = true
			n.Label = coverageNodeLabel(&n)
			add(n)
			switch n.Kind {
			case "root_domain":
				if n.Domain != "" {
					rootByDomain[n.Domain] = n.Key
				}
			case "subdomain":
				if n.Domain != "" {
					subByDomain[n.Domain] = n.Key
				}
			case "ip":
				if n.IP != "" {
					ipByAddr[n.IP] = n.Key
				}
			case "service":
				host, port := hostPortOf(&n)
				if host != "" {
					svcByHost[host] = n.Key
					svcByHostPort[coverageHostPortKey{host: host, port: port}] = n.Key
				}
			}
		case 1:
			n.Key = assetKey(n.AssetID)
			n.CompanyID = companyID
			n.Label = n.Domain
			add(n)
			rootByDomain[n.Domain] = n.Key
		case 2:
			key := companyKey(companyID)
			add(CoverageGraphNode{
				Key:       key,
				Kind:      "company",
				CompanyID: companyID,
				Label:     n.AppName,
				AssetID:   0,
			})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Synthesize placeholder "r:<domain>" connector roots for subdomains whose
	// root domain had no real root_domain asset row.
	for i := range g.Nodes {
		n := &g.Nodes[i]
		if n.Kind == "subdomain" && n.RootDomain != "" {
			if _, ok := rootByDomain[n.RootDomain]; !ok {
				if missingRoots == nil {
					missingRoots = make(map[string]struct{}, 16)
				}
				missingRoots[n.RootDomain] = struct{}{}
			}
		}
	}
	if len(missingRoots) > 0 {
		roots := make([]string, 0, len(missingRoots))
		for root := range missingRoots {
			roots = append(roots, root)
		}
		sort.Strings(roots)
		for _, root := range roots {
			key := "r:" + root
			add(CoverageGraphNode{Key: key, Kind: "root_domain", Domain: root, Label: root})
			rootByDomain[root] = key
		}
	}

	// Derived containment edges (only when the parent node exists).
	g.Edges = make([]CoverageGraphEdge, 0, len(g.Nodes))
	link := func(childKey, parentKey string) {
		if parentKey == "" || parentKey == childKey {
			return
		}
		if _, ok := byKey[parentKey]; !ok {
			return
		}
		g.Edges = append(g.Edges, CoverageGraphEdge{Src: childKey, Dst: parentKey})
	}
	pick := func(k string) bool {
		if k == "" {
			return false
		}
		_, ok := byKey[k]
		return ok
	}
	for i := range g.Nodes {
		n := &g.Nodes[i]
		switch n.Kind {
		case "subdomain":
			link(n.Key, rootByDomain[n.RootDomain])
		case "root_domain", "app", "ip":
			if n.CompanyID > 0 {
				link(n.Key, companyKey(n.CompanyID))
			}
		case "service":
			var parent string
			switch {
			case pick(subByDomain[n.Domain]):
				parent = subByDomain[n.Domain]
			case pick(ipByAddr[n.IP]):
				parent = ipByAddr[n.IP]
			case pick(rootByDomain[n.RootDomain]):
				parent = rootByDomain[n.RootDomain]
			}
			link(n.Key, parent)
		case "endpoint":
			host, port := hostPortOf(n)
			var parent string
			switch {
			case pick(svcByHostPort[coverageHostPortKey{host: host, port: port}]):
				parent = svcByHostPort[coverageHostPortKey{host: host, port: port}]
			case pick(svcByHost[host]):
				parent = svcByHost[host]
			case pick(subByDomain[host]):
				parent = subByDomain[host]
			case pick(subByDomain[n.Domain]):
				parent = subByDomain[n.Domain]
			case pick(ipByAddr[host]):
				parent = ipByAddr[host]
			case pick(ipByAddr[n.IP]):
				parent = ipByAddr[n.IP]
			case pick(rootByDomain[n.RootDomain]):
				parent = rootByDomain[n.RootDomain]
			}
			link(n.Key, parent)
		}
	}
	return g, nil
}

// coverageNodeLabel picks the human label for a coverage-graph node.
func coverageNodeLabel(n *CoverageGraphNode) string {
	switch n.Kind {
	case "endpoint", "service":
		if n.URL != "" {
			return n.URL
		}
	case "app":
		if n.AppName != "" {
			return n.AppName
		}
	}
	for _, v := range []string{n.URL, n.Domain, n.IP, n.AppName, n.RootDomain} {
		if v != "" {
			return v
		}
	}
	return n.Key
}

// ListUntestedAssets returns a task's in-scope, not-yet-tested assets, optionally
// filtered by asset type, paginated. Returns the page + the total count. limit<=0 → 10.
func (s *AssetStore) ListUntestedAssets(taskID, expID int64, typ string, limit, offset int) ([]CoverageAsset, int, error) {
	if limit <= 0 {
		limit = 10
	}
	if offset < 0 {
		offset = 0
	}
	typeFilter := ""
	args := []any{taskID, expID}
	if typ != "" {
		typeFilter = " AND t.type = $3"
		args = append(args, typ)
	}
	var total int
	_ = s.db.QueryRow(`WITH `+covTargetCTE+`
SELECT count(*) FROM target t WHERE t.id NOT IN (SELECT asset_id FROM tested)`+typeFilter, args...).Scan(&total)
	pageArgs := append(append([]any{}, args...), limit, offset)
	limPos := strconv.Itoa(len(args) + 1)
	offPos := strconv.Itoa(len(args) + 2)
	rows, err := s.db.Query(`WITH `+covTargetCTE+`
SELECT t.id, t.type, t.label FROM target t
WHERE t.id NOT IN (SELECT asset_id FROM tested)`+typeFilter+`
ORDER BY t.id LIMIT $`+limPos+` OFFSET $`+offPos, pageArgs...)
	if err != nil {
		return nil, total, err
	}
	defer rows.Close()
	out := []CoverageAsset{}
	for rows.Next() {
		var a CoverageAsset
		if err := rows.Scan(&a.ID, &a.Type, &a.Label); err != nil {
			return nil, total, err
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}
