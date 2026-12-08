package db

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
)

// Asset is a row in the assets table.
type Asset struct {
	ID                int64            `json:"id"`
	Type              string           `json:"type"`
	CompanyID         *int64           `json:"company_id,omitempty"`
	TaskIDs           []int64          `json:"task_ids"`
	Domain            string           `json:"domain,omitempty"`
	RootDomain        string           `json:"root_domain,omitempty"`
	IP                string           `json:"ip,omitempty"`
	CSegment          string           `json:"c_segment,omitempty"`
	Port              *int             `json:"port,omitempty"`
	ICP               string           `json:"icp,omitempty"`
	BoundDomains      []string         `json:"bound_domains,omitempty"`
	OpenPorts         []map[string]any `json:"open_ports,omitempty"`
	RecordType        string           `json:"record_type,omitempty"`
	RecordValue       []string         `json:"record_value,omitempty"`
	BundleID          string           `json:"bundle_id,omitempty"`
	AppName           string           `json:"app_name,omitempty"`
	Category          string           `json:"category,omitempty"`
	AppDescription    string           `json:"app_description,omitempty"`
	AppICP            string           `json:"app_icp,omitempty"`
	URL               string           `json:"url,omitempty"`
	ServiceType       string           `json:"service_type,omitempty"`
	ServiceName       string           `json:"service_name,omitempty"`
	FaviconMMH3       string           `json:"favicon_mmh3,omitempty"`
	StatusCode        *int             `json:"status_code,omitempty"`
	ContentLength     *int64           `json:"content_length,omitempty"`
	PageTitle         string           `json:"page_title,omitempty"`
	Technologies      []string         `json:"technologies,omitempty"`
	Auth              []map[string]any `json:"auth,omitempty"`
	Method            string           `json:"method,omitempty"`
	Params            []map[string]any `json:"params,omitempty"`
	Extra             map[string]any   `json:"extra,omitempty"`
	LastSeen          string           `json:"last_seen"`
	TaskSource        string           `json:"task_source,omitempty"`
	TaskSourceSummary string           `json:"task_source_summary,omitempty"`
	TaskSourceNodeID  *int64           `json:"task_source_node_id,omitempty"`
}

// AuthItem is one entry in the auth array.
type AuthItem struct {
	Type        string `json:"type,omitempty"`
	Username    string `json:"username,omitempty"`
	Password    string `json:"password,omitempty"`
	Token       string `json:"token,omitempty"`
	Description string `json:"description,omitempty"`
}

// ParamItem is one entry in the params array.
type ParamItem struct {
	Location string `json:"location"`
	Name     string `json:"name"`
	Value    string `json:"value,omitempty"`
	Type     string `json:"type,omitempty"`
}

// PortService is one entry in open_ports: {"port":22,"service":"ssh"}.
type PortService struct {
	Port    int    `json:"port"`
	Service string `json:"service,omitempty"`
}

// AssetStore operates on the assets table.
type AssetStore struct {
	db      *DB
	company *CompanyStore
	tx      *sql.Tx
}

func (d *DB) Assets() *AssetStore              { return &AssetStore{db: d, company: d.Companies()} }
func (s *AssetStore) Companies() *CompanyStore { return s.company }
func (s *AssetStore) DB() *DB                  { return s.db }

// withCompanyScopeMutation serializes scope resolution and asset writes in one transaction.
func (s *AssetStore) withCompanyScopeMutation(fn func(*AssetStore) (int64, error)) (int64, error) {
	if s.tx != nil {
		return fn(s)
	}
	var id int64
	err := withTx(s.db, func(tx *sql.Tx) error {
		if err := lockCompanyScopeRead(tx); err != nil {
			return err
		}
		var err error
		id, err = fn(&AssetStore{db: s.db, company: s.company, tx: tx})
		return err
	})
	if err != nil {
		return 0, err
	}
	s.db.BumpGraphVersion()
	return id, nil
}

func (s *AssetStore) resolveCompanyWithICP(rootDomain, ipStr, icp string) (*int64, error) {
	if s.tx != nil {
		return resolveCompanyWithICP(s.tx, rootDomain, ipStr, icp)
	}
	return s.company.ResolveCompanyWithICP(rootDomain, ipStr, icp)
}

func calcCSegment(ipStr string) string {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ""
	}
	if ip4 := ip.To4(); ip4 != nil {
		return fmt.Sprintf("%d.%d.%d.0/24", ip4[0], ip4[1], ip4[2])
	}
	_, ipnet, err := net.ParseCIDR(ipStr + "/48")
	if err != nil {
		return ""
	}
	return ipnet.String()
}

// normalizeURL lowercases scheme/host, strips userinfo, and trims bare root slash.
func normalizeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.User = nil
	s := u.String()
	if strings.HasSuffix(s, "/") && u.Path == "/" && u.RawQuery == "" {
		s = strings.TrimSuffix(s, "/")
	}
	return s
}

func parseURL(raw string) (domain string, port int, serviceName string) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", 0, ""
	}
	scheme := strings.ToLower(u.Scheme)
	domain = strings.ToLower(u.Hostname())
	port = defaultPort(scheme, u.Port())
	serviceName = strings.ToUpper(scheme)
	return
}

func formatJSONBArrayRaw(elems []string) string {
	if len(elems) == 0 {
		return "{}"
	}
	parts := make([]string, len(elems))
	for i, s := range elems {
		s = strings.ReplaceAll(s, `\`, `\\`)
		s = strings.ReplaceAll(s, `"`, `\"`)
		parts[i] = `"` + s + `"`
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func marshalStringArray(items []string) string { return formatJSONBArrayRaw(items) }

func marshalJSONBArray(items []map[string]any) (string, error) {
	if len(items) == 0 {
		return "{}", nil
	}
	raw := make([]string, len(items))
	for i, m := range items {
		b, err := json.Marshal(m)
		if err != nil {
			return "", err
		}
		raw[i] = string(b)
	}
	return formatJSONBArrayRaw(raw), nil
}

func canonicalJSONString(raw string) (string, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return "", err
	}
	canon, err := json.Marshal(parsed)
	return string(canon), err
}

func marshalSealedAssetAuth(items []map[string]any) (string, int, error) {
	if len(items) == 0 {
		return "{}", 0, nil
	}
	seen := make(map[string]bool, len(items))
	sealed := make([]string, 0, len(items))
	for _, m := range items {
		b, err := json.Marshal(m)
		if err != nil {
			return "", 0, err
		}
		key := string(b)
		if seen[key] {
			continue
		}
		seen[key] = true
		enc, err := sealSecret(colAssetAuth, key)
		if err != nil {
			return "", 0, err
		}
		sealed = append(sealed, enc)
	}
	return formatJSONBArrayRaw(sealed), len(sealed), nil
}

func dedupeAssetAuthTx(tx *sql.Tx, assetID int64, authRaw []byte, insertedCount int) error {
	if insertedCount == 0 || len(authRaw) == 0 {
		return nil
	}
	var elems []json.RawMessage
	if err := json.Unmarshal(authRaw, &elems); err != nil {
		return err
	}
	if len(elems) <= insertedCount {
		return nil
	}
	seen := make(map[string]bool, len(elems))
	kept := make([]string, 0, len(elems))
	changed := false
	for _, raw := range elems {
		sElem := string(raw)
		plain, err := openSecret(colAssetAuth, sElem)
		if err != nil {
			return err
		}
		canon, err := canonicalJSONString(plain)
		if err != nil {
			canon = plain
		}
		if seen[canon] {
			changed = true
			continue
		}
		seen[canon] = true
		if !isSealed(colAssetAuth, sElem) {
			sealed, err := sealSecret(colAssetAuth, sElem)
			if err != nil {
				return err
			}
			if sealed != sElem {
				sElem = sealed
				changed = true
			}
		}
		kept = append(kept, sElem)
	}
	if !changed {
		return nil
	}
	return execIgnore(tx, `UPDATE assets SET auth = $1::jsonb[] WHERE id = $2`, formatJSONBArrayRaw(kept), assetID)
}

func openAssetAuthJSON(raw []byte) ([]map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var elems []json.RawMessage
	if err := json.Unmarshal(trimmed, &elems); err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(elems))
	for _, elem := range elems {
		plain, err := openSecret(colAssetAuth, string(elem))
		if err != nil {
			return nil, err
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(plain), &m); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

func marshalPortServices(ps []PortService) (string, error) {
	items := make([]map[string]any, len(ps))
	for i, p := range ps {
		items[i] = map[string]any{"port": p.Port, "service": p.Service}
	}
	return marshalJSONBArray(items)
}

func nullableInt(v int) any {
	if v == 0 {
		return nil
	}
	return v
}

func nilStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func taskIDArray(taskID int64) string {
	if taskID > 0 {
		return fmt.Sprintf("{%d}", taskID)
	}
	return "{}"
}

const (
	sqlCompanyScopeConflict = `
    company_id = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
    END,
    company_source = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
        ELSE assets.company_source
    END`
	sqlCompanyExplicitConflict = `
    company_id = CASE
        WHEN EXCLUDED.company_source = 'explicit' THEN EXCLUDED.company_id
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
    END,
    company_source = CASE
        WHEN EXCLUDED.company_source = 'explicit' THEN 'explicit'
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
        ELSE assets.company_source
    END`
	sqlTaskIDsMerge = `task_ids = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids)))`
)

// UpsertRootDomainReq is the input for UpsertRootDomain.
type UpsertRootDomainReq struct {
	Domain string
	ICP    string
	TaskID int64
}

// UpsertRootDomain idempotently inserts or merges a root domain asset.
func (s *AssetStore) UpsertRootDomain(req UpsertRootDomainReq) (int64, error) {
	domain := DomainKey(req.Domain)
	if domain == "" {
		return 0, fmt.Errorf("domain is required")
	}
	if s.tx == nil {
		return s.withCompanyScopeMutation(func(scoped *AssetStore) (int64, error) { return scoped.UpsertRootDomain(req) })
	}
	companyID, err := s.resolveCompanyWithICP(domain, "", req.ICP)
	if err != nil {
		return 0, err
	}
	return queryScalar[int64](s.tx, `
INSERT INTO assets(type, domain, root_domain, icp, company_id, company_source, task_ids)
VALUES ('root_domain', $1, $1, $2, $3, 'scope', $4::bigint[])
ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
    icp = COALESCE(EXCLUDED.icp, assets.icp),`+sqlCompanyScopeConflict+`,
    `+sqlTaskIDsMerge+`, extra = assets.extra || EXCLUDED.extra, last_seen = now()
RETURNING id`, domain, nilStr(req.ICP), companyID, taskIDArray(req.TaskID))
}

// ErrAssetIPInvalid marks a non-address value in an asset's ip field.
var ErrAssetIPInvalid = errors.New("invalid asset ip")

// ValidateAssetIP rejects hostnames in assets.ip (empty is allowed).
func ValidateAssetIP(value string) error {
	if value == "" || net.ParseIP(value) != nil {
		return nil
	}
	return fmt.Errorf(
		"%w: ip must be an IPv4/IPv6 address, got %q. If this is a hostname, use type=subdomain and fill the domain field instead; "+
			"if you really need to register the address, resolve its A/AAAA records first, then fill ip with the resolved address",
		ErrAssetIPInvalid, value)
}

// UpsertIPReq is the input for UpsertIP.
type UpsertIPReq struct {
	IP           string
	BoundDomains []string
	OpenPorts    []PortService
	TaskID       int64
}

// UpsertIP idempotently inserts or merges an IP asset.
func (s *AssetStore) UpsertIP(req UpsertIPReq) (int64, error) {
	if req.IP == "" {
		return 0, fmt.Errorf("ip is required")
	}
	if err := ValidateAssetIP(req.IP); err != nil {
		return 0, err
	}
	if s.tx == nil {
		return s.withCompanyScopeMutation(func(scoped *AssetStore) (int64, error) { return scoped.UpsertIP(req) })
	}
	companyID, err := s.resolveCompanyWithICP("", req.IP, "")
	if err != nil {
		return 0, err
	}
	openPortsJSON, err := marshalPortServices(req.OpenPorts)
	if err != nil {
		return 0, err
	}
	return queryScalar[int64](s.tx, `
INSERT INTO assets(type, ip, c_segment, bound_domains, open_ports, company_id, company_source, task_ids)
VALUES ('ip', $1, $2::cidr, $3::text[], $4::jsonb[], $5, 'scope', $6::bigint[])
ON CONFLICT (ip) WHERE type = 'ip' DO UPDATE SET
    bound_domains = (SELECT ARRAY(SELECT DISTINCT unnest(assets.bound_domains || EXCLUDED.bound_domains))),
    open_ports = (
        SELECT ARRAY(
            SELECT DISTINCT ON ((elem->>'port')::int) elem
            FROM unnest(assets.open_ports || EXCLUDED.open_ports) AS elem
            ORDER BY (elem->>'port')::int, CASE WHEN elem->>'service' IS NOT NULL AND elem->>'service' <> '' THEN 0 ELSE 1 END
        )
    ),
    c_segment = COALESCE(assets.c_segment, EXCLUDED.c_segment),`+sqlCompanyScopeConflict+`,
    `+sqlTaskIDsMerge+`, last_seen = now()
RETURNING id`, req.IP, nilStr(calcCSegment(req.IP)), marshalStringArray(req.BoundDomains), openPortsJSON, companyID, taskIDArray(req.TaskID))
}

// AppendIPPort appends a {port, service} entry to an existing IP asset's open_ports.
func (s *AssetStore) AppendIPPort(ipStr string, port int, serviceName string) error {
	if ipStr == "" || port == 0 {
		return nil
	}
	entry, _ := json.Marshal(map[string]any{"port": port, "service": serviceName})
	return execIgnore(s.db, `UPDATE assets SET open_ports = (
		SELECT ARRAY(SELECT DISTINCT ON ((elem->>'port')::int) elem
		FROM unnest(open_ports || ARRAY[$1::jsonb]) AS elem
		ORDER BY (elem->>'port')::int, CASE WHEN elem->>'service' IS NOT NULL AND elem->>'service' <> '' THEN 0 ELSE 1 END)
	), last_seen = now() WHERE type = 'ip' AND ip = $2`, string(entry), ipStr)
}

// AppendIPBoundDomain appends a domain to an existing IP asset's bound_domains.
func (s *AssetStore) AppendIPBoundDomain(ipStr, domain string) error {
	if ipStr == "" || domain == "" {
		return nil
	}
	return execIgnore(s.db, `UPDATE assets SET bound_domains = (SELECT ARRAY(SELECT DISTINCT unnest(bound_domains || ARRAY[$1::text]))), last_seen = now() WHERE type = 'ip' AND ip = $2`, domain, ipStr)
}

// UpsertSubdomainReq is the input for UpsertSubdomain.
type UpsertSubdomainReq struct {
	Domain      string
	RecordType  string
	RecordValue []string
	ICP         string
	TaskID      int64
}

// UpsertSubdomain idempotently inserts or merges a subdomain asset and its root/IP side effects.
func (s *AssetStore) UpsertSubdomain(req UpsertSubdomainReq) (id int64, err error) {
	domain := DomainKey(req.Domain)
	if domain == "" {
		return 0, fmt.Errorf("domain is required")
	}
	if s.tx == nil {
		return s.withCompanyScopeMutation(func(scoped *AssetStore) (int64, error) { return scoped.UpsertSubdomain(req) })
	}
	rootDomain, _ := RootDomain(domain)
	if rootDomain == "" {
		rootDomain = domain
	}
	companyID, err := s.resolveCompanyWithICP(rootDomain, "", req.ICP)
	if err != nil {
		return 0, err
	}
	// Canonical lock order: root_domain -> subdomain -> ip.
	if _, err := s.UpsertRootDomain(UpsertRootDomainReq{Domain: rootDomain, TaskID: req.TaskID}); err != nil {
		return 0, err
	}

	var ipStr string
	var sortedIPs []string
	if req.RecordType == "A" || req.RecordType == "AAAA" {
		seenIPs := make(map[string]struct{})
		for _, rv := range req.RecordValue {
			for _, part := range strings.Split(rv, ",") {
				candidate := strings.TrimSpace(part)
				if candidate == "" || net.ParseIP(candidate) == nil {
					continue
				}
				if ipStr == "" {
					ipStr = candidate
				}
				if _, ok := seenIPs[candidate]; !ok {
					seenIPs[candidate] = struct{}{}
					sortedIPs = append(sortedIPs, candidate)
				}
			}
		}
		sort.Strings(sortedIPs)
	}
	if companyID == nil && ipStr != "" {
		if companyID, err = s.resolveCompanyWithICP("", ipStr, ""); err != nil {
			return 0, err
		}
	}

	id, err = queryScalar[int64](s.tx, `
INSERT INTO assets(type, domain, root_domain, record_type, record_value, ip, c_segment, icp, company_id, company_source, task_ids)
VALUES ('subdomain', $1, $2, $3, $4::text[], $5, $6::cidr, $7, $8, 'scope', $9::bigint[])
ON CONFLICT (domain, COALESCE(record_type,'')) WHERE type = 'subdomain' DO UPDATE SET
    ip = COALESCE(EXCLUDED.ip, assets.ip), c_segment = COALESCE(EXCLUDED.c_segment, assets.c_segment),
    icp = COALESCE(EXCLUDED.icp, assets.icp),`+sqlCompanyScopeConflict+`,
    `+sqlTaskIDsMerge+`,
    record_value = (SELECT ARRAY(SELECT DISTINCT unnest(assets.record_value || EXCLUDED.record_value))),
    extra = assets.extra || EXCLUDED.extra, last_seen = now()
RETURNING id`, domain, rootDomain, req.RecordType, marshalStringArray(req.RecordValue), nilStr(ipStr), nilStr(calcCSegment(ipStr)), nilStr(req.ICP), companyID, taskIDArray(req.TaskID))
	if err != nil {
		return 0, err
	}
	for _, candidate := range sortedIPs {
		if _, err := s.UpsertIP(UpsertIPReq{IP: candidate, BoundDomains: []string{domain}, TaskID: req.TaskID}); err != nil {
			return 0, err
		}
	}
	return id, nil
}

// UpsertAppReq is the input for UpsertApp.
type UpsertAppReq struct {
	Name        string
	BundleID    string
	Category    string
	Description string
	ICP         string
	CompanyID   *int64
	TaskID      int64
}

// UpsertApp idempotently inserts or merges an app asset.
func (s *AssetStore) UpsertApp(req UpsertAppReq) (int64, error) {
	if req.Name == "" {
		return 0, fmt.Errorf("app name is required")
	}
	if s.tx == nil {
		return s.withCompanyScopeMutation(func(scoped *AssetStore) (int64, error) { return scoped.UpsertApp(req) })
	}
	var companyIDVal any
	companySource := "scope"
	if req.CompanyID != nil {
		companyIDVal = *req.CompanyID
		companySource = "explicit"
	} else {
		cid, err := s.resolveCompanyWithICP("", "", req.ICP)
		if err != nil {
			return 0, err
		}
		if cid != nil {
			companyIDVal = *cid
		}
	}
	conflict := `ON CONFLICT (app_name) WHERE type = 'app' AND bundle_id IS NULL DO UPDATE SET`
	if req.BundleID != "" {
		conflict = `ON CONFLICT (bundle_id) WHERE type = 'app' AND bundle_id IS NOT NULL DO UPDATE SET app_name = COALESCE(EXCLUDED.app_name, assets.app_name),`
	}
	return queryScalar[int64](s.tx, `
INSERT INTO assets(type, bundle_id, app_name, category, app_description, app_icp, company_id, company_source, task_ids)
VALUES ('app', $1, $2, $3, $4, $5, $6, $7, $8::bigint[])
`+conflict+`
    category = COALESCE(EXCLUDED.category, assets.category),
    app_description = COALESCE(EXCLUDED.app_description, assets.app_description),
    app_icp = COALESCE(EXCLUDED.app_icp, assets.app_icp),`+sqlCompanyExplicitConflict+`,
    `+sqlTaskIDsMerge+`, last_seen = now()
RETURNING id`, nilStr(req.BundleID), req.Name, nilStr(req.Category), nilStr(req.Description), nilStr(req.ICP), companyIDVal, companySource, taskIDArray(req.TaskID))
}

// UpsertHTTPServiceReq is the input for UpsertHTTPService.
type UpsertHTTPServiceReq struct {
	URL           string
	Technologies  []string
	StatusCode    *int
	ContentLength *int64
	PageTitle     string
	FaviconMMH3   string
	Auth          []map[string]any
	IP            string
	TaskID        int64
}

// UpsertHTTPService inserts or merges an HTTP service asset and its host/IP side effects.
func (s *AssetStore) UpsertHTTPService(req UpsertHTTPServiceReq) (int64, error) {
	if req.URL == "" {
		return 0, fmt.Errorf("url is required")
	}
	if err := ValidateAssetIP(req.IP); err != nil {
		return 0, err
	}
	if s.tx == nil {
		return s.withCompanyScopeMutation(func(scoped *AssetStore) (int64, error) { return scoped.UpsertHTTPService(req) })
	}
	normURL := normalizeURL(req.URL)
	domain, port, serviceName := parseURL(normURL)
	rootDomain, _ := RootDomain(domain)
	if rootDomain == "" {
		rootDomain = domain
	}
	companyID, err := s.resolveCompanyWithICP(rootDomain, req.IP, "")
	if err != nil {
		return 0, err
	}
	authJSON, authCount, err := marshalSealedAssetAuth(req.Auth)
	if err != nil {
		return 0, err
	}

	var id int64
	var mergedAuthRaw []byte
	if err := s.tx.QueryRow(`
INSERT INTO assets(
    type, url, service_type, service_name, domain, ip, port, root_domain,
    c_segment, favicon_mmh3, technologies, status_code, content_length, page_title,
    auth, company_id, company_source, task_ids
) VALUES ('service', $1, 'http', $2, $3, $4, $5, $6, $7::cidr, $8, $9::text[], $10, $11, $12, $13::jsonb[], $14, 'scope', $15::bigint[])
ON CONFLICT (url) WHERE type = 'service' AND service_type = 'http' DO UPDATE SET
    status_code = COALESCE(EXCLUDED.status_code, assets.status_code),
    content_length = COALESCE(EXCLUDED.content_length, assets.content_length),
    page_title = COALESCE(EXCLUDED.page_title, assets.page_title),
    favicon_mmh3 = COALESCE(EXCLUDED.favicon_mmh3, assets.favicon_mmh3),
    ip = COALESCE(EXCLUDED.ip, assets.ip), c_segment = COALESCE(EXCLUDED.c_segment, assets.c_segment),
    technologies = (SELECT ARRAY(SELECT DISTINCT unnest(assets.technologies || EXCLUDED.technologies))),
    auth = assets.auth || EXCLUDED.auth, `+sqlTaskIDsMerge+`,`+sqlCompanyScopeConflict+`, last_seen = now()
RETURNING id, array_to_json(auth)::text`,
		normURL, serviceName, nilStr(domain), nilStr(req.IP), nullableInt(port), rootDomain,
		nilStr(calcCSegment(req.IP)), nilStr(req.FaviconMMH3), marshalStringArray(req.Technologies),
		req.StatusCode, req.ContentLength, nilStr(req.PageTitle), authJSON, companyID, taskIDArray(req.TaskID),
	).Scan(&id, &mergedAuthRaw); err != nil {
		return 0, err
	}
	if err := dedupeAssetAuthTx(s.tx, id, mergedAuthRaw, authCount); err != nil {
		return 0, err
	}
	if err := s.linkHostAssets(domain, rootDomain, req.TaskID); err != nil {
		return 0, err
	}
	if req.IP != "" {
		var boundDomains []string
		if domain != "" {
			boundDomains = []string{domain}
		}
		var openPorts []PortService
		if port > 0 {
			openPorts = []PortService{{Port: port, Service: serviceName}}
		}
		if _, err := s.UpsertIP(UpsertIPReq{IP: req.IP, BoundDomains: boundDomains, OpenPorts: openPorts, TaskID: req.TaskID}); err != nil {
			return 0, err
		}
	}
	return id, nil
}

// UpsertOtherServiceReq is the input for UpsertOtherService.
type UpsertOtherServiceReq struct {
	Domain      string
	IP          string
	Port        int
	ServiceName string
	Auth        []map[string]any
	TaskID      int64
}

// UpsertOtherService inserts or merges a non-HTTP service asset.
func (s *AssetStore) UpsertOtherService(req UpsertOtherServiceReq) (int64, error) {
	if req.Domain == "" && req.IP == "" {
		return 0, fmt.Errorf("domain or ip is required")
	}
	if err := ValidateAssetIP(req.IP); err != nil {
		return 0, err
	}
	if req.Port == 0 {
		return 0, fmt.Errorf("port is required")
	}
	if req.ServiceName == "" {
		return 0, fmt.Errorf("service_name is required")
	}
	if s.tx == nil {
		return s.withCompanyScopeMutation(func(scoped *AssetStore) (int64, error) { return scoped.UpsertOtherService(req) })
	}
	serviceName := strings.ToLower(strings.TrimSpace(req.ServiceName))
	domain := DomainKey(req.Domain)
	var rootDomain string
	if domain != "" {
		if rootDomain, _ = RootDomain(domain); rootDomain == "" {
			rootDomain = domain
		}
	}
	companyID, err := s.resolveCompanyWithICP(rootDomain, req.IP, "")
	if err != nil {
		return 0, err
	}
	authJSON, authCount, err := marshalSealedAssetAuth(req.Auth)
	if err != nil {
		return 0, err
	}

	var id int64
	var mergedAuthRaw []byte
	if err := s.tx.QueryRow(`
INSERT INTO assets(type, service_type, service_name, domain, ip, port, root_domain, c_segment, auth, company_id, company_source, task_ids)
VALUES ('service', 'other', $1, $2, $3, $4, $5, $6::cidr, $7::jsonb[], $8, 'scope', $9::bigint[])
ON CONFLICT (COALESCE(domain,''), COALESCE(ip,''), port, service_name) WHERE type = 'service' AND service_type = 'other' DO UPDATE SET
    domain = COALESCE(EXCLUDED.domain, assets.domain), ip = COALESCE(EXCLUDED.ip, assets.ip),
    c_segment = COALESCE(EXCLUDED.c_segment, assets.c_segment), auth = assets.auth || EXCLUDED.auth,
    `+sqlTaskIDsMerge+`,`+sqlCompanyScopeConflict+`, last_seen = now()
RETURNING id, array_to_json(auth)::text`,
		serviceName, nilStr(domain), nilStr(req.IP), req.Port, nilStr(rootDomain),
		nilStr(calcCSegment(req.IP)), authJSON, companyID, taskIDArray(req.TaskID),
	).Scan(&id, &mergedAuthRaw); err != nil {
		return 0, err
	}
	if err := dedupeAssetAuthTx(s.tx, id, mergedAuthRaw, authCount); err != nil {
		return 0, err
	}
	// Canonical lock order: root_domain -> subdomain -> ip.
	if err := s.linkHostAssets(domain, rootDomain, req.TaskID); err != nil {
		return 0, err
	}
	if req.IP != "" && req.Port > 0 {
		var boundDomains []string
		if domain != "" {
			boundDomains = []string{domain}
		}
		if _, err := s.UpsertIP(UpsertIPReq{IP: req.IP, BoundDomains: boundDomains, OpenPorts: []PortService{{Port: req.Port, Service: serviceName}}, TaskID: req.TaskID}); err != nil {
			return 0, err
		}
	}
	return id, nil
}

func (s *AssetStore) linkHostAssets(domain, rootDomain string, taskID int64) error {
	if rootDomain != "" {
		if _, err := s.UpsertRootDomain(UpsertRootDomainReq{Domain: rootDomain, TaskID: taskID}); err != nil {
			return err
		}
	}
	if domain != "" && domain != rootDomain && net.ParseIP(domain) == nil {
		if _, err := s.UpsertSubdomain(UpsertSubdomainReq{Domain: domain, TaskID: taskID}); err != nil {
			return err
		}
	}
	return nil
}

// UpsertEndpointReq is the input for UpsertEndpoint.
type UpsertEndpointReq struct {
	URL    string
	Method string
	Params []map[string]any
	IP     string
	TaskID int64
}

// UpsertEndpoint inserts or merges an endpoint asset and its host/IP side effects.
func (s *AssetStore) UpsertEndpoint(req UpsertEndpointReq) (int64, error) {
	if req.URL == "" {
		return 0, fmt.Errorf("url is required")
	}
	if req.Method == "" {
		return 0, fmt.Errorf("method is required")
	}
	if err := ValidateAssetIP(req.IP); err != nil {
		return 0, err
	}
	if s.tx == nil {
		return s.withCompanyScopeMutation(func(scoped *AssetStore) (int64, error) { return scoped.UpsertEndpoint(req) })
	}
	normURL := normalizeURL(req.URL)
	domain, port, _ := parseURL(normURL)
	rootDomain, _ := RootDomain(domain)
	if rootDomain == "" {
		rootDomain = domain
	}
	companyID, err := s.resolveCompanyWithICP(rootDomain, req.IP, "")
	if err != nil {
		return 0, err
	}
	paramsJSON, err := marshalJSONBArray(req.Params)
	if err != nil {
		return 0, err
	}
	id, err := queryScalar[int64](s.tx, `
INSERT INTO assets(type, url, method, domain, ip, port, root_domain, params, company_id, company_source, task_ids, c_segment)
VALUES ('endpoint', $1, $2, $3, $4, $5, $6, $7::jsonb[], $8, 'scope', $9::bigint[], $10::cidr)
ON CONFLICT (url, method) WHERE type = 'endpoint' DO UPDATE SET
    params = (
        SELECT ARRAY(
            SELECT DISTINCT ON ((elem->>'location'), (elem->>'name')) elem
            FROM unnest(assets.params || EXCLUDED.params) AS elem
            ORDER BY (elem->>'location'), (elem->>'name'), elem::text DESC
        )
    ),
    ip = COALESCE(EXCLUDED.ip, assets.ip), c_segment = COALESCE(EXCLUDED.c_segment, assets.c_segment),
    `+sqlTaskIDsMerge+`,`+sqlCompanyScopeConflict+`, last_seen = now()
RETURNING id`, normURL, strings.ToUpper(req.Method), nilStr(domain), nilStr(req.IP), nullableInt(port), nilStr(rootDomain), paramsJSON, companyID, taskIDArray(req.TaskID), nilStr(calcCSegment(req.IP)))
	if err != nil {
		return 0, err
	}
	if err := s.linkHostAssets(domain, rootDomain, req.TaskID); err != nil {
		return 0, err
	}
	if req.IP != "" {
		if _, err := s.UpsertIP(UpsertIPReq{IP: req.IP, TaskID: req.TaskID}); err != nil {
			return 0, err
		}
	}
	return id, nil
}

const assetSelectCols = `SELECT id, type, company_id, array_to_json(task_ids)::text,
       COALESCE(domain,''), COALESCE(root_domain,''), COALESCE(ip,''),
       COALESCE(c_segment::text,''), port,
       COALESCE(icp,''), array_to_json(bound_domains)::text, array_to_json(open_ports)::text, COALESCE(record_type,''),
       array_to_json(record_value)::text, COALESCE(bundle_id,''), COALESCE(app_name,''),
       COALESCE(category,''), COALESCE(app_description,''), COALESCE(app_icp,''),
       COALESCE(url,''), COALESCE(service_type,''), COALESCE(service_name,''),
       COALESCE(favicon_mmh3,''), status_code, content_length,
       COALESCE(page_title,''), array_to_json(technologies)::text, array_to_json(auth)::text,
       COALESCE(method,''), array_to_json(params)::text, extra, last_seen::text
FROM assets`

// QueryByType returns assets rows of a given type, newest first.
func (s *AssetStore) QueryByType(typ string, limit, offset int) ([]*Asset, error) {
	if limit <= 0 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	return querySlice(s.db, scanAsset, assetSelectCols+` WHERE type = $1 ORDER BY last_seen DESC, id DESC LIMIT $2 OFFSET $3`, typ, limit, offset)
}

// CountByType returns the total number of assets of a type.
func (s *AssetStore) CountByType(typ string) (int, error) {
	return queryScalar[int](s.db, `SELECT count(*) FROM assets WHERE type = $1`, typ)
}

// QueryByCompany returns assets for a company, optionally filtered by type.
func (s *AssetStore) QueryByCompany(companyID int64, typ string, limit, offset int) ([]*Asset, error) {
	q, args := assetSelectCols+` WHERE company_id = $1`, []any{companyID}
	if typ != "" {
		args = append(args, typ)
		q += fmt.Sprintf(` AND type = $%d`, len(args))
	}
	q += pageClause(&args, limit, offset)
	return querySlice(s.db, scanAsset, q, args...)
}

func (s *AssetStore) CountByCompany(companyID int64, typ string) (int, error) {
	q, args := `SELECT count(*) FROM assets WHERE company_id = $1`, []any{companyID}
	if typ != "" {
		args = append(args, typ)
		q += fmt.Sprintf(` AND type = $%d`, len(args))
	}
	return queryScalar[int](s.db, q, args...)
}

func pageClause(args *[]any, limit, offset int) string {
	q := ` ORDER BY last_seen DESC, id DESC`
	if limit > 0 {
		*args = append(*args, limit)
		q += fmt.Sprintf(` LIMIT $%d`, len(*args))
	}
	if offset > 0 {
		*args = append(*args, offset)
		q += fmt.Sprintf(` OFFSET $%d`, len(*args))
	}
	return q
}

// QueryByTask returns assets rows owned by taskID.
func (s *AssetStore) QueryByTask(taskID int64, typ string, limit, offset int) ([]*Asset, error) {
	q, args := assetSelectCols+` WHERE task_ids @> ARRAY[$1]::bigint[]`, []any{taskID}
	if typ != "" {
		args = append(args, typ)
		q += fmt.Sprintf(` AND type = $%d`, len(args))
	}
	q += pageClause(&args, limit, offset)
	assets, err := querySlice(s.db, scanAsset, q, args...)
	if err != nil {
		return nil, err
	}
	if err := s.hydrateTaskAssetSources(taskID, assets); err != nil {
		return nil, err
	}
	return assets, nil
}

func (s *AssetStore) CountByTask(taskID int64, typ string) (int, error) {
	q, args := `SELECT count(*) FROM assets WHERE task_ids @> ARRAY[$1]::bigint[]`, []any{taskID}
	if typ != "" {
		args = append(args, typ)
		q += fmt.Sprintf(` AND type = $%d`, len(args))
	}
	return queryScalar[int](s.db, q, args...)
}

func (s *AssetStore) CountsByTypeForTask(taskID int64) (map[string]int, error) {
	return queryMap[string, int](s.db, `SELECT type, COUNT(*) FROM assets WHERE task_ids @> ARRAY[$1]::bigint[] GROUP BY type`, taskID)
}

// DeleteByTaskID removes assets owned only by taskID and detaches taskID from shared assets.
func (s *AssetStore) DeleteByTaskID(taskID int64) (int64, error) {
	deleted, err := execAffected(s.db, `DELETE FROM assets WHERE task_ids = ARRAY[$1]::bigint[]`, taskID)
	if err != nil {
		return 0, err
	}
	if err := execIgnore(s.db, `UPDATE assets SET task_ids = array_remove(task_ids, $1) WHERE task_ids @> ARRAY[$1]::bigint[]`, taskID); err != nil {
		return deleted, err
	}
	return deleted, nil
}

func queryHostSet(q queryer, sqlQuery string, args ...any) (map[string]struct{}, error) {
	triples, err := querySlice(q, func(r rowScanner) ([3]string, error) {
		var t [3]string
		return t, r.Scan(&t[0], &t[1], &t[2])
	}, sqlQuery, args...)
	if err != nil {
		return nil, err
	}
	hosts := make(map[string]struct{}, len(triples))
	add := func(raw string) {
		if raw = strings.TrimSpace(strings.ToLower(raw)); raw != "" {
			hosts[raw] = struct{}{}
		}
	}
	for _, t := range triples {
		add(t[0])
		add(t[1])
		if u, err := url.Parse(t[2]); err == nil {
			add(u.Hostname())
		}
	}
	return hosts, nil
}

// HostsByTask returns sorted host candidates attached to taskID's assets.
func (s *AssetStore) HostsByTask(taskID int64) ([]string, error) {
	hosts, err := queryHostSet(s.db, `SELECT COALESCE(domain,''), COALESCE(ip,''), COALESCE(url,'') FROM assets WHERE task_ids @> ARRAY[$1]::bigint[]`, taskID)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(hosts))
	for h := range hosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out, nil
}

// HostsForTaskDeletion returns hosts exclusive to taskID/explorationID across all live tasks.
func (s *AssetStore) HostsForTaskDeletion(taskID, explorationID int64) ([]string, error) {
	return hostsForTaskDeletion(s.db, taskID, explorationID)
}

func hostsForTaskDeletion(q queryer, taskID, explorationID int64) ([]string, error) {
	candidates, err := queryHostSet(q, `
WITH current_assets AS (
  SELECT id FROM assets WHERE task_ids @> ARRAY[$1]::bigint[]
  UNION
  SELECT ea.asset_id FROM exploration_anchors ea JOIN exploration_nodes n ON n.id=ea.node_id WHERE n.exploration_id=$2
)
SELECT COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,'') FROM assets a JOIN current_assets c ON c.id=a.id`, taskID, explorationID)
	if err != nil || len(candidates) == 0 {
		return []string{}, err
	}
	candidateList := make([]string, 0, len(candidates))
	for h := range candidates {
		candidateList = append(candidateList, h)
	}
	sort.Strings(candidateList)

	const hostMatchFilter = `(
     a.domain = ANY($2::text[]) OR a.ip = ANY($2::text[])
  OR (a.domain IS NOT NULL AND lower(btrim(a.domain)) = ANY($2::text[]))
  OR (a.ip IS NOT NULL AND lower(btrim(a.ip)) = ANY($2::text[]))
  OR (a.url IS NOT NULL AND a.url <> '' AND btrim(lower(COALESCE(
        NULLIF(substring(a.url FROM '^(?:[A-Za-z][A-Za-z0-9+.-]*:)?//(?:[^/@?#]*@)?\[([^\]]+)\]'), ''),
        NULLIF(substring(a.url FROM '^(?:[A-Za-z][A-Za-z0-9+.-]*:)?//(?:[^/@?#]*@)?([^/:?#]+)'), ''), ''
      ))) = ANY($2::text[]))
)`
	protected, err := queryHostSet(q, `
WITH other_live_tasks AS (SELECT id, exploration_id FROM tasks WHERE id<>$1 AND deleted_at IS NULL),
other_task_ids AS (SELECT COALESCE(array_agg(id), '{}'::bigint[]) AS ids FROM other_live_tasks),
matched_other_assets AS (
  SELECT a.id, a.domain, a.ip, a.url FROM assets a WHERE a.task_ids && (SELECT ids FROM other_task_ids) AND `+hostMatchFilter+`
  UNION
  SELECT a.id, a.domain, a.ip, a.url FROM exploration_anchors ea
  JOIN exploration_nodes n ON n.id=ea.node_id JOIN other_live_tasks olt ON olt.exploration_id=n.exploration_id
  JOIN assets a ON a.id=ea.asset_id WHERE `+hostMatchFilter+`
)
SELECT COALESCE(domain,''), COALESCE(ip,''), COALESCE(url,'') FROM matched_other_assets`, taskID, candidateList)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(candidates))
	for h := range candidates {
		if _, shared := protected[h]; !shared {
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out, nil
}

// GetByIDs returns assets with the given ids.
func (s *AssetStore) GetByIDs(ids []int64) ([]*Asset, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	return querySlice(s.db, scanAsset, assetSelectCols+` WHERE id = ANY($1::bigint[]) ORDER BY last_seen DESC`, ids)
}

// DeleteByCompanyID hard-deletes all assets belonging to a company.
func (s *AssetStore) DeleteByCompanyID(companyID int64) (int64, error) {
	return execAffected(s.db, `DELETE FROM assets WHERE company_id = $1`, companyID)
}

// DeleteByHost hard-deletes assets matching normalized host and returns counts by type.
func (s *AssetStore) DeleteByHost(host string) (map[string]int64, error) {
	h := DomainKey(host)
	if h == "" {
		return nil, fmt.Errorf("host is required")
	}
	types, err := queryScalars[string](s.db, `DELETE FROM assets WHERE domain = $1 OR root_domain = $1 OR ip = $1 RETURNING type`, h)
	if err != nil {
		return nil, err
	}
	counts := map[string]int64{}
	for _, t := range types {
		counts[t]++
	}
	return counts, nil
}

// DeleteByIDs hard-deletes assets by their IDs.
func (s *AssetStore) DeleteByIDs(ids []int64) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	return execAffected(s.db, `DELETE FROM assets WHERE id = ANY($1::bigint[])`, ids)
}

// CountsByType returns asset counts per type.
func (s *AssetStore) CountsByType() (map[string]int, error) {
	return queryMap[string, int](s.db, `SELECT type, COUNT(*) FROM assets GROUP BY type`)
}

func scanAsset(r rowScanner) (*Asset, error) {
	a := &Asset{}
	var taskIDsRaw, boundDomainsRaw, openPortsRaw, recordValueRaw, techsRaw, authRaw, paramsRaw, extraRaw []byte
	var port, statusCode, contentLength, companyID sql.NullInt64
	if err := r.Scan(
		&a.ID, &a.Type, &companyID, &taskIDsRaw,
		&a.Domain, &a.RootDomain, &a.IP, &a.CSegment, &port,
		&a.ICP, &boundDomainsRaw, &openPortsRaw, &a.RecordType,
		&recordValueRaw, &a.BundleID, &a.AppName,
		&a.Category, &a.AppDescription, &a.AppICP,
		&a.URL, &a.ServiceType, &a.ServiceName,
		&a.FaviconMMH3, &statusCode, &contentLength,
		&a.PageTitle, &techsRaw, &authRaw,
		&a.Method, &paramsRaw, &extraRaw, &a.LastSeen,
	); err != nil {
		return nil, err
	}
	a.CompanyID = nullPtrInt64(companyID)
	a.Port = nullPtrInt(port)
	a.StatusCode = nullPtrInt(statusCode)
	a.ContentLength = nullPtrInt64(contentLength)
	for _, pair := range []struct {
		raw []byte
		dst any
	}{
		{taskIDsRaw, &a.TaskIDs}, {boundDomainsRaw, &a.BoundDomains}, {openPortsRaw, &a.OpenPorts},
		{recordValueRaw, &a.RecordValue}, {techsRaw, &a.Technologies}, {paramsRaw, &a.Params}, {extraRaw, &a.Extra},
	} {
		if len(pair.raw) > 0 {
			_ = json.Unmarshal(pair.raw, pair.dst)
		}
	}
	if len(authRaw) > 0 {
		auth, err := openAssetAuthJSON(authRaw)
		if err != nil {
			return nil, err
		}
		a.Auth = auth
	}
	return a, nil
}

func scanAssets(rows *sql.Rows) ([]*Asset, error) {
	var out []*Asset
	for rows.Next() {
		a, err := scanAsset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
