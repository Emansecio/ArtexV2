package db

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	FindingUnassignedAsset   = "__none__"
	findingAssetTreeMaxNodes = 3000
)

// FindingAssetNode is a node in the global findings-by-asset tree (isomorphic to coverage graph keys).
type FindingAssetNode struct {
	Key         string    `json:"key"`
	Parent      string    `json:"parent,omitempty"`
	Kind        string    `json:"kind"`
	Label       string    `json:"label"`
	AssetID     int64     `json:"asset_id,omitempty"`
	CompanyID   int64     `json:"company_id,omitempty"`
	Self        int       `json:"self"`
	Total       int       `json:"total"`
	Critical    int       `json:"critical"`
	High        int       `json:"high"`
	Medium      int       `json:"medium"`
	Low         int       `json:"low"`
	LastFoundAt time.Time `json:"last_found_at"`
}

// FindingAssetTree is a snapshot of the findings asset hierarchy.
type FindingAssetTree struct {
	Nodes        []FindingAssetNode `json:"nodes"`
	FindingTotal int                `json:"finding_total"`
	Truncated    bool               `json:"truncated"`
	DroppedKinds []string           `json:"dropped_kinds,omitempty"`
}

type assetRow struct {
	id, companyID                                           int64
	port                                                    int
	kind, domain, rootDomain, ip, url, serviceType, appName string
}

func (a *assetRow) coverageNode() CoverageGraphNode {
	return CoverageGraphNode{
		Kind: a.kind, Domain: a.domain, RootDomain: a.rootDomain, IP: a.ip,
		URL: a.url, Port: a.port, ServiceType: a.serviceType, AppName: a.appName,
	}
}

func (a *assetRow) label() string {
	if a.kind == "service" && a.url == "" {
		if host, port := a.hostPort(); host != "" && port > 0 {
			return host + ":" + strconv.Itoa(port)
		}
	}
	n := a.coverageNode()
	n.Key = assetKey(a.id)
	return coverageNodeLabel(&n)
}

func (a *assetRow) hostPort() (string, int) {
	n := a.coverageNode()
	return hostPortOf(&n)
}

const findingAssetSelectCols = `a.id, a.type, COALESCE(a.company_id,0), COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.ip,''), COALESCE(a.url,''), COALESCE(a.port,0), COALESCE(a.service_type,''), COALESCE(a.app_name,'')`

func scanAssetRow(r rowScanner) (*assetRow, error) {
	a := &assetRow{}
	return a, r.Scan(&a.id, &a.kind, &a.companyID, &a.domain, &a.rootDomain, &a.ip, &a.url, &a.port, &a.serviceType, &a.appName)
}

type findingAssetHit struct {
	severity string
	ts       time.Time
	assetIDs []int64
}

// BuildFindingAssetTree builds the asset tree under f (ignoring f.AssetScope).
func (d *DB) BuildFindingAssetTree(f FindingFilter) (*FindingAssetTree, error) {
	return d.buildFindingAssetTree(f, findingAssetTreeMaxNodes)
}

func (d *DB) buildFindingAssetTree(f FindingFilter, maxNodes int) (*FindingAssetTree, error) {
	f.AssetScope, f.assetIDs, f.assetNone, f.assetMiss = "", nil, false, false
	where, args := f.where()
	hits, err := querySlice(d, func(r rowScanner) (findingAssetHit, error) {
		var h findingAssetHit
		var aidsJSON string
		if err := r.Scan(&h.severity, &h.ts, &aidsJSON); err != nil {
			return h, err
		}
		_ = json.Unmarshal([]byte(aidsJSON), &h.assetIDs)
		return h, nil
	}, `SELECT COALESCE(f.severity,''), f.created_at, COALESCE(f.asset_ids::text,'[]') FROM findings f LEFT JOIN tasks t ON f.task_id = t.id`+where, args...)
	if err != nil {
		return nil, err
	}
	assetIDs := map[int64]bool{}
	for _, h := range hits {
		for _, id := range h.assetIDs {
			if id > 0 {
				assetIDs[id] = true
			}
		}
	}
	tree := &FindingAssetTree{Nodes: []FindingAssetNode{}, FindingTotal: len(hits)}
	byID, err := d.loadFindingAssetRows(assetIDs)
	if err != nil {
		return nil, err
	}
	nodes, parentOf := d.assembleFindingAssetNodes(byID)
	if err := d.attachCompanyNodes(nodes, parentOf); err != nil {
		return nil, err
	}

	unassigned := &FindingAssetNode{Key: FindingUnassignedAsset, Kind: "none", Label: "Unlinked assets"}
	touched := map[string]bool{}
	for _, h := range hits {
		clear(touched)
		var direct []*FindingAssetNode
		for _, id := range h.assetIDs {
			if node := nodes[assetKey(id)]; node != nil {
				direct = append(direct, node)
				for key := node.Key; key != ""; key = parentOf[key] {
					touched[key] = true
				}
			}
		}
		if len(direct) == 0 {
			countFinding(unassigned, h)
			unassigned.Self++
			continue
		}
		for _, node := range direct {
			node.Self++
		}
		for key := range touched {
			countFinding(nodes[key], h)
		}
	}
	for _, node := range nodes {
		if node.Total > 0 {
			tree.Nodes = append(tree.Nodes, *node)
		}
	}
	if unassigned.Total > 0 {
		tree.Nodes = append(tree.Nodes, *unassigned)
	}
	sortFindingAssetNodes(tree.Nodes)
	truncateFindingAssetTree(tree, maxNodes)
	return tree, nil
}

func countFinding(n *FindingAssetNode, h findingAssetHit) {
	if n == nil {
		return
	}
	n.Total++
	switch h.severity {
	case "critical":
		n.Critical++
	case "high":
		n.High++
	case "medium":
		n.Medium++
	case "low":
		n.Low++
	}
	if h.ts.After(n.LastFoundAt) {
		n.LastFoundAt = h.ts
	}
}

func (d *DB) loadFindingAssetRows(ids map[int64]bool) (map[int64]*assetRow, error) {
	byID := map[int64]*assetRow{}
	if len(ids) == 0 {
		return byID, nil
	}
	idList := make([]int64, 0, len(ids))
	for id := range ids {
		idList = append(idList, id)
	}
	found, err := querySlice(d, scanAssetRow, `SELECT `+findingAssetSelectCols+` FROM assets a WHERE a.id = ANY($1::bigint[])`, idList)
	if err != nil {
		return nil, err
	}
	for _, a := range found {
		byID[a.id] = a
	}
	for range 4 {
		want := missingParents(byID)
		if want.empty() {
			break
		}
		if added, err := d.loadAssetsByHost(want, byID); err != nil {
			return nil, err
		} else if added == 0 {
			break
		}
	}
	return byID, nil
}

type missingHosts struct{ services, domains, ips, roots []string }

func (m missingHosts) empty() bool {
	return len(m.services) == 0 && len(m.domains) == 0 && len(m.ips) == 0 && len(m.roots) == 0
}

func missingParents(byID map[int64]*assetRow) missingHosts {
	haveService, haveDomain, haveIP, haveRoot := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, a := range byID {
		switch a.kind {
		case "service":
			if host, _ := a.hostPort(); host != "" {
				haveService[host] = true
			}
		case "subdomain":
			haveDomain[a.domain] = true
		case "ip":
			haveIP[a.ip] = true
		case "root_domain":
			haveRoot[a.domain] = true
		}
	}
	wantService, wantDomain, wantIP, wantRoot := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, a := range byID {
		switch a.kind {
		case "service", "endpoint":
			host, _ := a.hostPort()
			if a.kind == "endpoint" && host != "" && !haveService[host] {
				wantService[host] = true
			}
			if host != "" && !haveDomain[host] && !haveIP[host] && !haveRoot[host] {
				if isIPLiteral(host) {
					wantIP[host] = true
				} else {
					wantDomain[host] = true
				}
			}
			if a.ip != "" && !haveIP[a.ip] {
				wantIP[a.ip] = true
			}
		case "subdomain":
			if a.rootDomain != "" && !haveRoot[a.rootDomain] {
				wantRoot[a.rootDomain] = true
			}
		}
	}
	return missingHosts{keysOf(wantService), keysOf(wantDomain), keysOf(wantIP), keysOf(wantRoot)}
}

func keysOf(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func isIPLiteral(host string) bool {
	if strings.Contains(host, ":") {
		return true
	}
	if host == "" || strings.Count(host, ".") != 3 {
		return false
	}
	for _, part := range strings.Split(host, ".") {
		if _, err := strconv.Atoi(part); err != nil {
			return false
		}
	}
	return true
}

func (d *DB) loadAssetsByHost(want missingHosts, byID map[int64]*assetRow) (int, error) {
	added := 0
	for _, q := range []struct {
		where string
		arg   []string
	}{
		{`a.type='service' AND (a.domain = ANY($1::text[]) OR a.ip = ANY($1::text[]))`, want.services},
		{`a.type='subdomain' AND a.domain = ANY($1::text[])`, want.domains},
		{`a.type='ip' AND a.ip = ANY($1::text[])`, want.ips},
		{`a.type='root_domain' AND a.domain = ANY($1::text[])`, want.roots},
	} {
		if len(q.arg) == 0 {
			continue
		}
		found, err := querySlice(d, scanAssetRow, `SELECT `+findingAssetSelectCols+` FROM assets a WHERE `+q.where, q.arg)
		if err != nil {
			return 0, err
		}
		for _, a := range found {
			if _, ok := byID[a.id]; !ok {
				byID[a.id] = a
				added++
			}
		}
	}
	return added, nil
}

func (d *DB) assembleFindingAssetNodes(byID map[int64]*assetRow) (map[string]*FindingAssetNode, map[string]string) {
	nodes, parentOf := map[string]*FindingAssetNode{}, map[string]string{}
	rootByDomain, subByDomain, ipByAddr, svcByHost, svcByHostPort := map[string]string{}, map[string]string{}, map[string]string{}, map[string]string{}, map[string]string{}
	for _, a := range byID {
		key := assetKey(a.id)
		nodes[key] = &FindingAssetNode{Key: key, Kind: a.kind, Label: a.label(), AssetID: a.id, CompanyID: a.companyID}
		switch a.kind {
		case "root_domain":
			if a.domain != "" {
				rootByDomain[a.domain] = key
			}
		case "subdomain":
			if a.domain != "" {
				subByDomain[a.domain] = key
			}
		case "ip":
			if a.ip != "" {
				ipByAddr[a.ip] = key
			}
		case "service":
			if host, port := a.hostPort(); host != "" {
				svcByHost[host] = key
				svcByHostPort[host+"|"+strconv.Itoa(port)] = key
			}
		}
	}
	for _, a := range byID {
		if a.kind == "subdomain" && a.rootDomain != "" {
			if _, ok := rootByDomain[a.rootDomain]; !ok {
				key := "r:" + a.rootDomain
				nodes[key] = &FindingAssetNode{Key: key, Kind: "root_domain", Label: a.rootDomain}
				rootByDomain[a.rootDomain] = key
			}
		}
	}
	firstOf := func(keys ...string) string {
		for _, k := range keys {
			if k != "" && nodes[k] != nil {
				return k
			}
		}
		return ""
	}
	for _, a := range byID {
		key := assetKey(a.id)
		var parent string
		switch a.kind {
		case "subdomain":
			parent = firstOf(rootByDomain[a.rootDomain])
		case "service":
			host, _ := a.hostPort()
			parent = firstOf(subByDomain[a.domain], subByDomain[host], ipByAddr[a.ip], ipByAddr[host], rootByDomain[a.rootDomain], rootByDomain[host])
		case "endpoint":
			host, port := a.hostPort()
			parent = firstOf(svcByHostPort[host+"|"+strconv.Itoa(port)], svcByHost[host], subByDomain[host], subByDomain[a.domain], ipByAddr[host], ipByAddr[a.ip], rootByDomain[a.rootDomain], rootByDomain[host])
		}
		if parent != "" && parent != key {
			parentOf[key], nodes[key].Parent = parent, parent
		}
	}
	return nodes, parentOf
}

func (d *DB) attachCompanyNodes(nodes map[string]*FindingAssetNode, parentOf map[string]string) error {
	want := map[int64]bool{}
	for _, n := range nodes {
		if n.Parent == "" && n.CompanyID > 0 && (n.Kind == "root_domain" || n.Kind == "ip" || n.Kind == "app") {
			want[n.CompanyID] = true
		}
	}
	if len(want) == 0 {
		return nil
	}
	ids := make([]int64, 0, len(want))
	for id := range want {
		ids = append(ids, id)
	}
	names, err := queryMap[int64, string](d, `SELECT id, COALESCE(name,'') FROM companies WHERE id = ANY($1::bigint[])`, ids)
	if err != nil {
		return err
	}
	for id, name := range names {
		key := companyKey(id)
		if _, ok := nodes[key]; ok {
			continue
		}
		if name == "" {
			name = "Company #" + strconv.FormatInt(id, 10)
		}
		nodes[key] = &FindingAssetNode{Key: key, Kind: "company", Label: name, CompanyID: id}
	}
	for _, n := range nodes {
		if n.Parent == "" && n.CompanyID > 0 && (n.Kind == "root_domain" || n.Kind == "ip" || n.Kind == "app") {
			if key := companyKey(n.CompanyID); nodes[key] != nil {
				n.Parent, parentOf[n.Key] = key, key
			}
		}
	}
	return nil
}

func sortFindingAssetNodes(nodes []FindingAssetNode) {
	sort.SliceStable(nodes, func(i, j int) bool {
		a, b := nodes[i], nodes[j]
		if (a.Kind == "none") != (b.Kind == "none") {
			return b.Kind == "none"
		}
		if a.Total != b.Total {
			return a.Total > b.Total
		}
		return a.Label < b.Label
	})
}

func truncateFindingAssetTree(tree *FindingAssetTree, maxNodes int) {
	if maxNodes <= 0 || len(tree.Nodes) <= maxNodes {
		return
	}
	for _, kind := range []string{"endpoint", "service"} {
		kept := tree.Nodes[:0]
		for _, n := range tree.Nodes {
			if n.Kind != kind {
				kept = append(kept, n)
			}
		}
		tree.Nodes = kept
		tree.Truncated = true
		tree.DroppedKinds = append(tree.DroppedKinds, kind)
		if len(tree.Nodes) <= maxNodes {
			return
		}
	}
}

func (d *DB) applyAssetScope(f FindingFilter) (FindingFilter, error) {
	scope := strings.TrimSpace(f.AssetScope)
	f.assetIDs, f.assetNone, f.assetMiss = nil, false, false
	if scope == "" {
		return f, nil
	}
	if scope == FindingUnassignedAsset {
		f.assetNone = true
		return f, nil
	}
	tree, err := d.buildFindingAssetTree(f, 0)
	if err != nil {
		return f, err
	}
	children := map[string][]FindingAssetNode{}
	byKey := map[string]FindingAssetNode{}
	for _, n := range tree.Nodes {
		byKey[n.Key] = n
		children[n.Parent] = append(children[n.Parent], n)
	}
	if _, ok := byKey[scope]; !ok {
		f.assetMiss = true
		return f, nil
	}
	seen, queue := map[string]bool{scope: true}, []string{scope}
	for len(queue) > 0 {
		key := queue[0]
		queue = queue[1:]
		if id := byKey[key].AssetID; id > 0 {
			f.assetIDs = append(f.assetIDs, id)
		}
		for _, child := range children[key] {
			if !seen[child.Key] {
				seen[child.Key] = true
				queue = append(queue, child.Key)
			}
		}
	}
	if len(f.assetIDs) == 0 {
		f.assetMiss = true
	}
	return f, nil
}

func assetIDContainments(ids []int64) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, "["+strconv.FormatInt(id, 10)+"]")
	}
	return out
}
