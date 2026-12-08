package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
)

const (
	scopeSentryMCPName = "ScopeSentry"
	syncMaxPerType     = 5000
	syncDefaultPage    = 100
)

func (s *Server) findMCPByName(name string) (*db.MCPServer, error) {
	all, err := s.m.pg.ListMCP()
	if err != nil {
		return nil, err
	}
	for _, m := range all {
		if m.Name == name {
			return m, nil
		}
	}
	return nil, nil
}

func (s *Server) scopeSentryClient(ctx context.Context) (*mcphttp.Client, error) {
	m, err := s.findMCPByName(scopeSentryMCPName)
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, fmt.Errorf("data source %s does not exist; create it first", scopeSentryMCPName)
	}
	if m.URL == "" {
		return nil, fmt.Errorf("data source %s has no URL configured; configure it first", scopeSentryMCPName)
	}
	return mcphttp.New(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure, m.TimeoutSeconds)
}

func envHasValue(raw json.RawMessage) bool {
	for _, v := range jsonStrMap(raw) {
		if strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

func (s *Server) syncSSStatus(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	m, err := s.findMCPByName(scopeSentryMCPName)
	if checkErr(w, err) {
		return
	}
	resp := map[string]any{"exists": m != nil, "configured": false, "enabled": false, "reachable": false, "tools": []string{}}
	if m == nil {
		writeJSON(w, 200, resp)
		return
	}
	configured := m.URL != "" && envHasValue(m.Env)
	resp["configured"], resp["enabled"], resp["url"] = configured, m.Enabled, m.URL
	if m.Tools != nil {
		resp["tools"] = m.Tools
	}
	if configured && m.Enabled {
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		if cl, cerr := mcphttp.New(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure, m.TimeoutSeconds); cerr == nil {
			if _, terr := cl.Tools(ctx); terr == nil {
				resp["reachable"] = true
			}
			_ = cl.Close()
		}
	}
	writeJSON(w, 200, resp)
}

func (s *Server) syncSSDatasource(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var body struct {
		URL    string `json:"url"`
		APIKey string `json:"api_key"`
	}
	_ = decode(w, r, &body)
	body.URL, body.APIKey = strings.TrimSpace(body.URL), strings.TrimSpace(body.APIKey)
	m, err := s.findMCPByName(scopeSentryMCPName)
	if checkErr(w, err) {
		return
	}
	if m == nil {
		m = &db.MCPServer{Name: scopeSentryMCPName, Transport: "http", Env: json.RawMessage(`{"X-API-Key":""}`)}
	}
	hasStoredKey, apiKeyMasked := envHasValue(m.Env), isMaskedSecret(body.APIKey)
	if rejectIf(w, apiKeyMasked && !hasStoredKey, 400, "api_key: masked value but nothing stored to keep") ||
		rejectIf(w, hasStoredKey && body.URL != "" && strings.TrimSpace(m.URL) != body.URL && (body.APIKey == "" || apiKeyMasked), 400, "the ScopeSentry URL changed: re-enter api_key or clear the stored key first; stored secrets are not sent to a new destination") {
		return
	}
	if body.URL != "" {
		m.URL = body.URL
	}
	if body.APIKey != "" && !apiKeyMasked {
		m.Env, _ = json.Marshal(map[string]string{"X-API-Key": body.APIKey})
	}
	m.Enabled = m.URL != "" && envHasValue(m.Env)
	id, err := pg.SaveMCP(m)
	if checkErr(w, err) {
		return
	}
	m.ID = id
	s.mcpPool.Invalidate(id)
	invalidateMCPHealthCache(id)
	if m.Enabled {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		_ = s.discoverAndCacheMCP(ctx, m)
		cancel()
	}
	writeJSON(w, 200, map[string]any{"id": id, "enabled": m.Enabled})
}

func (s *Server) ssCallPaged(w http.ResponseWriter, r *http.Request, tool, parseLabel string, dst any) bool {
	if s.pg(w) == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	cl, err := s.scopeSentryClient(ctx)
	if err != nil {
		writeErr(w, 502, err.Error())
		return false
	}
	defer cl.Close()
	args := map[string]any{"pageIndex": queryInt(r, "page", 1), "pageSize": queryInt(r, "size", 50)}
	if q := r.URL.Query().Get("search"); q != "" {
		args["search"] = q
	}
	text, err := cl.Call(ctx, tool, args)
	if err != nil {
		writeErr(w, 502, tool+" failed: "+err.Error())
		return false
	}
	if err := json.Unmarshal([]byte(text), dst); err != nil {
		writeErr(w, 502, "failed to parse the "+parseLabel+": "+err.Error())
		return false
	}
	return true
}

func (s *Server) syncSSProjects(w http.ResponseWriter, r *http.Request) {
	var env struct {
		Result map[string]json.RawMessage `json:"result"`
		Tag    map[string]int             `json:"tag"`
	}
	if !s.ssCallPaged(w, r, "list_projects_data", "project list", &env) {
		return
	}
	projects := env.Result["All"]
	if len(projects) == 0 {
		projects = json.RawMessage("[]")
	}
	writeJSON(w, 200, map[string]any{"projects": projects, "tag": env.Tag})
}

func (s *Server) syncSSTasks(w http.ResponseWriter, r *http.Request) {
	var env struct {
		List json.RawMessage `json:"list"`
	}
	if !s.ssCallPaged(w, r, "list_tasks", "task list", &env) {
		return
	}
	if len(env.List) == 0 {
		env.List = json.RawMessage("[]")
	}
	writeJSON(w, 200, map[string]any{"tasks": env.List})
}

type ssSyncReq struct {
	Dimension     string   `json:"dimension"`
	Targets       []string `json:"targets"`
	AssetTypes    []string `json:"asset_types"`
	CreateCompany bool     `json:"create_company"`
	PageSize      int      `json:"page_size"`
}

func (s *Server) syncSSRun(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	as, cs := s.assetStore(), s.companyStore()
	if rejectIf(w, as == nil || cs == nil, 503, "database unavailable") {
		return
	}
	var req ssSyncReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	if rejectIf(w, req.Dimension != "project" && req.Dimension != "task", 400, "dimension must be project or task") ||
		rejectIf(w, len(req.Targets) == 0, 400, "targets cannot be empty") {
		return
	}
	if len(req.AssetTypes) == 0 {
		req.AssetTypes = []string{"subdomain", "service", "app"}
	}
	pageSize := req.PageSize
	if pageSize <= 0 || pageSize > 500 {
		pageSize = syncDefaultPage
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	cl, err := s.scopeSentryClient(ctx)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	defer cl.Close()

	synced := map[string]int{"subdomain": 0, "app": 0, "service": 0, "ip": 0}
	var companies, warnings, errs []string
	madeCompany, typeMap := false, map[string]string{"subdomain": "subdomain", "service": "asset", "app": "app"}
	for _, target := range req.Targets {
		filter := map[string]any{req.Dimension: []string{target}}
		if req.Dimension == "project" && req.CreateCompany {
			if name, roots, perr := s.ssProjectMeta(ctx, cl, target); perr != nil {
				warnings = append(warnings, fmt.Sprintf("failed to fetch details of project %s: %v", target, perr))
			} else if name != "" {
				if cid, cerr := cs.UpsertByName(name); cerr != nil {
					warnings = append(warnings, fmt.Sprintf("failed to create company %s: %v", name, cerr))
				} else {
					companies, madeCompany = append(companies, name), true
					if len(roots) > 0 {
						cs.AddScope(cid, roots, "scopesentry:"+name)
					}
				}
			}
		}
		for _, at := range req.AssetTypes {
			ssType, ok := typeMap[at]
			if !ok {
				warnings = append(warnings, "unknown asset type, skipped: "+at)
				continue
			}
			items, truncated, ferr := s.ssPageAll(ctx, cl, ssType, filter, pageSize)
			if ferr != nil {
				errs = append(errs, fmt.Sprintf("%s(%s) fetch failed: %v", at, target, ferr))
				continue
			}
			if truncated {
				warnings = append(warnings, fmt.Sprintf("%s(%s) hit the %d-entry cap, truncated", at, target, syncMaxPerType))
			}
			for _, raw := range items {
				if e := s.ssIngest(as, at, raw, synced); e != "" {
					errs = append(errs, e)
				}
			}
		}
	}
	if madeCompany {
		_ = cs.RecomputeAttribution()
	}
	writeJSON(w, 200, map[string]any{"synced": synced, "companies": companies, "warnings": warnings, "errors": errs})
}

func (s *Server) ssProjectMeta(ctx context.Context, cl *mcphttp.Client, projectID string) (name string, roots []string, err error) {
	text, err := cl.Call(ctx, "get_project", map[string]any{"id": projectID})
	if err != nil {
		return "", nil, err
	}
	var p struct{ Name, Target string }
	if err := json.Unmarshal([]byte(text), &p); err != nil {
		return "", nil, err
	}
	for _, line := range strings.Split(p.Target, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			roots = append(roots, t)
		}
	}
	return p.Name, roots, nil
}

func (s *Server) ssPageAll(ctx context.Context, cl *mcphttp.Client, ssType string, filter map[string]any, pageSize int) (items []json.RawMessage, truncated bool, err error) {
	for page := 1; ; page++ {
		args := map[string]any{"asset_type": ssType, "pageIndex": page, "pageSize": pageSize}
		if len(filter) > 0 {
			args["filter"] = filter
		}
		text, cerr := cl.Call(ctx, "list_assets", args)
		if cerr != nil {
			return items, truncated, cerr
		}
		var env struct{ List []json.RawMessage }
		if uerr := json.Unmarshal([]byte(text), &env); uerr != nil {
			return items, truncated, uerr
		}
		if len(env.List) == 0 {
			break
		}
		items = append(items, env.List...)
		if len(items) >= syncMaxPerType {
			return items[:syncMaxPerType], true, nil
		}
		if len(env.List) < pageSize {
			break
		}
	}
	return items, truncated, nil
}

func (s *Server) ssIngest(as *db.AssetStore, assetType string, raw json.RawMessage, synced map[string]int) string {
	switch assetType {
	case "subdomain":
		var it struct {
			Host, Type string
			Value, IP  []string
		}
		if err := json.Unmarshal(raw, &it); err != nil {
			return "subdomain parse failed: " + err.Error()
		}
		if it.Host == "" {
			return ""
		}
		if _, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: it.Host, RecordType: it.Type, RecordValue: it.Value}); err != nil {
			return "subdomain " + it.Host + ": " + err.Error()
		}
		synced["subdomain"]++
		for _, ip := range it.IP {
			if ip != "" {
				if _, err := as.UpsertIP(db.UpsertIPReq{IP: ip, BoundDomains: []string{it.Host}}); err == nil {
					synced["ip"]++
				}
			}
		}
	case "app":
		var it struct{ Name, Category, Description, ICP string }
		if err := json.Unmarshal(raw, &it); err != nil {
			return "app parse failed: " + err.Error()
		}
		if it.Name == "" {
			return ""
		}
		if _, err := as.UpsertApp(db.UpsertAppReq{Name: it.Name, Category: it.Category, Description: it.Description, ICP: it.ICP}); err != nil {
			return "app " + it.Name + ": " + err.Error()
		}
		synced["app"]++
	case "service":
		var it struct {
			Domain, IP, Port, Service, URL, Title, Icon string
			Status                                      *int
			Products                                    []string
		}
		if err := json.Unmarshal(raw, &it); err != nil {
			return "service parse failed: " + err.Error()
		}
		if it.Service == "http" || it.URL != "" {
			if it.URL == "" {
				return ""
			}
			if _, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{
				URL: it.URL, Technologies: it.Products, StatusCode: it.Status, PageTitle: it.Title, FaviconMMH3: it.Icon, IP: it.IP,
			}); err != nil {
				return "service " + it.URL + ": " + err.Error()
			}
		} else {
			port, _ := strconv.Atoi(it.Port)
			if _, err := as.UpsertOtherService(db.UpsertOtherServiceReq{Domain: it.Domain, IP: it.IP, Port: port, ServiceName: it.Service}); err != nil {
				return "service " + it.IP + ":" + it.Port + ": " + err.Error()
			}
		}
		synced["service"]++
	}
	return ""
}

func queryInt(r *http.Request, key string, def int) int {
	if n, err := strconv.Atoi(r.URL.Query().Get(key)); err == nil && n > 0 {
		return n
	}
	return def
}
