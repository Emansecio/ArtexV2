package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

type companyScopeInputs []db.ScopeInput

const (
	maxCompanyMutationBodyBytes = 2 << 20
	defaultAssetPageSize        = 50
	maxAssetPageSize            = 200
)

func (items *companyScopeInputs) UnmarshalJSON(data []byte) error {
	var rawItems []json.RawMessage
	if err := json.Unmarshal(data, &rawItems); err != nil {
		return err
	}
	out := make([]db.ScopeInput, 0, len(rawItems))
	for i, raw := range rawItems {
		var legacy string
		if json.Unmarshal(raw, &legacy) == nil {
			out = append(out, db.ScopeInput{Value: legacy})
			continue
		}
		var structured db.ScopeInput
		if err := json.Unmarshal(raw, &structured); err != nil {
			return fmt.Errorf("scope[%d] must be a string or {kind,value}", i)
		}
		out = append(out, structured)
	}
	*items = out
	return nil
}

func (s *Server) assetStore() *db.AssetStore {
	if s.m.pg == nil {
		return nil
	}
	return s.m.pg.Assets()
}
func (s *Server) companyStore() *db.CompanyStore {
	if s.m.pg == nil {
		return nil
	}
	return s.m.pg.Companies()
}
func (s *Server) requireCompanyStore(w http.ResponseWriter) *db.CompanyStore {
	cs := s.companyStore()
	checkCond(w, 503, cs == nil, "database unavailable")
	return cs
}
func (s *Server) requireAssetStore(w http.ResponseWriter) *db.AssetStore {
	as := s.assetStore()
	checkCond(w, 503, as == nil, "database unavailable")
	return as
}
func writeCompanyMutationErr(w http.ResponseWriter, err error) {
	var validationErr *db.CompanyScopeValidationError
	if errors.As(err, &validationErr) {
		writeErr(w, 400, validationErr.Error())
		return
	}
	writeMappedErr(w, err, 500, errRule{db.ErrCompanyNameConflict, 409, "Company name already exists"}, errRule{db.ErrCompanyNotFound, 404, "company not found"})
}

func (s *Server) listCompanies(w http.ResponseWriter, _ *http.Request) {
	if cs := s.requireCompanyStore(w); cs != nil {
		companies, err := cs.ListCompanies()
		writeJSONOrErr(w, 200, companies, err)
	}
}

func (s *Server) createCompany(w http.ResponseWriter, r *http.Request) {
	if cs := s.requireCompanyStore(w); cs != nil {
		if req, ok := decodeJSON[struct {
			Name  string             `json:"name"`
			Logo  string             `json:"logo"`
			Scope companyScopeInputs `json:"scope"`
		}](w, r, maxCompanyMutationBodyBytes); ok {
			req.Name = strings.TrimSpace(req.Name)
			if checkCond(w, 400, req.Name == "", "name required") || checkStatusErr(w, 400, db.ValidateCompanyScopeInputBounds(req.Scope)) {
				return
			}
			id, added, skipped, invalid, scopeErrs, err := cs.CreateCompanyWithScope(req.Name, req.Logo, req.Scope, "api")
			if err != nil {
				writeCompanyMutationErr(w, err)
				return
			}
			out := map[string]any{"id": id, "created": true, "scope_added": added, "scope_skipped": skipped, "scope_invalid": invalid}
			if len(scopeErrs) > 0 {
				out["scope_errors"] = scopeErrs
			}
			writeJSON(w, 201, out)
		}
	}
}

func (s *Server) getCompany(w http.ResponseWriter, r *http.Request) {
	if cs := s.requireCompanyStore(w); cs != nil {
		if id, ok := pathInt(r, "id"); !checkCond(w, 400, !ok, "invalid id") {
			if c, err := cs.GetCompany(id); checkFound(w, c, err, "company not found") {
				scope, err := cs.GetScope(id)
				writeJSONOrErr(w, 200, map[string]any{"company": c, "scope": scope}, err)
			}
		}
	}
}

func (s *Server) addCompanyScope(w http.ResponseWriter, r *http.Request) {
	cs := s.requireCompanyStore(w)
	if cs == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if checkCond(w, 400, !ok, "invalid company id") {
		return
	}
	req, ok := decodeJSON[struct {
		Scope  companyScopeInputs `json:"scope"`
		Reason string             `json:"reason"`
		Reset  bool               `json:"reset"`
	}](w, r, maxCompanyMutationBodyBytes)
	if !ok || checkStatusErr(w, 400, db.ValidateCompanyScopeInputBounds(req.Scope)) {
		return
	}
	var added, skipped, invalid int
	var errs []string
	var err error
	if req.Reset {
		added, invalid, errs, err = cs.UpdateScopeInputsChecked(id, req.Scope, req.Reason)
	} else {
		added, skipped, invalid, errs, err = cs.AddScopeInputsChecked(id, req.Scope, req.Reason)
	}
	if err != nil {
		writeCompanyMutationErr(w, err)
		return
	}
	out := map[string]any{"added": added, "skipped": skipped, "invalid": invalid}
	if len(errs) > 0 {
		out["errors"] = errs
	}
	if warning, err := cs.MalformedIPAssetWarning(); err == nil && warning != "" {
		out["warnings"] = []string{warning}
	}
	writeJSON(w, 200, out)
}

func (s *Server) deleteCompany(w http.ResponseWriter, r *http.Request) {
	cs := s.requireCompanyStore(w)
	if cs == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if checkCond(w, 400, !ok, "invalid id") {
		return
	}
	var req struct {
		DeleteAssets bool `json:"delete_assets"`
	}
	// Optional body; empty body is accepted, malformed or trailing JSON is rejected.
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&req); err != nil {
		if !errors.Is(err, io.EOF) {
			writeErr(w, 400, "invalid JSON: "+err.Error())
			return
		}
	} else {
		var trailing any
		if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
			msg := "invalid JSON: multiple values"
			if err != nil {
				msg = "invalid JSON: " + err.Error()
			}
			writeErr(w, 400, msg)
			return
		}
	}
	if assetsDeleted, err := s.m.DeleteCompanyWithAssets(id, req.DeleteAssets); err != nil {
		writeCompanyMutationErr(w, err)
	} else {
		writeJSON(w, 200, map[string]any{"deleted": 1, "assets_deleted": assetsDeleted})
	}
}

func (s *Server) reattribute(w http.ResponseWriter, _ *http.Request) {
	if cs := s.requireCompanyStore(w); cs != nil {
		writeOKOrErr(w, cs.RecomputeAttribution())
	}
}

func (s *Server) listAssets(w http.ResponseWriter, r *http.Request) {
	as := s.requireAssetStore(w)
	if as == nil {
		return
	}
	q := r.URL.Query()
	typ, limit := q.Get("type"), atoiDefault(q.Get("limit"), 0)
	if limit <= 0 {
		limit = defaultAssetPageSize
	}
	limit, offset := min(limit, maxAssetPageSize), max(atoiDefault(q.Get("offset"), 0), 0)
	queryPage := func(countFn func() (int, error), fetchFn func() ([]*db.Asset, error)) ([]*db.Asset, int, error) {
		total, err := countFn()
		if err != nil || offset >= total {
			return []*db.Asset{}, total, err
		}
		rows, err := fetchFn()
		return rows, total, err
	}
	var assets []*db.Asset
	var total int
	var err error
	taskID, _ := strconv.ParseInt(q.Get("task_id"), 10, 64)
	if dsl := q.Get("dsl"); dsl != "" {
		if checkStatusErr(w, 400, db.ValidateDSL(dsl)) {
			return
		}
		assets, total, err = queryPage(func() (int, error) { return as.CountDSL(dsl, typ, taskID) }, func() ([]*db.Asset, error) { return as.QueryDSL(dsl, typ, taskID, limit, offset) })
	} else if companyID, _ := strconv.ParseInt(q.Get("company_id"), 10, 64); companyID > 0 {
		assets, total, err = queryPage(func() (int, error) { return as.CountByCompany(companyID, typ) }, func() ([]*db.Asset, error) { return as.QueryByCompany(companyID, typ, limit, offset) })
	} else if taskID > 0 {
		assets, total, err = queryPage(func() (int, error) { return as.CountByTask(taskID, typ) }, func() ([]*db.Asset, error) { return as.QueryByTask(taskID, typ, limit, offset) })
	} else {
		typ = firstNonEmpty(typ, "root_domain")
		assets, total, err = queryPage(func() (int, error) { return as.CountByType(typ) }, func() ([]*db.Asset, error) { return as.QueryByType(typ, limit, offset) })
	}
	writeJSONOrErr(w, 200, map[string]any{"count": len(assets), "total": total, "assets": assets}, err)
}

func (s *Server) assetCounts(w http.ResponseWriter, r *http.Request) {
	if as := s.requireAssetStore(w); as != nil {
		if taskID, _ := strconv.ParseInt(r.URL.Query().Get("task_id"), 10, 64); taskID > 0 {
			counts, err := as.CountsByTypeForTask(taskID)
			writeJSONOrErr(w, 200, counts, err)
		} else {
			counts, err := as.CountsByType()
			writeJSONOrErr(w, 200, counts, err)
		}
	}
}

func (s *Server) deleteAssets(w http.ResponseWriter, r *http.Request) {
	if as := s.requireAssetStore(w); as != nil {
		if req, ok := decodeJSON[struct {
			IDs []int64 `json:"ids"`
		}](w, r, 0); ok && !checkCond(w, 400, len(req.IDs) == 0, "ids required") {
			deleted, err := as.DeleteByIDs(req.IDs)
			writeJSONOrErr(w, 200, map[string]any{"deleted": deleted}, err)
		}
	}
}

func (s *Server) insertAssets(w http.ResponseWriter, r *http.Request) {
	as := s.requireAssetStore(w)
	if as == nil {
		return
	}
	req, ok := decodeJSON[struct {
		TaskID int64 `json:"task_id"`
		Assets []struct {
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
			URL           string           `json:"url"`
			Technologies  []string         `json:"technologies"`
			StatusCode    *int             `json:"status_code"`
			ContentLength *int64           `json:"content_length"`
			PageTitle     string           `json:"page_title"`
			FaviconMMH3   string           `json:"favicon_mmh3"`
			Auth          []map[string]any `json:"auth"`
			ServiceIP     string           `json:"service_ip"`
			Port          int              `json:"port"`
			ServiceName   string           `json:"service_name"`
			Method        string           `json:"method"`
			Params        []map[string]any `json:"params"`
		} `json:"assets"`
	}](w, r, 0)
	if !ok {
		return
	}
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
	for i, a := range req.Assets {
		svcIP := firstNonEmpty(a.ServiceIP, a.IP)
		var id int64
		var err error
		switch a.Type {
		case "root_domain":
			id, err = as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: a.Domain, ICP: a.ICP, TaskID: req.TaskID})
		case "ip":
			id, err = as.UpsertIP(db.UpsertIPReq{IP: a.IP, BoundDomains: a.BoundDomains, OpenPorts: a.OpenPorts, TaskID: req.TaskID})
		case "subdomain":
			id, err = as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: a.Domain, RecordType: a.RecordType, RecordValue: a.RecordValue, ICP: a.ICP, TaskID: req.TaskID})
		case "app":
			id, err = as.UpsertApp(db.UpsertAppReq{Name: a.AppName, BundleID: a.BundleID, Category: a.Category, Description: a.Description, ICP: a.AppICP, TaskID: req.TaskID})
		case "service":
			if a.URL != "" {
				id, err = as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: a.URL, Technologies: a.Technologies, StatusCode: a.StatusCode, ContentLength: a.ContentLength, PageTitle: a.PageTitle, FaviconMMH3: a.FaviconMMH3, Auth: a.Auth, IP: svcIP, TaskID: req.TaskID})
			} else {
				id, err = as.UpsertOtherService(db.UpsertOtherServiceReq{Domain: a.Domain, IP: a.IP, Port: a.Port, ServiceName: a.ServiceName, Auth: a.Auth, TaskID: req.TaskID})
			}
		case "endpoint":
			id, err = as.UpsertEndpoint(db.UpsertEndpointReq{URL: a.URL, Method: a.Method, Params: a.Params, IP: svcIP, TaskID: req.TaskID})
		default:
			errs = append(errs, errEntry{i, "unknown type: " + a.Type})
			continue
		}
		if err != nil {
			errs = append(errs, errEntry{i, err.Error()})
			continue
		}
		if req.TaskID > 0 {
			_ = as.SetTaskAssetSource(req.TaskID, id, "api", "registered via the asset API", nil)
		}
		results = append(results, result{i, id, a.Type})
	}
	writeJSON(w, 200, map[string]any{"results": results, "errors": errs})
}
