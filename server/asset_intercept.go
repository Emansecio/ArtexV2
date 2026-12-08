package server

import (
	"fmt"
	"net"
	"net/http"
	"strings"
)

// Global asset blocklist rule CRUD (exact/fuzzy domain·ip·url + CIDR).

func (s *Server) assetInterceptListRules(w http.ResponseWriter, _ *http.Request) {
	if pg := s.pg(w); pg != nil {
		rules, err := pg.ListAssetInterceptRules()
		writeSliceKey(w, "rules", rules, err)
	}
}

func (s *Server) assetInterceptCreateRule(w http.ResponseWriter, r *http.Request) {
	if pg, req, ok := pgDecode[assetInterceptRuleReq](s, w, r, 0); ok && !checkStatusErr(w, 400, validateAssetInterceptRuleReq(&req)) {
		rule, err := pg.CreateAssetInterceptRule(req.Kind, req.Pattern, req.Note, req.Enabled)
		writeJSONOrErr(w, 200, rule, err)
	}
}

func (s *Server) assetInterceptUpdateRule(w http.ResponseWriter, r *http.Request) {
	if pg, id, req, ok := pgIDDecode[assetInterceptRuleReq](s, w, r, "id", "bad rule id", false, 0); ok && !checkStatusErr(w, 400, validateAssetInterceptRuleReq(&req)) {
		rule, err := pg.UpdateAssetInterceptRule(id, req.Kind, req.Pattern, req.Note, req.Enabled)
		writeJSONOrErr(w, 200, rule, err)
	}
}

func (s *Server) assetInterceptDeleteRule(w http.ResponseWriter, r *http.Request) {
	if pg, id, ok := s.pgAndID(w, r, "id", "bad rule id", false); ok {
		writeJSONOrErr(w, 200, map[string]any{"deleted": id}, pg.DeleteAssetInterceptRule(id))
	}
}

func (s *Server) assetInterceptToggleRule(w http.ResponseWriter, r *http.Request) {
	if pg, id, req, ok := pgIDDecode[toggleEnabledReq](s, w, r, "id", "bad rule id", false, 0); ok {
		writeJSONOrErr(w, 200, map[string]any{"ok": true, "enabled": req.Enabled}, pg.ToggleAssetInterceptRule(id, req.Enabled))
	}
}

type assetInterceptRuleReq struct {
	Enabled bool   `json:"enabled"`
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
	Note    string `json:"note"`
}

func validateAssetInterceptRuleReq(req *assetInterceptRuleReq) error {
	if req.Pattern = strings.TrimSpace(req.Pattern); req.Pattern == "" {
		return fmt.Errorf("pattern cannot be empty")
	}
	switch req.Kind {
	case "exact_domain", "exact_url", "fuzzy_domain", "fuzzy_ip", "fuzzy_url":
	case "exact_ip":
		if net.ParseIP(req.Pattern) == nil {
			return fmt.Errorf("exact_ip is not a valid IP address: %s", req.Pattern)
		}
	case "cidr":
		if _, _, err := net.ParseCIDR(req.Pattern); err != nil {
			return fmt.Errorf("cidr is not a valid network (e.g. 192.168.0.0/16): %s", req.Pattern)
		}
	default:
		return fmt.Errorf("invalid kind: %s", req.Kind)
	}
	return nil
}
