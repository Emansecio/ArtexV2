package analyzer

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/traffic"
)

var (
	streamPrivMarkers = []string{
		"admin", "is_admin", "isadmin", "role", "roles", "permission", "permissions",
		"impersonate", "delete_user", "grant", "superuser", "privilege",
	}
	streamIDKeys = []string{
		"user_id", "userid", "account_id", "accountid", "tenant_id", "tenantid",
		"order_id", "orderid", "org_id", "orgid", "customer_id", "invoice_id",
	}
)

// analyzeStreamFrame inspects sampled WS/SSE text or JSON frames for leaked
// secrets, privileged operations, and IDOR-relevant object identifier keys.
func analyzeStreamFrame(ex traffic.ObservedExchange, tmpl string, payload []byte) []Signal {
	if len(payload) == 0 {
		return nil
	}
	var sigs []Signal
	for _, s := range stampSignals(ex, tmpl, scanSecrets(payload, true)) {
		s.RuleID = "stream_secret_leak"
		s.Category = "stream"
		s.Severity = SeverityHigh
		sigs = append(sigs, s)
	}

	var obj map[string]any
	if json.Unmarshal(payload, &obj) != nil || len(obj) == 0 {
		return sigs
	}

	privHits := map[string]bool{}
	idHits := map[string]bool{}
	walkStreamJSON(obj, 0, privHits, idHits)

	if len(privHits) > 0 {
		keys := mapKeysSorted(privHits, 8)
		sigs = append(sigs, newSignal(ex, tmpl, "stream_privileged_op", "stream", SeverityMedium,
			"Stream frame references privileged operation/role fields ("+strings.Join(keys, ", ")+")",
			"WebSocket/SSE message carries privileged fields or role metadata; test authorization on stream actions.",
			"keys="+strings.Join(keys, ","), map[string]any{"keys": keys, "stream_method": ex.Method}))
	}
	if len(idHits) > 0 {
		keys := mapKeysSorted(idHits, 8)
		sigs = append(sigs, newSignal(ex, tmpl, "stream_idor_surface", "stream", SeverityLow,
			"Stream frame exposes object identifier fields ("+strings.Join(keys, ", ")+")",
			"WebSocket/SSE message includes object IDs suitable for cross-tenant/IDOR testing.",
			"ids="+strings.Join(keys, ","), map[string]any{"id_keys": keys, "stream_method": ex.Method}))
	}
	return sigs
}

func walkStreamJSON(v any, depth int, privHits, idHits map[string]bool) {
	if depth > 4 || v == nil {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			low := strings.ToLower(k)
			for _, m := range streamPrivMarkers {
				if low == m || strings.Contains(low, m) {
					privHits[k] = true
					break
				}
			}
			for _, idK := range streamIDKeys {
				if low == idK {
					idHits[k] = true
					break
				}
			}
			walkStreamJSON(x[k], depth+1, privHits, idHits)
		}
	case []any:
		limit := min(len(x), 8)
		for i := range limit {
			walkStreamJSON(x[i], depth+1, privHits, idHits)
		}
	}
}
