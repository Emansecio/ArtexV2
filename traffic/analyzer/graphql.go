package analyzer

import (
	"bytes"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/traffic"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"
)

var didYouMeanRE = regexp.MustCompile(`Did you mean\s+\\?["']([A-Za-z0-9_]+)\\?["']`)

var privMutationMarkers = []string{
	"admin", "delete", "remove", "role", "grant", "revoke",
	"password", "token", "invite", "billing", "impersonate", "promote", "permission",
}

func isGraphQLExchange(ex traffic.ObservedExchange, reqBody, respBody []byte) bool {
	u, err := url.Parse(ex.URL)
	if err == nil && strings.Contains(strings.ToLower(u.Path), "graphql") {
		return true
	}
	ct := strings.ToLower(ex.ContentType)
	reqCT := strings.ToLower(ex.ReqHeader.Get("Content-Type"))
	if strings.Contains(ct, "graphql") || strings.Contains(reqCT, "graphql") {
		return true
	}
	if len(respBody) > 0 && (bytes.Contains(respBody, []byte(`"__schema"`)) || bytes.Contains(respBody, []byte("Did you mean"))) {
		return true
	}
	return len(reqBody) > 0 && bytes.Contains(reqBody, []byte(`"query"`)) && (bytes.Contains(reqBody, []byte(`"operationName"`)) || bytes.Contains(reqBody, []byte(`"variables"`)))
}

func looksLikeEmbeddedGraphQL(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) < 18 || len(s) > 32*1024 {
		return false
	}
	if !(strings.HasPrefix(s, "query ") || strings.HasPrefix(s, "mutation ") || strings.HasPrefix(s, "query{") || strings.HasPrefix(s, "mutation{")) {
		return false
	}
	return strings.Contains(s, "{") && strings.Contains(s, "}")
}

func analyzeGraphQLExchange(ex traffic.ObservedExchange, tmpl string, reqBody, respBody []byte, isAuth bool) []Signal {
	var signals []Signal
	addSig := func(s Signal) {
		s.TaskID = ex.TaskID
		s.Host = ex.Host
		s.Method = ex.Method
		s.URLTemplate = tmpl
		s.ExchangeID = ex.ID
		signals = append(signals, s)
	}

	// 1. Batching on authenticated GraphQL endpoint.
	trimmedReq := bytes.TrimSpace(reqBody)
	if len(trimmedReq) > 2 && trimmedReq[0] == '[' && isAuth && ex.Status == 200 {
		var batch []map[string]any
		if json.Unmarshal(trimmedReq, &batch) == nil && len(batch) >= 2 {
			addSig(Signal{
				RuleID:          "graphql_batching_enabled",
				Category:        "graphql",
				Severity:        SeverityMedium,
				Title:           "GraphQL array batching enabled on authenticated endpoint",
				Detail:          "Endpoint accepted batched GraphQL JSON arrays; verify rate limiting and credential-stuffing / OTP brute-force controls.",
				EvidencePreview: "batch_size=" + itoaSmall(len(batch)),
			})
		}
	}

	// 2. Parse live GraphQL query AST if present.
	if qStr := extractGraphQLQueryString(trimmedReq); qStr != "" {
		if sig, ok := parseGraphQLOperationSignal(ex, tmpl, qStr, "live"); ok {
			addSig(sig)
		}
	}

	// 3. Introspection schema exposure (`data.__schema`).
	if len(respBody) > 0 && bytes.Contains(respBody, []byte(`"__schema"`)) {
		if privMutations, idQueries := parseGraphQLIntrospection(respBody); len(privMutations) > 0 || len(idQueries) > 0 {
			var parts []string
			if len(privMutations) > 0 {
				parts = append(parts, "mutations="+strings.Join(privMutations, ","))
			}
			if len(idQueries) > 0 {
				parts = append(parts, "id_resolvers="+strings.Join(idQueries, ","))
			}
			addSig(Signal{
				RuleID:          "graphql_introspection_exposed",
				Category:        "graphql",
				Severity:        SeverityMedium,
				Title:           "GraphQL introspection exposed with sensitive schema surface",
				Detail:          "__schema response discloses mutations and/or ID-taking resolvers; inspect authorization boundaries on returned operations.",
				EvidencePreview: truncateStr(strings.Join(parts, " | "), 200),
				Metadata:        map[string]any{"mutations": privMutations, "id_resolvers": idQueries},
			})
		} else {
			addSig(Signal{
				RuleID:          "graphql_introspection_exposed",
				Category:        "graphql",
				Severity:        SeverityMedium,
				Title:           "GraphQL introspection enabled (__schema)",
				Detail:          "Endpoint returned __schema metadata; review exposed queries and mutations for authorization gaps.",
				EvidencePreview: "__schema response captured",
			})
		}
	}

	// 4. Passive GraphQL field suggestion leak (`Did you mean "..."?`).
	if len(respBody) > 0 && bytes.Contains(respBody, []byte("Did you mean")) {
		matches := didYouMeanRE.FindAllStringSubmatch(string(respBody), 8)
		if len(matches) > 0 {
			var fields []string
			seen := map[string]bool{}
			for _, m := range matches {
				if len(m) >= 2 && !seen[m[1]] {
					seen[m[1]] = true
					fields = append(fields, m[1])
				}
			}
			addSig(Signal{
				RuleID:          "graphql_field_suggestions",
				Category:        "graphql",
				Severity:        SeverityLow,
				Title:           "GraphQL error suggestions leak hidden schema fields",
				Detail:          "Endpoint returns Did-you-mean schema hints on invalid fields, enabling blind schema reconstruction.",
				EvidencePreview: "suggested=" + strings.Join(fields, ","),
			})
		}
	}

	return signals
}

func extractGraphQLQueryString(reqBody []byte) string {
	if len(reqBody) == 0 {
		return ""
	}
	if reqBody[0] == '{' {
		var payload struct {
			Query string `json:"query"`
		}
		if json.Unmarshal(reqBody, &payload) == nil && payload.Query != "" {
			return payload.Query
		}
	} else if reqBody[0] == '[' {
		var batch []struct {
			Query string `json:"query"`
		}
		if json.Unmarshal(reqBody, &batch) == nil && len(batch) > 0 {
			return batch[0].Query
		}
	} else if looksLikeEmbeddedGraphQL(string(reqBody)) {
		return string(reqBody)
	}
	return ""
}

func parseGraphQLOperationSignal(ex traffic.ObservedExchange, tmpl, queryStr, source string) (Signal, bool) {
	doc, err := parser.ParseQuery(&ast.Source{Input: queryStr})
	if err != nil || doc == nil {
		return Signal{}, false
	}
	var priv []string
	var idFields []string
	for _, op := range doc.Operations {
		for _, sel := range op.SelectionSet {
			f, ok := sel.(*ast.Field)
			if !ok {
				continue
			}
			low := strings.ToLower(f.Name)
			if op.Operation == ast.Mutation {
				for _, m := range privMutationMarkers {
					if strings.Contains(low, m) {
						priv = append(priv, f.Name)
						break
					}
				}
			}
			for _, arg := range f.Arguments {
				argLow := strings.ToLower(arg.Name)
				if argLow == "id" || strings.HasSuffix(argLow, "id") || strings.Contains(argLow, "user") || strings.Contains(argLow, "org") {
					idFields = append(idFields, f.Name+"("+arg.Name+")")
					break
				}
			}
		}
	}
	if len(priv) == 0 && len(idFields) == 0 {
		return Signal{}, false
	}
	preview := "source=" + source
	if len(priv) > 0 {
		preview += " mutations=" + strings.Join(priv, ",")
	}
	if len(idFields) > 0 {
		preview += " id_ops=" + strings.Join(idFields, ",")
	}
	sev := SeverityLow
	if len(priv) > 0 {
		sev = SeverityMedium
	}
	return Signal{
		TaskID:          ex.TaskID,
		RuleID:          "graphql_sensitive_operation_discovered",
		Category:        "graphql",
		Severity:        sev,
		Host:            ex.Host,
		Method:          ex.Method,
		URLTemplate:     tmpl,
		Title:           "GraphQL operation with ID resolver or privileged mutation discovered",
		Detail:          "Parsed GraphQL query AST reveals operations targeting object IDs or privileged mutations.",
		EvidencePreview: truncateStr(preview, 200),
		ExchangeID:      ex.ID,
	}, true
}

func parseGraphQLIntrospection(respBody []byte) (privMutations []string, idResolvers []string) {
	var env struct {
		Data struct {
			Schema struct {
				MutationType *struct {
					Name string `json:"name"`
				} `json:"mutationType"`
				Types []struct {
					Name   string `json:"name"`
					Fields []struct {
						Name string `json:"name"`
						Args []struct {
							Name string `json:"name"`
						} `json:"args"`
					} `json:"fields"`
				} `json:"types"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if json.Unmarshal(respBody, &env) != nil {
		return nil, nil
	}
	mutName := "Mutation"
	if env.Data.Schema.MutationType != nil && env.Data.Schema.MutationType.Name != "" {
		mutName = env.Data.Schema.MutationType.Name
	}
	for _, t := range env.Data.Schema.Types {
		if strings.HasPrefix(t.Name, "__") {
			continue
		}
		isMut := strings.EqualFold(t.Name, mutName)
		for _, f := range t.Fields {
			low := strings.ToLower(f.Name)
			if isMut {
				for _, m := range privMutationMarkers {
					if strings.Contains(low, m) && len(privMutations) < 8 {
						privMutations = append(privMutations, f.Name)
						break
					}
				}
			}
			for _, arg := range f.Args {
				al := strings.ToLower(arg.Name)
				if (al == "id" || strings.HasSuffix(al, "id")) && len(idResolvers) < 8 {
					idResolvers = append(idResolvers, t.Name+"."+f.Name+"("+arg.Name+")")
					break
				}
			}
		}
	}
	return privMutations, idResolvers
}

func itoaSmall(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
