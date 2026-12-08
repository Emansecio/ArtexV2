package analyzer

import (
	"bytes"
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/traffic"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"
)

var (
	didYouMeanRE        = regexp.MustCompile(`Did you mean\s+\\?["']([A-Za-z0-9_]+)\\?["']`)
	privMutationMarkers = []string{"admin", "delete", "remove", "role", "grant", "revoke", "password", "token", "invite", "billing", "impersonate", "promote", "permission"}
)

func isGraphQLExchange(ex traffic.ObservedExchange, reqBody, respBody []byte) bool {
	if u, err := url.Parse(ex.URL); err == nil && strings.Contains(strings.ToLower(u.Path), "graphql") {
		return true
	}
	if strings.Contains(strings.ToLower(ex.ContentType), "graphql") || strings.Contains(strings.ToLower(ex.ReqHeader.Get("Content-Type")), "graphql") {
		return true
	}
	if len(respBody) > 0 && (bytes.Contains(respBody, []byte(`"__schema"`)) || bytes.Contains(respBody, []byte("Did you mean"))) {
		return true
	}
	return len(reqBody) > 0 && bytes.Contains(reqBody, []byte(`"query"`)) && (bytes.Contains(reqBody, []byte(`"operationName"`)) || bytes.Contains(reqBody, []byte(`"variables"`)))
}

func looksLikeEmbeddedGraphQL(s string) bool {
	s = strings.TrimSpace(s)
	return len(s) >= 18 && len(s) <= 32*1024 &&
		(strings.HasPrefix(s, "query ") || strings.HasPrefix(s, "mutation ") || strings.HasPrefix(s, "query{") || strings.HasPrefix(s, "mutation{")) &&
		strings.Contains(s, "{") && strings.Contains(s, "}")
}

func analyzeGraphQLExchange(ex traffic.ObservedExchange, tmpl string, reqBody, respBody []byte, isAuth bool) (signals []Signal) {
	addSig := func(ruleID string, sev Severity, title, detail, preview string, meta map[string]any) {
		signals = append(signals, newSignal(ex, tmpl, ruleID, "graphql", sev, title, detail, preview, meta))
	}
	trimmedReq := bytes.TrimSpace(reqBody)
	if len(trimmedReq) > 2 && trimmedReq[0] == '[' && isAuth && ex.Status == 200 {
		var batch []map[string]any
		if json.Unmarshal(trimmedReq, &batch) == nil && len(batch) >= 2 {
			addSig("graphql_batching_enabled", SeverityMedium,
				"GraphQL array batching enabled on authenticated endpoint",
				"Endpoint accepted batched GraphQL JSON arrays; verify rate limiting and credential-stuffing / OTP brute-force controls.",
				"batch_size="+strconv.Itoa(len(batch)), nil)
		}
	}
	if qStr := extractGraphQLQueryString(trimmedReq); qStr != "" {
		if sig, ok := parseGraphQLOperationSignal(ex, tmpl, qStr, "live"); ok {
			signals = append(signals, sig)
		}
	}
	if len(respBody) > 0 && bytes.Contains(respBody, []byte(`"__schema"`)) {
		if privMutations, idQueries := parseGraphQLIntrospection(respBody); len(privMutations) > 0 || len(idQueries) > 0 {
			var parts []string
			if len(privMutations) > 0 {
				parts = append(parts, "mutations="+strings.Join(privMutations, ","))
			}
			if len(idQueries) > 0 {
				parts = append(parts, "id_resolvers="+strings.Join(idQueries, ","))
			}
			addSig("graphql_introspection_exposed", SeverityMedium,
				"GraphQL introspection exposed with sensitive schema surface",
				"__schema response discloses mutations and/or ID-taking resolvers; inspect authorization boundaries on returned operations.",
				truncateStr(strings.Join(parts, " | "), 200),
				map[string]any{"mutations": privMutations, "id_resolvers": idQueries})
		} else {
			addSig("graphql_introspection_exposed", SeverityMedium,
				"GraphQL introspection enabled (__schema)",
				"Endpoint returned __schema metadata; review exposed queries and mutations for authorization gaps.",
				"__schema response captured", nil)
		}
	}
	if len(respBody) > 0 && bytes.Contains(respBody, []byte("Did you mean")) {
		if matches := didYouMeanRE.FindAllStringSubmatch(string(respBody), 8); len(matches) > 0 {
			seen, fields := map[string]bool{}, []string{}
			for _, m := range matches {
				if len(m) >= 2 && !seen[m[1]] {
					seen[m[1]] = true
					fields = append(fields, m[1])
				}
			}
			addSig("graphql_field_suggestions", SeverityLow,
				"GraphQL error suggestions leak hidden schema fields",
				"Endpoint returns Did-you-mean schema hints on invalid fields, enabling blind schema reconstruction.",
				"suggested="+strings.Join(fields, ","), nil)
		}
	}
	return signals
}

func extractGraphQLQueryString(reqBody []byte) string {
	if len(reqBody) == 0 {
		return ""
	}
	switch reqBody[0] {
	case '{':
		var p struct {
			Query string `json:"query"`
		}
		if json.Unmarshal(reqBody, &p) == nil {
			return p.Query
		}
	case '[':
		var b []struct {
			Query string `json:"query"`
		}
		if json.Unmarshal(reqBody, &b) == nil && len(b) > 0 {
			return b[0].Query
		}
	default:
		if looksLikeEmbeddedGraphQL(string(reqBody)) {
			return string(reqBody)
		}
	}
	return ""
}

func isPrivMutation(name string) bool {
	return hasAnySubstr(strings.ToLower(name), privMutationMarkers)
}

func parseGraphQLOperationSignal(ex traffic.ObservedExchange, tmpl, queryStr, source string) (Signal, bool) {
	doc, err := parser.ParseQuery(&ast.Source{Input: queryStr})
	if err != nil || doc == nil {
		return Signal{}, false
	}
	var priv, idFields []string
	for _, op := range doc.Operations {
		for _, sel := range op.SelectionSet {
			f, ok := sel.(*ast.Field)
			if !ok {
				continue
			}
			if op.Operation == ast.Mutation && isPrivMutation(f.Name) {
				priv = append(priv, f.Name)
			}
			for _, arg := range f.Arguments {
				al := strings.ToLower(arg.Name)
				if al == "id" || strings.HasSuffix(al, "id") || strings.Contains(al, "user") || strings.Contains(al, "org") {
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
	return newSignal(ex, tmpl, "graphql_sensitive_operation_discovered", "graphql", sev,
		"GraphQL operation with ID resolver or privileged mutation discovered",
		"Parsed GraphQL query AST reveals operations targeting object IDs or privileged mutations.",
		truncateStr(preview, 200), nil), true
}

func parseGraphQLIntrospection(respBody []byte) (privMutations, idResolvers []string) {
	var env struct {
		Data struct {
			Schema struct {
				MutationType *struct{ Name string } `json:"mutationType"`
				Types        []struct {
					Name   string `json:"name"`
					Fields []struct {
						Name string                  `json:"name"`
						Args []struct{ Name string } `json:"args"`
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
			if isMut && len(privMutations) < 8 && isPrivMutation(f.Name) {
				privMutations = append(privMutations, f.Name)
			}
			for _, arg := range f.Args {
				if al := strings.ToLower(arg.Name); (al == "id" || strings.HasSuffix(al, "id")) && len(idResolvers) < 8 {
					idResolvers = append(idResolvers, t.Name+"."+f.Name+"("+arg.Name+")")
					break
				}
			}
		}
	}
	return privMutations, idResolvers
}
