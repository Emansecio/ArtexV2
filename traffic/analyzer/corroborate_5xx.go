package analyzer

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

const maxCorroborateBodyBytes = 64 * 1024

type dbmsErrorRule struct {
	dbms    string
	label   string
	pattern *regexp.Regexp
}

var strictDBMSErrorRules = []dbmsErrorRule{
	{
		dbms:    "mysql",
		label:   "MySQL syntax or driver error",
		pattern: regexp.MustCompile(`(?i)(you have an error in your sql syntax|warning:\s*mysqli?_[a-z_]+|com\.mysql\.jdbc\.exceptions|mysql_fetch_[a-z_]+\(\)|mariadb server version for the right syntax|unknown column '[^']{1,64}' in '(?:field list|where clause|order clause)')`),
	},
	{
		dbms:    "postgres",
		label:   "PostgreSQL syntax or driver error",
		pattern: regexp.MustCompile(`(?i)(pg_query\(\):|pg_exec\(\):|org\.postgresql\.util\.psqlexception|pg::syntaxerror|unterminated quoted string at or near|syntax error at or near "[^"]{0,64}"|invalid input syntax for type\s+[a-z0-9_]+)`),
	},
	{
		dbms:    "mssql",
		label:   "MSSQL/ODBC syntax or driver error",
		pattern: regexp.MustCompile(`(?i)(microsoft ole db provider for sql server|\[microsoft\]\[odbc sql server driver\]|unclosed quotation mark after the character string|incorrect syntax near '[^']{0,64}'|system\.data\.sqlclient\.sqlexception)`),
	},
	{
		dbms:    "oracle",
		label:   "Oracle ORA database error",
		pattern: regexp.MustCompile(`(?i)(\bORA-\d{4,5}\b|quoted string not properly terminated|oracle\.jdbc\.driver)`),
	},
	{
		dbms:    "sqlite",
		label:   "SQLite database error",
		pattern: regexp.MustCompile(`(?i)(sqlite3\.operationalerror|sqlite3::sqlexception|sqlite_error|unrecognized token:\s*"|near "[^"]{0,64}": syntax error|sqlstate\[hy000\]: general error:\s*1\b)`),
	},
	{
		dbms:    "sqlstate",
		label:   "SQLSTATE/JDBC database exception",
		pattern: regexp.MustCompile(`(?i)(\bSQLSTATE\[[0-9A-Za-z]{5}\]|java\.sql\.sql(?:syntaxerror)?exception|pdoexception:\s*sqlstate)`),
	},
}

// AnalyzeActive5xxDBMSError inspects active replay/fuzz 5xx responses for strict,
// non-reflected DBMS error signatures, returning a sqli_5xx_corroboration Result.
func AnalyzeActive5xxDBMSError(ex traffic.ObservedExchange) (Result, bool) {
	if !ex.IsReplay || ex.Status < 500 || len(ex.RespBody) == 0 {
		return Result{}, false
	}

	respBody := decodeLimitedBody(ex.RespBody, ex.RespHeader.Get("Content-Encoding"), maxCorroborateBodyBytes)
	if len(respBody) == 0 {
		return Result{}, false
	}
	reqBody := decodeLimitedBody(ex.ReqBody, ex.ReqHeader.Get("Content-Encoding"), maxCorroborateBodyBytes)
	reqSurfaces := collectNormalizedRequestSurfaces(ex, reqBody)

	bodyText := string(respBody)
	rawPath := "/"
	if u, err := url.Parse(ex.URL); err == nil && u.EscapedPath() != "" {
		rawPath = u.EscapedPath()
	}
	tmpl := db.TemplatePath(rawPath)

	var sigs []Signal
	seenDBMS := make(map[string]bool)
	for _, rule := range strictDBMSErrorRules {
		if seenDBMS[rule.dbms] {
			continue
		}
		matches := rule.pattern.FindAllStringIndex(bodyText, 4)
		for _, loc := range matches {
			matched := strings.TrimSpace(bodyText[loc[0]:loc[1]])
			if matched == "" || isReflectedInRequest(matched, reqSurfaces) {
				continue
			}
			seenDBMS[rule.dbms] = true
			preview := excerptAround(respBody, []byte(matched), 160)
			sigs = append(sigs, newSignal(
				ex,
				tmpl,
				"active_5xx_dbms_error_"+rule.dbms,
				"sqli_5xx_corroboration",
				SeverityHigh,
				rule.label+" on active probe",
				"Active probe received HTTP 5xx containing a non-reflected "+rule.dbms+" error signature.",
				preview,
				map[string]any{
					"dbms":         rule.dbms,
					"status":       ex.Status,
					"source_tool":  ex.SourceTool,
					"url_template": tmpl,
				},
			))
			break
		}
	}
	if len(sigs) == 0 {
		return Result{}, false
	}
	return Result{
		TaskID:     ex.TaskID,
		Host:       ex.Host,
		ExchangeID: ex.ID,
		Signals:    sigs,
	}, true
}

func collectNormalizedRequestSurfaces(ex traffic.ObservedExchange, reqBody []byte) []string {
	var rawParts []string
	if ex.URL != "" {
		rawParts = append(rawParts, ex.URL)
	}
	if len(reqBody) > 0 {
		rawParts = append(rawParts, string(reqBody))
	}
	for _, vs := range ex.ReqHeader {
		for _, v := range vs {
			if v != "" {
				rawParts = append(rawParts, v)
			}
		}
	}

	out := make([]string, 0, len(rawParts)*3)
	for _, p := range rawParts {
		out = append(out, strings.ToLower(p))
		if dec, err := url.QueryUnescape(p); err == nil && dec != p {
			out = append(out, strings.ToLower(dec))
		}
		if dec, err := url.PathUnescape(p); err == nil && dec != p {
			out = append(out, strings.ToLower(dec))
		}
	}
	return out
}

func isReflectedInRequest(matched string, reqSurfaces []string) bool {
	needle := strings.ToLower(strings.TrimSpace(matched))
	if needle == "" {
		return false
	}
	for _, s := range reqSurfaces {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}
