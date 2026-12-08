package traffic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	searchDefaultLimit = 10
	searchMaxLimit     = 25
	searchQueryTimeout = 3 * time.Second
)

// SearchFilter configures structured queries over captured HTTP exchanges.
type SearchFilter struct {
	Host          string `json:"host"`
	Method        string `json:"method"`
	Contains      string `json:"contains"`
	BodyContains  string `json:"body_contains"`
	Status        string `json:"status"`
	ContentType   string `json:"content_type"`
	RespMin       *int64 `json:"resp_min"`
	RespMax       *int64 `json:"resp_max"`
	Rewritten     string `json:"rewritten"`
	SourceTool    string `json:"source_tool"`
	ExcludeStatic *bool  `json:"exclude_static"` // default true
	TaskOnly      bool   `json:"task_only"`
	TaskID        string `json:"task_id,omitempty"`
	Sort          string `json:"sort"`
	Order         string `json:"order"`
	Limit         int    `json:"limit"` // default 10, max 25
	Page          int    `json:"page"`
}

func excludeStaticEnabled(flag *bool) bool {
	return flag == nil || *flag
}

// staticExcludeSQL returns a SQL predicate that filters out CSS, images, fonts,
// audio/video media, and sourcemaps while keeping JS, JSON, HTML, XML, and APIs.
func staticExcludeSQL() string {
	return `NOT (` +
		`LOWER(content_type) LIKE 'text/css%' OR ` +
		`LOWER(content_type) LIKE 'image/%' OR ` +
		`LOWER(content_type) LIKE 'font/%' OR ` +
		`LOWER(content_type) LIKE 'audio/%' OR ` +
		`LOWER(content_type) LIKE 'video/%' OR ` +
		`LOWER(content_type) LIKE 'application/font-%' OR ` +
		`LOWER(content_type) LIKE 'application/x-font-%' OR ` +
		`LOWER(content_type) LIKE 'application/vnd.ms-fontobject%' OR ` +
		`LOWER(url_template) LIKE '%.css' OR ` +
		`LOWER(url_template) LIKE '%.png' OR ` +
		`LOWER(url_template) LIKE '%.jpg' OR ` +
		`LOWER(url_template) LIKE '%.jpeg' OR ` +
		`LOWER(url_template) LIKE '%.gif' OR ` +
		`LOWER(url_template) LIKE '%.svg' OR ` +
		`LOWER(url_template) LIKE '%.ico' OR ` +
		`LOWER(url_template) LIKE '%.webp' OR ` +
		`LOWER(url_template) LIKE '%.avif' OR ` +
		`LOWER(url_template) LIKE '%.bmp' OR ` +
		`LOWER(url_template) LIKE '%.woff' OR ` +
		`LOWER(url_template) LIKE '%.woff2' OR ` +
		`LOWER(url_template) LIKE '%.ttf' OR ` +
		`LOWER(url_template) LIKE '%.eot' OR ` +
		`LOWER(url_template) LIKE '%.otf' OR ` +
		`LOWER(url_template) LIKE '%.mp4' OR ` +
		`LOWER(url_template) LIKE '%.mp3' OR ` +
		`LOWER(url_template) LIKE '%.webm' OR ` +
		`LOWER(url_template) LIKE '%.ogg' OR ` +
		`LOWER(url_template) LIKE '%.wav'` +
		`)`
}

func parseStatusListFilter(raw string) (string, []any, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil, nil
	}
	parts := strings.Split(raw, ",")
	clauses := make([]string, 0, len(parts))
	args := make([]any, 0, len(parts)*2)
	for _, p := range parts {
		tok := strings.ToLower(strings.TrimSpace(p))
		if tok == "" {
			continue
		}
		cond, sargs, ok := statusFilter(tok)
		if !ok {
			return "", nil, fmt.Errorf("invalid status filter %q (use exact code like '403', class like '5xx', or comma list like '200,302,5xx')", p)
		}
		clauses = append(clauses, "("+cond+")")
		args = append(args, sargs...)
	}
	if len(clauses) == 0 {
		return "", nil, nil
	}
	if len(clauses) == 1 {
		return clauses[0], args, nil
	}
	return "(" + strings.Join(clauses, " OR ") + ")", args, nil
}

func appendHostFilter(add func(string, ...any), rawHost string) error {
	hostName, port, err := normalizeSearchHost(rawHost)
	if err != nil {
		return err
	}
	add("host=?", hostName)
	if port != "" {
		authority := net.JoinHostPort(hostName, port)
		add("(url LIKE ? OR url LIKE ? OR url LIKE ?)", "%://"+authority+"/%", "%://"+authority+"?%", "%://"+authority)
	}
	return nil
}

func (t *Traffic) SearchExchanges(f SearchFilter) ([]ExchangeMeta, int, error) {
	return t.SearchExchangesContext(context.Background(), f)
}

func (t *Traffic) SearchExchangesContext(ctx context.Context, f SearchFilter) ([]ExchangeMeta, int, error) {
	if t == nil || t.db == nil {
		return nil, 0, errors.New("traffic store unavailable")
	}
	t.flushPending()

	taskID := sanitizeTaskIDAttr(f.TaskID)
	host := strings.TrimSpace(f.Host)
	if f.TaskOnly && taskID == "" {
		return nil, 0, errors.New("task_only=true requires an active task_id (pass task_id)")
	}
	if host == "" && !f.TaskOnly {
		return nil, 0, errors.New("host is required unless task_only=true")
	}

	var clauses []string
	var args []any
	add := func(cond string, vs ...any) {
		clauses = append(clauses, cond)
		args = append(args, vs...)
	}

	if host != "" {
		if err := appendHostFilter(add, host); err != nil {
			return nil, 0, err
		}
	}
	if f.TaskOnly {
		add("task_id=?", taskID)
	}
	if m := strings.ToUpper(strings.TrimSpace(f.Method)); m != "" {
		add("method=?", m)
	}
	if c := strings.TrimSpace(f.Contains); c != "" {
		like := "%" + c + "%"
		add("(url LIKE ? OR url_template LIKE ?)", like, like)
	}
	if b := strings.TrimSpace(f.BodyContains); b != "" {
		cond, arg, ok := t.ftsFilter(b)
		if !ok {
			if !t.fts {
				return nil, 0, errors.New("the current instance has no full-text index; body search is unavailable")
			}
			return nil, 0, fmt.Errorf("body_contains needs at least %d characters (currently %d)", minTrigram, utf8.RuneCountInString(b))
		}
		add(cond, arg)
	}
	if cond, sargs, err := parseStatusListFilter(f.Status); err != nil {
		return nil, 0, err
	} else if cond != "" {
		add(cond, sargs...)
	}
	if ct := strings.ToLower(strings.TrimSpace(f.ContentType)); ct != "" {
		add("LOWER(content_type) LIKE ?", "%"+ct+"%")
	}
	if f.RespMin != nil {
		add("resp_len>=?", *f.RespMin)
	}
	if f.RespMax != nil {
		add("resp_len<=?", *f.RespMax)
	}
	if cond, ok := rewriteFilterSQL(f.Rewritten); ok {
		add(cond)
	}
	if st := strings.TrimSpace(f.SourceTool); st != "" {
		add("source_tool=?", st)
	}
	if excludeStaticEnabled(f.ExcludeStatic) {
		add(staticExcludeSQL())
	}

	where := ""
	if len(clauses) > 0 {
		where = " WHERE " + strings.Join(clauses, " AND ")
	}

	limit, page := clampLimitOffset(f.Limit, f.Page, searchDefaultLimit, searchMaxLimit)
	col := sortColumns[strings.ToLower(strings.TrimSpace(f.Sort))]
	if col == "" {
		col = "ts"
	}
	dir := "DESC"
	if strings.EqualFold(strings.TrimSpace(f.Order), "asc") {
		dir = "ASC"
	}

	var total int
	if err := t.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM exchanges`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if total == 0 {
		return nil, 0, nil
	}

	rwExpr := rewrittenExistsSQL
	if !t.rawDBUsed.Load() && !t.hasAppliedRewrites.Load() {
		rwExpr = "0"
	}
	sel := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path,` + rwExpr + `,task_id,is_replay!=0,source_tool,headers_only!=0 FROM exchanges` +
		where + ` ORDER BY ` + col + ` ` + dir + `, id DESC LIMIT ? OFFSET ?`
	rows, err := t.db.QueryContext(ctx, sel, append(append([]any{}, args...), limit, page*limit)...)
	out, err := scanRows(rows, err, scanExchangeMeta)
	return out, total, err
}

func shortContentType(ct string) string {
	base, _, _ := strings.Cut(strings.TrimSpace(ct), ";")
	return strings.TrimSpace(base)
}

func (t *Traffic) buildSearchTool(opts ToolOptions) actool.CoreTool {
	prop := func(typ, desc string) map[string]any { return map[string]any{"type": typ, "description": desc} }
	ro := func(json.RawMessage) bool { return true }
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	return actool.Build(actool.Spec{
		Name:        "traffic_search",
		Description: TrafficSearchDescription,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"host":           prop("string", "Host, host:port, or full URL (required unless task_only=true)"),
				"method":         prop("string", "HTTP method filter (e.g. GET, POST, PUT, DELETE, PATCH)"),
				"contains":       prop("string", "Substring filter on URL or url_template"),
				"body_contains":  prop("string", "FTS5 trigram search (>=3 chars) across request/response headers and bodies"),
				"status":         prop("string", "Exact code ('403'), class ('5xx'), or comma list ('200,201,302')"),
				"content_type":   prop("string", "Content-Type substring filter (e.g. 'json', 'html', 'xml')"),
				"resp_min":       prop("integer", "Minimum response length in bytes"),
				"resp_max":       prop("integer", "Maximum response length in bytes"),
				"rewritten":      map[string]any{"type": "string", "enum": []any{"rewritten", "original"}, "description": "Filter by proxy rewrite status"},
				"source_tool":    prop("string", "Filter by capture source (e.g. 'proxy', 'replay')"),
				"exclude_static": prop("boolean", "Exclude CSS, images, fonts, and media (default true)"),
				"task_only":      prop("boolean", "Restrict to exchanges tagged with the current task_id (default false)"),
				"task_id":        prop("string", "Optional task_id fallback when not running inside an active task context"),
				"sort":           map[string]any{"type": "string", "enum": []any{"ts", "status", "resp_len"}, "description": "Sort column (default 'ts')"},
				"order":          map[string]any{"type": "string", "enum": []any{"desc", "asc"}, "description": "Sort direction (default 'desc')"},
				"limit":          prop("integer", "Rows per page (default 10, max 25)"),
				"page":           prop("integer", "Zero-based page index (default 0)"),
			},
		},
		ReadOnly:    ro,
		Concurrent:  ro,
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			a, err := decodeToolArgs[SearchFilter](in)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			_, a.TaskID = opts.resolveTaskID(ctx, a.TaskID)
			qctx, cancel := context.WithTimeout(ctx, searchQueryTimeout)
			defer cancel()
			rows, total, err := t.SearchExchangesContext(qctx, a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			type searchRow struct {
				ID     string `json:"id"`
				Method string `json:"method"`
				URL    string `json:"url"`
				Status int    `json:"status"`
				CT     string `json:"ct,omitempty"`
				Len    int    `json:"len"`
				TS     int64  `json:"ts"`
				Src    string `json:"src,omitempty"`
			}
			out := struct {
				TotalMatched int         `json:"total_matched"`
				Page         int         `json:"page"`
				Rows         []searchRow `json:"rows"`
			}{
				TotalMatched: total,
				Page:         max(a.Page, 0),
				Rows:         make([]searchRow, len(rows)),
			}
			for i, r := range rows {
				out.Rows[i] = searchRow{
					ID:     r.ID,
					Method: r.Method,
					URL:    r.URL,
					Status: r.Status,
					CT:     shortContentType(r.ContentType),
					Len:    r.RespLen,
					TS:     r.TS,
					Src:    r.SourceTool,
				}
			}
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		},
	})
}

func parseStatusCSV(raw string) []int {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	seen := make(map[int]struct{}, len(parts))
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil {
			if _, ok := seen[n]; !ok {
				seen[n] = struct{}{}
				out = append(out, n)
			}
		}
	}
	return out
}
