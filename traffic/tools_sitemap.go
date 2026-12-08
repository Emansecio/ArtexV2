package traffic

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	sitemapDefaultLimit = 40
	sitemapMaxLimit     = 100
)

// SiteMapQuery configures deduplicated endpoint aggregation over captured exchanges.
type SiteMapQuery struct {
	Host          string   `json:"host"`
	PathPrefix    string   `json:"path_prefix"`
	Methods       []string `json:"methods"`
	ExcludeStatic *bool    `json:"exclude_static"` // default true
	TaskOnly      bool     `json:"task_only"`
	TaskID        string   `json:"task_id,omitempty"`
	Limit         int      `json:"limit"` // default 40, max 100
	Offset        int      `json:"offset"`
}

// SiteMapRoute summarizes one unique (host, method, url_template) endpoint.
type SiteMapRoute struct {
	Host        string `json:"host"`
	Method      string `json:"method"`
	URLTemplate string `json:"url_template"`
	Statuses    []int  `json:"statuses"`
	Hits        int    `json:"hits"`
	MinLen      int    `json:"min_len"`
	MaxLen      int    `json:"max_len"`
	SampleID    string `json:"sample_id"`
	ContentType string `json:"ct,omitempty"`
}

// SurfaceSummary provides a compact overview of captured hosts and unique routes
// for a task, suitable for injection into planner/worker graphOverviewData.
type SurfaceSummary struct {
	TaskID            string         `json:"task_id,omitempty"`
	Hosts             []string       `json:"hosts,omitempty"`
	TotalUniqueRoutes int            `json:"total_unique_routes"`
	Routes            []SiteMapRoute `json:"routes,omitempty"`
}

func (t *Traffic) QuerySiteMap(q SiteMapQuery) ([]SiteMapRoute, int, error) {
	return t.QuerySiteMapContext(context.Background(), q)
}

func (t *Traffic) QuerySiteMapContext(ctx context.Context, q SiteMapQuery) ([]SiteMapRoute, int, error) {
	if t == nil || t.db == nil {
		return nil, 0, errors.New("traffic store unavailable")
	}
	t.flushPending()

	var clauses []string
	var args []any
	add := func(cond string, vs ...any) {
		clauses = append(clauses, cond)
		args = append(args, vs...)
	}

	taskID := sanitizeTaskIDAttr(q.TaskID)
	if h := strings.TrimSpace(q.Host); h != "" {
		if err := appendHostFilter(add, h); err != nil {
			return nil, 0, err
		}
	}
	if q.TaskOnly {
		if taskID == "" {
			return nil, 0, errors.New("task_only=true requires an active task_id (pass host or task_id)")
		}
		add("task_id=?", taskID)
	}
	if p := strings.TrimSpace(q.PathPrefix); p != "" {
		add("url_template LIKE ?", p+"%")
	}
	if len(q.Methods) > 0 {
		placeholders := make([]string, 0, len(q.Methods))
		mArgs := make([]any, 0, len(q.Methods))
		for _, m := range q.Methods {
			if mm := strings.ToUpper(strings.TrimSpace(m)); mm != "" {
				placeholders = append(placeholders, "?")
				mArgs = append(mArgs, mm)
			}
		}
		if len(placeholders) > 0 {
			add("method IN ("+strings.Join(placeholders, ",")+")", mArgs...)
		}
	}
	if excludeStaticEnabled(q.ExcludeStatic) {
		add(staticExcludeSQL())
	}

	where := ""
	if len(clauses) > 0 {
		where = " WHERE " + strings.Join(clauses, " AND ")
	}

	limit, offset := clampLimitOffset(q.Limit, q.Offset, sitemapDefaultLimit, sitemapMaxLimit)

	querySQL := `SELECT host, method, url_template,
		GROUP_CONCAT(DISTINCT status),
		COUNT(*) AS hits,
		MIN(resp_len),
		MAX(resp_len),
		MAX(printf('%020d|%s|%s', ts, id, COALESCE(content_type, ''))),
		MAX(ts) AS last_ts,
		COUNT(*) OVER() AS total_routes
	FROM exchanges` + where + `
	GROUP BY host, method, url_template
	ORDER BY last_ts DESC, hits DESC, host ASC, url_template ASC
	LIMIT ? OFFSET ?`

	var total int
	rows, err := t.db.QueryContext(ctx, querySQL, append(append([]any{}, args...), limit, offset)...)
	routes, err := scanRows(rows, err, func(sc rowScanner) (SiteMapRoute, error) {
		var r SiteMapRoute
		var statusCSV, packed sql.NullString
		var lastTS int64
		var rowTotal int
		if err := sc.Scan(&r.Host, &r.Method, &r.URLTemplate, &statusCSV, &r.Hits, &r.MinLen, &r.MaxLen, &packed, &lastTS, &rowTotal); err != nil {
			return r, err
		}
		total = rowTotal
		r.Statuses = parseStatusCSV(statusCSV.String)
		slices.Sort(r.Statuses)
		if packed.Valid {
			parts := strings.SplitN(packed.String, "|", 3)
			if len(parts) >= 2 {
				r.SampleID = parts[1]
			}
			if len(parts) == 3 {
				r.ContentType = shortContentType(parts[2])
			}
		}
		return r, nil
	})
	if err != nil {
		return nil, 0, err
	}
	if len(routes) == 0 && offset > 0 {
		countSQL := `SELECT COUNT(*) FROM (SELECT 1 FROM exchanges` + where + ` GROUP BY host, method, url_template)`
		if cerr := t.db.QueryRowContext(ctx, countSQL, args...).Scan(&total); cerr != nil {
			return nil, 0, cerr
		}
	}
	return routes, total, nil
}

// TaskSurfaceSummary returns captured hosts and top deduplicated routes for taskID
// (or all captured traffic when taskID is empty).
func (t *Traffic) TaskSurfaceSummary(taskID string, limit int) (SurfaceSummary, error) {
	if t == nil || t.db == nil {
		return SurfaceSummary{}, nil
	}
	cleanTask := sanitizeTaskIDAttr(taskID)
	if limit <= 0 {
		limit = 8
	} else if limit > 50 {
		limit = 50
	}
	excl := true
	routes, total, err := t.QuerySiteMap(SiteMapQuery{
		TaskOnly:      cleanTask != "",
		TaskID:        cleanTask,
		ExcludeStatic: &excl,
		Limit:         limit,
	})
	if err != nil {
		return SurfaceSummary{}, err
	}
	var hostRows *sql.Rows
	if cleanTask != "" {
		hostRows, err = t.db.Query(`SELECT DISTINCT host FROM exchanges WHERE task_id=? AND host<>'' ORDER BY host`, cleanTask)
	} else {
		hostRows, err = t.db.Query(`SELECT DISTINCT host FROM exchanges WHERE host<>'' ORDER BY host`)
	}
	hosts, err := scanRows(hostRows, err, func(sc rowScanner) (string, error) {
		var h string
		return h, sc.Scan(&h)
	})
	if err != nil {
		return SurfaceSummary{}, err
	}
	return SurfaceSummary{
		TaskID:            cleanTask,
		Hosts:             hosts,
		TotalUniqueRoutes: total,
		Routes:            routes,
	}, nil
}

func (t *Traffic) buildSitemapTool(opts ToolOptions) actool.CoreTool {
	prop := func(typ, desc string) map[string]any { return map[string]any{"type": typ, "description": desc} }
	ro := func(json.RawMessage) bool { return true }
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	return actool.Build(actool.Spec{
		Name:        "traffic_sitemap",
		Description: TrafficSitemapDescription,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"host":           prop("string", "Host filter (bare host, host:port, or URL; optional)"),
				"path_prefix":    prop("string", "Filter url_template prefix, e.g. '/api/v2'"),
				"methods":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional HTTP methods to include"},
				"exclude_static": prop("boolean", "Exclude CSS, images, fonts, and media (default true)"),
				"task_only":      prop("boolean", "Restrict to exchanges tagged with the current task_id (default false)"),
				"task_id":        prop("string", "Optional task_id fallback when not running inside an active task context"),
				"limit":          prop("integer", "Unique endpoints returned (default 40, max 100)"),
				"offset":         prop("integer", "Offset for pagination (default 0)"),
			},
		},
		ReadOnly:    ro,
		Concurrent:  ro,
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			a, err := decodeToolArgs[SiteMapQuery](in)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			_, a.TaskID = opts.resolveTaskID(ctx, a.TaskID)
			qctx, cancel := context.WithTimeout(ctx, searchQueryTimeout)
			defer cancel()
			routes, total, err := t.QuerySiteMapContext(qctx, a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if routes == nil {
				routes = []SiteMapRoute{}
			}
			b, _ := json.Marshal(struct {
				TotalUniqueRoutes int            `json:"total_unique_routes"`
				Routes            []SiteMapRoute `json:"routes"`
			}{
				TotalUniqueRoutes: total,
				Routes:            routes,
			})
			return actool.Text(string(b)), nil
		},
	})
}
