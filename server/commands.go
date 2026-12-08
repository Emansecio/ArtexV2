package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

func (s *Server) pgListCommands(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	records, total, err := s.m.PG().ListCommands(commandTaskFilter(q.Get("task")), q.Get("q"), atoiDefault(q.Get("page"), 0), atoiDefault(q.Get("size"), 50))
	writeJSONOrErr(w, 200, map[string]any{"commands": records, "total": total}, err)
}

func (s *Server) pgToolStats(w http.ResponseWriter, r *http.Request) {
	if pg := s.m.PG(); pg == nil {
		writeJSON(w, 200, map[string]any{"stats": []db.ToolStat{}})
	} else {
		q := r.URL.Query()
		stats, err := pg.ToolStats(commandTaskFilter(q.Get("task")), q.Get("q"))
		writeJSONOrErr(w, 200, map[string]any{"stats": stats}, err)
	}
}

func commandTaskFilter(v string) *int64 {
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		return &n
	}
	return nil
}

func (s *Server) pgListLLMRecords(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	records, total, err := s.m.PG().ListLLMRecords(q.Get("model"), q.Get("session"), q.Get("task"), atoiDefault(q.Get("page"), 0), atoiDefault(q.Get("size"), 50))
	writeJSONOrErr(w, 200, map[string]any{"records": records, "total": total}, err)
}

func (s *Server) pgTokenByModel(w http.ResponseWriter, r *http.Request) {
	if id := strings.TrimSpace(r.URL.Query().Get("task")); !checkCond(w, 400, id == "", "missing task") {
		if pg := s.m.PG(); pg == nil {
			writeJSON(w, 200, map[string]any{"models": []db.ModelTokenStat{}})
		} else {
			models, err := pg.TokenByModel(id)
			writeJSONOrErr(w, 200, map[string]any{"models": models}, err)
		}
	}
}

func (s *Server) pgUsageStats(w http.ResponseWriter, r *http.Request) {
	if pg := s.m.PG(); pg == nil {
		writeJSON(w, 200, map[string]any{"by_profile": []db.ProfileUsage{}, "daily": []db.ProfileDayUsage{}})
	} else if byProfile, err := pg.UsageByProfile(); !checkErr(w, err) {
		daily, err := pg.UsageDaily(atoiDefault(r.URL.Query().Get("days"), 365))
		writeJSONOrErr(w, 200, map[string]any{"by_profile": byProfile, "daily": daily}, err)
	}
}

func (s *Server) pgLLMTasks(w http.ResponseWriter, _ *http.Request) {
	tasks, err := s.m.PG().LLMTasks()
	writeJSONOrErr(w, 200, map[string]any{"tasks": tasks}, err)
}

func (s *Server) pgDeleteLLMRecords(w http.ResponseWriter, r *http.Request) {
	if task := strings.TrimSpace(r.URL.Query().Get("task")); !checkCond(w, 400, task == "", "missing task") {
		n, err := s.m.PG().DeleteLLMRecords(task)
		writeJSONOrErr(w, 200, map[string]any{"deleted": n}, err)
	}
}

func (s *Server) pgGetLLMRecord(w http.ResponseWriter, r *http.Request) {
	if id, ok := pathInt(r, "id"); !checkCond(w, 400, !ok, "invalid id") {
		if rec, err := s.m.PG().GetLLMRecord(id); !checkCond(w, 404, err != nil, "not found") {
			writeJSON(w, 200, rec)
		}
	}
}
