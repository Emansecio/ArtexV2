package server

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func rsiLessonsMode() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_RSI_LESSONS"))) {
	case "", "inject", "1", "true", "on":
		return "inject"
	case "shadow":
		return "shadow"
	case "off", "0", "false", "no":
		return "off"
	default:
		return "off"
	}
}

// extractTaskLessonsAsync incrementally updates RSI lessons in the background
// whenever a finding finishes deterministic or blind verification.
func (s *Server) extractTaskLessonsAsync(taskID int64) {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return
	}
	s.goBG(func() {
		ctx := s.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		if _, err := s.m.pg.ExtractLessonsForTask(ctx, taskID); err != nil {
			log.Printf("[rsi] incremental lesson extraction failed for task %d: %v", taskID, err)
		}
	})
}

func (s *Server) wireTaskLessons(t *Task, wk *agent.Worker, pl *agent.Planner) {
	mode := rsiLessonsMode()
	if mode == "off" || t == nil {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return
	}
	lessons, err := s.m.PG().TaskLessons(context.Background(), taskID, 8)
	if err != nil {
		log.Printf("[rsi] lesson selection failed for task %s: %v", t.ID, err)
		return
	}
	block, ids := db.RenderLessons(lessons, 1800)
	if block == "" {
		return
	}
	if mode == "inject" {
		wk.SetLessonsBlock(block)
		pl.SetLessonsBlock(block)
	}
	if err := s.m.PG().LogLessonUsage(context.Background(), taskID, ids, mode); err != nil {
		log.Printf("[rsi] lesson usage log failed for task %s: %v", t.ID, err)
	}
}

func writeLessonTaskErr(w http.ResponseWriter, id int64, op string, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "task not found")
	} else {
		log.Printf("[rsi] lesson %s failed for task %d: %v", op, id, err)
		writeErr(w, 500, "lesson "+op+" failed")
	}
	return true
}

func (s *Server) taskLessons(w http.ResponseWriter, r *http.Request) {
	if id, ok := pathInt(r, "id"); !checkCond(w, 400, !ok || id <= 0, "invalid task id") {
		if lessons, err := s.m.PG().TaskLessons(r.Context(), id, 50); !writeLessonTaskErr(w, id, "query", err) {
			block, _ := db.RenderLessons(lessons, 1800)
			writeJSON(w, 200, map[string]any{"mode": rsiLessonsMode(), "lessons": lessons, "block": block, "count": len(lessons)})
		}
	}
}

func (s *Server) extractTaskLessons(w http.ResponseWriter, r *http.Request) {
	if id, ok := pathInt(r, "id"); !checkCond(w, 400, !ok || id <= 0, "invalid task id") {
		if n, err := s.m.PG().ExtractLessonsForTask(r.Context(), id); !writeLessonTaskErr(w, id, "extraction", err) {
			writeJSON(w, 200, map[string]any{"extracted": n})
		}
	}
}
