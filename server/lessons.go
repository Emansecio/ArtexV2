package server

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func rsiLessonsMode() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_RSI_LESSONS"))) {
	case "", "shadow":
		return "shadow"
	case "inject", "1", "true", "on":
		return "inject"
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
	} else if block, ids := db.RenderLessons(lessons, 1800); block != "" {
		if mode == "inject" {
			wk.SetLessonsBlock(block)
			pl.SetLessonsBlock(block)
		}
		if err := s.m.PG().LogLessonUsage(context.Background(), taskID, ids, mode); err != nil {
			log.Printf("[rsi] lesson usage log failed for task %s: %v", t.ID, err)
		}
	}
	resolver := func(ctx context.Context, cues, techTags []string) string {
		if ctx == nil {
			ctx = context.Background()
		}
		matched, mErr := s.TaskLessonsForCue(ctx, taskID, cues, techTags, 6)
		if mErr != nil || len(matched) == 0 {
			return ""
		}
		block, ids := db.RenderLessons(matched, 1200)
		if block == "" {
			return ""
		}
		if lErr := s.m.PG().LogLessonUsage(ctx, taskID, ids, mode); lErr != nil {
			log.Printf("[rsi] cue lesson usage log failed for task %s: %v", t.ID, lErr)
		}
		if mode == "inject" {
			return block
		}
		return ""
	}
	wk.SetLessonsResolver(resolver)
	pl.SetLessonsResolver(resolver)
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

// TaskLessonsForCue retrieves candidate lessons for taskID and prioritizes those
// matching any cue keywords or stack techTags.
func (s *Server) TaskLessonsForCue(ctx context.Context, taskID int64, cues []string, techTags []string, limit int) ([]db.Lesson, error) {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = 8
	}
	fetchLimit := max(limit*4, 32)
	all, err := s.m.pg.TaskLessons(ctx, taskID, fetchLimit)
	if err != nil || len(all) == 0 {
		return all, err
	}
	cueTerms := normalizeLessonFilterTerms(cues)
	tagTerms := normalizeLessonFilterTerms(techTags)
	if len(cueTerms) == 0 && len(tagTerms) == 0 {
		if len(all) > limit {
			return all[:limit], nil
		}
		return all, nil
	}
	type scoredLesson struct {
		lesson db.Lesson
		score  int
		idx    int
	}
	var matched []scoredLesson
	for i, l := range all {
		score := scoreLessonForCueAndStack(l, cueTerms, tagTerms)
		if score > 0 {
			matched = append(matched, scoredLesson{lesson: l, score: score, idx: i})
		}
	}
	if len(matched) == 0 {
		return nil, nil
	}
	sort.Slice(matched, func(i, j int) bool {
		if matched[i].score != matched[j].score {
			return matched[i].score > matched[j].score
		}
		if matched[i].lesson.Support != matched[j].lesson.Support {
			return matched[i].lesson.Support > matched[j].lesson.Support
		}
		return matched[i].idx < matched[j].idx
	})
	if len(matched) > limit {
		matched = matched[:limit]
	}
	out := make([]db.Lesson, len(matched))
	for i, m := range matched {
		out[i] = m.lesson
	}
	return out, nil
}

func normalizeLessonFilterTerms(items []string) []string {
	seen := make(map[string]bool, len(items))
	var out []string
	for _, raw := range items {
		t := strings.ToLower(strings.TrimSpace(raw))
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}

func scoreLessonForCueAndStack(l db.Lesson, cueTerms, tagTerms []string) int {
	score := 0
	haystack := strings.ToLower(strings.Join([]string{l.Cue, l.Action, l.VulnClass}, " "))
	for _, c := range cueTerms {
		if strings.Contains(haystack, c) {
			score += 3
		}
	}
	if len(tagTerms) > 0 {
		tagSet := make(map[string]bool, len(l.TechTags))
		for _, lt := range l.TechTags {
			if n := strings.ToLower(strings.TrimSpace(lt)); n != "" {
				tagSet[n] = true
			}
		}
		for _, tt := range tagTerms {
			if tagSet[tt] {
				score += 2
				continue
			}
			for lt := range tagSet {
				if strings.Contains(lt, tt) || strings.Contains(tt, lt) {
					score += 2
					break
				}
			}
			if strings.Contains(haystack, tt) {
				score++
			}
		}
	}
	return score
}
