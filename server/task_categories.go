package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

const maxTaskCategoryRequestBytes = 16 << 10

type taskCategoryRequest struct {
	Name *string `json:"name"`
}

func decodeTaskCategoryRequest(w http.ResponseWriter, r *http.Request) (*taskCategoryRequest, bool) {
	req, ok := decodeJSON[taskCategoryRequest](w, r, maxTaskCategoryRequestBytes)
	if !ok {
		return nil, false
	}
	trimmed := strings.TrimSpace(stringValue(req.Name))
	if checkCond(w, 400, req.Name == nil || trimmed == "", "category name cannot be empty") ||
		checkCond(w, 400, utf8.RuneCountInString(trimmed) > db.MaxTaskCategoryNameRunes, "category name must be at most 80 characters") {
		return nil, false
	}
	return &req, true
}

func writeTaskCategoryError(w http.ResponseWriter, err error) {
	writeMappedErr(w, err, 500,
		errRule{db.ErrTaskCategoryInvalid, 400, ""},
		errRule{db.ErrTaskCategoryNameConflict, 409, "category name already exists"},
		errRule{db.ErrTaskCategoryNotFound, 404, ""},
		errRule{db.ErrTaskCategoryTaskNotFound, 404, ""},
	)
}

func (s *Server) pgListTaskCategories(w http.ResponseWriter, _ *http.Request) {
	if pg := s.pg(w); pg != nil {
		categories, err := pg.ListTaskCategories()
		writeJSONOrErr(w, 200, map[string]any{"categories": categories}, err)
	}
}

func (s *Server) pgCreateTaskCategory(w http.ResponseWriter, r *http.Request) {
	if pg := s.pg(w); pg != nil {
		if req, ok := decodeTaskCategoryRequest(w, r); ok {
			if cat, err := pg.CreateTaskCategory(*req.Name); err != nil {
				writeTaskCategoryError(w, err)
			} else {
				writeJSON(w, http.StatusCreated, cat)
			}
		}
	}
}

func (s *Server) pgRenameTaskCategory(w http.ResponseWriter, r *http.Request) {
	if id, ok := requirePathID(w, r, "id", "task category id"); ok {
		if req, ok := decodeTaskCategoryRequest(w, r); ok {
			if cat, err := s.m.RenameTaskCategory(id, *req.Name); err != nil {
				writeTaskCategoryError(w, err)
			} else {
				writeJSON(w, 200, cat)
			}
		}
	}
}

func (s *Server) pgDeleteTaskCategory(w http.ResponseWriter, r *http.Request) {
	if id, ok := requirePathID(w, r, "id", "task category id"); ok {
		if deleted, err := s.m.DeleteTaskCategory(id); err != nil {
			writeTaskCategoryError(w, err)
		} else if !checkCond(w, 404, !deleted, "task category not found") {
			writeJSON(w, 200, map[string]any{"deleted": id})
		}
	}
}

func parseCategoryIDField(w http.ResponseWriter, raw json.RawMessage) (*int64, bool) {
	if checkCond(w, 400, len(raw) == 0, "category_id is required") {
		return nil, false
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, true
	}
	var id int64
	if checkCond(w, 400, json.Unmarshal(raw, &id) != nil || id <= 0, "invalid task category id") {
		return nil, false
	}
	return &id, true
}

func (s *Server) updateTaskCategory(w http.ResponseWriter, r *http.Request) {
	t, req, ok := taskDecode[struct {
		CategoryID json.RawMessage `json:"category_id"`
	}](s, w, r, maxTaskCategoryRequestBytes)
	if !ok {
		return
	}
	categoryID, ok := parseCategoryIDField(w, req.CategoryID)
	if !ok {
		return
	}
	if _, err := s.m.SetTaskCategory(t.ID, categoryID); err != nil {
		writeTaskCategoryError(w, err)
	} else if task, ok := s.m.Task(t.ID); !checkCond(w, 404, !ok || task == nil, "task not found") {
		writeJSON(w, 200, s.taskDTO(task))
	}
}

type batchCategoryItem struct {
	ID    string `json:"id"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

func (s *Server) updateTasksCategoryBatch(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSON[struct {
		TaskIDs    []string        `json:"task_ids"`
		CategoryID json.RawMessage `json:"category_id"`
	}](w, r, maxTaskCategoryRequestBytes)
	if !ok {
		return
	}
	categoryID, ok := parseCategoryIDField(w, req.CategoryID)
	if !ok {
		return
	}
	taskIDs := normalizeBatchTaskIDs(req.TaskIDs)
	if checkCond(w, 400, len(taskIDs) == 0 || len(taskIDs) > db.MaxTaskCategoryBatchSize, fmt.Sprintf("task_ids count must be 1-%d", db.MaxTaskCategoryBatchSize)) {
		return
	}
	items, pending := make([]batchCategoryItem, 0, len(taskIDs)), make([]string, 0, len(taskIDs))
	for _, p := range taskIDs {
		item := batchCategoryItem{ID: p.id}
		if !p.valid {
			item.Error = "bad task id"
		} else if _, live := s.m.Task(p.id); live {
			pending = append(pending, p.id)
		} else {
			item.Error = "task not found"
		}
		items = append(items, item)
	}
	var category *db.TaskCategory
	if len(pending) > 0 {
		updated, moved, err := s.m.SetTasksCategory(pending, categoryID)
		if err != nil {
			writeTaskCategoryError(w, err)
			return
		}
		category = moved
		for i := range items {
			if items[i].Error != "" {
				continue
			}
			if updated[items[i].ID] {
				items[i].OK = true
			} else {
				items[i].Error = "task not found"
			}
		}
	}
	writeJSON(w, 200, map[string]any{"items": items, "category": category})
}
