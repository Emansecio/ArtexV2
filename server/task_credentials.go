package server

import (
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

// Task credential HTTP handlers; passwords are masked server-side for the UI.

func taskCredentialDTO(c db.TaskCredential) map[string]any {
	pass := c.Password
	if pass != "" {
		pass = notify.MaskedPrefix
	}
	return map[string]any{
		"id": c.ID, "task_id": c.TaskID, "domain": c.Domain, "username": c.Username,
		"password": pass, "source": c.Source, "note": c.Note, "created_at": c.CreatedAt, "updated_at": c.UpdatedAt,
	}
}

func (s *Server) taskCredentialTaskID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	t, ok := s.requireTask(w, r)
	if !ok {
		return 0, false
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if checkCond(w, 500, err != nil || id <= 0, "task id is not numeric") {
		return 0, false
	}
	return id, true
}

func (s *Server) listTaskCredentials(w http.ResponseWriter, r *http.Request) {
	if id, ok := s.taskCredentialTaskID(w, r); ok {
		if list, err := s.m.PG().TaskCredentials(id); !checkErr(w, err) {
			writeJSON(w, 200, mapSlice(list, taskCredentialDTO))
		}
	}
}

func (s *Server) addTaskCredential(w http.ResponseWriter, r *http.Request) {
	if id, ok := s.taskCredentialTaskID(w, r); ok {
		if req, ok := decodeJSON[taskCredentialReq](w, r, 0); ok && !checkCond(w, 400, notify.IsMasked(req.Password), "password is a masked placeholder; enter the real password") {
			if c, err := s.m.PG().UpsertTaskCredential(id, db.TaskCredentialInput{
				Domain: req.Domain, Username: req.Username, Password: req.Password, Source: "user", Note: req.Note,
			}); !checkStatusErr(w, 400, err) {
				writeJSON(w, 201, taskCredentialDTO(c))
			}
		}
	}
}

func (s *Server) deleteTaskCredential(w http.ResponseWriter, r *http.Request) {
	if id, ok := s.taskCredentialTaskID(w, r); ok {
		if cid, ok := pathInt(r, "cid"); !checkCond(w, 400, !ok || cid <= 0, "invalid credential id") && !checkStatusErr(w, 404, s.m.PG().DeleteTaskCredential(id, cid)) {
			writeOK(w)
		}
	}
}
