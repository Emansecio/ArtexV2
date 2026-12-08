package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

func writeDecodeErr(w http.ResponseWriter, err error, badMsg string) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	if badMsg != "" {
		writeErr(w, http.StatusBadRequest, badMsg)
		return
	}
	writeErr(w, http.StatusBadRequest, err.Error())
}

func decodeJSON[T any](w http.ResponseWriter, r *http.Request, maxBytes int64) (T, bool) {
	var v T
	if maxBytes > 0 {
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	}
	if err := decode(w, r, &v); err != nil {
		writeDecodeErr(w, err, "")
		return v, false
	}
	return v, true
}

func decodeJSONWithKeys[T any](w http.ResponseWriter, r *http.Request, maxBytes int64) (T, map[string]struct{}, bool) {
	var v T
	if maxBytes > 0 {
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeDecodeErr(w, err, "")
		return v, nil, false
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return v, nil, false
	}
	if err := json.Unmarshal(body, &v); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return v, nil, false
	}
	present := make(map[string]struct{}, len(raw))
	for k := range raw {
		present[k] = struct{}{}
	}
	return v, present, true
}

func requirePathID(w http.ResponseWriter, r *http.Request, param, label string) (int64, bool) {
	id, ok := pathInt(r, param)
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad "+label)
		return 0, false
	}
	return id, true
}

func (s *Server) requireTask(w http.ResponseWriter, r *http.Request) (*Task, bool) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return nil, false
	}
	return t, true
}

func (s *Server) withTaskOp(w http.ResponseWriter, r *http.Request, op string) (*Task, func(), bool) {
	t, ok := s.requireTask(w, r)
	if !ok {
		return nil, nil, false
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, http.StatusConflict, "Task is being deleted; cannot "+op)
		return nil, nil, false
	}
	return t, func() { s.engine.decInflight(t.ID) }, true
}

func writeOK(w http.ResponseWriter) { writeJSON(w, http.StatusOK, map[string]bool{"ok": true}) }

func checkErr(w http.ResponseWriter, err error) bool {
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return true
	}
	return false
}

func writeOKOrErr(w http.ResponseWriter, err error) {
	if !checkErr(w, err) {
		writeOK(w)
	}
}

func writeJSONOrErr(w http.ResponseWriter, code int, v any, err error) {
	if !checkErr(w, err) {
		writeJSON(w, code, v)
	}
}

func writeRowsOrErr[T any](w http.ResponseWriter, rows []T, err error) {
	if checkErr(w, err) {
		return
	}
	if rows == nil {
		rows = []T{}
	}
	writeJSON(w, http.StatusOK, rows)
}
