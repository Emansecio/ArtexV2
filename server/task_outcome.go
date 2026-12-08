package server

import (
	"database/sql"
	"errors"
	"log"
	"net/http"
)

func (s *Server) taskOutcome(w http.ResponseWriter, r *http.Request) {
	if id, ok := pathInt(r, "id"); !checkCond(w, 400, !ok || id <= 0, "invalid task id") {
		outcome, err := s.m.PG().TaskOutcome(r.Context(), id)
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "task not found")
		} else if err != nil {
			log.Printf("[tasks] outcome query failed for %d: %v", id, err)
			writeErr(w, 500, "outcome query failed")
		} else {
			writeJSON(w, 200, outcome)
		}
	}
}
