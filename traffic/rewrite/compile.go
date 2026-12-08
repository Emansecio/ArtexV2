package rewrite

import (
	"sort"
	"sync"
	"time"
)

type Options struct {
	TraceKey []byte
	Errors   *ErrorLog
}

// Set is an immutable compiled snapshot ordered by priority asc, id asc.
type Set struct {
	request, response []*compiledRule
	loadErrors        map[int64]string
	traceKey          []byte
	errors            *ErrorLog
}

func Compile(rules []Rule, opts Options) *Set {
	s := &Set{loadErrors: map[int64]string{}, traceKey: opts.TraceKey, errors: opts.Errors}
	enabled := make([]Rule, 0, len(rules))
	for _, r := range rules {
		if r.Enabled {
			enabled = append(enabled, r)
		}
	}
	sort.SliceStable(enabled, func(i, j int) bool {
		if enabled[i].Priority != enabled[j].Priority {
			return enabled[i].Priority < enabled[j].Priority
		}
		return enabled[i].ID < enabled[j].ID
	})
	for _, r := range enabled {
		c, err := compileRule(r)
		switch {
		case err != nil:
			s.loadErrors[r.ID] = err.Error()
		case r.Phase == PhaseRequest:
			s.request = append(s.request, c)
		default:
			s.response = append(s.response, c)
		}
	}
	return s
}

func (s *Set) Len(phase Phase) int {
	if s == nil {
		return 0
	}
	return len(s.rules(phase))
}

func (s *Set) rules(phase Phase) []*compiledRule {
	if phase == PhaseRequest {
		return s.request
	}
	return s.response
}

func (s *Set) LoadErrors() map[int64]string {
	if s == nil {
		return nil
	}
	return s.loadErrors
}

func (s *Set) hasRule(id int64) bool {
	if s == nil {
		return false
	}
	for _, r := range s.request {
		if r.id == id {
			return true
		}
	}
	for _, r := range s.response {
		if r.id == id {
			return true
		}
	}
	return false
}

func (s *Set) NoteError(id int64, class string) {
	if s != nil && s.hasRule(id) {
		s.errors.Record(id, class)
	}
}

type LastError struct {
	Class string    `json:"class"`
	At    time.Time `json:"at"`
	Count int64     `json:"count"`
}

type ErrorLog struct {
	mu sync.Mutex
	m  map[int64]LastError
}

func (l *ErrorLog) record(id int64, class string) { l.Record(id, class) }
func (l *ErrorLog) Record(id int64, class string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	if l.m == nil {
		l.m = map[int64]LastError{}
	}
	l.m[id] = LastError{Class: class, At: time.Now().UTC(), Count: l.m[id].Count + 1}
	l.mu.Unlock()
}

func (l *ErrorLog) Get(id int64) (LastError, bool) {
	if l == nil {
		return LastError{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.m[id]
	return e, ok
}

func (l *ErrorLog) Forget(id int64) {
	l.mu.Lock()
	delete(l.m, id)
	l.mu.Unlock()
}
