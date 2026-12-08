package server

import (
	"log"
	"sync"

	"github.com/Autumn-27/artex/db"
)

// usageSink serializes tool_usage/skill_usage writes asynchronously, falling back inline when full.
type usageSink struct {
	pg     *db.DB
	ch     chan func()
	mu     sync.RWMutex
	closed bool
	done   chan struct{}
}

var usageSinks sync.Map

func usageRecorderFor(pg *db.DB) *usageSink {
	if pg == nil {
		return nil
	}
	if v, ok := usageSinks.Load(pg); ok {
		return v.(*usageSink)
	}
	s := &usageSink{pg: pg, ch: make(chan func(), 256), done: make(chan struct{})}
	actual, loaded := usageSinks.LoadOrStore(pg, s)
	if !loaded {
		go func() {
			defer close(s.done)
			for f := range s.ch {
				f()
			}
		}()
	}
	return actual.(*usageSink)
}

func (s *usageSink) enqueue(f func()) {
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return
	}
	select {
	case s.ch <- f:
		s.mu.RUnlock()
	default:
		s.mu.RUnlock()
		f()
	}
}

func (s *usageSink) flush() {
	done := make(chan struct{})
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		<-s.done
		return
	}
	s.ch <- func() { close(done) }
	s.mu.RUnlock()
	<-done
}

func (s *usageSink) close() {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.ch)
	}
	s.mu.Unlock()
	<-s.done
}

func (s *usageSink) InsertToolUsage(u *db.ToolUsage) error {
	s.enqueue(func() {
		if err := s.pg.InsertToolUsage(u); err != nil {
			log.Printf("[toolusage] insert %s: %v", u.ToolKey, err)
		}
	})
	return nil
}

func (s *usageSink) InsertSkillUsage(u *db.SkillUsage) error {
	s.enqueue(func() {
		if err := s.pg.InsertSkillUsage(u); err != nil {
			log.Printf("[skillusage] insert: %v", err)
		}
	})
	return nil
}

func flushUsageLedger(pg *db.DB) {
	if pg != nil {
		if v, ok := usageSinks.Load(pg); ok {
			v.(*usageSink).flush()
		}
	}
}

func closeUsageSink(pg *db.DB) {
	if pg != nil {
		if v, ok := usageSinks.LoadAndDelete(pg); ok {
			v.(*usageSink).close()
		}
	}
}
