package traffic

import (
	"net/http"
	"strings"
)

const (
	// maxObserverReqBody bounds the request body slice handed to passive analyzers.
	maxObserverReqBody = 512 * 1024
	// maxObserverRespBody bounds the response body slice handed to passive analyzers
	// (matching the 4 MiB JS/SourceMap/OpenAPI budget).
	maxObserverRespBody = 4 * 1024 * 1024
)

// ObservedExchange is an immutable snapshot of a committed HTTP exchange handed
// off asynchronously to passive analyzers after SQLite persistence completes.
type ObservedExchange struct {
	ID          string
	TS          int64
	Host        string
	Method      string
	URLTemplate string
	URL         string
	Status      int
	ContentType string
	TaskID      string
	IsReplay    bool
	ReqHeader   http.Header
	ReqBody     []byte
	RespHeader  http.Header
	RespBody    []byte
}

// ExchangeObserver receives immutable snapshots of newly committed exchanges.
// Implementations must return immediately (e.g. non-blocking send to a bounded queue).
type ExchangeObserver func(ObservedExchange)

// SetObserver registers (or clears when fn is nil) the passive exchange observer.
func (t *Traffic) SetObserver(fn ExchangeObserver) {
	if t == nil {
		return
	}
	if fn == nil {
		t.observer.Store(nil)
		return
	}
	f := fn
	t.observer.Store(&f)
}

func (t *Traffic) hasObserver() bool {
	if t == nil {
		return false
	}
	ptr := t.observer.Load()
	return ptr != nil && *ptr != nil
}

func (t *Traffic) emitObserved(ex ObservedExchange) {
	if t == nil {
		return
	}
	ptr := t.observer.Load()
	if ptr == nil || *ptr == nil {
		return
	}
	(*ptr)(ex)
}

func boundedBodyCopy(b []byte, limit int) []byte {
	if len(b) == 0 || limit <= 0 {
		return nil
	}
	if len(b) > limit {
		b = b[:limit]
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

func sanitizeTaskIDAttr(taskID string) string {
	taskID = strings.TrimSpace(taskID)
	if len(taskID) == 0 || len(taskID) > 24 {
		return ""
	}
	for i := 0; i < len(taskID); i++ {
		if taskID[i] < '0' || taskID[i] > '9' {
			return ""
		}
	}
	return taskID
}

func boolToSQLiteInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
