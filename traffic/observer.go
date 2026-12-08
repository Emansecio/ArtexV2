package traffic

import (
	"net/http"
	"strings"
)

const (
	maxObserverReqBody  = 512 * 1024
	maxObserverRespBody = 4 * 1024 * 1024
)

type ObservedExchange struct {
	ID, Host, Method, URLTemplate, URL, ContentType, TaskID, SourceTool string
	TS                                                                  int64
	Status                                                              int
	IsReplay                                                            bool
	ReqHeader, RespHeader                                               http.Header
	ReqBody, RespBody                                                   []byte
}

type ExchangeObserver func(ObservedExchange)

func (t *Traffic) SetObserver(fn ExchangeObserver) {
	if t == nil {
		return
	}
	if fn == nil {
		t.observer.Store(nil)
	} else {
		t.observer.Store(&fn)
	}
}

func (t *Traffic) hasObserver() bool {
	if t == nil {
		return false
	}
	ptr := t.observer.Load()
	return ptr != nil && *ptr != nil
}

func (t *Traffic) emitObserved(ex ObservedExchange) {
	if t != nil {
		if ptr := t.observer.Load(); ptr != nil && *ptr != nil {
			(*ptr)(ex)
		}
	}
}

func boundedBodyCopy(b []byte, limit int) []byte {
	if len(b) == 0 || limit <= 0 {
		return nil
	}
	return append([]byte(nil), b[:min(len(b), limit)]...)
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
