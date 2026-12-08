package server

import (
	"sync"

	"github.com/Autumn-27/artex/db"
)

type pubSubHub[T any] struct {
	mu   sync.RWMutex
	subs map[string]map[chan T]chan struct{}
}

func newPubSubHub[T any]() pubSubHub[T] {
	return pubSubHub[T]{subs: map[string]map[chan T]chan struct{}{}}
}

func (h *pubSubHub[T]) Subscribe(channel string) (<-chan T, func()) {
	ch, _, unsub := h.SubscribeResync(channel)
	return ch, unsub
}

func (h *pubSubHub[T]) SubscribeResync(channel string) (<-chan T, <-chan struct{}, func()) {
	ch, ov := make(chan T, 256), make(chan struct{}, 1)
	h.mu.Lock()
	if h.subs[channel] == nil {
		h.subs[channel] = map[chan T]chan struct{}{}
	}
	h.subs[channel][ch] = ov
	h.mu.Unlock()
	var once sync.Once
	return ch, ov, func() {
		once.Do(func() {
			h.mu.Lock()
			if m := h.subs[channel]; m != nil {
				delete(m, ch)
				if len(m) == 0 {
					delete(h.subs, channel)
				}
			}
			h.mu.Unlock()
			close(ch)
		})
	}
}

func (h *pubSubHub[T]) Publish(channel string, v T) {
	if h == nil {
		return
	}
	h.mu.RLock()
	for ch, ov := range h.subs[channel] {
		select {
		case ch <- v:
		default:
			select {
			case ov <- struct{}{}:
			default:
			}
		}
	}
	h.mu.RUnlock()
}

type Broadcaster struct{ pubSubHub[db.Activity] }

func NewBroadcaster() *Broadcaster { return &Broadcaster{newPubSubHub[db.Activity]()} }
