package llmpool

import (
	"context"
	"errors"
	"iter"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

type streamFuncProvider func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error]

func (f streamFuncProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, nil
}

func (f streamFuncProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return f(ctx, req)
}

func TestPoolFailsOverAfterBareMessageStartOn504(t *testing.T) {
	reg := NewRegistry(nil, nil)
	p := New([]*Member{
		{
			ID: 1, Name: "devin", Model: "claude-opus-4-6",
			Prov: streamFuncProvider(func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
				return func(yield func(llm.StreamEvent, error) bool) {
					if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
						return
					}
					yield(llm.StreamEvent{}, &llm.HTTPStatusError{
						Prefix: "devin", StatusCode: http.StatusGatewayTimeout, Body: "stream idle timeout after 120s",
					})
				}
			}),
		},
		{
			ID: 2, Name: "backup", Model: "claude-sonnet-4-6",
			Prov: streamFuncProvider(func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
				return func(yield func(llm.StreamEvent, error) bool) {
					if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
						return
					}
					if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "backup ok"}, nil) {
						return
					}
					yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
				}
			}),
		},
	}, reg)

	var gotText string
	for ev, err := range p.Stream(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}}) {
		if err != nil {
			t.Fatalf("unexpected pool error: %v", err)
		}
		if ev.Type == llm.SETextDelta {
			gotText += ev.Text
		}
	}
	if gotText != "backup ok" {
		t.Fatalf("gotText = %q, want %q", gotText, "backup ok")
	}
}

func TestPoolHedgedFailsOverAfterBareMessageStartOn504(t *testing.T) {
	t.Run("m0 bare MessageStart then 504 fails over to m1", func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		p := New([]*Member{
			{
				ID: 1, Name: "m0", Model: "m0", Rank: 10,
				Prov: streamFuncProvider(func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
					return func(yield func(llm.StreamEvent, error) bool) {
						if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
							return
						}
						yield(llm.StreamEvent{}, &llm.HTTPStatusError{
							Prefix: "devin", StatusCode: http.StatusGatewayTimeout, Body: "stream idle timeout after 120s",
						})
					}
				}),
			},
			{
				ID: 2, Name: "m1", Model: "m1", Rank: 10,
				Prov: streamFuncProvider(func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
					return func(yield func(llm.StreamEvent, error) bool) {
						if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
							return
						}
						if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "hedged backup ok"}, nil) {
							return
						}
						yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
					}
				}),
			},
		}, reg)
		p.SetHedgeDelay(20 * time.Millisecond)

		var gotText string
		var msgStarts int
		for ev, err := range p.Stream(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}}) {
			if err != nil {
				t.Fatalf("unexpected pool error: %v", err)
			}
			if ev.Type == llm.SEMessageStart {
				msgStarts++
			}
			if ev.Type == llm.SETextDelta {
				gotText += ev.Text
			}
		}
		if gotText != "hedged backup ok" || msgStarts != 1 {
			t.Fatalf("gotText=%q msgStarts=%d, want 'hedged backup ok'/1", gotText, msgStarts)
		}
	})

	t.Run("m0 bare MessageStart then stall loses hedge race to m1", func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		m0Canceled := make(chan struct{})
		p := New([]*Member{
			{
				ID: 1, Name: "m0-stall", Model: "m0", Rank: 10,
				Prov: streamFuncProvider(func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
					return func(yield func(llm.StreamEvent, error) bool) {
						if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
							return
						}
						<-ctx.Done()
						defer close(m0Canceled)
						yield(llm.StreamEvent{}, ctx.Err())
					}
				}),
			},
			{
				ID: 2, Name: "m1-fast", Model: "m1", Rank: 10,
				Prov: streamFuncProvider(func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
					return func(yield func(llm.StreamEvent, error) bool) {
						if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
							return
						}
						if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "m1 won"}, nil) {
							return
						}
						yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
					}
				}),
			},
		}, reg)
		p.SetHedgeDelay(15 * time.Millisecond)

		var gotText string
		for ev, err := range p.Stream(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}}) {
			if err != nil {
				t.Fatalf("unexpected pool error: %v", err)
			}
			if ev.Type == llm.SETextDelta {
				gotText += ev.Text
			}
		}
		if gotText != "m1 won" {
			t.Fatalf("gotText=%q, want 'm1 won'", gotText)
		}
		select {
		case <-m0Canceled:
		case <-time.After(time.Second):
			t.Fatal("m0 was not canceled after m1 won")
		}
	})

	t.Run("m0 and m1 both bare MessageStart then 504 fail over to m2", func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		bare504 := streamFuncProvider(func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			return func(yield func(llm.StreamEvent, error) bool) {
				if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
					return
				}
				yield(llm.StreamEvent{}, &llm.HTTPStatusError{
					Prefix: "devin", StatusCode: http.StatusGatewayTimeout, Body: "stream idle timeout",
				})
			}
		})
		p := New([]*Member{
			{ID: 1, Name: "m0", Model: "m0", Rank: 10, Prov: bare504},
			{ID: 2, Name: "m1", Model: "m1", Rank: 10, Prov: bare504},
			{
				ID: 3, Name: "m2", Model: "m2", Rank: 5,
				Prov: streamFuncProvider(func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
					return func(yield func(llm.StreamEvent, error) bool) {
						if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
							return
						}
						if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "m2 fallback"}, nil) {
							return
						}
						yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
					}
				}),
			},
		}, reg)
		p.SetHedgeDelay(15 * time.Millisecond)

		var gotText string
		for ev, err := range p.Stream(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}}) {
			if err != nil {
				t.Fatalf("unexpected pool error: %v", err)
			}
			if ev.Type == llm.SETextDelta {
				gotText += ev.Text
			}
		}
		if gotText != "m2 fallback" {
			t.Fatalf("gotText=%q, want 'm2 fallback'", gotText)
		}
	})
}

func TestPoolHedgedPreservesMessageStartUsageOnNonFailoverError(t *testing.T) {
	t.Run("fast path m0 MessageStart then 422 preserves usage without starting m1", func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		var m1Called atomic.Bool
		wantErr := &llm.HTTPStatusError{
			Prefix: "anthropic", StatusCode: http.StatusUnprocessableEntity, Body: "unprocessable",
		}
		p := New([]*Member{
			{
				ID: 1, Name: "m0", Model: "m0", Rank: 10,
				Prov: streamFuncProvider(func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
					return func(yield func(llm.StreamEvent, error) bool) {
						if !yield(llm.StreamEvent{
							Type:  llm.SEMessageStart,
							Usage: llm.Usage{InputTokens: 123, CacheWriteTokens: 45},
						}, nil) {
							return
						}
						yield(llm.StreamEvent{}, wantErr)
					}
				}),
			},
			{
				ID: 2, Name: "m1", Model: "m1", Rank: 10,
				Prov: streamFuncProvider(func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
					m1Called.Store(true)
					return func(yield func(llm.StreamEvent, error) bool) {}
				}),
			},
		}, reg)
		p.SetHedgeDelay(5 * time.Second)

		var gotStarts []llm.StreamEvent
		var gotErr error
		for ev, err := range p.Stream(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}}) {
			if err != nil {
				gotErr = err
				break
			}
			if ev.Type == llm.SEMessageStart {
				gotStarts = append(gotStarts, ev)
			}
		}
		if !errors.Is(gotErr, wantErr) {
			t.Fatalf("gotErr = %v, want %v", gotErr, wantErr)
		}
		if len(gotStarts) != 1 || gotStarts[0].Usage.InputTokens != 123 || gotStarts[0].Usage.CacheWriteTokens != 45 {
			t.Fatalf("gotStarts = %+v, want 1 SEMessageStart with InputTokens=123 CacheWriteTokens=45", gotStarts)
		}
		if m1Called.Load() {
			t.Fatal("m1 should not have been started on fast-path non-failover error")
		}
	})

	t.Run("race path m0 MessageStart then provider DeadlineExceeded preserves usage and cancels m1", func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		m1Started := make(chan struct{})
		m1Canceled := make(chan struct{})
		p := New([]*Member{
			{
				ID: 1, Name: "m0", Model: "m0", Rank: 10,
				Prov: streamFuncProvider(func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
					return func(yield func(llm.StreamEvent, error) bool) {
						if !yield(llm.StreamEvent{
							Type:  llm.SEMessageStart,
							Usage: llm.Usage{InputTokens: 234, CacheWriteTokens: 56},
						}, nil) {
							return
						}
						<-m1Started
						yield(llm.StreamEvent{}, context.DeadlineExceeded)
					}
				}),
			},
			{
				ID: 2, Name: "m1", Model: "m1", Rank: 10,
				Prov: streamFuncProvider(func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
					return func(yield func(llm.StreamEvent, error) bool) {
						close(m1Started)
						<-ctx.Done()
						close(m1Canceled)
						yield(llm.StreamEvent{}, ctx.Err())
					}
				}),
			},
		}, reg)
		p.SetHedgeDelay(10 * time.Millisecond)

		var gotStarts []llm.StreamEvent
		var gotErr error
		for ev, err := range p.Stream(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}}) {
			if err != nil {
				gotErr = err
				break
			}
			if ev.Type == llm.SEMessageStart {
				gotStarts = append(gotStarts, ev)
			}
		}
		if !errors.Is(gotErr, context.DeadlineExceeded) {
			t.Fatalf("gotErr = %v, want context.DeadlineExceeded", gotErr)
		}
		if len(gotStarts) != 1 || gotStarts[0].Usage.InputTokens != 234 || gotStarts[0].Usage.CacheWriteTokens != 56 {
			t.Fatalf("gotStarts = %+v, want 1 SEMessageStart with InputTokens=234 CacheWriteTokens=56", gotStarts)
		}
		select {
		case <-m1Canceled:
		case <-time.After(time.Second):
			t.Fatal("m1 was not canceled after m0 non-failover error")
		}
	})

	t.Run("race path m1 MessageStart then 400 preserves m1 usage and cancels m0", func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		m0Canceled := make(chan struct{})
		wantErr := &llm.HTTPStatusError{
			Prefix: "anthropic", StatusCode: http.StatusBadRequest, Body: "bad request",
		}
		p := New([]*Member{
			{
				ID: 1, Name: "m0-stall", Model: "m0", Rank: 10,
				Prov: streamFuncProvider(func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
					return func(yield func(llm.StreamEvent, error) bool) {
						if !yield(llm.StreamEvent{
							Type:  llm.SEMessageStart,
							Usage: llm.Usage{InputTokens: 999},
						}, nil) {
							return
						}
						<-ctx.Done()
						close(m0Canceled)
						yield(llm.StreamEvent{}, ctx.Err())
					}
				}),
			},
			{
				ID: 2, Name: "m1-400", Model: "m1", Rank: 10,
				Prov: streamFuncProvider(func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
					return func(yield func(llm.StreamEvent, error) bool) {
						if !yield(llm.StreamEvent{
							Type:  llm.SEMessageStart,
							Usage: llm.Usage{InputTokens: 345, CacheWriteTokens: 67},
						}, nil) {
							return
						}
						yield(llm.StreamEvent{}, wantErr)
					}
				}),
			},
		}, reg)
		p.SetHedgeDelay(10 * time.Millisecond)

		var gotStarts []llm.StreamEvent
		var gotErr error
		for ev, err := range p.Stream(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}}) {
			if err != nil {
				gotErr = err
				break
			}
			if ev.Type == llm.SEMessageStart {
				gotStarts = append(gotStarts, ev)
			}
		}
		if !errors.Is(gotErr, wantErr) {
			t.Fatalf("gotErr = %v, want %v", gotErr, wantErr)
		}
		if len(gotStarts) != 1 || gotStarts[0].Usage.InputTokens != 345 || gotStarts[0].Usage.CacheWriteTokens != 67 {
			t.Fatalf("gotStarts = %+v, want 1 SEMessageStart with InputTokens=345 CacheWriteTokens=67", gotStarts)
		}
		select {
		case <-m0Canceled:
		case <-time.After(time.Second):
			t.Fatal("m0 was not canceled after m1 non-failover error")
		}
	})

	t.Run("early consumer break during buffered flush does not yield again", func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		p := New([]*Member{
			{
				ID: 1, Name: "m0", Model: "m0", Rank: 10,
				Prov: streamFuncProvider(func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
					return func(yield func(llm.StreamEvent, error) bool) {
						if !yield(llm.StreamEvent{
							Type:  llm.SEMessageStart,
							Usage: llm.Usage{InputTokens: 77},
						}, nil) {
							return
						}
						yield(llm.StreamEvent{}, &llm.HTTPStatusError{
							Prefix: "anthropic", StatusCode: http.StatusBadRequest, Body: "bad request",
						})
					}
				}),
			},
			{
				ID: 2, Name: "m1", Model: "m1", Rank: 10,
				Prov: streamFuncProvider(func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
					return func(yield func(llm.StreamEvent, error) bool) {}
				}),
			},
		}, reg)
		p.SetHedgeDelay(5 * time.Second)

		gotTokens := 0
		for ev, err := range p.Stream(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}}) {
			if err != nil {
				t.Fatalf("unexpected error before break: %v", err)
			}
			if ev.Type == llm.SEMessageStart {
				gotTokens = ev.Usage.InputTokens
				break
			}
		}
		if gotTokens != 77 {
			t.Fatalf("gotTokens = %d, want 77", gotTokens)
		}
	})
}
