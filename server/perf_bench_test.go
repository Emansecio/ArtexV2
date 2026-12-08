package server

import (
	"fmt"
	"strings"
	"testing"
)

func BenchmarkWSQueueCoalesceDelta(b *testing.B) {
	chunk := "abcdefgh" // 8 bytes -> ~32k appends to approach 256 KiB cap
	const chunks = 16000
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		q := newWSSendQueue()
		for j := 0; j < chunks; j++ {
			q.enqueue(wsOutbound{
				Channel: "task:1",
				Event:   "delta",
				Data:    DeltaFrame{Worker: "w1", Kind: "text", Text: chunk},
			})
		}
		batch := q.drain(nil, 64)
		if len(batch) != 1 || len(batch[0].Data.(DeltaFrame).Text) != chunks*len(chunk) {
			b.Fatalf("unexpected batch len=%d", len(batch))
		}
	}
}

func BenchmarkRedactPlaybookText(b *testing.B) {
	terms := make([]string, 40)
	for i := range terms {
		terms[i] = fmt.Sprintf("internal-svc-%02d.corp.example.net", i)
	}
	compiled := compileTargetTerms(terms)
	var sb strings.Builder
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&sb, "## Step %d\nRequested https://internal-svc-%02d.corp.example.net/api/v1/items?id=%d with hash 0xdeadbeef12345678 and version 1.2.3.4567 and build a1b2c3d4e5f6.\nResponse 200 OK with body {\"status\":\"ok\",\"count\":%d,\"trace\":\"abc123def456\"}.\n\n", i, i%40, i, i*7)
	}
	report := sb.String()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out := redactPlaybookText(report, compiled)
		if len(out) == 0 {
			b.Fatal("empty output")
		}
	}
}
