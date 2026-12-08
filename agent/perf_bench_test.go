package agent

import (
	"bytes"
	"fmt"
	"testing"
)

func BenchmarkReadBbotJSONL(b *testing.B) {
	var buf bytes.Buffer
	for i := 0; i < 1500; i++ {
		fmt.Fprintf(&buf, `{"type":"DNS_NAME","data":"sub%d.example.com","scope_distance":0,"module":"subdomain_enum","tags":["in-scope"]}`+"\n", i)
	}
	raw := buf.Bytes()
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, oversized, err := readBbotJSONL(bytes.NewReader(raw))
		if err != nil || oversized != 0 || len(res.InScope) != 1500 {
			b.Fatalf("readBbotJSONL: inScope=%d oversized=%d err=%v", len(res.InScope), oversized, err)
		}
	}
}
