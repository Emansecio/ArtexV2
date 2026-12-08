package analyzer

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

func BenchmarkScanSecretsClean(b *testing.B) {
	body := []byte(strings.Repeat(`<div class="card"><h3>Product Item 12345</h3><p>Ordinary catalog description without credentials or tokens.</p></div>`+"\n", 4000))
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sigs := scanSecrets(body, true)
		if len(sigs) != 0 {
			b.Fatalf("unexpected signals: %d", len(sigs))
		}
	}
}

func BenchmarkAnalyzeJSBundleClean(b *testing.B) {
	var sb strings.Builder
	for i := 0; i < 1500; i++ {
		sb.WriteString("function computeWidgetValue")
		sb.WriteString(strings.Repeat("x", i%5))
		sb.WriteString("(a, b, c) { var total = a + b * 2 - c; if (total > 100) { return total / 2; } return total + 1; }\n")
	}
	body := []byte(sb.String())
	ex := traffic.ObservedExchange{
		ID: "ex-1", TaskID: "t1", Host: "app.example.com",
		Method: "GET", URL: "https://app.example.com/static/app.bundle.js",
	}
	ctx := context.Background()
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		norm := NewHostPathNormalizer()
		_, _, _ = analyzeJSExchange(ctx, ex, "/static/app.bundle.js", body, norm)
	}
}
