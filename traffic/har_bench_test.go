package traffic

import (
	"encoding/json"
	"fmt"
	"testing"
)

func makeBenchHAR(n int) []byte {
	type kv struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	entries := make([]map[string]any, n)
	for i := 0; i < n; i++ {
		entries[i] = map[string]any{
			"startedDateTime": fmt.Sprintf("2026-01-01T00:%02d:%02d.000Z", (i/60)%60, i%60),
			"time":            12,
			"request": map[string]any{
				"method":      "GET",
				"url":         fmt.Sprintf("https://bench.example.com/api/v1/items/%d?page=%d", i, i%10),
				"httpVersion": "HTTP/1.1",
				"headers":     []kv{{Name: "Host", Value: "bench.example.com"}, {Name: "Accept", Value: "application/json"}},
				"queryString": []kv{},
				"cookies":     []kv{},
				"headersSize": -1,
				"bodySize":    0,
			},
			"response": map[string]any{
				"status":      200,
				"statusText":  "OK",
				"httpVersion": "HTTP/1.1",
				"headers":     []kv{{Name: "Content-Type", Value: "application/json"}},
				"cookies":     []kv{},
				"content": map[string]any{
					"size":     64,
					"mimeType": "application/json",
					"text":     fmt.Sprintf(`{"id":%d,"name":"item-%d","ok":true}`, i, i),
				},
				"redirectURL": "",
				"headersSize": -1,
				"bodySize":    64,
			},
		}
	}
	raw, _ := json.Marshal(map[string]any{
		"log": map[string]any{
			"version": "1.2",
			"creator": map[string]any{"name": "bench", "version": "1"},
			"entries": entries,
		},
	})
	return raw
}

func BenchmarkImportHARBatch(b *testing.B) {
	raw := makeBenchHAR(200)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		tr, err := Open(b.TempDir(), "127.0.0.1:0")
		if err != nil {
			b.Fatalf("open: %v", err)
		}
		b.StartTimer()
		res, err := tr.ImportHAR(raw, HARImportOptions{})
		if err != nil || res.Imported != 200 {
			b.Fatalf("import: res=%+v err=%v", res, err)
		}
		b.StopTimer()
		_ = tr.Close()
	}
}

func BenchmarkExportHARBatch(b *testing.B) {
	tr, err := Open(b.TempDir(), "127.0.0.1:0")
	if err != nil {
		b.Fatalf("open: %v", err)
	}
	defer tr.Close()
	if res, err := tr.ImportHAR(makeBenchHAR(300), HARImportOptions{}); err != nil || res.Imported != 300 {
		b.Fatalf("seed: res=%+v err=%v", res, err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		doc, res, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{MaxEntries: 300})
		if err != nil || res.Exported != 300 || len(doc.Log.Entries) != 300 {
			b.Fatalf("export: res=%+v err=%v", res, err)
		}
	}
}

func BenchmarkPageFastUnfiltered(b *testing.B) {
	tr, err := Open(b.TempDir(), "127.0.0.1:0")
	if err != nil {
		b.Fatalf("open: %v", err)
	}
	defer tr.Close()
	if res, err := tr.ImportHAR(makeBenchHAR(1500), HARImportOptions{MaxEntries: 2000}); err != nil || res.Imported != 1500 {
		b.Fatalf("seed: res=%+v err=%v", res, err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rows, total, err := tr.PageFast(PageQuery{RespMin: -1, RespMax: -1}, 0, 50)
		if err != nil || total != 1500 || len(rows) != 50 {
			b.Fatalf("page: len=%d total=%d err=%v", len(rows), total, err)
		}
	}
}
