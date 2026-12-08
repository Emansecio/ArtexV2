package traffic

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFormalInvariantHARImportByteCapIncludesHeaders(t *testing.T) {
	t.Parallel()
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	// Counterexample: entries with empty bodies and large headers (~4 KiB each)
	// must still be accounted against MaxTotalBytes so header-only bloat cannot
	// bypass the import byte cap.
	bigVal := strings.Repeat("H", 2048)
	doc := HAR{
		Log: &HARLog{
			Version: "1.2",
			Entries: []HAREntry{
				{
					StartedDateTime: "2026-06-01T00:00:00Z",
					Request: HARRequest{
						Method:  "GET",
						URL:     "https://hdr.example/1",
						Headers: []HARHeader{{Name: "X-Pad-Req", Value: bigVal}},
					},
					Response: HARResponse{
						Status:  200,
						Headers: []HARHeader{{Name: "X-Pad-Resp", Value: bigVal}},
						Content: HARContent{},
					},
				},
				{
					StartedDateTime: "2026-06-01T00:00:01Z",
					Request: HARRequest{
						Method:  "GET",
						URL:     "https://hdr.example/2",
						Headers: []HARHeader{{Name: "X-Pad-Req", Value: bigVal}},
					},
					Response: HARResponse{
						Status:  200,
						Headers: []HARHeader{{Name: "X-Pad-Resp", Value: bigVal}},
						Content: HARContent{},
					},
				},
			},
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}

	// Each entry has ~4.1 KiB of headers and 0 body bytes.
	// Cap at 5000 bytes: entry 0 imports, entry 1 truncates.
	res, err := tr.ImportHAR(raw, HARImportOptions{MaxTotalBytes: 5000})
	if err != nil {
		t.Fatalf("ImportHAR: %v", err)
	}
	if res.Imported != 1 || res.Skipped != 1 || !res.Truncated {
		t.Fatalf("header-cap ImportHAR = %+v, want imported=1 skipped=1 truncated=true", res)
	}

	// Single entry whose headers alone exceed MaxTotalBytes must be rejected/truncated.
	tr2, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr2.Close()

	res2, err := tr2.ImportHAR(raw, HARImportOptions{MaxTotalBytes: 1024})
	if err != nil {
		t.Fatalf("ImportHAR tight cap: %v", err)
	}
	if res2.Imported != 0 || res2.Skipped != 2 || !res2.Truncated {
		t.Fatalf("tight-cap ImportHAR = %+v, want imported=0 skipped=2 truncated=true", res2)
	}
}

func TestFormalInvariantHARUserinfoRedactionEverywhere(t *testing.T) {
	t.Parallel()
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	secrets := []string{"secretuser1", "secretpass1", "onlytoken2", "baduser3", "badpass3", "capuser4", "cappass4"}
	doc := HAR{
		Log: &HARLog{
			Version: "1.2",
			Entries: []HAREntry{
				{
					StartedDateTime: "2026-06-01T01:00:00Z",
					Request: HARRequest{
						Method: "GET",
						URL:    "https://secretuser1:secretpass1@api.example.com/v1/a",
					},
					Response: HARResponse{Status: 200, Content: HARContent{Text: "ok-a"}},
				},
				{
					StartedDateTime: "2026-06-01T01:00:01Z",
					Request: HARRequest{
						Method: "GET",
						URL:    "https://onlytoken2@api.example.com/v1/b",
					},
					Response: HARResponse{Status: 200, Content: HARContent{Text: "ok-b"}},
				},
				{
					StartedDateTime: "2026-06-01T01:00:02Z",
					Request: HARRequest{
						Method: "GET",
						URL:    "https://baduser3:badpass3@bad host/c",
					},
					Response: HARResponse{Status: 200},
				},
				{
					StartedDateTime: "2026-06-01T01:00:03Z",
					Request: HARRequest{
						Method: "GET",
						URL:    "https://capuser4:cappass4@api.example.com/v1/d",
					},
					Response: HARResponse{Status: 200, Content: HARContent{Text: strings.Repeat("Z", 4096)}},
				},
			},
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}

	res, err := tr.ImportHAR(raw, HARImportOptions{MaxTotalBytes: 512})
	if err != nil {
		t.Fatalf("ImportHAR: %v", err)
	}
	if res.Imported != 2 || res.Failed != 1 || !res.Truncated {
		t.Fatalf("ImportHAR result = %+v, want imported=2 failed=1 truncated=true", res)
	}

	// 1. No credential may leak into HARImportResult.Errors.
	for _, e := range res.Errors {
		for _, s := range secrets {
			if strings.Contains(e.URL, s) || strings.Contains(e.Reason, s) {
				t.Fatalf("import error leaked %q: %+v", s, e)
			}
		}
	}

	// 2. No credential may leak into stored URLs, headers, FTS, or ExportHAR.
	rows, total, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || total != 2 || len(rows) != 2 {
		t.Fatalf("Page = (%d, %d, %v)", len(rows), total, err)
	}
	for _, r := range rows {
		reqText, respText, err := tr.Get(r.ID)
		if err != nil {
			t.Fatalf("Get(%s): %v", r.ID, err)
		}
		for _, s := range secrets {
			if strings.Contains(r.URL, s) || strings.Contains(reqText, s) || strings.Contains(respText, s) {
				t.Fatalf("stored exchange %s leaked %q", r.ID, s)
			}
		}
	}
	for _, s := range secrets {
		if found, tot, err := tr.Page(PageQuery{Query: s, RespMin: -1, RespMax: -1}, 0, 10); err != nil || tot != 0 || len(found) != 0 {
			t.Fatalf("FTS search found redacted secret %q: tot=%d err=%v", s, tot, err)
		}
	}
	exported, _, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	expRaw, _ := json.Marshal(exported)
	for _, s := range secrets {
		if strings.Contains(string(expRaw), s) {
			t.Fatalf("ExportHAR leaked %q", s)
		}
	}
}

func TestFormalInvariantPageFastCacheInvalidatesOnMutations(t *testing.T) {
	t.Parallel()
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	// Prime empty cache.
	rows, total, err := tr.PageFast(PageQuery{RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || total != 0 || len(rows) != 0 {
		t.Fatalf("initial PageFast = (%d, %d, %v), want 0/0", len(rows), total, err)
	}

	// Import 1 row -> cache must invalidate immediately.
	har1 := `{"log":{"version":"1.2","entries":[{"startedDateTime":"2026-06-01T00:00:00Z","request":{"method":"GET","url":"https://cache.example/1"},"response":{"status":200,"content":{"text":"a"}}}]}}`
	if res, err := tr.ImportHAR([]byte(har1), HARImportOptions{}); err != nil || res.Imported != 1 {
		t.Fatalf("ImportHAR 1 = (%+v, %v)", res, err)
	}
	rows, total, err = tr.PageFast(PageQuery{RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || total != 1 || len(rows) != 1 {
		t.Fatalf("after import PageFast = (%d, %d, %v), want 1/1", len(rows), total, err)
	}

	// DeleteHost -> cache must invalidate immediately.
	if _, err := tr.DeleteHost("cache.example"); err != nil {
		t.Fatal(err)
	}
	rows, total, err = tr.PageFast(PageQuery{RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || total != 0 || len(rows) != 0 {
		t.Fatalf("after delete PageFast = (%d, %d, %v), want 0/0", len(rows), total, err)
	}
}
