package agent

import (
	"strings"
	"testing"
)

func TestScanIngestPilar4Formats(t *testing.T) {
	cases := []struct {
		format     string
		input      string
		wantEvents int
		wantAssets int
	}{
		{
			format:     "katana-jsonl",
			input:      `{"request":{"endpoint":"https://user:pass@app.example.com/api/v1/users","method":"GET"}}` + "\n",
			wantEvents: 1,
			wantAssets: 1,
		},
		{
			format:     "naabu-jsonl",
			input:      `{"host":"app.example.com","ip":"192.0.2.1","port":8443}` + "\n",
			wantEvents: 1,
			wantAssets: 1,
		},
		{
			format:     "dalfox-jsonl",
			input:      `{"type":"V","data":"https://app.example.com/search?q=xss","param":"q","method":"GET"}` + "\n",
			wantEvents: 1,
			wantAssets: 1,
		},
		{
			format:     "tlsx-jsonl",
			input:      `{"host":"app.example.com","port":"443","subject_cn":"app.example.com","subject_an":["*.api.example.com"]}` + "\n",
			wantEvents: 1,
			wantAssets: 2,
		},
		{
			format:     "dnsx-jsonl",
			input:      `{"host":"app.example.com","a":["192.0.2.5"]}` + "\n",
			wantEvents: 1,
			wantAssets: 2,
		},
		{
			format:     "subfinder-jsonl",
			input:      `{"host":"sub.example.com"}` + "\n",
			wantEvents: 1,
			wantAssets: 1,
		},
		{
			format:     "gau-lines",
			input:      "https://user:secret@app.example.com/item?id=1\nhttps://app.example.com/static\n",
			wantEvents: 2,
			wantAssets: 2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.format, func(t *testing.T) {
			reader := scanReaders[tc.format]
			if reader == nil {
				t.Fatalf("missing reader for %q", tc.format)
			}
			s := newScanIngest()
			if err := reader(strings.NewReader(tc.input), s); err != nil {
				t.Fatalf("reader(%s) error: %v", tc.format, err)
			}
			if s.Events != tc.wantEvents || len(s.Assets) != tc.wantAssets {
				t.Fatalf("format %s: events=%d assets=%d, want (%d, %d)", tc.format, s.Events, len(s.Assets), tc.wantEvents, tc.wantAssets)
			}
			for _, a := range s.Assets {
				if strings.Contains(a.URL, "pass@") || strings.Contains(a.URL, "secret@") {
					t.Fatalf("userinfo leaked in asset URL: %q", a.URL)
				}
			}
		})
	}
}
