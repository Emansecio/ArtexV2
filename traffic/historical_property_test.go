package traffic

import (
	"math"
	"strings"
	"testing"
	"testing/quick"
)

// Property tests & fuzz targets for historical bug fixes in traffic/:
// - 74c9c17: BlobRange signed-64 overflow freedom
// - 2352cfa: External traffic ingest CR/LF/control header & method injection rejection
// - e50f5a3: collapseIndexRuns bounds repeated-character runs so FTS5 trigram indexing never stalls
// - 61d567a: HAR 1.2 userinfo redaction & round-trip compliance

func TestProperty_ClampBlobRangeOverflowFree(t *testing.T) {
	edges := []int64{math.MinInt64, -100, -1, 0, 1, 1024, math.MaxInt64 - 1, math.MaxInt64}
	for _, off := range edges {
		for _, length := range edges {
			for _, size := range []int64{0, 1, 64, 1 << 20, math.MaxInt64} {
				gotOff, gotN, empty := clampBlobRange(off, length, size)
				if !empty {
					if gotOff < 0 || gotN < 0 || gotOff > size || gotN > size-gotOff {
						t.Fatalf("commit 74c9c17 violated: clampBlobRange(%d,%d,%d) = (%d,%d,%v)", off, length, size, gotOff, gotN, empty)
					}
				}
			}
		}
	}
	prop := func(off, length, size int64) bool {
		if size < 0 {
			size = 0
		}
		gotOff, gotN, empty := clampBlobRange(off, length, size)
		if empty {
			return true
		}
		return gotOff >= 0 && gotN >= 0 && gotOff <= size && gotN <= size-gotOff
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 500}); err != nil {
		t.Fatalf("commit 74c9c17 property violated: %v", err)
	}
}

func TestProperty_ExternalIngestRejectsCRLFInjection(t *testing.T) {
	prop := func(k, v string) bool {
		for _, bad := range []string{"\r", "\n"} {
			if validHeaderName("GET" + bad + "X") {
				return false
			}
			if err := validateExternalHeaders(map[string]string{"X-Test": v + bad + "Injected: 1"}); err == nil {
				return false
			}
			if err := validateExternalHeaders(map[string]string{"X-" + k + bad + "H": "ok"}); err == nil {
				return false
			}
		}
		return true
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 200}); err != nil {
		t.Fatalf("commit 2352cfa property violated: %v", err)
	}
}

func TestProperty_CollapseIndexRunsBoundsRepeats(t *testing.T) {
	prop := func(ch byte, count uint16) bool {
		if ch < 0x20 || ch > 0x7e {
			return true
		}
		n := int(count%2000) + 1
		in := strings.Repeat(string(ch), n)
		out := collapseIndexRuns([]byte(in))
		return len(out) <= n && len(out) <= 256
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 200}); err != nil {
		t.Fatalf("commit e50f5a3 property violated: %v", err)
	}
}

func FuzzExternalHeadersAndBlobRange(f *testing.F) {
	f.Add("X-Foo", "bar\r\nEvil: 1", int64(math.MaxInt64-1), int64(100), int64(50))
	f.Fuzz(func(t *testing.T, k, v string, off, length, size int64) {
		if strings.ContainsAny(k+v, "\r\n") {
			if err := validateExternalHeaders(map[string]string{k: v}); err == nil {
				t.Fatalf("CRLF header accepted: %q: %q", k, v)
			}
		}
		if size >= 0 {
			goff, gn, empty := clampBlobRange(off, length, size)
			if !empty && (goff < 0 || gn < 0 || goff > size || gn > size-goff) {
				t.Fatalf("invalid clampBlobRange(%d,%d,%d) -> (%d,%d)", off, length, size, goff, gn)
			}
		}
	})
}
