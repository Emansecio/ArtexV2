package egress

import (
	"net/http"
	"strconv"
	"testing"
	"testing/quick"
	"time"
)

// Property tests & fuzz targets for historical bug fixes in egress/:
// - 7bbb026: Retry-After overflow-safe parsing (never wraps negative on huge ints or far-future dates)

func TestProperty_ParseRetryAfterNeverOverflowsOrWrapsNegative(t *testing.T) {
	g := New(Profile{BaseDelay: 100 * time.Millisecond, MaxDelay: 30 * time.Second})
	prop := func(secs int64, attempt uint8) bool {
		d, ok := g.backoff(http.Header{"Retry-After": {strconv.FormatInt(secs, 10)}}, int(attempt))
		if ok && (d < 0 || d > g.p.MaxDelay) {
			return false
		}
		return true
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 400}); err != nil {
		t.Fatalf("commit 7bbb026 property violated: %v", err)
	}
	for _, huge := range []string{"99999999999999999999", "9223372036854775807", "92233720368"} {
		if d, ok := g.backoff(http.Header{"Retry-After": {huge}}, 0); ok || d != 0 {
			t.Fatalf("backoff(%q) = %v (ok=%v), want refusal", huge, d, ok)
		}
	}
}

func FuzzParseRetryAfter(f *testing.F) {
	g := New(Profile{BaseDelay: 100 * time.Millisecond, MaxDelay: 30 * time.Second})
	f.Add("120")
	f.Add("9999999999999999999999")
	f.Add("Wed, 21 Oct 2099 07:28:00 GMT")
	f.Add("-1")
	f.Fuzz(func(t *testing.T, s string) {
		if d, ok := g.backoff(http.Header{"Retry-After": {s}}, 0); ok && (d < 0 || d > g.p.MaxDelay) {
			t.Fatalf("backoff(%q) returned out-of-bounds duration %v", s, d)
		}
	})
}
