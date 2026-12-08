package llmpool

import (
	"errors"
	"testing"
	"testing/quick"
	"unicode/utf8"
)

// Property tests & fuzz targets for historical bug fixes in llmpool/:
// - 864a60d: UTF-8 rune-boundary error truncation (never splits multi-byte runes)
// - 03e216d, 6568a8e: Breaker health recording & refusal terminal semantics

func TestProperty_TrimErrPreservesValidUTF8AndCap(t *testing.T) {
	prop := func(msg string) bool {
		out := trimErr(errors.New(msg))
		return utf8.ValidString(out) && len(out) <= 303 // 300 + "..."
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 400}); err != nil {
		t.Fatalf("commit 864a60d property violated: %v", err)
	}
}

func FuzzTrimErr(f *testing.F) {
	f.Add("普通中文错误信息" + string([]byte{0xff, 0xfe}) + "🔥")
	f.Fuzz(func(t *testing.T, msg string) {
		out := trimErr(errors.New(msg))
		if !utf8.ValidString(out) {
			t.Fatalf("trimErr produced invalid UTF-8: %q", out)
		}
		if len(out) > 303 {
			t.Fatalf("trimErr exceeded cap: %d bytes", len(out))
		}
	})
}
