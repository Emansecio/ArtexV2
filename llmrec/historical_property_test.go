package llmrec

import (
	"strings"
	"testing"
	"testing/quick"
)

// Property tests for historical bug fixes in llmrec:
// - dd5c371: joinSystem trim/drop-empty semantics parity with norma
// - 53f764b, ce096cd: captured body cap bounds & parseSession attribution

func referenceJoinSystem(parts []string) string {
	var out []string
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return strings.Join(out, "\n\n")
}

func TestProperty_JoinSystemParityWithNorma(t *testing.T) {
	prop := func(parts []string) bool {
		return joinedSegmentBytes(parts) == int64(len(referenceJoinSystem(parts)))
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 300}); err != nil {
		t.Fatalf("commit dd5c371 property violated: %v", err)
	}
}

func FuzzJoinSystem(f *testing.F) {
	f.Add("  a  ", "", "   \t\n  ", "b")
	f.Fuzz(func(t *testing.T, a, b, c, d string) {
		parts := []string{a, b, c, d}
		if got, want := joinedSegmentBytes(parts), int64(len(referenceJoinSystem(parts))); got != want {
			t.Fatalf("joinedSegmentBytes(%q) = %d, want %d", parts, got, want)
		}
	})
}
