package report

import (
	"bytes"
	"encoding/csv"
	"path/filepath"
	"strings"
	"testing"
	"testing/quick"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// Property tests for historical bug fixes in report:
// - fde809d: CSV formula injection neutralization (=, +, -, @, \t, \r)
// - 88aefa0: UTF-8 valid, path-safe, length-bounded zip/markdown finding filenames

func TestProperty_CSVCellNeutralizesFormulaTriggers(t *testing.T) {
	triggers := []string{"=", "+", "-", "@", "\t", "\r", "  =", "\t+", "\n="}
	for _, trig := range triggers {
		prop := func(tail string) bool {
			in := trig + tail
			out := csvCell(in)
			if out == "" {
				return true
			}
			// Must never start directly with a spreadsheet formula trigger.
			switch out[0] {
			case '=', '+', '-', '@', '\t', '\r':
				return false
			}
			// Round-trip through FindingsCSV must parse cleanly and preserve safety.
			raw := FindingsCSV([]*db.DBFinding{{ID: 1, Name: in, Severity: "high", Evidence: in}})
			recs, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
			if err != nil || len(recs) < 2 {
				return false
			}
			for _, cell := range recs[1] {
				if len(cell) > 0 {
					switch cell[0] {
					case '=', '+', '-', '@', '\t', '\r':
						return false
					}
				}
			}
			return true
		}
		if err := quick.Check(prop, &quick.Config{MaxCount: 50}); err != nil {
			t.Fatalf("commit fde809d property violated for trigger %q: %v", trig, err)
		}
	}
}

func TestProperty_FindingFilenameUTF8AndPathSafe(t *testing.T) {
	prop := func(id uint16, title string) bool {
		if !utf8.ValidString(title) {
			return true
		}
		name := FindingFilename(&db.DBFinding{ID: int64(id) + 1, Name: title, Severity: "critical"})
		if !utf8.ValidString(name) {
			return false
		}
		if strings.ContainsAny(name, `/\`) || filepath.Base(name) != name || name == "." || name == ".." || strings.ContainsRune(name, 0) {
			return false
		}
		return len(name) > 0 && len(name) <= 255
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 300}); err != nil {
		t.Fatalf("commit 88aefa0 property violated: %v", err)
	}
}

func FuzzCSVCellAndFilename(f *testing.F) {
	f.Add("=CMD|' /C calc'!A0")
	f.Add("中文漏洞名称🔥🔥/../../etc/passwd")
	f.Fuzz(func(t *testing.T, s string) {
		out := csvCell(s)
		if len(out) > 0 {
			switch out[0] {
			case '=', '+', '-', '@', '\t', '\r':
				t.Fatalf("unsafe csv cell %q for input %q", out, s)
			}
		}
		if utf8.ValidString(s) {
			fn := FindingFilename(&db.DBFinding{ID: 7, Name: s, Severity: "high"})
			if !utf8.ValidString(fn) || filepath.Base(fn) != fn || fn == "." || fn == ".." || strings.ContainsAny(fn, `/\`) {
				t.Fatalf("unsafe filename %q for input %q", fn, s)
			}
		}
	})
}
