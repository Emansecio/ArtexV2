package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestGlobSegsFormalInvariants_NoExponentialBacktracking(t *testing.T) {
	// 20 consecutive "**" segments followed by a non-matching tail against a
	// 20-segment path triggers C(40,20) ≈ 1.37e11 recursive calls under naive
	// backtracking. Iterative DP must finish in microseconds.
	pat := make([]string, 21)
	for i := 0; i < 20; i++ {
		pat[i] = "**"
	}
	pat[20] = "nope"
	name := make([]string, 20)
	for i := range name {
		name[i] = "seg"
	}

	start := time.Now()
	if globSegs(pat, name) {
		t.Fatal("expected mismatch for trailing 'nope'")
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("globSegs took %v on 20 consecutive ** segments (exponential backtracking regression)", elapsed)
	}

	// Verify exact semantics across edge cases.
	cases := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"**", "a/b/c", true},
		{"**", "a", true},
		{"**/**/**/c", "a/b/c", true},
		{"**/**/**/d", "a/b/c", false},
		{"a/**/b/**/c", "a/b/c", true},
		{"a/**/b/**/c", "a/x/y/b/z/c", true},
		{"a/**/b/**/c", "a/x/y/b/z/d", false},
		{"a/**", "a/b/c", true},
		{"a/**", "a", true},
		{"**/b/*.go", "x/y/b/main.go", true},
		{"**/b/*.go", "b/main.go", true},
		{"**/b/*.go", "b/sub/main.go", false},
		{"*.txt", "sub/dir/file.txt", true},
		{"a/b", "a/b", true},
		{"a/b", "a/b/c", false},
	}
	for _, tc := range cases {
		if got := globMatch(tc.pattern, tc.path); got != tc.want {
			t.Errorf("globMatch(%q, %q) = %v, want %v", tc.pattern, tc.path, got, tc.want)
		}
	}
}

func TestConfinedFileToolsFormalInvariants_FIFONonBlockingAndTOCTOU(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX FIFOs are Unix-only")
	}

	base := t.TempDir()
	work := filepath.Join(base, "tasks", "1", "i1")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}

	fifoPath := filepath.Join(work, "trap.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	// 1. Direct calls on a FIFO must fail immediately without blocking.
	done := make(chan error, 1)
	go func() {
		w, err := openWorkRoot(base, work)
		if err != nil {
			done <- err
			return
		}
		defer w.Close()

		if _, err := w.readFile("trap.fifo"); !errors.Is(err, errNotRegular) {
			done <- errors.New("readFile on FIFO did not return errNotRegular")
			return
		}
		if err := w.writeFile("trap.fifo", []byte("x")); !errors.Is(err, errNotRegular) {
			done <- errors.New("writeFile on FIFO did not return errNotRegular")
			return
		}
		// Simulate post-Stat TOCTOU: open the FIFO directly with O_NONBLOCK and
		// verify checkOpened rejects it immediately without hanging.
		f, err := w.OpenFile("trap.fifo", os.O_RDONLY|openNonBlockFlag, 0)
		if err != nil {
			done <- err
			return
		}
		err = checkOpened(f)
		f.Close()
		if !errors.Is(err, errNotRegular) {
			done <- errors.New("checkOpened on non-blocking FIFO fd did not return errNotRegular")
			return
		}
		if f, err := openBbotOutput(base, work, "trap.fifo"); err == nil {
			f.Close()
			done <- errors.New("openBbotOutput opened FIFO")
			return
		}
		if f, err := openScanOutput(base, work, "trap.fifo"); err == nil {
			f.Close()
			done <- errors.New("openScanOutput opened FIFO")
			return
		}
		done <- nil
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("FIFO operation blocked (TOCTOU protection failed)")
	}

	// 2. Concurrent regular-file <-> FIFO swap race must never hang.
	racePath := filepath.Join(work, "swap.json")
	regTmp := filepath.Join(work, "reg.tmp")
	fifoTmp := filepath.Join(work, "fifo.tmp")
	if err := os.WriteFile(racePath, []byte(`{"type":"DNS_NAME","host":"ok.example","scope_distance":0}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	swapDone := make(chan struct{})
	go func() {
		defer close(swapDone)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if i%2 == 0 {
				_ = os.Remove(fifoTmp)
				if syscall.Mkfifo(fifoTmp, 0o600) == nil {
					_ = os.Rename(fifoTmp, racePath)
				}
			} else {
				if os.WriteFile(regTmp, []byte(`{"type":"DNS_NAME","host":"ok.example","scope_distance":0}`+"\n"), 0o644) == nil {
					_ = os.Rename(regTmp, racePath)
				}
			}
		}
	}()

	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		w, err := openWorkRoot(base, work)
		if err != nil {
			return
		}
		defer w.Close()
		for i := 0; i < 200; i++ {
			_, _ = w.readFile("swap.json")
			if f, err := openBbotOutput(base, work, "swap.json"); err == nil {
				_ = f.Close()
			}
		}
	}()

	select {
	case <-readerDone:
		close(stop)
		<-swapDone
	case <-time.After(5 * time.Second):
		close(stop)
		t.Fatal("concurrent FIFO swap hung readFile/openBbotOutput")
	}
}

func TestBbotFastParserFormalEquivalence(t *testing.T) {
	refParseLine := func(line []byte) (bbotEvent, bool, bool) {
		var raw bbotRawEvent
		if json.Unmarshal(line, &raw) != nil {
			return bbotEvent{}, false, false
		}
		ev := bbotTyped(raw)
		if raw.ScopeDistance != nil && *raw.ScopeDistance == 0 {
			ev.Source = factSourceToolOutput
			return ev, true, true
		}
		ev.Source = factSourceThirdPartyIntel
		return ev, false, true
	}

	lines := []string{
		`{"type":"DNS_NAME","data":"sub0.example.com","scope_distance":0,"module":"subdomain_enum","tags":["in-scope"]}`,
		`{"type":"DNS_NAME","host":"WWW.EXAMPLE.COM.","scope_distance":0,"module":"crt","module_sequence":"crt>dns"}`,
		`{"type":"IP_ADDRESS","host":"192.0.2.10","scope_distance":0,"data":"192.0.2.10"}`,
		`{"type":"IP_ADDRESS","host":"2001:db8::1","scope_distance":0}`,
		`{"type":"OPEN_TCP_PORT","host":"api.example.com","port":443,"scope_distance":0}`,
		`{"type":"OPEN_TCP_PORT","host":"api.example.com","port":99999,"scope_distance":0}`,
		`{"type":"URL","host":"app.example.com","url":"https://user:pass@app.example.com/a?b=1","scope_distance":0}`,
		`{"type":"FINDING","host":"www.example.com","scope_distance":0,"data":{"desc":"escaped \"quote\" \n line"}}`,
		`{"type":"DNS_NAME","host":"intel.example.net","scope_distance":1,"data_json":"fallback-data"}`,
		`{"type":"DNS_NAME","host":"intel.example.net","scope_distance":1,"data":null,"data_json":"fallback-when-null"}`,
		`{"type":"DNS_NAME","host":"intel.example.net","scope_distance":1,"data":"","data_json":"ignored"}`,
		`{"type":"DNS_NAME","host":"missing-scope.example.net","scope_distance":null}`,
		`{"type":"DNS_NAME","host":"neg-scope.example.net","scope_distance":-1}`,
		`{"TYPE":"DNS_NAME","HOST":"upper-key.example.com","SCOPE_DISTANCE":0}`,
		`{"type":"DNS_NAME","type":"URL","host":"dup.example.com","url":"https://dup.example.com/x","scope_distance":0}`,
		`{"type":"DNS_NAME","data":"unicode-\u00e9","scope_distance":0}`,
		`{"type":"DNS_NAME","data":"utf8-café","scope_distance":0}`,
		`{"type":"DNS_NAME","scope_distance":0.0}`,
		`{"type":"DNS_NAME","scope_distance":01}`,
		`{"type":"DNS_NAME","tags":["a",]}`,
		`{"type":"DNS_NAME","scope_distance":0} trailing`,
		`not json at all`,
		`{}`,
		`[]`,
		`{"type":"bad type!","host":"bad host!","scope_distance":0}`,
	}

	var p bbotLineParser
	for i, line := range lines {
		b := []byte(line)
		gotEv, gotIn, gotOK := p.parseLine(b)
		wantEv, wantIn, wantOK := refParseLine(b)
		if gotOK != wantOK || gotIn != wantIn || !reflect.DeepEqual(gotEv, wantEv) {
			t.Errorf("line %d %q:\n got  (%+v, inScope=%v, ok=%v)\n want (%+v, inScope=%v, ok=%v)",
				i, line, gotEv, gotIn, gotOK, wantEv, wantIn, wantOK)
		}
	}

	// Ensure readBbotJSONL never aliases the reused line buffer across lines.
	var buf bytes.Buffer
	buf.WriteString(`{"type":"DNS_NAME","data":"first.example.com","host":"first.example.com","scope_distance":0,"module":"m1"}` + "\n")
	buf.WriteString(`{"type":"DNS_NAME","data":"second.example.com","host":"second.example.com","scope_distance":0,"module":"m2"}` + "\n")
	res, oversized, err := readBbotJSONL(&buf)
	if err != nil || oversized != 0 || len(res.InScope) != 2 {
		t.Fatalf("readBbotJSONL = (%+v, %d, %v)", res, oversized, err)
	}
	if res.InScope[0].Host != "first.example.com" || res.InScope[0].Quoted != `"first.example.com"` || res.InScope[0].Module != "m1" ||
		res.InScope[1].Host != "second.example.com" || res.InScope[1].Quoted != `"second.example.com"` || res.InScope[1].Module != "m2" {
		t.Fatalf("line buffer aliasing corruption: %+v", res.InScope)
	}
	if strings.Contains(res.InScope[0].Quoted, "second") {
		t.Fatalf("first line quoted string overwritten by second line: %q", res.InScope[0].Quoted)
	}
}
