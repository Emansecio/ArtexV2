package hookvm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestCompileRejectsForbiddenConstructsAndImports(t *testing.T) {
	cases := []struct {
		name  string
		phase string
		src   string
	}{
		{"import_os", "request", `package hook; import "os"; func OnRequest(req *Request) error { _ = os.Getenv("HOME"); return nil }`},
		{"import_io_fs", "request", `package hook; import "io/fs"; func OnRequest(req *Request) error { return nil }`},
		{"import_net", "request", `package hook; import "net"; func OnRequest(req *Request) error { return nil }`},
		{"import_net_http", "request", `package hook; import "net/http"; func OnRequest(req *Request) error { return nil }`},
		{"import_os_exec", "request", `package hook; import "os/exec"; func OnRequest(req *Request) error { return nil }`},
		{"import_syscall", "request", `package hook; import "syscall"; func OnRequest(req *Request) error { return nil }`},
		{"import_unsafe", "request", `package hook; import "unsafe"; func OnRequest(req *Request) error { return nil }`},
		{"import_reflect", "request", `package hook; import "reflect"; func OnRequest(req *Request) error { return nil }`},
		{"import_time", "request", `package hook; import "time"; func OnRequest(req *Request) error { _ = time.Now(); return nil }`},
		{"import_math_rand", "request", `package hook; import "math/rand"; func OnRequest(req *Request) error { _ = rand.Int(); return nil }`},
		{"import_crypto_rand", "request", `package hook; import "crypto/rand"; func OnRequest(req *Request) error { return nil }`},
		{"import_fmt_disallowed", "request", `package hook; import "fmt"; func OnRequest(req *Request) error { return nil }`},
		{"import_sort_disallowed", "request", `package hook; import "sort"; func OnRequest(req *Request) error { return nil }`},
		{"dot_import", "request", `package hook; import . "strings"; func OnRequest(req *Request) error { return nil }`},
		{"blank_import", "request", `package hook; import _ "strings"; func OnRequest(req *Request) error { return nil }`},
		{"goroutine", "request", `package hook; func f(){}; func OnRequest(req *Request) error { go f(); return nil }`},
		{"channel_type", "request", `package hook; func OnRequest(req *Request) error { var c chan int; _ = c; return nil }`},
		{"select_stmt", "request", `package hook; func OnRequest(req *Request) error { select {}; return nil }`},
		{"defer_stmt", "request", `package hook; func f(){}; func OnRequest(req *Request) error { defer f(); return nil }`},
		{"goto_stmt", "request", `package hook; func OnRequest(req *Request) error { goto end; end: return nil }`},
		{"init_func", "request", `package hook; func init() {}; func OnRequest(req *Request) error { return nil }`},
		{"mutable_global", "request", `package hook; var counter = 0; func OnRequest(req *Request) error { counter++; return nil }`},
		{"switch_stmt", "request", `package hook; func OnRequest(req *Request) error { switch req.Method { case "GET": }; return nil }`},
		{"address_of", "request", `package hook; func OnRequest(req *Request) error { x := 1; _ = &x; return nil }`},
		{"func_lit", "request", `package hook; func OnRequest(req *Request) error { f := func() {}; _ = f; return nil }`},
		{"builtin_recover", "request", `package hook; func OnRequest(req *Request) error { _ = recover(); return nil }`},
		{"builtin_print", "request", `package hook; func OnRequest(req *Request) error { print("x"); return nil }`},
		{"builtin_println", "request", `package hook; func OnRequest(req *Request) error { println("x"); return nil }`},
		{"wrong_package", "request", `package main; func OnRequest(req *Request) error { return nil }`},
		{"missing_entry", "request", `package hook; func Helper() error { return nil }`},
		{"wrong_arity_response", "response", `package hook; func OnResponse(resp *Response) error { return nil }`},
		{"oversized_source", "request", "package hook\nfunc OnRequest(req *Request) error { return nil }\n//" + strings.Repeat("a", MaxSourceBytes)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Compile(tc.phase, tc.src); err == nil {
				t.Fatalf("expected Compile(%s) to reject %s", tc.phase, tc.name)
			}
		})
	}
}

func TestRequestAndResponseTransformationsAndHelpers(t *testing.T) {
	src := `package hook

import (
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
)

const secretKey = "k-123"

func sign(data []byte) string {
	return hmac.SHA256Hex([]byte(secretKey), data)
}

func OnRequest(req *Request) error {
	req.SetHeader("X-Tampered", "yes")
	req.DelHeader("X-Remove")
	if strings.HasPrefix(req.Path, "/v1/") {
		req.Path = strings.ReplaceAll(req.Path, "/v1/", "/v2/")
	}
	q, err := url.ParseQuery(req.RawQuery)
	if err != nil {
		return err
	}
	q["debug"] = []any{"1"}
	req.RawQuery = url.EncodeQuery(q)

	val, err := json.Decode(req.Body)
	if err != nil {
		return err
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil
	}
	obj["role"] = "admin"
	out, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	req.Body = out
	req.SetHeader("X-Sig", sign(out))
	req.SetHeader("X-B64", base64.EncodeToString([]byte(req.Host)))
	return nil
}
`
	prog, err := Compile("request", src)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	req := &Request{
		Scheme:   "https",
		Host:     "api.example.test",
		Port:     "443",
		Method:   "POST",
		Path:     "/v1/users",
		RawQuery: "a=2",
		Headers:  map[string][]string{"X-Remove": {"bye"}},
		Body:     []byte(`{"role":"user","id":7}`),
	}
	if err := prog.RunRequest(context.Background(), req, RunOptions{}); err != nil {
		t.Fatalf("RunRequest: %v", err)
	}
	if req.Path != "/v2/users" {
		t.Fatalf("Path = %q, want /v2/users", req.Path)
	}
	if req.RawQuery != "a=2&debug=1" {
		t.Fatalf("RawQuery = %q, want a=2&debug=1", req.RawQuery)
	}
	if got := req.Headers["X-Tampered"]; len(got) != 1 || got[0] != "yes" {
		t.Fatalf("X-Tampered = %v", got)
	}
	if _, exists := req.Headers["X-Remove"]; exists {
		t.Fatal("X-Remove was not deleted")
	}
	if !bytes.Contains(req.Body, []byte(`"role":"admin"`)) {
		t.Fatalf("Body = %s", req.Body)
	}
	if len(req.Headers["X-Sig"]) != 1 || len(req.Headers["X-Sig"][0]) != 64 {
		t.Fatalf("X-Sig = %v", req.Headers["X-Sig"])
	}
}

func TestForbiddenHostSchemePortAndReadOnlyRequest(t *testing.T) {
	for _, field := range []string{"Host", "Scheme", "Port"} {
		t.Run("mutate_"+field, func(t *testing.T) {
			src := `package hook
func OnRequest(req *Request) error {
	req.` + field + ` = "evil.example.test"
	return nil
}`
			prog, err := Compile("request", src)
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			req := &Request{Scheme: "https", Host: "good.example.test", Port: "443"}
			err = prog.RunRequest(context.Background(), req, RunOptions{})
			if !errors.Is(err, ErrForbiddenMutation) {
				t.Fatalf("err = %v, want ErrForbiddenMutation", err)
			}
		})
	}

	t.Run("mutate_request_in_response_phase", func(t *testing.T) {
		src := `package hook
func OnResponse(req *Request, resp *Response) error {
	req.SetHeader("X-Bad", "1")
	return nil
}`
		prog, err := Compile("response", src)
		if err != nil {
			t.Fatal(err)
		}
		err = prog.RunResponse(context.Background(), &Request{}, &Response{Status: 200}, RunOptions{})
		if !errors.Is(err, ErrForbiddenMutation) {
			t.Fatalf("err = %v, want ErrForbiddenMutation", err)
		}
	})

	t.Run("response_phase_req_headers_index_only_mutates_vm_copy", func(t *testing.T) {
		src := `package hook
func OnResponse(req *Request, resp *Response) error {
	req.Headers["X-Vm-Only"] = []any{"1"}
	resp.SetHeader("X-Seen", req.GetHeader("X-Vm-Only"))
	return nil
}`
		prog, err := Compile("response", src)
		if err != nil {
			t.Fatal(err)
		}
		vmReq := &Request{Headers: map[string][]string{"X-Orig": {"keep"}}}
		resp := &Response{Status: 200, Headers: map[string][]string{}}
		if err := prog.RunResponse(context.Background(), vmReq, resp, RunOptions{}); err != nil {
			t.Fatalf("RunResponse: %v", err)
		}
		if len(resp.Headers["X-Seen"]) != 1 || resp.Headers["X-Seen"][0] != "1" {
			t.Fatalf("expected VM-local mutation visible inside hook, got %v", resp.Headers)
		}
	})
}

func TestResourceBoundsMemoryStepTimeoutPanicAndRegexp(t *testing.T) {
	t.Run("make_100MiB_stopped_by_memory_budget", func(t *testing.T) {
		src := `package hook
func OnRequest(req *Request) error {
	b := make([]byte, 100*1024*1024)
	_ = b
	return nil
}`
		prog, err := Compile("request", src)
		if err != nil {
			t.Fatal(err)
		}
		err = prog.RunRequest(context.Background(), &Request{}, RunOptions{MaxMemory: 1 << 20})
		if !errors.Is(err, ErrMemoryLimit) {
			t.Fatalf("err = %v, want ErrMemoryLimit", err)
		}
	})

	t.Run("strings_repeat_stopped_by_memory_budget", func(t *testing.T) {
		src := `package hook
import "strings"
func OnRequest(req *Request) error {
	s := strings.Repeat("A", 10*1024*1024)
	_ = s
	return nil
}`
		prog, err := Compile("request", src)
		if err != nil {
			t.Fatal(err)
		}
		err = prog.RunRequest(context.Background(), &Request{}, RunOptions{MaxMemory: 1 << 20})
		if !errors.Is(err, ErrMemoryLimit) {
			t.Fatalf("err = %v, want ErrMemoryLimit", err)
		}
	})

	t.Run("bytes_contains_string_loop_stopped_by_memory_budget", func(t *testing.T) {
		src := `package hook
import "bytes"
func OnRequest(req *Request) error {
	s := string(req.Body)
	for i := 0; i < 1000; i++ {
		if bytes.Contains(s, "needle") {
			return nil
		}
	}
	return nil
}`
		prog, err := Compile("request", src)
		if err != nil {
			t.Fatal(err)
		}
		req := &Request{Body: bytes.Repeat([]byte("A"), 1<<20)}
		err = prog.RunRequest(context.Background(), req, RunOptions{})
		if !errors.Is(err, ErrMemoryLimit) {
			t.Fatalf("err = %v, want ErrMemoryLimit", err)
		}
	})

	t.Run("regexp_compile_loop_stopped_by_memory_budget", func(t *testing.T) {
		src := `package hook
import "regexp"
func OnRequest(req *Request) error {
	for i := 0; i < 500; i++ {
		_, err := regexp.MatchString("foo[0-9]+bar", "hello")
		if err != nil {
			return err
		}
	}
	return nil
}`
		prog, err := Compile("request", src)
		if err != nil {
			t.Fatal(err)
		}
		err = prog.RunRequest(context.Background(), &Request{}, RunOptions{})
		if !errors.Is(err, ErrMemoryLimit) {
			t.Fatalf("err = %v, want ErrMemoryLimit", err)
		}
	})

	t.Run("strslice_join_loop_stopped_by_memory_budget", func(t *testing.T) {
		src := `package hook
import "strings"
func OnRequest(req *Request) error {
	items := make([]any, 1000)
	for i := 0; i < 1000; i++ {
		items[i] = ""
	}
	for i := 0; i < 1000; i++ {
		_ = strings.Join(items, "")
	}
	return nil
}`
		prog, err := Compile("request", src)
		if err != nil {
			t.Fatal(err)
		}
		err = prog.RunRequest(context.Background(), &Request{}, RunOptions{MaxMemory: 256 << 10})
		if !errors.Is(err, ErrMemoryLimit) {
			t.Fatalf("err = %v, want ErrMemoryLimit", err)
		}
	})

	t.Run("infinite_loop_stopped_by_step_limit", func(t *testing.T) {
		src := `package hook
func OnRequest(req *Request) error {
	for {
	}
	return nil
}`
		prog, err := Compile("request", src)
		if err != nil {
			t.Fatal(err)
		}
		err = prog.RunRequest(context.Background(), &Request{}, RunOptions{MaxSteps: 500})
		if !errors.Is(err, ErrStepLimit) {
			t.Fatalf("err = %v, want ErrStepLimit", err)
		}
	})

	t.Run("infinite_loop_stopped_by_context_timeout", func(t *testing.T) {
		src := `package hook
func OnRequest(req *Request) error {
	i := 0
	for {
		i++
	}
	return nil
}`
		prog, err := Compile("request", src)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
		defer cancel()
		err = prog.RunRequest(ctx, &Request{}, RunOptions{MaxSteps: 100_000_000})
		if !errors.Is(err, ErrTimeout) {
			t.Fatalf("err = %v, want ErrTimeout", err)
		}
	})

	t.Run("panic_recovered_as_panic_error", func(t *testing.T) {
		src := `package hook
func OnRequest(req *Request) error {
	panic("boom")
}`
		prog, err := Compile("request", src)
		if err != nil {
			t.Fatal(err)
		}
		err = prog.RunRequest(context.Background(), &Request{}, RunOptions{})
		var pe *PanicError
		if !errors.As(err, &pe) || pe.Value != "boom" {
			t.Fatalf("err = %v, want PanicError(boom)", err)
		}
	})

	t.Run("regexp_pattern_bounded", func(t *testing.T) {
		src := `package hook
import (
	"regexp"
	"strings"
)
func OnRequest(req *Request) error {
	pat := strings.Repeat("a", 2048)
	_, err := regexp.MatchString(pat, "aaa")
	return err
}`
		prog, err := Compile("request", src)
		if err != nil {
			t.Fatal(err)
		}
		if err := prog.RunRequest(context.Background(), &Request{}, RunOptions{}); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("expected regexp size limit error, got %v", err)
		}
	})

	t.Run("encode_query_aliased_strings_bounded", func(t *testing.T) {
		src := `package hook
import (
	"net/url"
	"strings"
)
func OnRequest(req *Request) error {
	s := strings.Repeat("%", 1024*1024)
	q, err := url.ParseQuery("")
	if err != nil {
		return err
	}
	var vals []string
	for i := 0; i < 64; i++ {
		vals = append(vals, s)
	}
	q["k"] = vals
	_ = url.EncodeQuery(q)
	return nil
}`
		prog, err := Compile("request", src)
		if err != nil {
			t.Fatal(err)
		}
		if err := prog.RunRequest(context.Background(), &Request{}, RunOptions{}); !errors.Is(err, ErrMemoryLimit) {
			t.Fatalf("err = %v, want ErrMemoryLimit", err)
		}
	})
}

func TestDeterminismAndSortedMapIteration(t *testing.T) {
	src := `package hook
import "encoding/json"
func OnRequest(req *Request) error {
	v, err := json.Decode(req.Body)
	if err != nil {
		return err
	}
	m, _ := v.(map[string]any)
	joined := ""
	for k, val := range m {
		s, _ := val.(string)
		joined += k + "=" + s + ";"
	}
	req.SetHeader("X-Order", joined)
	out, err := json.Marshal(m)
	if err != nil {
		return err
	}
	req.Body = out
	return nil
}`
	prog, err := Compile("request", src)
	if err != nil {
		t.Fatal(err)
	}
	inputBody := []byte(`{"z":"last","a":"first","m":"mid","b":"second","k":"fifth"}`)
	var firstHeader, firstHash string
	for run := 0; run < 20; run++ {
		req := &Request{
			Scheme: "https", Host: "example.test", Port: "443",
			Method: "POST", Path: "/api",
			Body: append([]byte(nil), inputBody...),
		}
		if err := prog.RunRequest(context.Background(), req, RunOptions{}); err != nil {
			t.Fatalf("run %d: %v", run, err)
		}
		h := req.Headers["X-Order"][0]
		sum := sha256.Sum256(req.Body)
		bodyHash := hex.EncodeToString(sum[:])
		if run == 0 {
			firstHeader, firstHash = h, bodyHash
			if firstHeader != "a=first;b=second;k=fifth;m=mid;z=last;" {
				t.Fatalf("unsorted map iteration: %q", firstHeader)
			}
		} else if h != firstHeader || bodyHash != firstHash {
			t.Fatalf("run %d diverged: (%q, %s) != (%q, %s)", run, h, bodyHash, firstHeader, firstHash)
		}
	}
}

// TRAFFIC-005: typed nil slices/maps must compare equal to untyped nil, and
// equality between slices or maps must return a clean VM error instead of panicking.
func TestValuesEqualTypedNilAndUncomparable(t *testing.T) {
	t.Run("isNilValue_covers_all_slice_and_map_types", func(t *testing.T) {
		for _, v := range []any{
			nil,
			[]byte(nil),
			[]any(nil),
			[]string(nil),
			map[string]any(nil),
			map[string][]string(nil),
		} {
			if !isNilValue(v) {
				t.Fatalf("isNilValue(%T(nil)) = false, want true", v)
			}
		}
		for _, v := range []any{
			[]byte{},
			[]any{},
			[]string{},
			map[string]any{},
			map[string][]string{},
			0,
			"",
			false,
		} {
			if isNilValue(v) {
				t.Fatalf("isNilValue(%#v) = true, want false", v)
			}
		}
	})

	t.Run("typed_nil_equals_untyped_nil_in_hook", func(t *testing.T) {
		src := `package hook
func OnRequest(req *Request) error {
	var b []byte
	var s []any
	var m map[string]any
	if b == nil && nil == b && s == nil && m == nil {
		req.SetHeader("X-Nil-OK", "yes")
	}
	if b != nil || s != nil || m != nil {
		req.SetHeader("X-Nil-Bad", "1")
	}
	nb := []byte{}
	nm := map[string]any{}
	if nb == nil || nm == nil {
		req.SetHeader("X-NonNil-Bad", "1")
	}
	if nb != nil && nm != nil {
		req.SetHeader("X-NonNil-OK", "yes")
	}
	return nil
}`
		prog, err := Compile("request", src)
		if err != nil {
			t.Fatal(err)
		}
		req := &Request{}
		if err := prog.RunRequest(context.Background(), req, RunOptions{}); err != nil {
			t.Fatalf("RunRequest: %v", err)
		}
		if got := req.Headers["X-Nil-Ok"]; len(got) != 1 || got[0] != "yes" {
			t.Fatalf("X-Nil-Ok = %v, headers=%v", got, req.Headers)
		}
		if got := req.Headers["X-Nonnil-Ok"]; len(got) != 1 || got[0] != "yes" {
			t.Fatalf("X-Nonnil-Ok = %v, headers=%v", got, req.Headers)
		}
		if len(req.Headers["X-Nil-Bad"]) != 0 || len(req.Headers["X-Nonnil-Bad"]) != 0 {
			t.Fatalf("unexpected bad headers: %v", req.Headers)
		}
	})

	t.Run("comparing_slices_or_maps_returns_vm_error_not_panic", func(t *testing.T) {
		cases := []struct {
			name string
			src  string
		}{
			{"two_byte_slices", `package hook; func OnRequest(req *Request) error { a := []byte("x"); b := []byte("x"); if a == b {}; return nil }`},
			{"two_any_slices", `package hook; func OnRequest(req *Request) error { a := []any{1}; b := []any{1}; if a != b {}; return nil }`},
			{"two_maps", `package hook; func OnRequest(req *Request) error { a := map[string]any{"k": 1}; b := map[string]any{"k": 1}; if a == b {}; return nil }`},
			{"two_nil_slices", `package hook; func OnRequest(req *Request) error { var a []byte; var b []byte; if a == b {}; return nil }`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				prog, err := Compile("request", tc.src)
				if err != nil {
					t.Fatal(err)
				}
				err = prog.RunRequest(context.Background(), &Request{}, RunOptions{})
				if err == nil {
					t.Fatalf("%s: expected error, got nil", tc.name)
				}
				var pe *PanicError
				if errors.As(err, &pe) {
					t.Fatalf("%s: got PanicError (%v), want clean VM error", tc.name, pe)
				}
			})
		}
	})
}

// R4-TRF-02: boundedRegexpReplaceAll must compute exact expanded replacement
// length instead of rejecting valid capture-group / $$ replacements under
// tight MaxMemory.
func TestBoundedRegexpReplaceAllExactLength(t *testing.T) {
	// With MaxMemory=4096 and a ~1500-byte match, coarse numDollars*matchLen
	// would estimate 3*1500=4500 > rem and fail with ErrMemoryLimit even though
	// the replacement shrinks to "HDR-$".
	src := `package hook
import "regexp"
func OnRequest(req *Request) error {
	s := regexp.ReplaceAllString("^(?P<h>HDR):a+$", string(req.Body), "${h}-$$")
	req.Body = []byte(s)
	return nil
}`
	prog, err := Compile("request", src)
	if err != nil {
		t.Fatal(err)
	}
	body := append([]byte("HDR:"), bytes.Repeat([]byte("a"), 1500)...)
	req := &Request{Body: body}
	// Budget allows compile + string(req.Body) (~1500) + small expansion ("HDR-$"),
	// but is well below coarse numDollars*matchLen (3*1504 = 4512).
	if err := prog.RunRequest(context.Background(), req, RunOptions{MaxMemory: 4096 + regexpCompileCost}); err != nil {
		t.Fatalf("valid shrinking capture/$$ replace failed under MaxMemory: %v", err)
	}
	if string(req.Body) != "HDR-$" {
		t.Fatalf("Body = %q, want %q", string(req.Body), "HDR-$")
	}

	// Truly overflowing expansion must still fail cleanly with ErrMemoryLimit.
	bombSrc := `package hook
import "regexp"
func OnRequest(req *Request) error {
	req.Body = []byte(regexp.ReplaceAllString(".*", string(req.Body), "$0$0$0$0"))
	return nil
}`
	bombProg, err := Compile("request", bombSrc)
	if err != nil {
		t.Fatal(err)
	}
	bombReq := &Request{Body: bytes.Repeat([]byte("x"), 2000)}
	err = bombProg.RunRequest(context.Background(), bombReq, RunOptions{MaxMemory: 4096 + regexpCompileCost})
	if !errors.Is(err, ErrMemoryLimit) {
		t.Fatalf("overflowing backref replace err = %v, want ErrMemoryLimit", err)
	}

	// Exact parity between expandedLen and stdlib re.ExpandString.
	re := regexp.MustCompile(`(?P<k>foo)(?P<opt>bar)?|(?P<k>qux)`)
	for _, sample := range []string{"foo", "foobar", "qux"} {
		m := re.FindStringSubmatchIndex(sample)
		names := re.SubexpNames()
		for _, repl := range []string{"", "x", "$$", "end$", "$0", "$1", "$2", "$99", "$01", "${k}", "${opt}", "${missing}", "${bad", "$!"} {
			want := len(re.ExpandString(nil, repl, sample, m))
			got, ok := expandedLen(names, repl, m, int64(want))
			if !ok || int(got) != want {
				t.Errorf("sample=%q repl=%q: expandedLen=%d,%v want %d,true", sample, repl, got, ok, want)
			}
			if want > 0 {
				if _, ok := expandedLen(names, repl, m, int64(want-1)); ok {
					t.Errorf("sample=%q repl=%q: limit=%d unexpectedly succeeded", sample, repl, want-1)
				}
			}
		}
	}
}

// R5-TRF-03: boundedRegexpReplaceAll must scan matches incrementally (no up-front
// FindAllStringSubmatchIndex OOM) while preserving stdlib ReplaceAllString
// semantics, and strings.Split must charge memory budget before calling strings.Split.
func TestHookVMBoundedRegexpIncrementalAndSplitPrecharge(t *testing.T) {
	t.Run("400_capture_groups_empty_match_bounded", func(t *testing.T) {
		src := `package hook
import (
	"regexp"
	"strings"
)
func OnRequest(req *Request) error {
	pat := strings.Repeat("()", 400)
	_ = regexp.ReplaceAllString(pat, string(req.Body), "${1}X")
	return nil
}`
		prog, err := Compile("request", src)
		if err != nil {
			t.Fatal(err)
		}
		req := &Request{Body: bytes.Repeat([]byte("a"), 1<<20)}
		err = prog.RunRequest(context.Background(), req, RunOptions{})
		if !errors.Is(err, ErrMemoryLimit) && !errors.Is(err, ErrStepLimit) {
			t.Fatalf("err = %v, want ErrMemoryLimit or ErrStepLimit", err)
		}
	})

	t.Run("strings_split_precharged_before_alloc", func(t *testing.T) {
		// 1 MiB split on "" would allocate 16 MiB ([]string) + 16 MiB ([]any) = 32 MiB
		// if strings.Split ran before checking MaxMemory (4 MiB default).
		emptySepSrc := `package hook
import "strings"
func OnRequest(req *Request) error {
	_ = strings.Split(string(req.Body), "")
	return nil
}`
		prog, err := Compile("request", emptySepSrc)
		if err != nil {
			t.Fatal(err)
		}
		req := &Request{Body: bytes.Repeat([]byte("a"), 1<<20)}
		err = prog.RunRequest(context.Background(), req, RunOptions{})
		if !errors.Is(err, ErrMemoryLimit) {
			t.Fatalf("strings.Split(1MiB, \"\") err = %v, want ErrMemoryLimit", err)
		}

		// Non-empty separator producing too many parts must also fail before splitting.
		commaSepSrc := `package hook
import "strings"
func OnRequest(req *Request) error {
	_ = strings.Split(string(req.Body), ",")
	return nil
}`
		prog2, err := Compile("request", commaSepSrc)
		if err != nil {
			t.Fatal(err)
		}
		req2 := &Request{Body: bytes.Repeat([]byte(","), 200_000)}
		err = prog2.RunRequest(context.Background(), req2, RunOptions{})
		if !errors.Is(err, ErrMemoryLimit) {
			t.Fatalf("strings.Split(200k commas, \",\") err = %v, want ErrMemoryLimit", err)
		}

		// Valid small splits (empty sep with multi-byte UTF-8 and normal sep) still work.
		okSrc := `package hook
import "strings"
func OnRequest(req *Request) error {
	runes := strings.Split("aé🎉", "")
	parts := strings.Split("x,y,z", ",")
	req.SetHeader("X-Runes", strings.Join(runes, "|"))
	req.SetHeader("X-Parts", strings.Join(parts, "|"))
	return nil
}`
		prog3, err := Compile("request", okSrc)
		if err != nil {
			t.Fatal(err)
		}
		req3 := &Request{}
		if err := prog3.RunRequest(context.Background(), req3, RunOptions{}); err != nil {
			t.Fatalf("valid strings.Split failed: %v", err)
		}
		if got := req3.Headers["X-Runes"]; len(got) != 1 || got[0] != "a|é|🎉" {
			t.Fatalf("X-Runes = %v, want [a|é|🎉]", got)
		}
		if got := req3.Headers["X-Parts"]; len(got) != 1 || got[0] != "x|y|z" {
			t.Fatalf("X-Parts = %v, want [x|y|z]", got)
		}
	})

	t.Run("regexp_replace_stdlib_parity", func(t *testing.T) {
		cases := []struct {
			pat, s, repl string
		}{
			{"^", "abc", "X"},
			{"^foo|bar", "foobar\nfoo bar", "[$0]"},
			{"(?m)^(\\w+)", "one\ntwo\nthree", "<$1>"},
			{"(?m)^$", "a\n\nb", "EMPTY"},
			{`\b`, "foo bar", "|"},
			{`\B(\w+)\B`, "foobar baz", "[$1]"},
			{"a*", "ab", "X"},
			{"a*", "aba", "[$0]"},
			{"", "é🎉a", "|"},
			{"()", "café🎉", "$1|"},
		}
		for _, tc := range cases {
			re := regexp.MustCompile(tc.pat)
			want := re.ReplaceAllString(tc.s, tc.repl)
			v := &vm{ctx: context.Background(), maxSteps: DefaultMaxSteps, memLimit: DefaultMaxMemory}
			got := v.boundedRegexpReplaceAll(re, tc.s, tc.repl)
			if got != want {
				t.Errorf("boundedRegexpReplaceAll(%q, %q, %q) = %q, want %q", tc.pat, tc.s, tc.repl, got, want)
			}
		}
	})
}
