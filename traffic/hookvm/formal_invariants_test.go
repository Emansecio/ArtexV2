package hookvm

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestFormalInvariantReadOnlyRequestInResponsePhase(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{
			name: "direct_headers_index_assign",
			src: `package hook
func OnResponse(req *Request, resp *Response) error {
	req.Headers["X-Evil"] = []any{"1"}
	return nil
}`,
		},
		{
			name: "aliased_headers_index_assign",
			src: `package hook
func OnResponse(req *Request, resp *Response) error {
	h := req.Headers
	h["X-Evil"] = []any{"1"}
	return nil
}`,
		},
		{
			name: "direct_headers_delete",
			src: `package hook
func OnResponse(req *Request, resp *Response) error {
	delete(req.Headers, "X-Orig")
	return nil
}`,
		},
		{
			name: "aliased_headers_delete",
			src: `package hook
func OnResponse(req *Request, resp *Response) error {
	h := req.Headers
	delete(h, "X-Orig")
	return nil
}`,
		},
		{
			name: "header_value_slice_element_assign",
			src: `package hook
func OnResponse(req *Request, resp *Response) error {
	vs := req.Headers["X-Orig"]
	vs[0] = "tampered"
	return nil
}`,
		},
		{
			name: "direct_body_byte_assign",
			src: `package hook
func OnResponse(req *Request, resp *Response) error {
	req.Body[0] = 'X'
	return nil
}`,
		},
		{
			name: "aliased_body_byte_assign",
			src: `package hook
func OnResponse(req *Request, resp *Response) error {
	b := req.Body
	b[0] = 'X'
	return nil
}`,
		},
		{
			name: "subsliced_body_byte_assign",
			src: `package hook
func OnResponse(req *Request, resp *Response) error {
	s := req.Body[1:4]
	s[0] = 'X'
	return nil
}`,
		},
		{
			name: "field_assign_method",
			src: `package hook
func OnResponse(req *Request, resp *Response) error {
	req.Method = "DELETE"
	return nil
}`,
		},
		{
			name: "del_header_method",
			src: `package hook
func OnResponse(req *Request, resp *Response) error {
	req.DelHeader("X-Orig")
	return nil
}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prog, err := Compile("response", tc.src)
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			req := &Request{
				Scheme:  "https",
				Host:    "api.example.test",
				Method:  "POST",
				Path:    "/v1/item",
				Headers: map[string][]string{"X-Orig": {"keep"}},
				Body:    []byte("hello-world"),
			}
			resp := &Response{Status: 200, Headers: map[string][]string{}, Body: []byte("ok")}
			err = prog.RunResponse(context.Background(), req, resp, RunOptions{})
			if !errors.Is(err, ErrForbiddenMutation) {
				t.Fatalf("err = %v, want ErrForbiddenMutation", err)
			}
			if req.Method != "POST" || string(req.Body) != "hello-world" {
				t.Fatalf("req mutated: method=%q body=%q", req.Method, req.Body)
			}
			if got := req.Headers["X-Orig"]; len(got) != 1 || got[0] != "keep" || len(req.Headers) != 1 {
				t.Fatalf("req.Headers mutated: %v", req.Headers)
			}
		})
	}

	t.Run("copying_req_body_to_resp_body_does_not_alias", func(t *testing.T) {
		src := `package hook
func OnResponse(req *Request, resp *Response) error {
	resp.Body = req.Body
	resp.Body[0] = 'X'
	resp.SetHeader("X-Copied", req.GetHeader("X-Orig"))
	return nil
}`
		prog, err := Compile("response", src)
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		req := &Request{
			Headers: map[string][]string{"X-Orig": {"keep"}},
			Body:    []byte("hello"),
		}
		resp := &Response{Status: 200, Headers: map[string][]string{}}
		if err := prog.RunResponse(context.Background(), req, resp, RunOptions{}); err != nil {
			t.Fatalf("RunResponse: %v", err)
		}
		if string(req.Body) != "hello" {
			t.Fatalf("req.Body was mutated through resp.Body alias: %q", req.Body)
		}
		if string(resp.Body) != "Xello" {
			t.Fatalf("resp.Body = %q, want Xello", resp.Body)
		}
		if got := resp.Headers["X-Copied"]; len(got) != 1 || got[0] != "keep" {
			t.Fatalf("X-Copied = %v, want [keep]", got)
		}
	})
}

func TestFormalInvariantRegexpNFAComplexityGuard(t *testing.T) {
	// Patterns that pass regexp/syntax.Parse yet expand beyond MaxRegexOps (10,000)
	// must be caught by our complexity guard with ErrRegexComplexity.
	complexityRejected := []struct {
		name string
		pat  string
	}{
		{"repeated_500_x25", strings.Repeat("a{500}", 25)},
		{"alt_repeat_explosion", `(ab|cd|ef|gh){1000}(ij|kl|mn|op){1000}`},
		{"multi_repeat_concat", strings.Repeat("(foo|bar){500}", 6)},
		{"deep_nesting", strings.Repeat("(", 70) + "a" + strings.Repeat(")", 70)},
	}

	for _, tc := range complexityRejected {
		t.Run(tc.name, func(t *testing.T) {
			src := `package hook
import "regexp"
func OnRequest(req *Request) error {
	_, err := regexp.MatchString(string(req.Body), "aaa")
	return err
}`
			prog, err := Compile("request", src)
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			start := time.Now()
			err = prog.RunRequest(context.Background(), &Request{Body: []byte(tc.pat)}, RunOptions{})
			elapsed := time.Since(start)
			if !errors.Is(err, ErrRegexComplexity) {
				t.Fatalf("pat=%q err = %v, want ErrRegexComplexity", tc.pat, err)
			}
			if elapsed > 20*time.Millisecond {
				t.Fatalf("pat=%q complexity guard took %v, expected <20ms", tc.pat, elapsed)
			}
		})
	}

	// Counterexample patterns rejected even earlier by syntax.Parse must also fail fast.
	parseRejected := []string{
		`a{1000}{1000}`,
		`((a{100}){100}){10}`,
		`(a{50}){250}`,
	}
	for _, pat := range parseRejected {
		t.Run("reject_"+pat, func(t *testing.T) {
			src := `package hook
import "regexp"
func OnRequest(req *Request) error {
	_, err := regexp.MatchString(string(req.Body), "aaa")
	return err
}`
			prog, err := Compile("request", src)
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			start := time.Now()
			err = prog.RunRequest(context.Background(), &Request{Body: []byte(pat)}, RunOptions{})
			if err == nil {
				t.Fatalf("pat=%q unexpectedly succeeded", pat)
			}
			if elapsed := time.Since(start); elapsed > 20*time.Millisecond {
				t.Fatalf("pat=%q took %v, expected <20ms", pat, elapsed)
			}
		})
	}
}

func TestFormalInvariantStdlibMemoryAccounting(t *testing.T) {
	t.Run("json_decode_dense_array_charged_before_unmarshal", func(t *testing.T) {
		src := `package hook
import "encoding/json"
func OnRequest(req *Request) error {
	_, err := json.Decode(req.Body)
	return err
}`
		prog, err := Compile("request", src)
		if err != nil {
			t.Fatal(err)
		}
		// 10 KiB JSON array `[1,1,1,...]` expands >10x in Go heap; 16*len(b) = 160 KiB > 64 KiB cap.
		payload := []byte("[" + strings.Repeat("1,", 5000) + "1]")
		err = prog.RunRequest(context.Background(), &Request{Body: payload}, RunOptions{MaxMemory: 64 << 10})
		if !errors.Is(err, ErrMemoryLimit) {
			t.Fatalf("json.Decode err = %v, want ErrMemoryLimit", err)
		}
	})

	t.Run("url_parse_query_many_pairs_charged_before_parse", func(t *testing.T) {
		src := `package hook
import "net/url"
func OnRequest(req *Request) error {
	_, err := url.ParseQuery(req.RawQuery)
	return err
}`
		prog, err := Compile("request", src)
		if err != nil {
			t.Fatal(err)
		}
		// 2000 query pairs (~4 KB input) expand to ~128+ KB of map/slice headers; cap at 64 KiB.
		q := strings.Repeat("a&", 2000)
		err = prog.RunRequest(context.Background(), &Request{RawQuery: q}, RunOptions{MaxMemory: 64 << 10})
		if !errors.Is(err, ErrMemoryLimit) {
			t.Fatalf("url.ParseQuery err = %v, want ErrMemoryLimit", err)
		}
	})

	t.Run("url_query_escape_checks_3x_before_escaping", func(t *testing.T) {
		src := `package hook
import "net/url"
func OnRequest(req *Request) error {
	_ = url.QueryEscape(string(req.Body))
	return nil
}`
		prog, err := Compile("request", src)
		if err != nil {
			t.Fatal(err)
		}
		// 40 KiB of '%' expands 3x to 120 KiB; budget is 100 KiB total (leaving 60 KiB after string(req.Body)).
		// 40 KiB > 60 KiB / 3 (20 KiB) -> must fail with ErrMemoryLimit BEFORE url.QueryEscape allocates.
		body := bytes.Repeat([]byte("%"), 40<<10)
		err = prog.RunRequest(context.Background(), &Request{Body: body}, RunOptions{MaxMemory: 100 << 10})
		if !errors.Is(err, ErrMemoryLimit) {
			t.Fatalf("url.QueryEscape err = %v, want ErrMemoryLimit", err)
		}
	})
}
