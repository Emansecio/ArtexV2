package hookvm

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/quick"
)

// Property tests & fuzz targets for historical bug fixes in traffic/hookvm/:
// - db9e121: Memory budget accounting for string->[]byte, strSlice, append, regexp.Compile

func TestProperty_MemoryBudgetEnforcedAcrossStringByteAndAppend(t *testing.T) {
	src := `package hook
func OnRequest(req *Request) error {
	s := string(req.Body)
	var acc []byte
	for i := 0; i < 100; i++ {
		b := []byte(s)
		acc = append(acc, b...)
	}
	req.Body = acc
	return nil
}
`
	prog, err := Compile("request", src)
	if err != nil {
		t.Fatal(err)
	}
	prop := func(size uint16) bool {
		n := int(size%2048) + 256
		req := &Request{
			Scheme: "https", Host: "example.com", Port: "443", Method: "POST", Path: "/",
			Headers: map[string][]string{},
			Body:    []byte(strings.Repeat("A", n)),
		}
		err := prog.RunRequest(context.Background(), req, RunOptions{MaxMemory: 4096, MaxSteps: 50000})
		return errors.Is(err, ErrMemoryLimit)
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 40}); err != nil {
		t.Fatalf("commit db9e121 property violated: %v", err)
	}
}

func FuzzHookVMCompileAndRun(f *testing.F) {
	f.Add(`package hook
func OnRequest(req *Request) error {
	req.Headers["X-Test"] = []string{"1"}
	return nil
}`)
	f.Fuzz(func(t *testing.T, src string) {
		prog, err := Compile("request", src)
		if err != nil {
			return
		}
		req := &Request{Scheme: "https", Host: "example.com", Port: "443", Method: "GET", Path: "/", Headers: map[string][]string{}}
		_ = prog.RunRequest(context.Background(), req, RunOptions{MaxMemory: 64 << 10, MaxSteps: 2000})
	})
}
