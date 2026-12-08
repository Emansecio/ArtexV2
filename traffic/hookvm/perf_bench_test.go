package hookvm

import (
	"context"
	"strings"
	"testing"
)

func BenchmarkHookVMRegexAndLoop(b *testing.B) {
	src := `package hook
import (
	"regexp"
	"strings"
)
func OnRequest(req *Request) error {
	body := string(req.Body)
	for i := 0; i < 25; i++ {
		ok, _ := regexp.MatchString("token=[a-z0-9]+", body)
		if ok {
			body = regexp.ReplaceAllString(body, "token=[a-z0-9]+", "token=redacted")
		}
		if strings.Contains(body, "debug=1") {
			body = strings.ReplaceAll(body, "debug=1", "debug=0")
		}
	}
	req.Body = []byte(body)
	return nil
}
`
	prog, err := Compile("request", src)
	if err != nil {
		b.Fatalf("compile: %v", err)
	}
	payload := []byte(strings.Repeat("a=1&token=abc123xyz&debug=1&b=2&", 16))
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := &Request{
			Scheme: "https", Host: "example.com", Port: "443",
			Method: "POST", Path: "/api/test",
			Headers: map[string][]string{"Content-Type": {"application/x-www-form-urlencoded"}},
			Body:    append([]byte(nil), payload...),
		}
		if err := prog.RunRequest(ctx, req, RunOptions{}); err != nil {
			b.Fatalf("run: %v", err)
		}
	}
}
