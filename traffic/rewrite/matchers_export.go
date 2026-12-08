package rewrite

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// CompiledMatchers wraps compiled rule matchers for reuse by tampering hooks.
type CompiledMatchers struct{ r *compiledRule }

func CompileMatchers(phase Phase, m Matchers) (*CompiledMatchers, error) {
	if phase != PhaseRequest && phase != PhaseResponse {
		return nil, errors.New("phase must be request or response")
	}
	r := &compiledRule{phase: phase}
	if err := r.compileMatchers(m); err != nil {
		return nil, err
	}
	return &CompiledMatchers{r: r}, nil
}

func (cm *CompiledMatchers) MatchHead(req Request, resp Response) bool {
	return cm == nil || cm.r == nil || cm.r.matchHead(&state{req: req, resp: resp})
}

func (cm *CompiledMatchers) MatchBody(req Request, resp Response) bool {
	return cm == nil || cm.r == nil || cm.r.matchBody(&state{req: req, resp: resp})
}

func ValidateHeaderTarget(name string) (string, error) { return headerTarget(name) }
func ValidateHeaderValue(v string) error               { return headerValue(v) }
func ValidToken(s string) bool                         { return validToken(s) }
func ParsePathQuery(s string) (*url.URL, bool)         { return parsePathQuery(s) }
func BodyAllowedForStatus(status int) bool             { return bodyAllowedForStatus(status) }
func BodyDependentHeaders() []string                   { return bodyDependentHeaders }
func SHA256Hex(b []byte) string                        { return sha256Hex(b) }

// HasConnectionHeader reports whether canonicalName is listed in any Connection header.
func HasConnectionHeader(h http.Header, canonicalName string) bool {
	for _, v := range h.Values("Connection") {
		for _, part := range strings.Split(v, ",") {
			if p := strings.Trim(part, " \t"); p != "" && http.CanonicalHeaderKey(p) == canonicalName {
				return true
			}
		}
	}
	return false
}
