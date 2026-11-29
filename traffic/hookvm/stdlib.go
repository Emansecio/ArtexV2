package hookvm

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const regexpCompileCost = 32 << 10

func (e *vm) checkRepeat(elemLen, cnt int64) int {
	if cnt < 0 {
		e.failf("Repeat: negative count")
	}
	if cnt > 0 && elemLen > e.memLimit/cnt {
		e.fail(ErrMemoryLimit)
	}
	e.alloc(elemLen * cnt)
	return int(cnt)
}

func (e *vm) checkReplaceAll(srcLen, oldLen, newLen, count int64) {
	if count <= 0 {
		e.alloc(srcLen)
		return
	}
	delta := newLen - oldLen
	if delta > 0 {
		if delta > e.memLimit/count {
			e.fail(ErrMemoryLimit)
		}
		add := count * delta
		if srcLen > e.memLimit-add {
			e.fail(ErrMemoryLimit)
		}
		e.alloc(srcLen + add)
		return
	}
	projected := srcLen + count*delta
	if projected < 0 {
		projected = 0
	}
	e.alloc(projected)
}

func (e *vm) checkJSONBudget(v any) {
	var est int64
	rem := e.memLimit - e.memUsed
	if rem < 0 {
		e.fail(ErrMemoryLimit)
	}
	charge := func(n int64) {
		if n < 0 {
			return
		}
		if n > rem || est > rem-n {
			e.fail(ErrMemoryLimit)
		}
		est += n
	}
	var walk func(x any, depth int)
	walk = func(x any, depth int) {
		if depth > 256 {
			e.fail(ErrMemoryLimit)
		}
		switch val := x.(type) {
		case nil, bool:
			charge(5)
		case int, int64, float64:
			charge(24)
		case string:
			charge(int64(len(val)) + 2)
		case []byte:
			charge(int64(base64.StdEncoding.EncodedLen(len(val))) + 2)
		case []any:
			charge(2 + int64(len(val)))
			for _, elem := range val {
				walk(elem, depth+1)
			}
		case []string:
			charge(2 + int64(len(val)))
			for _, s := range val {
				charge(int64(len(s)) + 2)
			}
		case map[string]any:
			charge(2 + int64(len(val))*2)
			for k, elem := range val {
				charge(int64(len(k)) + 3)
				walk(elem, depth+1)
			}
		case map[string][]string:
			charge(2 + int64(len(val))*2)
			for k, ss := range val {
				charge(int64(len(k)) + 5 + int64(len(ss)))
				for _, s := range ss {
					charge(int64(len(s)) + 2)
				}
			}
		default:
			charge(32)
		}
	}
	walk(v, 0)
}

func (e *vm) checkQueryBudget(m map[string][]string) {
	rem := e.memLimit - e.memUsed
	if rem < 0 {
		e.fail(ErrMemoryLimit)
	}
	var est int64
	charge := func(n int64) {
		if n < 0 {
			return
		}
		if n > rem || est > rem-n {
			e.fail(ErrMemoryLimit)
		}
		est += n
	}
	charge3x := func(n int) {
		l := int64(n)
		if l > rem/3 {
			e.fail(ErrMemoryLimit)
		}
		charge(l * 3)
	}
	for k, vs := range m {
		for _, v := range vs {
			charge3x(len(k))
			charge3x(len(v))
			charge(2) // '=' and '&'
		}
	}
}

// regexLeftContext reports whether pat contains any zero-width assertion that
// inspects text to the left of the match start (^, \A, (?m)^, \b, \B), and
// whether every match must begin at byte offset 0 (\A or non-multiline ^).
func regexLeftContext(pat string) (hasLeft, mustBeginText bool) {
	parsed, err := syntax.Parse(pat, syntax.Perl)
	if err != nil {
		return true, false
	}
	parsed = parsed.Simplify()
	if prog, err := syntax.Compile(parsed); err == nil {
		if prog.StartCond()&syntax.EmptyBeginText != 0 {
			return true, true
		}
	}
	var walk func(*syntax.Regexp) bool
	walk = func(r *syntax.Regexp) bool {
		switch r.Op {
		case syntax.OpBeginLine, syntax.OpBeginText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
			return true
		}
		for _, sub := range r.Sub {
			if walk(sub) {
				return true
			}
		}
		return false
	}
	return walk(parsed), false
}

func (e *vm) chargeSteps(n int) {
	if n <= 1 {
		e.step()
		return
	}
	e.steps += n
	if e.steps > e.maxSteps {
		e.fail(ErrStepLimit)
	}
	if e.ctx.Err() != nil {
		e.fail(ErrTimeout)
	}
}

func (e *vm) boundedRegexpReplaceAll(re *regexp.Regexp, s, repl string) string {
	hasDollar := strings.Contains(repl, "$")
	hasLeft, mustBeginText := regexLeftContext(re.String())
	var reNext *regexp.Regexp
	var subexpNames []string
	if hasDollar {
		subexpNames = re.SubexpNames()
	}
	matchStepCost := 1
	if hasDollar || hasLeft {
		matchStepCost += re.NumSubexp()
	}

	var out []byte
	lastMatchEnd := 0
	searchPos := 0
	for searchPos <= len(s) {
		e.chargeSteps(matchStepCost)
		var m []int
		if searchPos == 0 {
			if hasDollar {
				m = re.FindStringSubmatchIndex(s)
			} else {
				m = re.FindStringIndex(s)
			}
		} else if mustBeginText {
			break
		} else if !hasLeft {
			if hasDollar {
				m = re.FindStringSubmatchIndex(s[searchPos:])
			} else {
				m = re.FindStringIndex(s[searchPos:])
			}
			for i := range m {
				if m[i] >= 0 {
					m[i] += searchPos
				}
			}
		} else {
			if reNext == nil {
				var err error
				reNext, err = regexp.Compile(`(?s:\A.+?)(` + re.String() + `)`)
				if err != nil {
					e.fail(err)
				}
				e.alloc(regexpCompileCost + int64(len(re.String()))*32)
			}
			_, prevWidth := utf8.DecodeLastRuneInString(s[:searchPos])
			base := searchPos - prevWidth
			full := reNext.FindStringSubmatchIndex(s[base:])
			if len(full) >= 4 {
				m = full[2:]
				for i := range m {
					if m[i] >= 0 {
						m[i] += base
					}
				}
			}
		}
		if len(m) == 0 {
			break
		}
		lit := s[lastMatchEnd:m[0]]
		e.alloc(int64(len(lit)))
		out = append(out, lit...)
		if m[1] > lastMatchEnd || m[0] == 0 {
			if !hasDollar {
				e.alloc(int64(len(repl)))
				out = append(out, repl...)
			} else {
				rem := e.memLimit - e.memUsed
				if _, ok := expandedLen(subexpNames, repl, m, rem); !ok {
					e.fail(ErrMemoryLimit)
				}
				before := len(out)
				out = re.ExpandString(out, repl, s, m)
				if added := int64(len(out) - before); added > 0 {
					e.alloc(added)
				}
			}
		}
		lastMatchEnd = m[1]
		_, width := utf8.DecodeRuneInString(s[searchPos:])
		if searchPos+width > m[1] {
			searchPos += width
		} else if searchPos+1 > m[1] {
			searchPos++
		} else {
			searchPos = m[1]
		}
	}
	tail := s[lastMatchEnd:]
	e.alloc(int64(len(tail)))
	out = append(out, tail...)
	return string(out)
}

// expandedLen computes the exact byte length re.ExpandString would append for
// template against match, returning false as soon as the projected length
// exceeds limit. Mirrors stdlib regexp.(*Regexp).expand + extract with zero
// allocations.
func expandedLen(subexpNames []string, template string, match []int, limit int64) (int64, bool) {
	if limit < 0 {
		return 0, false
	}
	var total int64
	add := func(n int64) bool {
		if n > limit-total {
			return false
		}
		total += n
		return true
	}
	for len(template) > 0 {
		before, after, ok := strings.Cut(template, "$")
		if !ok {
			if !add(int64(len(template))) {
				return 0, false
			}
			return total, true
		}
		if !add(int64(len(before))) {
			return 0, false
		}
		template = after
		if template != "" && template[0] == '$' {
			if !add(1) {
				return 0, false
			}
			template = template[1:]
			continue
		}
		name, num, rest, ok := extractExpandName(template)
		if !ok {
			if !add(1) {
				return 0, false
			}
			continue
		}
		template = rest
		if num >= 0 {
			if 2*num+1 < len(match) && match[2*num] >= 0 {
				if !add(int64(match[2*num+1] - match[2*num])) {
					return 0, false
				}
			}
		} else {
			for i, namei := range subexpNames {
				if name == namei && 2*i+1 < len(match) && match[2*i] >= 0 {
					if !add(int64(match[2*i+1] - match[2*i])) {
						return 0, false
					}
					break
				}
			}
		}
	}
	return total, true
}

func extractExpandName(str string) (name string, num int, rest string, ok bool) {
	if str == "" {
		return
	}
	brace := false
	if str[0] == '{' {
		brace = true
		str = str[1:]
	}
	i := 0
	for i < len(str) {
		r, size := utf8.DecodeRuneInString(str[i:])
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' {
			break
		}
		i += size
	}
	if i == 0 {
		return
	}
	name = str[:i]
	if brace {
		if i >= len(str) || str[i] != '}' {
			return
		}
		i++
	}
	num = 0
	for j := 0; j < len(name); j++ {
		if name[j] < '0' || '9' < name[j] || num >= 1e8 {
			num = -1
			break
		}
		num = num*10 + int(name[j]) - '0'
	}
	if name[0] == '0' && len(name) > 1 {
		num = -1
	}
	rest = str[i:]
	ok = true
	return
}

func (e *vm) callPkg(pkg, fn string, args []any) any {
	need := func(n int) {
		if len(args) != n {
			e.failf("%s.%s expects %d arg(s)", pkg, fn, n)
		}
	}
	switch pkg {
	case "strings":
		switch fn {
		case "Contains", "HasPrefix", "HasSuffix", "Index", "TrimPrefix", "TrimSuffix", "Split", "Join", "Repeat":
			need(2)
			switch fn {
			case "Contains":
				return strings.Contains(e.str(args[0]), e.str(args[1]))
			case "HasPrefix":
				return strings.HasPrefix(e.str(args[0]), e.str(args[1]))
			case "HasSuffix":
				return strings.HasSuffix(e.str(args[0]), e.str(args[1]))
			case "Index":
				return int64(strings.Index(e.str(args[0]), e.str(args[1])))
			case "TrimPrefix":
				return strings.TrimPrefix(e.str(args[0]), e.str(args[1]))
			case "TrimSuffix":
				return strings.TrimSuffix(e.str(args[0]), e.str(args[1]))
			case "Split":
				a, sep := e.str(args[0]), e.str(args[1])
				var cnt int64
				if sep == "" {
					cnt = int64(utf8.RuneCountInString(a))
				} else {
					cnt = int64(strings.Count(a, sep)) + 1
				}
				rem := e.memLimit - e.memUsed
				if rem < 0 || cnt > rem/32 {
					e.fail(ErrMemoryLimit)
				}
				e.alloc(int64(len(a)) + cnt*32)
				parts := strings.Split(a, sep)
				out := make([]any, len(parts))
				for i, p := range parts {
					out[i] = p
				}
				return out
			case "Join":
				ss, sep := e.strSlice(args[0]), e.str(args[1])
				var est int64
				for _, p := range ss {
					est += int64(len(p) + len(sep))
				}
				e.alloc(est)
				return strings.Join(ss, sep)
			case "Repeat":
				s := e.str(args[0])
				return strings.Repeat(s, e.checkRepeat(int64(len(s)), e.int(args[1])))
			}
		case "ToLower", "ToUpper", "TrimSpace":
			need(1)
			s := e.str(args[0])
			if fn == "TrimSpace" {
				return strings.TrimSpace(s)
			}
			e.alloc(int64(len(s)))
			if fn == "ToLower" {
				return strings.ToLower(s)
			}
			return strings.ToUpper(s)
		case "ReplaceAll":
			need(3)
			s, old, repl := e.str(args[0]), e.str(args[1]), e.str(args[2])
			e.checkReplaceAll(int64(len(s)), int64(len(old)), int64(len(repl)), int64(strings.Count(s, old)))
			return strings.ReplaceAll(s, old, repl)
		}
	case "bytes":
		switch fn {
		case "Contains", "HasPrefix", "HasSuffix", "Equal", "Index", "Repeat":
			need(2)
			switch fn {
			case "Contains":
				return bytes.Contains(e.bytes(args[0]), e.bytes(args[1]))
			case "HasPrefix":
				return bytes.HasPrefix(e.bytes(args[0]), e.bytes(args[1]))
			case "HasSuffix":
				return bytes.HasSuffix(e.bytes(args[0]), e.bytes(args[1]))
			case "Equal":
				return bytes.Equal(e.bytes(args[0]), e.bytes(args[1]))
			case "Index":
				return int64(bytes.Index(e.bytes(args[0]), e.bytes(args[1])))
			case "Repeat":
				b := e.bytes(args[0])
				return bytes.Repeat(b, e.checkRepeat(int64(len(b)), e.int(args[1])))
			}
		case "TrimSpace", "ToLower", "ToUpper":
			need(1)
			b := e.bytes(args[0])
			e.alloc(int64(len(b)))
			if fn == "TrimSpace" {
				return append([]byte(nil), bytes.TrimSpace(b)...)
			}
			if fn == "ToLower" {
				return bytes.ToLower(b)
			}
			return bytes.ToUpper(b)
		case "ReplaceAll":
			need(3)
			b, old, repl := e.bytes(args[0]), e.bytes(args[1]), e.bytes(args[2])
			e.checkReplaceAll(int64(len(b)), int64(len(old)), int64(len(repl)), int64(bytes.Count(b, old)))
			return bytes.ReplaceAll(b, old, repl)
		}
	case "encoding/json":
		need(1)
		if fn == "Marshal" {
			e.checkJSONBudget(args[0])
			raw, err := json.Marshal(args[0])
			if err == nil {
				e.alloc(int64(len(raw)))
			}
			return multiVal{raw, err}
		}
		if fn == "Decode" {
			b := e.bytes(args[0])
			e.alloc(int64(len(b)) * 4)
			var dst any
			return multiVal{dst, json.Unmarshal(b, &dst)}
		}
	case "encoding/base64":
		need(1)
		enc := base64.StdEncoding
		if strings.HasPrefix(fn, "URL") {
			enc = base64.RawURLEncoding
		}
		if strings.HasSuffix(fn, "EncodeToString") {
			b := e.bytes(args[0])
			e.alloc(int64(enc.EncodedLen(len(b))))
			return enc.EncodeToString(b)
		}
		if strings.HasSuffix(fn, "DecodeString") {
			s := e.str(args[0])
			e.alloc(int64(len(s)))
			b, err := enc.DecodeString(s)
			return multiVal{b, err}
		}
	case "encoding/hex":
		need(1)
		if fn == "EncodeToString" {
			b := e.bytes(args[0])
			e.alloc(int64(len(b) * 2))
			return hex.EncodeToString(b)
		}
		if fn == "DecodeString" {
			s := e.str(args[0])
			e.alloc(int64(len(s)))
			b, err := hex.DecodeString(s)
			return multiVal{b, err}
		}
	case "net/url":
		need(1)
		switch fn {
		case "QueryEscape":
			out := url.QueryEscape(e.str(args[0]))
			e.alloc(int64(len(out)))
			return out
		case "QueryUnescape":
			out, err := url.QueryUnescape(e.str(args[0]))
			if err == nil {
				e.alloc(int64(len(out)))
			}
			return multiVal{out, err}
		case "ParseQuery":
			s := e.str(args[0])
			e.alloc(int64(len(s)) * 2)
			v, err := url.ParseQuery(s)
			return multiVal{map[string][]string(v), err}
		case "EncodeQuery":
			m, ok := args[0].(map[string][]string)
			if !ok {
				e.failf("url.EncodeQuery expects map[string][]string")
			}
			e.checkQueryBudget(m)
			out := url.Values(m).Encode()
			e.alloc(int64(len(out)))
			return out
		}
	case "regexp":
		if len(args) < 2 {
			e.failf("regexp.%s expects at least 2 args", fn)
		}
		pat, s := e.str(args[0]), e.str(args[1])
		if len(pat) > DefaultMaxRegexBytes {
			e.failf("regexp pattern exceeds %d bytes", DefaultMaxRegexBytes)
		}
		e.alloc(regexpCompileCost + int64(len(pat))*32)
		re, err := regexp.Compile(pat)
		if err != nil {
			e.fail(err)
		}
		switch fn {
		case "MatchString":
			need(2)
			return multiVal{re.MatchString(s), nil}
		case "FindString":
			need(2)
			return re.FindString(s)
		case "ReplaceAllString":
			need(3)
			return e.boundedRegexpReplaceAll(re, s, e.str(args[2]))
		}
	case "crypto/sha256":
		need(1)
		sum := sha256.Sum256(e.bytes(args[0]))
		if fn == "Sum256" {
			return append([]byte(nil), sum[:]...)
		}
		if fn == "Sum256Hex" {
			return hex.EncodeToString(sum[:])
		}
	case "crypto/hmac":
		need(2)
		m := hmac.New(sha256.New, e.bytes(args[0]))
		m.Write(e.bytes(args[1]))
		sum := m.Sum(nil)
		if fn == "SHA256" {
			return sum
		}
		if fn == "SHA256Hex" {
			return hex.EncodeToString(sum)
		}
	case "strconv":
		need(1)
		switch fn {
		case "Atoi":
			n, err := strconv.Atoi(e.str(args[0]))
			return multiVal{int64(n), err}
		case "Itoa":
			return strconv.FormatInt(e.int(args[0]), 10)
		case "ParseBool":
			b, err := strconv.ParseBool(e.str(args[0]))
			return multiVal{b, err}
		case "FormatBool":
			return strconv.FormatBool(e.bool(args[0]))
		}
	case "errors":
		if fn == "New" {
			need(1)
			return errors.New(e.str(args[0]))
		}
	}
	e.failf("unsupported stdlib call %s.%s", pkg, fn)
	return nil
}
