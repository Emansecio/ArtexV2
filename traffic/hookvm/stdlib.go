package hookvm

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

const (
	regexpCompileCost = 32 << 10
	// MaxRegexOps caps the expanded NFA complexity of a compiled regexp so
	// nested quantifiers such as a{1000}{1000} cannot exhaust CPU or memory.
	MaxRegexOps       = 10_000
	maxRegexASTDepth  = 64
	maxRegexCacheSize = 512
)

// ErrRegexComplexity marks a regexp whose expanded NFA exceeds MaxRegexOps.
var ErrRegexComplexity = errors.New("regexp exceeds complexity limit")

var (
	multiTrueNil  = multiVal{true, nil}
	multiFalseNil = multiVal{false, nil}
	expandedLen   = ExpandedLen

	regexCacheMu sync.RWMutex
	regexCache   = make(map[string]*cachedRegex, 64)
)

type cachedRegex struct {
	pat           string
	re            *regexp.Regexp
	hasLeft       bool
	mustBeginText bool
	subexpNames   []string
	numSubexp     int
	reNextOnce    sync.Once
	reNext        *regexp.Regexp
	reNextErr     error
}

func (c *cachedRegex) getReNext() (*regexp.Regexp, error) {
	c.reNextOnce.Do(func() { c.reNext, c.reNextErr = regexp.Compile(`(?s:\A.+?)(` + c.pat + `)`) })
	return c.reNext, c.reNextErr
}

func hasLeftAnchor(r *syntax.Regexp) bool {
	switch r.Op {
	case syntax.OpBeginLine, syntax.OpBeginText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	}
	for _, sub := range r.Sub {
		if hasLeftAnchor(sub) {
			return true
		}
	}
	return false
}

func regexAnchors(simplified *syntax.Regexp, prog *syntax.Prog) (hasLeft, mustBeginText bool) {
	if prog != nil && prog.StartCond()&syntax.EmptyBeginText != 0 {
		return true, true
	}
	return hasLeftAnchor(simplified), false
}

// ValidateRegexComplexity bounds pat's expanded NFA size BEFORE Simplify/Compile
// can materialize exponential repetition trees like a{1000}{1000}.
func ValidateRegexComplexity(pat string, maxOps int) (hasLeft, mustBeginText bool, err error) {
	parsed, err := syntax.Parse(pat, syntax.Perl)
	if err != nil {
		return false, false, err
	}
	limit := int64(maxOps)
	var estimate func(r *syntax.Regexp, depth int) (int64, error)
	tooComplex := func(msg string, args ...any) (int64, error) {
		return 0, fmt.Errorf("%w: "+msg, append([]any{ErrRegexComplexity}, args...)...)
	}
	estimate = func(r *syntax.Regexp, depth int) (int64, error) {
		if depth > maxRegexASTDepth {
			return tooComplex("nesting depth exceeds %d", maxRegexASTDepth)
		}
		switch r.Op {
		case syntax.OpLiteral:
			return max(int64(len(r.Rune)), 1), nil
		case syntax.OpCharClass:
			return max(int64(len(r.Rune))/2, 1), nil
		case syntax.OpConcat, syntax.OpAlternate:
			var sum int64 = 1
			for _, sub := range r.Sub {
				c, err := estimate(sub, depth+1)
				if err != nil {
					return 0, err
				}
				if c > limit-sum {
					return tooComplex("exceeds %d ops", maxOps)
				}
				sum += c
			}
			return sum, nil
		case syntax.OpRepeat, syntax.OpCapture, syntax.OpStar, syntax.OpPlus, syntax.OpQuest:
			if len(r.Sub) == 0 {
				return 1, nil
			}
			subCost, err := estimate(r.Sub[0], depth+1)
			if err != nil {
				return 0, err
			}
			if r.Op != syntax.OpRepeat {
				if subCost+2 > limit {
					return tooComplex("exceeds %d ops", maxOps)
				}
				return subCost + 2, nil
			}
			rep := int64(r.Min) + 1
			if r.Max >= 0 {
				rep = int64(r.Max) + max(int64(r.Max-r.Min), 0)
			}
			rep = max(rep, 1)
			if subCost > limit/rep || rep*subCost+1 > limit {
				return tooComplex("repetition expands past %d ops", maxOps)
			}
			return rep*subCost + 1, nil
		default:
			return 1, nil
		}
	}
	if _, err := estimate(parsed, 0); err != nil {
		return false, false, err
	}
	simplified := parsed.Simplify()
	prog, err := syntax.Compile(simplified)
	if err != nil {
		return false, false, err
	}
	if len(prog.Inst) > maxOps {
		return false, false, fmt.Errorf("%w: compiled NFA has %d instructions (max %d)", ErrRegexComplexity, len(prog.Inst), maxOps)
	}
	hasLeft, mustBeginText = regexAnchors(simplified, prog)
	return hasLeft, mustBeginText, nil
}

// RegexLeftContext reports whether pat contains any zero-width assertion inspecting
// text left of match start (^, \A, (?m)^, \b, \B) and whether matches must start at 0.
func RegexLeftContext(pat string) (hasLeft, mustBeginText bool) {
	parsed, err := syntax.Parse(pat, syntax.Perl)
	if err != nil {
		return true, false
	}
	simplified := parsed.Simplify()
	prog, _ := syntax.Compile(simplified)
	return regexAnchors(simplified, prog)
}

func compileCachedRegex(pat string) (*cachedRegex, error) {
	regexCacheMu.RLock()
	c, ok := regexCache[pat]
	regexCacheMu.RUnlock()
	if ok {
		return c, nil
	}
	hasLeft, mustBeginText, err := ValidateRegexComplexity(pat, MaxRegexOps)
	if err != nil {
		return nil, err
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return nil, err
	}
	c = &cachedRegex{
		pat: pat, re: re, hasLeft: hasLeft, mustBeginText: mustBeginText,
		subexpNames: re.SubexpNames(), numSubexp: re.NumSubexp(),
	}
	regexCacheMu.Lock()
	defer regexCacheMu.Unlock()
	if existing, ok := regexCache[pat]; ok {
		return existing, nil
	}
	if len(regexCache) >= maxRegexCacheSize {
		clear(regexCache)
	}
	regexCache[pat] = c
	return c, nil
}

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
	if delta := newLen - oldLen; delta > 0 {
		if delta > e.memLimit/count || srcLen > e.memLimit-count*delta {
			e.fail(ErrMemoryLimit)
		}
		e.alloc(srcLen + count*delta)
		return
	}
	e.alloc(max(srcLen+count*(newLen-oldLen), 0))
}

func (e *vm) checkBudgetScale(n, mult int64) {
	if rem := e.memLimit - e.memUsed; rem < 0 || n > rem/mult {
		e.fail(ErrMemoryLimit)
	}
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}
func (e *vm) newBudget() (rem int64, charge func(int64)) {
	rem = e.memLimit - e.memUsed
	if rem < 0 {
		e.fail(ErrMemoryLimit)
	}
	var est int64
	return rem, func(n int64) {
		if n > 0 {
			if n > rem || est > rem-n {
				e.fail(ErrMemoryLimit)
			}
			est += n
		}
	}
}

func (e *vm) checkJSONBudget(v any) {
	_, charge := e.newBudget()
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
	rem, charge := e.newBudget()
	charge3x := func(n int) {
		if int64(n) > rem/3 {
			e.fail(ErrMemoryLimit)
		}
		charge(int64(n) * 3)
	}
	for k, vs := range m {
		for _, v := range vs {
			charge3x(len(k))
			charge3x(len(v))
			charge(2)
		}
	}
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
	hasLeft, mustBeginText := RegexLeftContext(re.String())
	return e.boundedRegexpReplaceAllCached(&cachedRegex{
		pat: re.String(), re: re, hasLeft: hasLeft, mustBeginText: mustBeginText,
		subexpNames: re.SubexpNames(), numSubexp: re.NumSubexp(),
	}, s, repl)
}

func (e *vm) boundedRegexpReplaceAllCached(cr *cachedRegex, s, repl string) string {
	re, hasDollar := cr.re, strings.Contains(repl, "$")
	matchStepCost := 1
	if hasDollar || cr.hasLeft {
		matchStepCost += cr.numSubexp
	}
	find := func(str string) []int {
		if hasDollar {
			return re.FindStringSubmatchIndex(str)
		}
		return re.FindStringIndex(str)
	}
	shift := func(m []int, off int) {
		for i := range m {
			if m[i] >= 0 {
				m[i] += off
			}
		}
	}
	var out []byte
	var reNext *regexp.Regexp
	reNextCharged, lastMatchEnd, searchPos := false, 0, 0
	for searchPos <= len(s) {
		e.chargeSteps(matchStepCost)
		var m []int
		switch {
		case searchPos == 0:
			m = find(s)
		case cr.mustBeginText:
		case !cr.hasLeft:
			m = find(s[searchPos:])
			shift(m, searchPos)
		default:
			if !reNextCharged {
				reNextCharged = true
				e.alloc(regexpCompileCost + int64(len(cr.pat))*32)
				var err error
				if reNext, err = cr.getReNext(); err != nil {
					e.fail(err)
				}
			}
			_, prevWidth := utf8.DecodeLastRuneInString(s[:searchPos])
			base := searchPos - prevWidth
			if full := reNext.FindStringSubmatchIndex(s[base:]); len(full) >= 4 {
				m = full[2:]
				shift(m, base)
			}
		}
		if len(m) == 0 {
			break
		}
		if out == nil {
			out = make([]byte, 0, len(s))
		}
		lit := s[lastMatchEnd:m[0]]
		e.alloc(int64(len(lit)))
		out = append(out, lit...)
		if m[1] > lastMatchEnd || m[0] == 0 {
			if !hasDollar {
				e.alloc(int64(len(repl)))
				out = append(out, repl...)
			} else {
				if _, ok := ExpandedLen(cr.subexpNames, repl, m, e.memLimit-e.memUsed); !ok {
					e.fail(ErrMemoryLimit)
				}
				before := len(out)
				out = re.ExpandString(out, repl, s, m)
				e.alloc(int64(len(out) - before))
			}
		}
		lastMatchEnd = m[1]
		_, width := utf8.DecodeRuneInString(s[searchPos:])
		searchPos = max(m[1], searchPos+max(width, 1))
	}
	if out == nil {
		e.alloc(int64(len(s)))
		return s
	}
	tail := s[lastMatchEnd:]
	e.alloc(int64(len(tail)))
	return string(append(out, tail...))
}

// ExpandedLen computes the exact byte length re.Expand/ExpandString appends for
// template against match, returning false if the projected length exceeds limit.
func ExpandedLen(subexpNames []string, template string, match []int, limit int64) (int64, bool) {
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
			return total, add(int64(len(template)))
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
		idx := num
		if idx < 0 {
			for i, namei := range subexpNames {
				if name == namei && 2*i+1 < len(match) && match[2*i] >= 0 {
					idx = i
					break
				}
			}
		}
		if idx >= 0 && 2*idx+1 < len(match) && match[2*idx] >= 0 && !add(int64(match[2*idx+1]-match[2*idx])) {
			return 0, false
		}
	}
	return total, true
}

func extractExpandName(str string) (name string, num int, rest string, ok bool) {
	if str == "" {
		return
	}
	brace := str[0] == '{'
	if brace {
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
	if i == 0 || (brace && (i >= len(str) || str[i] != '}')) {
		return
	}
	name = str[:i]
	if brace {
		i++
	}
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
	return name, num, str[i:], true
}

type stdlibFn struct {
	arity int
	fn    func(*vm, []any) any
}

func b64Encode(enc *base64.Encoding) stdlibFn {
	return stdlibFn{1, func(e *vm, a []any) any {
		b := e.bytes(a[0])
		e.alloc(int64(enc.EncodedLen(len(b))))
		return enc.EncodeToString(b)
	}}
}

func b64Decode(enc *base64.Encoding) stdlibFn {
	return stdlibFn{1, func(e *vm, a []any) any {
		s := e.str(a[0])
		e.alloc(int64(len(s)))
		b, err := enc.DecodeString(s)
		return multiVal{b, err}
	}}
}

func (e *vm) compileRegexpArg(pat string) *cachedRegex {
	if len(pat) > DefaultMaxRegexBytes {
		e.failf("regexp pattern exceeds %d bytes", DefaultMaxRegexBytes)
	}
	e.alloc(regexpCompileCost + int64(len(pat))*32)
	cr, err := compileCachedRegex(pat)
	if err != nil {
		e.fail(err)
	}
	return cr
}

var stdlibTable = map[string]map[string]stdlibFn{
	"strings": {
		"Contains":   {2, func(e *vm, a []any) any { return strings.Contains(e.str(a[0]), e.str(a[1])) }},
		"HasPrefix":  {2, func(e *vm, a []any) any { return strings.HasPrefix(e.str(a[0]), e.str(a[1])) }},
		"HasSuffix":  {2, func(e *vm, a []any) any { return strings.HasSuffix(e.str(a[0]), e.str(a[1])) }},
		"Index":      {2, func(e *vm, a []any) any { return int64(strings.Index(e.str(a[0]), e.str(a[1]))) }},
		"TrimPrefix": {2, func(e *vm, a []any) any { return strings.TrimPrefix(e.str(a[0]), e.str(a[1])) }},
		"TrimSuffix": {2, func(e *vm, a []any) any { return strings.TrimSuffix(e.str(a[0]), e.str(a[1])) }},
		"TrimSpace":  {1, func(e *vm, a []any) any { return strings.TrimSpace(e.str(a[0])) }},
		"ToLower":    {1, func(e *vm, a []any) any { s := e.str(a[0]); e.alloc(int64(len(s))); return strings.ToLower(s) }},
		"ToUpper":    {1, func(e *vm, a []any) any { s := e.str(a[0]); e.alloc(int64(len(s))); return strings.ToUpper(s) }},
		"Repeat": {2, func(e *vm, a []any) any {
			s := e.str(a[0])
			return strings.Repeat(s, e.checkRepeat(int64(len(s)), e.int(a[1])))
		}},
		"ReplaceAll": {3, func(e *vm, a []any) any {
			s, old, repl := e.str(a[0]), e.str(a[1]), e.str(a[2])
			e.checkReplaceAll(int64(len(s)), int64(len(old)), int64(len(repl)), int64(strings.Count(s, old)))
			return strings.ReplaceAll(s, old, repl)
		}},
		"Split": {2, func(e *vm, a []any) any {
			s, sep := e.str(a[0]), e.str(a[1])
			cnt := int64(strings.Count(s, sep)) + 1
			if sep == "" {
				cnt = int64(utf8.RuneCountInString(s))
			}
			e.checkBudgetScale(cnt, 32)
			e.alloc(int64(len(s)) + cnt*32)
			parts := strings.Split(s, sep)
			out := make([]any, len(parts))
			for i, p := range parts {
				out[i] = p
			}
			return out
		}},
		"Join": {2, func(e *vm, a []any) any {
			ss, sep := e.strSlice(a[0]), e.str(a[1])
			var est int64
			for _, p := range ss {
				est += int64(len(p) + len(sep))
			}
			e.alloc(est)
			return strings.Join(ss, sep)
		}},
	},
	"bytes": {
		"Contains":  {2, func(e *vm, a []any) any { return bytes.Contains(e.bytes(a[0]), e.bytes(a[1])) }},
		"HasPrefix": {2, func(e *vm, a []any) any { return bytes.HasPrefix(e.bytes(a[0]), e.bytes(a[1])) }},
		"HasSuffix": {2, func(e *vm, a []any) any { return bytes.HasSuffix(e.bytes(a[0]), e.bytes(a[1])) }},
		"Equal":     {2, func(e *vm, a []any) any { return bytes.Equal(e.bytes(a[0]), e.bytes(a[1])) }},
		"Index":     {2, func(e *vm, a []any) any { return int64(bytes.Index(e.bytes(a[0]), e.bytes(a[1]))) }},
		"Repeat": {2, func(e *vm, a []any) any {
			b := e.bytes(a[0])
			return bytes.Repeat(b, e.checkRepeat(int64(len(b)), e.int(a[1])))
		}},
		"TrimSpace": {1, func(e *vm, a []any) any {
			b := e.bytes(a[0])
			e.alloc(int64(len(b)))
			return append([]byte(nil), bytes.TrimSpace(b)...)
		}},
		"ToLower": {1, func(e *vm, a []any) any { b := e.bytes(a[0]); e.alloc(int64(len(b))); return bytes.ToLower(b) }},
		"ToUpper": {1, func(e *vm, a []any) any { b := e.bytes(a[0]); e.alloc(int64(len(b))); return bytes.ToUpper(b) }},
		"ReplaceAll": {3, func(e *vm, a []any) any {
			b, old, repl := e.bytes(a[0]), e.bytes(a[1]), e.bytes(a[2])
			e.checkReplaceAll(int64(len(b)), int64(len(old)), int64(len(repl)), int64(bytes.Count(b, old)))
			return bytes.ReplaceAll(b, old, repl)
		}},
	},
	"encoding/json": {
		"Marshal": {1, func(e *vm, a []any) any {
			e.checkJSONBudget(a[0])
			raw, err := json.Marshal(a[0])
			if err == nil {
				e.alloc(int64(len(raw)))
			}
			return multiVal{raw, err}
		}},
		"Decode": {1, func(e *vm, a []any) any {
			b := e.bytes(a[0])
			e.checkBudgetScale(int64(len(b)), 16)
			e.alloc(int64(len(b)) * 16)
			var dst any
			return multiVal{dst, json.Unmarshal(b, &dst)}
		}},
	},
	"encoding/base64": {
		"EncodeToString":    b64Encode(base64.StdEncoding),
		"DecodeString":      b64Decode(base64.StdEncoding),
		"URLEncodeToString": b64Encode(base64.RawURLEncoding),
		"URLDecodeString":   b64Decode(base64.RawURLEncoding),
	},
	"encoding/hex": {
		"EncodeToString": {1, func(e *vm, a []any) any { b := e.bytes(a[0]); e.alloc(int64(len(b) * 2)); return hex.EncodeToString(b) }},
		"DecodeString": {1, func(e *vm, a []any) any {
			s := e.str(a[0])
			e.alloc(int64(len(s)))
			b, err := hex.DecodeString(s)
			return multiVal{b, err}
		}},
	},
	"net/url": {
		"QueryEscape": {1, func(e *vm, a []any) any {
			s := e.str(a[0])
			e.checkBudgetScale(int64(len(s)), 3)
			out := url.QueryEscape(s)
			e.alloc(int64(len(out)))
			return out
		}},
		"QueryUnescape": {1, func(e *vm, a []any) any {
			out, err := url.QueryUnescape(e.str(a[0]))
			if err == nil {
				e.alloc(int64(len(out)))
			}
			return multiVal{out, err}
		}},
		"ParseQuery": {1, func(e *vm, a []any) any {
			s := e.str(a[0])
			var pairs int64
			if len(s) > 0 {
				pairs = int64(strings.Count(s, "&")) + 1
			}
			if rem := e.memLimit - e.memUsed; rem < 0 || pairs > rem/64 || int64(len(s)) > (rem-pairs*64)/2 {
				e.fail(ErrMemoryLimit)
			}
			e.alloc(int64(len(s))*2 + pairs*64 + 32)
			v, err := url.ParseQuery(s)
			return multiVal{map[string][]string(v), err}
		}},
		"EncodeQuery": {1, func(e *vm, a []any) any {
			m := expect[map[string][]string](e, a[0], "map[string][]string")
			e.checkQueryBudget(m)
			out := url.Values(m).Encode()
			e.alloc(int64(len(out)))
			return out
		}},
	},
	"regexp": {
		"MatchString": {2, func(e *vm, a []any) any {
			if e.compileRegexpArg(e.str(a[0])).re.MatchString(e.str(a[1])) {
				return multiTrueNil
			}
			return multiFalseNil
		}},
		"FindString": {2, func(e *vm, a []any) any { return e.compileRegexpArg(e.str(a[0])).re.FindString(e.str(a[1])) }},
		"ReplaceAllString": {3, func(e *vm, a []any) any {
			return e.boundedRegexpReplaceAllCached(e.compileRegexpArg(e.str(a[0])), e.str(a[1]), e.str(a[2]))
		}},
	},
	"crypto/sha256": {
		"Sum256":    {1, func(e *vm, a []any) any { sum := sha256.Sum256(e.bytes(a[0])); return append([]byte(nil), sum[:]...) }},
		"Sum256Hex": {1, func(e *vm, a []any) any { sum := sha256.Sum256(e.bytes(a[0])); return hex.EncodeToString(sum[:]) }},
	},
	"crypto/hmac": {
		"SHA256":    {2, func(e *vm, a []any) any { return hmacSHA256(e.bytes(a[0]), e.bytes(a[1])) }},
		"SHA256Hex": {2, func(e *vm, a []any) any { return hex.EncodeToString(hmacSHA256(e.bytes(a[0]), e.bytes(a[1]))) }},
	},
	"strconv": {
		"Atoi":       {1, func(e *vm, a []any) any { n, err := strconv.Atoi(e.str(a[0])); return multiVal{int64(n), err} }},
		"Itoa":       {1, func(e *vm, a []any) any { return strconv.FormatInt(e.int(a[0]), 10) }},
		"ParseBool":  {1, func(e *vm, a []any) any { b, err := strconv.ParseBool(e.str(a[0])); return multiVal{b, err} }},
		"FormatBool": {1, func(e *vm, a []any) any { return strconv.FormatBool(e.bool(a[0])) }},
	},
	"errors": {
		"New": {1, func(e *vm, a []any) any { return errors.New(e.str(a[0])) }},
	},
}

func (e *vm) callPkg(pkg, fn string, args []any) any {
	if len(args) == 2 {
		if pkg == "strings" && fn == "Contains" {
			return strings.Contains(e.str(args[0]), e.str(args[1]))
		}
		if pkg == "regexp" && fn == "MatchString" {
			if e.compileRegexpArg(e.str(args[0])).re.MatchString(e.str(args[1])) {
				return multiTrueNil
			}
			return multiFalseNil
		}
	}
	entry, ok := stdlibTable[pkg][fn]
	if !ok {
		e.failf("unsupported stdlib call %s.%s", pkg, fn)
	}
	if len(args) != entry.arity {
		e.failf("%s.%s expects %d arg(s)", pkg, fn, entry.arity)
	}
	return entry.fn(e, args)
}
