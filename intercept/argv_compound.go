package intercept

import (
	"bytes"
	"encoding/json"
	"path"
	"strings"
	"sync"

	"mvdan.cc/sh/v3/syntax"
)

// argvMaxNestedPayloads bounds how deeply nested shell/eval/env -S payloads
// (for example, bash -c "bash -c ...") are re-parsed and walked.
const argvMaxNestedPayloads = 3

// argvMaxWrapperCandidates bounds option-disambiguation branching (for example
// repeated ambiguous optional-value flags like xargs -l) so pathological input
// cannot cause exponential work.
const argvMaxWrapperCandidates = 8

// callWord is one argument word of a *syntax.CallExpr for deny/ask matching.
// Literal is true when the word contains no runtime expansion; Value holds the
// unquoted text. AssignLike is true when the word begins with a literal
// NAME= prefix (for example FOO=1 or FOO=$(id)), so wrappers like env and sudo
// can skip environment assignments without skipping arbitrary opaque tokens.
type callWord struct {
	Value      string
	Literal    bool
	AssignLike bool
}

type pooledBashParser struct {
	p *syntax.Parser
	r strings.Reader
}

var bashParserPool = sync.Pool{
	New: func() any {
		return &pooledBashParser{
			p: syntax.NewParser(syntax.Variant(syntax.LangBash)),
		}
	},
}

func fastPathBase(s string) string {
	if s != "" && strings.IndexByte(s, '/') < 0 {
		return s
	}
	return path.Base(s)
}

func progBloomMask(s string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 10995911628211
	)
	var h uint64 = offset64
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime64
	}
	return (uint64(1) << (h & 63)) |
		(uint64(1) << ((h >> 16) & 63)) |
		(uint64(1) << ((h >> 32) & 63))
}

type extractedCmd struct {
	base string
	argv []callWord
}

// compoundIndex holds all effective commands flattened once from a Bash tool
// call (including stripped wrappers and nested eval/shell -c/env -S/flock -c/
// parallel payloads up to argvMaxNestedPayloads).
type compoundIndex struct {
	bloom  uint64
	cmds   []extractedCmd
	byProg map[string][][]callWord
}

func (ci *compoundIndex) add(base string, argv []callWord) {
	ci.bloom |= progBloomMask(base)
	ci.cmds = append(ci.cmds, extractedCmd{base: base, argv: argv})
}

func (ci *compoundIndex) finalize() {
	if len(ci.cmds) <= 16 {
		return
	}
	m := make(map[string][][]callWord, len(ci.cmds))
	for _, c := range ci.cmds {
		m[c.base] = append(m[c.base], c.argv)
	}
	ci.byProg = m
}

func (ci *compoundIndex) matches(rule []string, base string, hasSep bool, bloom uint64) bool {
	if len(rule) == 0 || ci.bloom&bloom != bloom {
		return false
	}
	if ci.byProg != nil {
		for _, argv := range ci.byProg[base] {
			if argvMatchesRulePrefixFast(rule, argv, hasSep) {
				return true
			}
		}
		return false
	}
	for _, c := range ci.cmds {
		if c.base == base && argvMatchesRulePrefixFast(rule, c.argv, hasSep) {
			return true
		}
	}
	return false
}

// argvCompoundMatches reports whether any command executed within a Bash tool
// call matches the deny/ask prefix rule tokens. It parses the entire Bash line,
// walks every *syntax.CallExpr in the AST, strips known wrapper programs, and
// recurses into eval, shell -c, env -S, flock -c, and parallel command-string
// payloads up to argvMaxNestedPayloads deep.
//
// Parse errors never panic and always return false (no match).
func argvCompoundMatches(tokens []string, toolName string, input []byte) bool {
	var st matchState
	st.load(toolName, input)
	return st.cmd != "" && st.compoundMatches(tokens)
}

type compoundExtractor struct {
	bp          *pooledBashParser
	wordBuf     []callWord
	idx         compoundIndex
	disableFast bool // test-only oracle mode to bypass extractSimpleListFast at every depth
}

func buildCompoundIndex(command string) compoundIndex {
	return buildCompoundIndexInto(command, make([]extractedCmd, 0, 8), make([]callWord, 0, 32))
}

func buildCompoundIndexInto(command string, cmdsBuf []extractedCmd, wordBuf []callWord) compoundIndex {
	if command == "" {
		return compoundIndex{}
	}
	ex := compoundExtractor{
		wordBuf: wordBuf,
		idx: compoundIndex{
			cmds: cmdsBuf,
		},
	}
	defer func() {
		if ex.bp != nil {
			bashParserPool.Put(ex.bp)
		}
	}()
	ex.extractCommand(command, 0)
	ex.idx.finalize()
	return ex.idx
}

func (ex *compoundExtractor) extractCommand(command string, depth int) {
	if !ex.disableFast && ex.extractSimpleListFast(command, depth) {
		return
	}
	if ex.bp == nil {
		ex.bp = bashParserPool.Get().(*pooledBashParser)
	}
	ex.bp.r.Reset(command)
	f, err := ex.bp.p.Parse(&ex.bp.r, "")
	if err != nil {
		return
	}
	ex.extractFile(f, depth)
}

// extractSimpleListFast is a sound, zero-allocation fast path for flat Bash
// command lists composed solely of simple commands separated by |, ||, &&, ;
// with plain words, single-quoted strings, and expansion-free double-quoted
// strings. On ANY complex syntax (expansions, substitutions, redirections,
// subshells, keywords, newlines, comments, prefix assignments, mixed-part
// words, or syntax errors), it rolls back ex.wordBuf and returns false so
// extractCommand falls back to mvdan.cc/sh/v3/syntax.Parser with 100%
// identical semantics.
func (ex *compoundExtractor) extractSimpleListFast(s string, depth int) bool {
	n := len(s)
	savedWordLen := len(ex.wordBuf)
	var cmdBounds [16][2]int
	var extraBounds [][2]int
	cmdCount := 0

	i := 0
	for i < n && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	if i >= n {
		return true
	}

	for {
		cmdStart := len(ex.wordBuf)
		for i < n {
			// Skip horizontal spaces between words.
			for i < n && (s[i] == ' ' || s[i] == '\t') {
				i++
			}
			if i >= n {
				break
			}
			c := s[i]
			// Check list/pipe separator.
			if c == '|' || c == '&' || c == ';' {
				break
			}
			switch c {
			case '\'':
				// Single-quoted word (must stand alone, not concatenated with adjacent parts).
				valStart := i + 1
				j := valStart
				for j < n && s[j] != '\'' {
					j++
				}
				if j >= n {
					// Unterminated single quote -> bail to mvdan.
					ex.wordBuf = ex.wordBuf[:savedWordLen]
					return false
				}
				if j+1 < n && !isFastWordDelim(s[j+1]) {
					ex.wordBuf = ex.wordBuf[:savedWordLen]
					return false
				}
				val := s[valStart:j]
				ex.wordBuf = append(ex.wordBuf, callWord{
					Value:      val,
					Literal:    true,
					AssignLike: hasAssignPrefix(val),
				})
				i = j + 1

			case '"':
				// Double-quoted word without expansions (must stand alone).
				valStart := i + 1
				j := valStart
				hasEscape := false
				for j < n && s[j] != '"' {
					ch := s[j]
					if ch == '$' || ch == '`' || ch == '\n' || ch == '\r' {
						ex.wordBuf = ex.wordBuf[:savedWordLen]
						return false
					}
					if ch == '\\' {
						hasEscape = true
						j++
						if j >= n || s[j] == '\n' || s[j] == '\r' {
							ex.wordBuf = ex.wordBuf[:savedWordLen]
							return false
						}
					}
					j++
				}
				if j >= n {
					ex.wordBuf = ex.wordBuf[:savedWordLen]
					return false
				}
				if j+1 < n && !isFastWordDelim(s[j+1]) {
					ex.wordBuf = ex.wordBuf[:savedWordLen]
					return false
				}
				raw := s[valStart:j]
				val := raw
				if hasEscape {
					val = unescapeDblQuotedLit(raw)
				}
				ex.wordBuf = append(ex.wordBuf, callWord{
					Value:      val,
					Literal:    true,
					AssignLike: hasAssignPrefix(val),
				})
				i = j + 1

			default:
				// Unquoted bare word.
				wStart := i
				literal := true
				for i < n && !isFastWordDelim(s[i]) {
					ch := s[i]
					switch ch {
					case '\'', '"', '$', '`', '(', ')', '{', '}', '<', '>', '\\', '#', '!', '\n', '\r':
						ex.wordBuf = ex.wordBuf[:savedWordLen]
						return false
					case '*', '?', '[', ']', '~':
						literal = false
					}
					i++
				}
				raw := s[wStart:i]
				if raw == "" {
					ex.wordBuf = ex.wordBuf[:savedWordLen]
					return false
				}
				// Bail on arg-0 assignment prefixes (FOO=1 cmd) or Bash reserved keywords.
				if len(ex.wordBuf) == cmdStart {
					if strings.IndexByte(raw, '=') >= 0 || isBashKeyword(raw) {
						ex.wordBuf = ex.wordBuf[:savedWordLen]
						return false
					}
				}
				if !literal {
					ex.wordBuf = append(ex.wordBuf, callWord{
						Literal:    false,
						AssignLike: hasAssignPrefix(raw),
					})
				} else {
					ex.wordBuf = append(ex.wordBuf, callWord{
						Value:      raw,
						Literal:    true,
						AssignLike: hasAssignPrefix(raw),
					})
				}
			}
		}

		cmdEnd := len(ex.wordBuf)
		if cmdEnd == cmdStart {
			// Empty command before separator -> syntax error, bail to mvdan.
			ex.wordBuf = ex.wordBuf[:savedWordLen]
			return false
		}
		if cmdCount < len(cmdBounds) {
			cmdBounds[cmdCount] = [2]int{cmdStart, cmdEnd}
		} else {
			extraBounds = append(extraBounds, [2]int{cmdStart, cmdEnd})
		}
		cmdCount++

		if i >= n {
			break
		}
		// Consume exactly one separator: &&, ||, |, or ;
		switch s[i] {
		case '&':
			if i+1 >= n || s[i+1] != '&' {
				ex.wordBuf = ex.wordBuf[:savedWordLen]
				return false
			}
			i += 2
		case '|':
			if i+1 < n && s[i+1] == '&' {
				ex.wordBuf = ex.wordBuf[:savedWordLen]
				return false
			}
			if i+1 < n && s[i+1] == '|' {
				i += 2
			} else {
				i++
			}
		case ';':
			if i+1 < n && (s[i+1] == ';' || s[i+1] == '&') {
				ex.wordBuf = ex.wordBuf[:savedWordLen]
				return false
			}
			i++
		default:
			ex.wordBuf = ex.wordBuf[:savedWordLen]
			return false
		}
		for i < n && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= n {
			// Trailing operator -> bail to mvdan (syntax error for &&/||/|).
			ex.wordBuf = ex.wordBuf[:savedWordLen]
			return false
		}
	}

	// Snapshot the slice backing ex.wordBuf before recursive calls append to it.
	baseWords := ex.wordBuf
	inlineCount := cmdCount
	if inlineCount > len(cmdBounds) {
		inlineCount = len(cmdBounds)
	}
	for k := 0; k < inlineCount; k++ {
		b := cmdBounds[k]
		ex.extractCall(baseWords[b[0]:b[1]:b[1]], depth)
	}
	for _, b := range extraBounds {
		ex.extractCall(baseWords[b[0]:b[1]:b[1]], depth)
	}
	return true
}

func isFastWordDelim(c byte) bool {
	return c == ' ' || c == '\t' || c == '|' || c == '&' || c == ';'
}

func isBashKeyword(w string) bool {
	switch w {
	case "if", "then", "else", "elif", "fi",
		"for", "while", "until", "do", "done",
		"case", "esac", "in", "select", "function",
		"time", "coproc", "[[", "]]", "{", "}", "!":
		return true
	}
	return false
}

func (ex *compoundExtractor) extractFile(f *syntax.File, depth int) {
	syntax.Walk(f, func(n syntax.Node) bool {
		call, ok := n.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		start := len(ex.wordBuf)
		for _, w := range call.Args {
			ex.wordBuf = append(ex.wordBuf, callWordOf(w))
		}
		end := len(ex.wordBuf)
		ex.extractCall(ex.wordBuf[start:end:end], depth)
		return true
	})
}

// extractCall records argv and recursively extracts all unwrapped commands and
// nested Bash payloads up to argvMaxNestedPayloads deep.
func (ex *compoundExtractor) extractCall(argv []callWord, depth int) {
	if len(argv) == 0 || !argv[0].Literal || argv[0].Value == "" {
		return
	}
	prog := fastPathBase(argv[0].Value)
	ex.idx.add(prog, argv)
	rest := argv[1:]
	if len(rest) == 0 {
		return
	}

	switch {
	case prog == "eval":
		if depth >= argvMaxNestedPayloads {
			return
		}
		if payload, ok := evalPayload(rest); ok {
			ex.extractCommand(payload, depth+1)
		}
		return

	case isShellWrapper(prog):
		if depth >= argvMaxNestedPayloads {
			return
		}
		if payload, ok := shellDashCPayload(rest); ok {
			ex.extractCommand(payload, depth+1)
		}
		return

	case prog == "env":
		ex.extractEnv(rest, depth)
		return

	case prog == "find":
		ex.extractFindExec(rest, depth)
		return

	case prog == "flock":
		ex.extractFlock(rest, depth)
		return

	case prog == "parallel":
		ex.extractParallel(rest, depth)
		return
	}

	stripOneWrapper(prog, rest, func(next []callWord) {
		if len(next) > 0 && len(next) < len(argv) {
			ex.extractCall(next, depth)
		}
	})
}

// argvMatchesRulePrefixFast compares rule against the first len(rule) tokens of
// argv, assuming argv[0].Literal && argv[0].Value != "" and (when !hasSep)
// fastPathBase(argv[0].Value) == rule[0] has already been verified.
func argvMatchesRulePrefixFast(rule []string, argv []callWord, hasSep bool) bool {
	if len(argv) < len(rule) {
		return false
	}
	if hasSep && argv[0].Value != rule[0] {
		return false
	}
	for i := 1; i < len(rule); i++ {
		if !argv[i].Literal || argv[i].Value != rule[i] {
			return false
		}
	}
	return true
}

// callWordOf converts a Bash AST word into a callWord. Words containing any
// expansion (parameter, command/process substitution, arithmetic, glob, brace
// expansion, tilde, ANSI-C/locale quoting) become opaque (Literal: false)
// rather than failing the whole call.
func callWordOf(w *syntax.Word) callWord {
	if w == nil || len(w.Parts) == 0 {
		return callWord{}
	}
	// Fast path: single-part words (the vast majority of shell arguments) avoid
	// allocating a strings.Builder completely.
	if len(w.Parts) == 1 {
		switch p := w.Parts[0].(type) {
		case *syntax.Lit:
			s, ok := unescapeBareLit(p.Value)
			if !ok {
				return callWord{Literal: false, AssignLike: hasAssignPrefix(p.Value)}
			}
			return callWord{Value: s, Literal: true, AssignLike: hasAssignPrefix(s)}
		case *syntax.SglQuoted:
			if p.Dollar {
				return callWord{}
			}
			return callWord{Value: p.Value, Literal: true, AssignLike: hasAssignPrefix(p.Value)}
		case *syntax.DblQuoted:
			if p.Dollar {
				return callWord{}
			}
			if len(p.Parts) == 0 {
				return callWord{Value: "", Literal: true}
			}
			if len(p.Parts) == 1 {
				lit, ok := p.Parts[0].(*syntax.Lit)
				if !ok {
					return callWord{}
				}
				s := unescapeDblQuotedLit(lit.Value)
				return callWord{Value: s, Literal: true, AssignLike: hasAssignPrefix(s)}
			}
		}
	}

	assignLike := false
	if firstLit, ok := w.Parts[0].(*syntax.Lit); ok && hasAssignPrefix(firstLit.Value) {
		assignLike = true
	}

	var sb strings.Builder
	literal := true
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			s, ok := unescapeBareLit(p.Value)
			if !ok {
				literal = false
				continue
			}
			sb.WriteString(s)
		case *syntax.SglQuoted:
			if p.Dollar {
				literal = false
				continue
			}
			sb.WriteString(p.Value)
		case *syntax.DblQuoted:
			if p.Dollar {
				literal = false
				continue
			}
			for _, q := range p.Parts {
				lit, ok := q.(*syntax.Lit)
				if !ok {
					literal = false
					break
				}
				sb.WriteString(unescapeDblQuotedLit(lit.Value))
			}
		default:
			literal = false
		}
	}
	if !literal {
		return callWord{Literal: false, AssignLike: assignLike}
	}
	val := sb.String()
	if !assignLike && hasAssignPrefix(val) {
		assignLike = true
	}
	return callWord{Value: val, Literal: true, AssignLike: assignLike}
}

func unescapeBareLit(s string) (string, bool) {
	hasEscape := false
	hasOpenBrace := false
	hasCloseBrace := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			hasEscape = true
			i = len(s) // break into slow path
		case '*', '?', '[', ']', '~':
			return "", false
		case '{':
			hasOpenBrace = true
		case '}':
			hasCloseBrace = true
		}
	}
	if !hasEscape {
		if hasOpenBrace && hasCloseBrace && (strings.Contains(s, ",") || strings.Contains(s, "..")) {
			return "", false
		}
		return s, true
	}

	var sb strings.Builder
	sb.Grow(len(s))
	hasOpenBrace = false
	hasCloseBrace = false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' {
			if i+1 >= len(s) {
				return "", false
			}
			i++
			if s[i] == '\n' {
				continue
			}
			sb.WriteByte(s[i])
			continue
		}
		switch c {
		case '*', '?', '[', ']', '~':
			return "", false
		case '{':
			hasOpenBrace = true
		case '}':
			hasCloseBrace = true
		}
		sb.WriteByte(c)
	}
	if hasOpenBrace && hasCloseBrace && (strings.Contains(s, ",") || strings.Contains(s, "..")) {
		return "", false
	}
	return sb.String(), true
}

func unescapeDblQuotedLit(s string) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case '\n':
				i++
				continue
			case '"', '$', '`', '\\':
				i++
				sb.WriteByte(s[i])
				continue
			}
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

func hasAssignPrefix(s string) bool {
	eq := strings.IndexByte(s, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := s[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func isShellWrapper(prog string) bool {
	switch prog {
	case "sh", "bash", "zsh", "dash", "ksh", "fish":
		return true
	}
	return false
}

// Known leading options of POSIX/Bash/Zsh/Dash/Ksh/Fish shells.
// Short flags may appear with '-' or '+' (only '-c' enables command mode);
// -o/+o and -O/+O take a single option-name value.
const shellShortNoArg = "abBCdefhHiklmnpPrstuvxETLN"

var (
	shellLongNoArg = strSet(
		"debugger", "dump-po-strings", "dump-strings", "interactive", "login",
		"no-config", "noediting", "noprofile", "norc", "posix", "pretty-print",
		"private", "restricted", "verbose",
	)
	shellLongArg = strSet("init-file", "rcfile")
)

// shellDashCPayload parses a shell's leading options (combined short clusters
// containing c, -o/+o and -O/+O with a value, known long options, and --) and
// returns the literal command string if -c (or --command) was given.
// No -c (script/stdin mode), unknown options, or opaque options before -c
// return ("", false).
func shellDashCPayload(args []callWord) (string, bool) {
	hasC := false
	i := 0
	for i < len(args) {
		if !args[i].Literal {
			return "", false
		}
		tok := args[i].Value
		if tok == "--" || tok == "-" {
			i++
			break
		}
		if !strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "+") {
			break
		}
		if strings.HasPrefix(tok, "--") {
			name := tok[2:]
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				flagName, val := name[:eq], name[eq+1:]
				if flagName == "command" {
					return val, true
				}
				if shellLongArg[flagName] {
					i++
					continue
				}
				return "", false
			}
			if name == "command" {
				if i+1 >= len(args) || !args[i+1].Literal {
					return "", false
				}
				return args[i+1].Value, true
			}
			if shellLongNoArg[name] {
				i++
				continue
			}
			if shellLongArg[name] {
				if i+1 >= len(args) {
					return "", false
				}
				i += 2
				continue
			}
			return "", false
		}

		// Short option or combined short-option cluster starting with '-' or '+'.
		sign := tok[0]
		flags := tok[1:]
		if flags == "" {
			break
		}
		consumedNext := false
		for j := 0; j < len(flags); j++ {
			ch := flags[j]
			switch {
			case ch == 'c' && sign == '-':
				hasC = true
			case ch == 'o' || ch == 'O':
				if j+1 < len(flags) {
					j = len(flags)
				} else {
					if i+1 >= len(args) {
						return "", false
					}
					consumedNext = true
				}
			case strings.IndexByte(shellShortNoArg, ch) >= 0:
				continue
			default:
				return "", false
			}
		}
		if consumedNext {
			i += 2
		} else {
			i++
		}
	}
	if !hasC || i >= len(args) || !args[i].Literal {
		return "", false
	}
	return args[i].Value, true
}

// evalPayload joins eval's arguments with spaces for re-parsing as Bash.
// A leading "--" is stripped. Opaque arguments are substituted with an
// unexpanded placeholder ($__opaque) so they never shift a later literal word
// into command position, while trailing opaque args still let a leading literal
// command match.
func evalPayload(args []callWord) (string, bool) {
	if len(args) > 0 && args[0].Literal && args[0].Value == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return "", false
	}
	if len(args) == 1 {
		if args[0].Literal {
			return args[0].Value, true
		}
		return "", false
	}
	parts := make([]string, 0, len(args))
	hasLiteral := false
	for _, a := range args {
		if a.Literal {
			parts = append(parts, a.Value)
			hasLiteral = true
		} else {
			parts = append(parts, "$__opaque")
		}
	}
	if !hasLiteral {
		return "", false
	}
	return strings.Join(parts, " "), true
}

// extractEnv handles env's options (including -S/--split-string, whose value is
// re-parsed as a Bash line at depth+1), NAME=VALUE assignments, and any
// trailing wrapped command. Unknown options are over-approximated (tried as
// 0-arg and, when applicable, 1-arg) up to argvMaxWrapperCandidates.
func (ex *compoundExtractor) extractEnv(args []callWord, depth int) {
	spec := wrapperSpecs["env"]
	extractSplitString := func(val string) {
		trimmed := strings.TrimSpace(val)
		if depth >= argvMaxNestedPayloads || trimmed == "" {
			return
		}
		ex.extractCommand(val, depth+1)
		// If the split-string payload starts with env options (e.g. -i or -u),
		// also evaluate it as an env invocation.
		if strings.HasPrefix(trimmed, "-") {
			ex.extractCommand("env "+val, depth+1)
		}
	}

	candidates := 0
	var seenIdx [argvMaxWrapperCandidates]int
	seenCount := 0
	alreadySeen := func(idx int) bool {
		for k := 0; k < seenCount; k++ {
			if seenIdx[k] == idx {
				return true
			}
		}
		return false
	}
	var walk func(i int)
	walk = func(i int) {
		if candidates >= argvMaxWrapperCandidates {
			return
		}
		for i < len(args) {
			if !args[i].Literal {
				if args[i].AssignLike {
					break
				}
				return
			}
			tok := args[i].Value
			if tok == "--" {
				i++
				break
			}
			if tok == "-" {
				i++
				continue
			}
			if !strings.HasPrefix(tok, "-") {
				break
			}
			if strings.HasPrefix(tok, "--") {
				name := tok[2:]
				if eq := strings.IndexByte(name, '='); eq >= 0 {
					flagName, val := name[:eq], name[eq+1:]
					if flagName == "split-string" {
						extractSplitString(val)
					}
					// Known or unknown --flag=val skips one token.
					i++
					continue
				}
				if name == "help" || name == "version" {
					return
				}
				if name == "split-string" {
					if i+1 >= len(args) {
						return
					}
					if args[i+1].Literal {
						extractSplitString(args[i+1].Value)
					}
					i += 2
					continue
				}
				if spec.longNoArg[name] || spec.longOptVal[name] {
					i++
					continue
				}
				if spec.longArg[name] {
					if i+1 >= len(args) {
						return
					}
					i += 2
					continue
				}
				// Unknown long option without "=": try 0-arg and 1-arg.
				walk(i + 1)
				if i+1 < len(args) {
					walk(i + 2)
				}
				return
			}

			flags := tok[1:]
			consumedNext := false
			unknownOpt := false
			for j := 0; j < len(flags); j++ {
				ch := flags[j]
				switch {
				case ch == 'S':
					if j+1 < len(flags) {
						extractSplitString(flags[j+1:])
						j = len(flags)
					} else {
						if i+1 >= len(args) {
							return
						}
						if args[i+1].Literal {
							extractSplitString(args[i+1].Value)
						}
						consumedNext = true
					}
				case strings.IndexByte(spec.shortNoArg, ch) >= 0:
					continue
				case strings.IndexByte(spec.shortArg, ch) >= 0:
					if j+1 < len(flags) {
						j = len(flags)
					} else {
						if i+1 >= len(args) {
							return
						}
						consumedNext = true
					}
				default:
					unknownOpt = true
					j = len(flags)
				}
			}
			if unknownOpt {
				walk(i + 1)
				if i+1 < len(args) {
					walk(i + 2)
				}
				return
			}
			if consumedNext {
				i += 2
			} else {
				i++
			}
		}

		for i < len(args) && args[i].AssignLike {
			i++
		}
		if i >= len(args) || alreadySeen(i) {
			return
		}
		seenIdx[seenCount] = i
		seenCount++
		candidates++
		ex.extractCall(args[i:], depth)
	}
	walk(0)
}

// extractFindExec walks every -exec, -execdir, -ok, and -okdir clause inside a
// find invocation (terminated by literal ";" or "+") and extracts each wrapped
// command.
func (ex *compoundExtractor) extractFindExec(args []callWord, depth int) {
	for i := 0; i < len(args); i++ {
		if !args[i].Literal {
			continue
		}
		switch args[i].Value {
		case "-exec", "-execdir", "-ok", "-okdir":
			start := i + 1
			end := start
			terminated := false
			for end < len(args) {
				if args[end].Literal && (args[end].Value == ";" || args[end].Value == "+") {
					terminated = true
					break
				}
				end++
			}
			if terminated && end > start {
				ex.extractCall(args[start:end], depth)
				i = end
			}
		}
	}
}

// extractFlock handles both "flock [opts] <file> <cmd...>" and
// "flock [opts] <file> -c <cmd-string>" / "flock [opts] -c <cmd-string> <file>".
func (ex *compoundExtractor) extractFlock(args []callWord, depth int) {
	spec := wrapperSpecs["flock"]
	i := 0
	for i < len(args) {
		if !args[i].Literal {
			return
		}
		tok := args[i].Value
		if tok == "--" {
			i++
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			break
		}
		if strings.HasPrefix(tok, "--") {
			name := tok[2:]
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				flagName, val := name[:eq], name[eq+1:]
				if flagName == "command" {
					if depth < argvMaxNestedPayloads {
						ex.extractCommand(val, depth+1)
					}
					i++
					continue
				}
				if spec.longArg[flagName] {
					i++
					continue
				}
				return
			}
			if name == "command" {
				if i+1 >= len(args) {
					return
				}
				if depth < argvMaxNestedPayloads && args[i+1].Literal {
					ex.extractCommand(args[i+1].Value, depth+1)
				}
				i += 2
				continue
			}
			if spec.longNoArg[name] {
				i++
				continue
			}
			if spec.longArg[name] {
				if i+1 >= len(args) {
					return
				}
				i += 2
				continue
			}
			return
		}

		flags := tok[1:]
		consumedNext := false
		for j := 0; j < len(flags); j++ {
			ch := flags[j]
			switch {
			case ch == 'c':
				if j+1 < len(flags) {
					if depth < argvMaxNestedPayloads {
						ex.extractCommand(flags[j+1:], depth+1)
					}
					j = len(flags)
				} else {
					if i+1 >= len(args) {
						return
					}
					if depth < argvMaxNestedPayloads && args[i+1].Literal {
						ex.extractCommand(args[i+1].Value, depth+1)
					}
					consumedNext = true
				}
			case strings.IndexByte(spec.shortNoArg, ch) >= 0:
				continue
			case strings.IndexByte(spec.shortArg, ch) >= 0:
				if j+1 < len(flags) {
					j = len(flags)
				} else {
					if i+1 >= len(args) {
						return
					}
					consumedNext = true
				}
			default:
				return
			}
		}
		if consumedNext {
			i += 2
		} else {
			i++
		}
	}

	// Skip positional <lockfile>.
	if i >= len(args) {
		return
	}
	i++
	if i >= len(args) {
		return
	}
	// Handle "flock <file> -c <cmd-string>" / "flock <file> --command <cmd-string>".
	if args[i].Literal {
		tok := args[i].Value
		if tok == "-c" || tok == "--command" {
			if i+1 < len(args) && args[i+1].Literal && depth < argvMaxNestedPayloads {
				ex.extractCommand(args[i+1].Value, depth+1)
			}
			return
		}
		if strings.HasPrefix(tok, "--command=") {
			if depth < argvMaxNestedPayloads {
				ex.extractCommand(strings.TrimPrefix(tok, "--command="), depth+1)
			}
			return
		}
		if strings.HasPrefix(tok, "-c") && len(tok) > 2 {
			if depth < argvMaxNestedPayloads {
				ex.extractCommand(tok[2:], depth+1)
			}
			return
		}
	}
	ex.extractCall(args[i:], depth)
}

// extractParallel strips parallel's leading options, stops before GNU
// parallel's input separators (:::, :::+, ::::, ::::+), and extracts the
// wrapped command (including single-string shell commands like
// "parallel 'nmap -p 80 {}' ::: target").
//
// When no command precedes ":::", GNU parallel executes each argument after
// ":::" as a command line, so each literal argument up to the next separator
// is parsed as a Bash line at depth+1.
func (ex *compoundExtractor) extractParallel(args []callWord, depth int) {
	isParallelSep := func(w callWord) bool {
		return w.Literal && (w.Value == ":::" || w.Value == ":::+" || w.Value == "::::" || w.Value == "::::+")
	}
	stripOneWrapper("parallel", args, func(cand []callWord) {
		end := len(cand)
		for idx, w := range cand {
			if isParallelSep(w) {
				end = idx
				break
			}
		}
		cmd := cand[:end]
		if len(cmd) == 0 {
			// No command before separator: for ":::" each following literal
			// argument (until any subsequent separator) runs as a command line.
			// For ":::+", "::::", and "::::+", do not guess.
			if end < len(cand) && cand[end].Literal && cand[end].Value == ":::" && depth < argvMaxNestedPayloads {
				for _, arg := range cand[end+1:] {
					if isParallelSep(arg) {
						break
					}
					if arg.Literal {
						ex.extractCommand(arg.Value, depth+1)
					}
				}
			}
			return
		}
		ex.extractCall(cmd, depth)
		if len(cmd) == 1 && cmd[0].Literal && depth < argvMaxNestedPayloads {
			ex.extractCommand(cmd[0].Value, depth+1)
		}
	})
}

// wrapperSpec describes the leading-option layout for a known wrapper program.
// Explicit non-executing modes (stopShort / stopLong, plus --help / --version)
// skip unwrapping. Unknown options on a known wrapper are over-approximated
// (trying both 0-arg and 1-arg interpretations, capped by
// argvMaxWrapperCandidates) rather than returning no match.
type wrapperSpec struct {
	shortNoArg   string          // short flags that take no argument
	shortArg     string          // short flags that take one argument (attached or next token)
	shortOptAtt  string          // short flags that accept only an optional attached argument (never next token)
	shortOptAmb  string          // short flags with optional attached OR separate next-token value (try both)
	stopShort    string          // short flags indicating a non-executing mode (skip unwrapping)
	longNoArg    map[string]bool // --flag (no value)
	longArg      map[string]bool // --flag VAL or --flag=VAL
	longOptVal   map[string]bool // --flag or --flag=VAL (never consumes next token)
	stopLong     map[string]bool // --flag indicating a non-executing mode (skip unwrapping)
	allowBareMin bool            // treat bare "-" as a no-arg option
	allowNumFlag bool            // treat -<digits> as a no-arg option (nice -10)
	skipAssigns  bool            // skip NAME=VALUE tokens after options (env, sudo)
	posBeforeCmd int             // required positional arguments before the wrapped command
}

func strSet(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

var wrapperSpecs = map[string]wrapperSpec{
	"env": {
		shortNoArg:   "i0v",
		shortArg:     "uCa",
		longNoArg:    strSet("ignore-environment", "null", "debug"),
		longArg:      strSet("unset", "chdir", "argv0"),
		longOptVal:   strSet("block-signal", "default-signal", "ignore-signal"),
		allowBareMin: true,
		skipAssigns:  true,
	},
	"command": {
		shortNoArg: "p",
		stopShort:  "vV",
	},
	"builtin": {},
	"exec": {
		shortNoArg: "cl",
		shortArg:   "a",
	},
	"nohup": {},
	"setsid": {
		shortNoArg: "cfw",
		longNoArg:  strSet("ctty", "fork", "wait"),
	},
	"stdbuf": {
		shortArg: "ioe",
		longArg:  strSet("input", "output", "error"),
	},
	"nice": {
		shortArg:     "n",
		longArg:      strSet("adjustment"),
		allowNumFlag: true,
	},
	"ionice": {
		shortNoArg: "t",
		shortArg:   "cn",
		stopShort:  "pPu",
		longNoArg:  strSet("ignore"),
		longArg:    strSet("class", "classdata"),
		stopLong:   strSet("pid", "pgid", "uid"),
	},
	"timeout": {
		shortNoArg:   "fpv",
		shortArg:     "ks",
		longNoArg:    strSet("foreground", "preserve-status", "verbose"),
		longArg:      strSet("kill-after", "signal"),
		posBeforeCmd: 1, // DURATION
	},
	"taskset": {
		shortNoArg:   "ca",
		stopShort:    "p",
		longNoArg:    strSet("cpu-list", "all-tasks"),
		stopLong:     strSet("pid"),
		posBeforeCmd: 1, // MASK / CPU-LIST
	},
	"chrt": {
		shortNoArg:   "abdforiRv",
		shortArg:     "TPD",
		stopShort:    "pm",
		longNoArg:    strSet("all-tasks", "batch", "deadline", "fifo", "idle", "other", "rr", "reset-on-fork", "verbose"),
		longArg:      strSet("sched-runtime", "sched-period", "sched-deadline"),
		stopLong:     strSet("pid", "max"),
		posBeforeCmd: 1, // PRIORITY
	},
	"sudo": {
		shortNoArg:  "AbBEHikKnPsSv",
		shortArg:    "CDghprRtTuU",
		stopShort:   "elV",
		longNoArg:   strSet("askpass", "background", "bell", "set-home", "login", "reset-timestamp", "remove-timestamp", "non-interactive", "preserve-groups", "shell", "stdin", "validate"),
		longArg:     strSet("close-from", "chdir", "group", "host", "prompt", "role", "chroot", "type", "command-timeout", "user", "other-user"),
		longOptVal:  strSet("preserve-env"),
		stopLong:    strSet("edit", "list"),
		skipAssigns: true,
	},
	"doas": {
		shortNoArg: "Lns",
		shortArg:   "au",
		stopShort:  "C",
	},
	"watch": {
		shortNoArg:  "bcCegprtwx",
		shortArg:    "nq",
		shortOptAmb: "d",
		longNoArg:   strSet("beep", "color", "no-color", "errexit", "chgexit", "precise", "no-rerun", "no-title", "no-wrap", "exec"),
		longArg:     strSet("interval", "equexit"),
		longOptVal:  strSet("differences"),
	},
	"flock": {
		shortNoArg:   "sxeunFo",
		shortArg:     "wE",
		longNoArg:    strSet("shared", "exclusive", "unlock", "nb", "nonblock", "no-fork", "close", "verbose"),
		longArg:      strSet("timeout", "wait", "conflict-exit-code"),
		posBeforeCmd: 1, // LOCKFILE
	},
	"strace": {
		shortNoArg: "cCdfFikqrtTvwxyYzZ",
		shortArg:   "abeEIoOpPsSuUX",
		longNoArg:  strSet("summary-only", "summary", "debug", "follow-forks", "instruction-pointer", "stack-traces", "quiet", "relative-timestamps", "absolute-timestamps", "syscall-times", "no-abbrev", "summary-wall-clock", "hex", "decode-fds", "decode-pids", "successful-only", "failed-only"),
		longArg:    strSet("columns", "detach-on", "trace", "env", "interruptible", "output", "output-separately", "attach", "trace-path", "string-limit", "summary-sort-by", "user", "signal", "status", "inject", "fault", "raw", "read", "write", "abbrev", "verbose", "silence", "strings-in-hex", "const-print-style"),
	},
	"ltrace": {
		shortNoArg: "bcCfiLrStT",
		shortArg:   "aADeFlnopsuwx",
		longNoArg:  strSet("no-signals", "demangle", "syscalls"),
		longArg:    strSet("align", "arraylen", "config", "debug", "library", "indent", "output", "attach", "strsize", "username", "where"),
	},
	"xargs": {
		shortNoArg:  "0oprtx",
		shortArg:    "adEILnPsR",
		shortOptAtt: "ei",
		shortOptAmb: "l",
		longNoArg:   strSet("null", "open-tty", "interactive", "no-run-if-empty", "verbose", "exit", "show-limits"),
		longArg:     strSet("arg-file", "delimiter", "eof", "replace", "max-lines", "max-args", "max-procs", "max-chars", "process-slot-var"),
	},
	"busybox": {
		stopLong: strSet("list", "list-full", "list-modules", "install"),
	},
	"chroot": {
		longNoArg:    strSet("skip-chdir"),
		longArg:      strSet("userspec", "groups"),
		posBeforeCmd: 1, // NEWROOT
	},
	"parallel": {
		shortNoArg: "0kmquvXi",
		shortArg:   "jnNPILSadEC",
		longNoArg:  strSet("null", "keep-order", "quote", "ungroup", "verbose", "bar", "eta", "progress", "no-notice", "will-cite", "plain", "pipe", "pipepart", "line-buffer", "group", "dry-run", "shuf", "link", "xargs"),
		longArg:    strSet("jobs", "max-args", "max-procs", "max-lines", "sshlogin", "sshloginfile", "basefile", "transferfile", "total-jobs", "block", "recstart", "recend", "compress-program", "use-compress-program", "nice", "sshdelay", "arg-file", "delimiter", "colsep", "tagstring", "timeout", "delay", "retries", "results", "joblog", "workdir", "wd", "env", "halt", "memfree", "load"),
		longOptVal: strSet("tag"),
	},
}

// stripOneWrapper calls emit for each possible wrapped-command slice after
// stripping prog's options, assignments, and required positional arguments.
// Uses fixed stack storage for deduplication (zero heap allocations).
func stripOneWrapper(prog string, args []callWord, emit func([]callWord)) {
	spec, ok := wrapperSpecs[prog]
	if !ok {
		return
	}
	var seenIdx [argvMaxWrapperCandidates]int
	seenCount := 0
	alreadySeen := func(idx int) bool {
		for k := 0; k < seenCount; k++ {
			if seenIdx[k] == idx {
				return true
			}
		}
		return false
	}
	var walk func(i int)
	walk = func(i int) {
		if seenCount >= argvMaxWrapperCandidates {
			return
		}
		for i < len(args) {
			if !args[i].Literal {
				if spec.skipAssigns && args[i].AssignLike {
					break
				}
				return
			}
			tok := args[i].Value
			if tok == "--" {
				i++
				break
			}
			if tok == "-" {
				if spec.allowBareMin {
					i++
					continue
				}
				break
			}
			if !strings.HasPrefix(tok, "-") {
				break
			}
			if strings.HasPrefix(tok, "--") {
				name := tok[2:]
				if eq := strings.IndexByte(name, '='); eq >= 0 {
					flagName := name[:eq]
					if spec.stopLong[flagName] {
						return
					}
					// Known or unknown --flag=val consumes one token.
					i++
					continue
				}
				if name == "help" || name == "version" || spec.stopLong[name] {
					return
				}
				if spec.longNoArg[name] || spec.longOptVal[name] {
					i++
					continue
				}
				if spec.longArg[name] {
					if i+1 >= len(args) {
						return
					}
					i += 2
					continue
				}
				// Unknown long option without "=": try both 0-arg and 1-arg.
				walk(i + 1)
				if i+1 < len(args) {
					walk(i + 2)
				}
				return
			}

			flags := tok[1:]
			if spec.allowNumFlag && isAllDigits(flags) {
				i++
				continue
			}
			consumedNext := false
			ambiguousNext := false
			unknownNext := false
			for j := 0; j < len(flags); j++ {
				ch := flags[j]
				switch {
				case strings.IndexByte(spec.stopShort, ch) >= 0:
					return
				case strings.IndexByte(spec.shortNoArg, ch) >= 0:
					continue
				case strings.IndexByte(spec.shortOptAtt, ch) >= 0:
					j = len(flags)
				case strings.IndexByte(spec.shortOptAmb, ch) >= 0:
					if j+1 < len(flags) {
						// Attached value (e.g. -l5) consumes the rest of this token.
						j = len(flags)
					} else {
						// Bare flag: try treating as no-arg AND (if a next token
						// could be its optional argument) consuming the next token.
						ambiguousNext = true
					}
				case strings.IndexByte(spec.shortArg, ch) >= 0:
					if j+1 < len(flags) {
						j = len(flags)
					} else {
						if i+1 >= len(args) {
							return
						}
						consumedNext = true
					}
				default:
					// Unknown short flag on a known wrapper: try both 0-arg and 1-arg.
					unknownNext = true
					j = len(flags)
				}
			}
			if unknownNext {
				walk(i + 1)
				if i+1 < len(args) {
					walk(i + 2)
				}
				return
			}
			if ambiguousNext && !consumedNext {
				// Interpretation 1: no-arg.
				walk(i + 1)
				// Interpretation 2: consumes next token as optional value
				// (e.g. xargs -l 5 nmap, watch -d permanent nmap).
				if i+1 < len(args) && optAmbMayConsume(prog, args[i+1]) {
					walk(i + 2)
				}
				return
			}
			if consumedNext {
				i += 2
			} else {
				i++
			}
		}

		if spec.skipAssigns {
			for i < len(args) && args[i].AssignLike {
				i++
			}
		}
		if spec.posBeforeCmd > 0 {
			if i+spec.posBeforeCmd > len(args) {
				return
			}
			i += spec.posBeforeCmd
		}
		if i >= len(args) || alreadySeen(i) {
			return
		}
		seenIdx[seenCount] = i
		seenCount++
		emit(args[i:])
	}
	walk(0)
}

func optAmbMayConsume(prog string, next callWord) bool {
	if !next.Literal {
		return true
	}
	switch prog {
	case "xargs":
		return isAllDigits(next.Value)
	case "watch":
		return next.Value == "permanent" || next.Value == "cumulative"
	default:
		return !strings.HasPrefix(next.Value, "-")
	}
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// bashDecodedInput normalizes shell-tool JSON inputs by decoding the case-insensitive
// "command" field (following Go encoding/json last-key-wins semantics) and re-encoding
// it under the canonical "command" key without HTML escaping so regex/string tool_input
// rules see the same decoded command string that the shell tool executes.
func bashDecodedInput(toolName string, input []byte) []byte {
	switch toolName {
	case "Bash", "shell_open", "Monitor":
	default:
		return input
	}
	var in struct {
		Command string `json:"command"`
	}
	if json.Unmarshal(input, &in) != nil {
		return input
	}
	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(input))
	dec.UseNumber()
	if dec.Decode(&obj) != nil || obj == nil {
		return input
	}
	hasCmdKey := false
	for k := range obj {
		if strings.EqualFold(k, "command") {
			hasCmdKey = true
			delete(obj, k)
		}
	}
	if !hasCmdKey {
		return input
	}
	obj["command"] = in.Command
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if enc.Encode(obj) != nil {
		return input
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}
