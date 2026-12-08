package hookvm

import (
	"cmp"
	"context"
	"fmt"
	"go/ast"
	"go/token"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unsafe"
)

var smallInts [256]any

func init() {
	for i := range smallInts {
		smallInts[i] = int64(i)
	}
}

func boxInt(n int64) any {
	if uint64(n) < uint64(len(smallInts)) {
		return smallInts[n]
	}
	return n
}

// PanicError wraps a runtime panic raised by hook code.
type PanicError struct{ Value any }

func (e *PanicError) Error() string { return fmt.Sprintf("hook panic: %v", e.Value) }

// Request is the host request view handed to OnRequest (mutable except
// Scheme/Host/Port) and OnResponse (fully read-only).
type Request struct {
	Scheme, Host, Port     string
	Method, Path, RawQuery string
	Headers                map[string][]string
	Body                   []byte
	readOnly               bool
}

// Response is the host response view handed to OnResponse.
type Response struct {
	Status  int
	Headers map[string][]string
	Body    []byte
}

// RunOptions overrides per-invocation CPU step and memory budgets.
type RunOptions struct {
	MaxSteps  int
	MaxMemory int64
}

type (
	vmErr      struct{ err error }
	multiVal   []any
	flowSignal int
	envVar     struct {
		name string
		val  any
	}
)

const (
	flowNone flowSignal = iota
	flowReturn
	flowBreak
	flowContinue
)

type env struct {
	parent *env
	n      int
	inline [6]envVar
	extra  map[string]any
}

func (sc *env) clear() {
	for i := 0; i < sc.n; i++ {
		sc.inline[i] = envVar{}
	}
	sc.parent, sc.n, sc.extra = nil, 0, nil
}

func (sc *env) define(name string, v any) {
	if name == "_" {
		return
	}
	for i := 0; i < sc.n; i++ {
		if sc.inline[i].name == name {
			sc.inline[i].val = v
			return
		}
	}
	if sc.n < len(sc.inline) {
		sc.inline[sc.n] = envVar{name: name, val: v}
		sc.n++
		return
	}
	if sc.extra == nil {
		sc.extra = make(map[string]any, 4)
	}
	sc.extra[name] = v
}

func (sc *env) get(name string) (any, bool) {
	for c := sc; c != nil; c = c.parent {
		for i := 0; i < c.n; i++ {
			if c.inline[i].name == name {
				return c.inline[i].val, true
			}
		}
		if v, ok := c.extra[name]; ok {
			return v, true
		}
	}
	return nil, false
}

func (sc *env) assign(name string, v any) bool {
	if name == "_" {
		return true
	}
	for c := sc; c != nil; c = c.parent {
		for i := 0; i < c.n; i++ {
			if c.inline[i].name == name {
				c.inline[i].val = v
				return true
			}
		}
		if _, ok := c.extra[name]; ok {
			c.extra[name] = v
			return true
		}
	}
	return false
}

type vm struct {
	ctx                                  context.Context
	prog                                 *Program
	steps, maxSteps, depth               int
	memUsed, memLimit                    int64
	roReq                                *Request
	roHeadersPtr, roBodyStart, roBodyEnd uintptr
	frameTop, argTop                     int
	frames                               [64]env
	argSlab                              [64]any
}

func (e *vm) reset(ctx context.Context, p *Program, maxSteps int, memLimit int64, roReq *Request) {
	e.ctx, e.prog, e.steps, e.maxSteps, e.memUsed, e.memLimit, e.depth = ctx, p, 0, maxSteps, 0, memLimit, 0
	e.roReq, e.roHeadersPtr, e.roBodyStart, e.roBodyEnd, e.frameTop, e.argTop = roReq, 0, 0, 0, 0, 0
}

var vmPool = sync.Pool{New: func() any { return new(vm) }}

func (e *vm) pushEnv(parent *env) *env {
	var sc *env
	if e.frameTop < len(e.frames) {
		sc = &e.frames[e.frameTop]
		sc.parent, sc.n, sc.extra = parent, 0, nil
	} else {
		sc = &env{parent: parent}
	}
	e.frameTop++
	return sc
}

func (e *vm) popEnv() {
	e.frameTop--
	if e.frameTop >= 0 && e.frameTop < len(e.frames) {
		e.frames[e.frameTop].clear()
	}
}

func (e *vm) isReadOnlyHeaders(m map[string][]string) bool {
	return e.roReq != nil && m != nil && reflect.ValueOf(m).Pointer() == e.roHeadersPtr
}

func (e *vm) isReadOnlyBytes(b []byte) bool {
	if e.roReq == nil || len(b) == 0 || e.roBodyStart == 0 {
		return false
	}
	p := uintptr(unsafe.Pointer(unsafe.SliceData(b)))
	return p >= e.roBodyStart && p < e.roBodyEnd
}

func (e *vm) isReadOnlyHeaderSlice(ss []string) bool {
	if e.roReq == nil || len(ss) == 0 {
		return false
	}
	p := uintptr(unsafe.Pointer(unsafe.SliceData(ss)))
	for _, vs := range e.roReq.Headers {
		if len(vs) > 0 {
			start := uintptr(unsafe.Pointer(unsafe.SliceData(vs)))
			if p >= start && p < start+uintptr(cap(vs))*unsafe.Sizeof("") {
				return true
			}
		}
	}
	return false
}

func (e *vm) fail(err error)           { panic(vmErr{err: err}) }
func (e *vm) failf(f string, a ...any) { panic(vmErr{err: fmt.Errorf(f, a...)}) }
func (e *vm) forbidRO(cond bool, what string) {
	if cond {
		e.failf("%w: %s in response phase", ErrForbiddenMutation, what)
	}
}

func (e *vm) step() {
	e.steps++
	if e.steps > e.maxSteps {
		e.fail(ErrStepLimit)
	}
	if e.steps&63 == 0 && e.ctx.Err() != nil {
		e.fail(ErrTimeout)
	}
}

func (e *vm) alloc(n int64) {
	if n > 0 {
		if n > e.memLimit || e.memUsed+n > e.memLimit {
			e.fail(ErrMemoryLimit)
		}
		e.memUsed += n
	}
}

func (p *Program) run(ctx context.Context, opts RunOptions, args []any, roReq *Request) (retErr error) {
	if ctx == nil {
		ctx = context.Background()
	}
	maxSteps, memLimit := opts.MaxSteps, opts.MaxMemory
	if maxSteps <= 0 {
		maxSteps = DefaultMaxSteps
	}
	if memLimit <= 0 {
		memLimit = DefaultMaxMemory
	}
	m := vmPool.Get().(*vm)
	m.reset(ctx, p, maxSteps, memLimit, roReq)
	if roReq != nil {
		if roReq.Headers != nil {
			m.roHeadersPtr = reflect.ValueOf(roReq.Headers).Pointer()
		}
		if len(roReq.Body) > 0 {
			m.roBodyStart = uintptr(unsafe.Pointer(unsafe.SliceData(roReq.Body)))
			m.roBodyEnd = m.roBodyStart + uintptr(cap(roReq.Body))
		}
	}
	defer func() {
		if r := recover(); r != nil {
			if ve, ok := r.(vmErr); ok {
				retErr = ve.err
			} else {
				retErr = &PanicError{Value: r}
			}
		}
		for i := 0; i < m.frameTop && i < len(m.frames); i++ {
			m.frames[i].clear()
		}
		clear(m.argSlab[:min(m.argTop, len(m.argSlab))])
		m.reset(nil, nil, 0, 0, nil)
		vmPool.Put(m)
	}()
	v := m.callFunc(p.entry, args)
	if v == nil {
		return nil
	}
	if err, ok := v.(error); ok {
		return err
	}
	return fmt.Errorf("hook returned non-error value %T", v)
}

// RunRequest executes OnRequest(req) under ctx and opts.
func (p *Program) RunRequest(ctx context.Context, req *Request, opts RunOptions) error {
	if p.phase != "request" {
		return fmt.Errorf("cannot run %q hook as request hook", p.phase)
	}
	if req.Headers == nil {
		req.Headers = map[string][]string{}
	}
	req.readOnly = false
	args := [1]any{req}
	return p.run(ctx, opts, args[:], nil)
}

// RunResponse executes OnResponse(req, resp) under ctx and opts.
func (p *Program) RunResponse(ctx context.Context, req *Request, resp *Response, opts RunOptions) error {
	if p.phase != "response" {
		return fmt.Errorf("cannot run %q hook as response hook", p.phase)
	}
	if req.Headers == nil {
		req.Headers = map[string][]string{}
	}
	if resp.Headers == nil {
		resp.Headers = map[string][]string{}
	}
	req.readOnly = true
	args := [2]any{req, resp}
	return p.run(ctx, opts, args[:], req)
}

func (e *vm) callFunc(fn *ast.FuncDecl, args []any) any {
	e.depth++
	if e.depth > MaxCallDepth {
		e.fail(ErrCallDepth)
	}
	sc := e.pushEnv(nil)
	idx := 0
	if fn.Type.Params != nil {
		for _, field := range fn.Type.Params.List {
			if len(field.Names) == 0 {
				idx++
				continue
			}
			for _, name := range field.Names {
				if idx < len(args) {
					sc.define(name.Name, args[idx])
				}
				idx++
			}
		}
	}
	sig, ret := e.execBlock(fn.Body, sc)
	e.popEnv()
	e.depth--
	if sig == flowReturn {
		return ret
	}
	return nil
}

func (e *vm) execBlock(b *ast.BlockStmt, sc *env) (flowSignal, any) {
	child := e.pushEnv(sc)
	for _, st := range b.List {
		if sig, val := e.execStmt(st, child); sig != flowNone {
			e.popEnv()
			return sig, val
		}
	}
	e.popEnv()
	return flowNone, nil
}

func (e *vm) execStmt(stmt ast.Stmt, sc *env) (flowSignal, any) {
	e.step()
	switch s := stmt.(type) {
	case *ast.EmptyStmt:
		return flowNone, nil
	case *ast.BlockStmt:
		return e.execBlock(s, sc)
	case *ast.ExprStmt:
		e.eval(s.X, sc)
		return flowNone, nil
	case *ast.DeclStmt:
		gd, ok := s.Decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			e.failf("unsupported local decl %T", s.Decl)
		}
		for _, sp := range gd.Specs {
			vs := sp.(*ast.ValueSpec)
			for i, name := range vs.Names {
				val := zeroValue(vs.Type)
				if i < len(vs.Values) {
					val = e.eval(vs.Values[i], sc)
				}
				sc.define(name.Name, val)
			}
		}
		return flowNone, nil
	case *ast.AssignStmt:
		e.execAssign(s, sc)
		return flowNone, nil
	case *ast.IncDecStmt:
		d := int64(-1)
		if s.Tok == token.INC {
			d = 1
		}
		e.assignTarget(s.X, boxInt(e.int(e.eval(s.X, sc))+d), sc)
		return flowNone, nil
	case *ast.ReturnStmt:
		if len(s.Results) == 0 {
			return flowReturn, nil
		}
		if len(s.Results) == 1 {
			return flowReturn, e.eval(s.Results[0], sc)
		}
		mv := make(multiVal, len(s.Results))
		for i, r := range s.Results {
			mv[i] = e.eval(r, sc)
		}
		return flowReturn, mv
	case *ast.IfStmt:
		targetSc := sc
		if s.Init != nil {
			targetSc = e.pushEnv(sc)
			e.execStmt(s.Init, targetSc)
		}
		var sig flowSignal
		var val any
		if e.bool(e.eval(s.Cond, targetSc)) {
			sig, val = e.execBlock(s.Body, targetSc)
		} else if s.Else != nil {
			sig, val = e.execStmt(s.Else, targetSc)
		}
		if s.Init != nil {
			e.popEnv()
		}
		return sig, val
	case *ast.ForStmt:
		loopSc := e.pushEnv(sc)
		if s.Init != nil {
			e.execStmt(s.Init, loopSc)
		}
		for {
			e.step()
			if s.Cond != nil && !e.bool(e.eval(s.Cond, loopSc)) {
				break
			}
			if sig, val := e.execBlock(s.Body, loopSc); sig == flowReturn {
				e.popEnv()
				return flowReturn, val
			} else if sig == flowBreak {
				break
			}
			if s.Post != nil {
				e.execStmt(s.Post, loopSc)
			}
		}
		e.popEnv()
		return flowNone, nil
	case *ast.RangeStmt:
		return e.execRange(s, sc)
	case *ast.BranchStmt:
		if s.Tok == token.BREAK {
			return flowBreak, nil
		}
		if s.Tok == token.CONTINUE {
			return flowContinue, nil
		}
	}
	e.failf("unsupported statement %T", stmt)
	return flowNone, nil
}

func rangeSlice[T any](xs []T, conv func(T) any, run func(any, any) (flowSignal, any)) (flowSignal, any) {
	for i, v := range xs {
		if sig, val := run(boxInt(int64(i)), conv(v)); sig == flowReturn {
			return flowReturn, val
		} else if sig == flowBreak {
			break
		}
	}
	return flowNone, nil
}

func rangeMap[V any](e *vm, m map[string]V, run func(any, any) (flowSignal, any)) (flowSignal, any) {
	e.alloc(int64(len(m)) * 32)
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if sig, val := run(k, m[k]); sig == flowReturn {
			return flowReturn, val
		} else if sig == flowBreak {
			break
		}
	}
	return flowNone, nil
}

func (e *vm) execRange(s *ast.RangeStmt, sc *env) (flowSignal, any) {
	bind := func(lhs ast.Expr, v any, iterSc *env) {
		if lhs == nil {
			return
		}
		id, ok := lhs.(*ast.Ident)
		if !ok {
			e.failf("range target must be identifier")
		}
		if s.Tok == token.DEFINE {
			iterSc.define(id.Name, v)
		} else if !iterSc.assign(id.Name, v) {
			e.failf("undefined variable %q", id.Name)
		}
	}
	runIter := func(k, v any) (flowSignal, any) {
		e.step()
		iterSc := e.pushEnv(sc)
		bind(s.Key, k, iterSc)
		bind(s.Value, v, iterSc)
		sig, val := e.execBlock(s.Body, iterSc)
		e.popEnv()
		return sig, val
	}
	switch x := e.eval(s.X, sc).(type) {
	case []byte:
		return rangeSlice(x, func(b byte) any { return boxInt(int64(b)) }, runIter)
	case []any:
		return rangeSlice(x, func(v any) any { return v }, runIter)
	case []string:
		return rangeSlice(x, func(v string) any { return v }, runIter)
	case string:
		for i, r := range x {
			if sig, val := runIter(boxInt(int64(i)), boxInt(int64(r))); sig == flowReturn {
				return flowReturn, val
			} else if sig == flowBreak {
				break
			}
		}
	case map[string]any:
		return rangeMap(e, x, runIter)
	case map[string][]string:
		return rangeMap(e, x, runIter)
	case nil:
	default:
		e.failf("cannot range over %T", x)
	}
	return flowNone, nil
}

func (e *vm) assignOne(tok token.Token, lhs ast.Expr, v any, sc *env) {
	switch tok {
	case token.DEFINE:
		id, ok := lhs.(*ast.Ident)
		if !ok {
			e.failf("short declaration target must be identifier")
		}
		sc.define(id.Name, v)
	case token.ASSIGN:
		e.assignTarget(lhs, v, sc)
	case token.ADD_ASSIGN, token.SUB_ASSIGN:
		op := token.ADD
		if tok == token.SUB_ASSIGN {
			op = token.SUB
		}
		e.assignTarget(lhs, e.evalBinary(op, e.eval(lhs, sc), v), sc)
	default:
		e.failf("unsupported assign op %s", tok)
	}
}

func (e *vm) execAssign(s *ast.AssignStmt, sc *env) {
	if len(s.Rhs) == 1 {
		if len(s.Lhs) == 1 {
			v := e.eval(s.Rhs[0], sc)
			if mv, ok := v.(multiVal); ok {
				if len(mv) != 1 {
					e.failf("assignment count mismatch: 1 lhs vs %d rhs", len(mv))
				}
				v = mv[0]
			}
			e.assignOne(s.Tok, s.Lhs[0], v, sc)
			return
		}
		if len(s.Lhs) == 2 {
			var v0, v1 any
			switch rhs := s.Rhs[0].(type) {
			case *ast.IndexExpr:
				v0, v1 = e.evalIndex(rhs, sc)
			case *ast.TypeAssertExpr:
				v0, v1 = e.evalTypeAssert(rhs, sc)
			default:
				mv, ok := e.eval(s.Rhs[0], sc).(multiVal)
				if !ok || len(mv) != 2 {
					e.failf("assignment count mismatch: 2 lhs vs %d rhs", map[bool]int{false: 1, true: len(mv)}[ok])
				}
				v0, v1 = mv[0], mv[1]
			}
			e.assignOne(s.Tok, s.Lhs[0], v0, sc)
			e.assignOne(s.Tok, s.Lhs[1], v1, sc)
			return
		}
	}
	var vals []any
	for _, r := range s.Rhs {
		v := e.eval(r, sc)
		if mv, ok := v.(multiVal); ok && len(s.Rhs) == 1 {
			vals = append(vals, []any(mv)...)
		} else {
			vals = append(vals, v)
		}
	}
	if len(vals) != len(s.Lhs) {
		e.failf("assignment count mismatch: %d lhs vs %d rhs", len(s.Lhs), len(vals))
	}
	for i, lhs := range s.Lhs {
		e.assignOne(s.Tok, lhs, vals[i], sc)
	}
}

func (e *vm) assignTarget(lhs ast.Expr, v any, sc *env) {
	switch t := lhs.(type) {
	case *ast.Ident:
		if !sc.assign(t.Name, v) {
			e.failf("undefined variable %q", t.Name)
		}
	case *ast.SelectorExpr:
		e.setField(e.eval(t.X, sc), t.Sel.Name, v)
	case *ast.IndexExpr:
		e.setIndex(e.eval(t.X, sc), e.eval(t.Index, sc), v)
	default:
		e.failf("unsupported assignment target %T", lhs)
	}
}

var reqSetters = map[string]func(*vm, *Request, any){
	"Method":   func(e *vm, o *Request, v any) { o.Method = e.str(v) },
	"Path":     func(e *vm, o *Request, v any) { o.Path = e.str(v) },
	"RawQuery": func(e *vm, o *Request, v any) { o.RawQuery = e.str(v) },
	"Body":     func(e *vm, o *Request, v any) { o.Body = e.bytes(v) },
	"Headers":  func(e *vm, o *Request, v any) { o.Headers = expect[map[string][]string](e, v, "map[string][]string") },
}

func (e *vm) setField(obj any, field string, v any) {
	switch o := obj.(type) {
	case *Request:
		e.forbidRO(o.readOnly, "request is read-only")
		if field == "Scheme" || field == "Host" || field == "Port" {
			e.failf("%w: cannot modify Request.%s", ErrForbiddenMutation, field)
		}
		if fn, ok := reqSetters[field]; ok {
			fn(e, o, v)
			return
		}
		e.failf("unknown Request field %q", field)
	case *Response:
		switch field {
		case "Status":
			o.Status = int(e.int(v))
		case "Body":
			b := e.bytes(v)
			if e.isReadOnlyBytes(b) {
				e.alloc(int64(len(b)))
				b = append([]byte(nil), b...)
			}
			o.Body = b
		case "Headers":
			m := expect[map[string][]string](e, v, "map[string][]string")
			if e.isReadOnlyHeaders(m) {
				cp := make(map[string][]string, len(m))
				for k, vs := range m {
					e.alloc(int64(len(k)) + int64(len(vs))*16 + 32)
					cp[k] = append([]string(nil), vs...)
				}
				m = cp
			}
			o.Headers = m
		default:
			e.failf("unknown Response field %q", field)
		}
	default:
		e.failf("cannot set field %q on %T", field, obj)
	}
}

func (e *vm) setIndex(col, key, val any) {
	switch c := col.(type) {
	case map[string]any:
		k := e.str(key)
		e.alloc(int64(len(k)) + 32)
		c[k] = val
	case map[string][]string:
		e.forbidRO(e.isReadOnlyHeaders(c), "request headers are read-only")
		k, vs := e.str(key), e.strSlice(val)
		e.alloc(int64(len(k)) + int64(len(vs))*16)
		c[k] = vs
	case []byte:
		e.forbidRO(e.isReadOnlyBytes(c), "request body is read-only")
		c[checkIdx(e.int(key), len(c))] = byte(e.int(val))
	case []any:
		c[checkIdx(e.int(key), len(c))] = val
	case []string:
		e.forbidRO(e.isReadOnlyHeaderSlice(c), "request headers are read-only")
		c[checkIdx(e.int(key), len(c))] = e.str(val)
	default:
		e.failf("cannot index-assign %T", col)
	}
}

func checkIdx(i int64, n int) int {
	if i < 0 || int(i) >= n {
		panic("index out of range")
	}
	return int(i)
}

func (e *vm) eval(expr ast.Expr, sc *env) any {
	e.step()
	switch x := expr.(type) {
	case *ast.BasicLit:
		if e.prog != nil {
			if v, ok := e.prog.lits[x]; ok {
				return v
			}
		}
		v, err := parseBasicLit(x)
		if err != nil {
			e.fail(err)
		}
		return v
	case *ast.Ident:
		switch x.Name {
		case "true":
			return true
		case "false":
			return false
		case "nil":
			return nil
		}
		if v, ok := sc.get(x.Name); ok {
			return v
		}
		if e.prog != nil {
			if v, ok := e.prog.consts[x.Name]; ok {
				return v
			}
		}
		e.failf("undefined identifier %q", x.Name)
	case *ast.ParenExpr:
		return e.eval(x.X, sc)
	case *ast.UnaryExpr:
		v := e.eval(x.X, sc)
		switch x.Op {
		case token.NOT:
			return !e.bool(v)
		case token.SUB:
			if f, ok := v.(float64); ok {
				return -f
			}
			return -e.int(v)
		case token.ADD:
			return v
		}
		e.failf("unsupported unary op %s", x.Op)
	case *ast.BinaryExpr:
		if x.Op == token.LAND {
			return e.bool(e.eval(x.X, sc)) && e.bool(e.eval(x.Y, sc))
		}
		if x.Op == token.LOR {
			return e.bool(e.eval(x.X, sc)) || e.bool(e.eval(x.Y, sc))
		}
		return e.evalBinary(x.Op, e.eval(x.X, sc), e.eval(x.Y, sc))
	case *ast.SelectorExpr:
		return e.getField(e.eval(x.X, sc), x.Sel.Name)
	case *ast.IndexExpr:
		v, _ := e.evalIndex(x, sc)
		return v
	case *ast.SliceExpr:
		return e.evalSlice(x, sc)
	case *ast.CompositeLit:
		return e.evalCompositeLit(x, sc)
	case *ast.CallExpr:
		return e.evalCall(x, sc)
	case *ast.TypeAssertExpr:
		v, ok := e.evalTypeAssert(x, sc)
		if !ok {
			e.failf("type assertion failed")
		}
		return v
	}
	e.failf("unsupported expression %T", expr)
	return nil
}

func cmpOrdered[T cmp.Ordered](op token.Token, a, b T) (bool, bool) {
	switch op {
	case token.LSS:
		return a < b, true
	case token.LEQ:
		return a <= b, true
	case token.GTR:
		return a > b, true
	case token.GEQ:
		return a >= b, true
	}
	return false, false
}

var floatOps = map[token.Token]func(float64, float64) float64{
	token.ADD: func(a, b float64) float64 { return a + b },
	token.SUB: func(a, b float64) float64 { return a - b },
	token.MUL: func(a, b float64) float64 { return a * b },
	token.QUO: func(a, b float64) float64 {
		if b == 0 {
			panic("division by zero")
		}
		return a / b
	},
}

func (e *vm) evalBinary(op token.Token, lv, rv any) any {
	if op == token.EQL || op == token.NEQ {
		return e.valuesEqual(lv, rv) == (op == token.EQL)
	}
	if ln, ok := lv.(int64); ok {
		if rn, ok := rv.(int64); ok {
			if res, ok := cmpOrdered(op, ln, rn); ok {
				return res
			}
			switch op {
			case token.ADD:
				return boxInt(ln + rn)
			case token.SUB:
				return boxInt(ln - rn)
			case token.MUL:
				return boxInt(ln * rn)
			}
		}
	}
	if ls, ok := lv.(string); ok {
		rs := e.str(rv)
		if op == token.ADD {
			e.alloc(int64(len(ls) + len(rs)))
			return ls + rs
		}
		if res, ok := cmpOrdered(op, ls, rs); ok {
			return res
		}
	}
	if _, lf := lv.(float64); lf || isFloat(rv) {
		a, b := e.float(lv), e.float(rv)
		if res, ok := cmpOrdered(op, a, b); ok {
			return res
		}
		if fn, ok := floatOps[op]; ok {
			return fn(a, b)
		}
	}
	ln, rn := e.int(lv), e.int(rv)
	if res, ok := cmpOrdered(op, ln, rn); ok {
		return res
	}
	switch op {
	case token.ADD:
		return boxInt(ln + rn)
	case token.SUB:
		return boxInt(ln - rn)
	case token.MUL:
		return boxInt(ln * rn)
	case token.QUO, token.REM:
		if rn == 0 {
			panic("integer divide by zero")
		}
		if op == token.QUO {
			return boxInt(ln / rn)
		}
		return boxInt(ln % rn)
	}
	e.failf("unsupported binary op %s", op)
	return nil
}

func (e *vm) evalIndex(x *ast.IndexExpr, sc *env) (any, bool) {
	col, key := e.eval(x.X, sc), e.eval(x.Index, sc)
	switch c := col.(type) {
	case map[string]any:
		v, ok := c[e.str(key)]
		return v, ok
	case map[string][]string:
		v, ok := c[e.str(key)]
		return v, ok
	case []byte:
		return int64(c[checkIdx(e.int(key), len(c))]), true
	case []any:
		return c[checkIdx(e.int(key), len(c))], true
	case []string:
		return c[checkIdx(e.int(key), len(c))], true
	case string:
		return int64(c[checkIdx(e.int(key), len(c))]), true
	}
	e.failf("cannot index %T", col)
	return nil, false
}

func (e *vm) evalSlice(x *ast.SliceExpr, sc *env) any {
	col := e.eval(x.X, sc)
	lo, n := int64(0), int64(valueLen(col))
	hi := n
	if x.Low != nil {
		lo = e.int(e.eval(x.Low, sc))
	}
	if x.High != nil {
		hi = e.int(e.eval(x.High, sc))
	}
	if lo < 0 || hi < lo || hi > n {
		panic("slice bounds out of range")
	}
	switch c := col.(type) {
	case string:
		return c[lo:hi]
	case []byte:
		return c[lo:hi]
	case []any:
		return c[lo:hi]
	case []string:
		return c[lo:hi]
	}
	e.failf("cannot slice %T", col)
	return nil
}

func (e *vm) evalCompositeLit(x *ast.CompositeLit, sc *env) any {
	switch t := x.Type.(type) {
	case *ast.ArrayType:
		if elemTypeName(t.Elt) == "byte" {
			e.alloc(int64(len(x.Elts)))
			out := make([]byte, len(x.Elts))
			for i, el := range x.Elts {
				out[i] = byte(e.int(e.eval(el, sc)))
			}
			return out
		}
		e.alloc(int64(len(x.Elts)) * 16)
		out := make([]any, len(x.Elts))
		for i, el := range x.Elts {
			out[i] = e.eval(el, sc)
		}
		return out
	case *ast.MapType:
		m := make(map[string]any, len(x.Elts))
		for _, el := range x.Elts {
			kv, ok := el.(*ast.KeyValueExpr)
			if !ok {
				e.failf("map literal requires key:value")
			}
			k := e.str(e.eval(kv.Key, sc))
			e.alloc(int64(len(k)) + 32)
			m[k] = e.eval(kv.Value, sc)
		}
		return m
	}
	e.failf("unsupported composite literal %T", x.Type)
	return nil
}

func (e *vm) evalCall(x *ast.CallExpr, sc *env) any {
	if at, ok := x.Fun.(*ast.ArrayType); ok && elemTypeName(at.Elt) == "byte" && len(x.Args) == 1 {
		b := e.bytes(e.eval(x.Args[0], sc))
		e.alloc(int64(len(b)))
		return append([]byte(nil), b...)
	}
	if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "make" {
		return e.evalMake(x.Args, sc)
	}
	nargs, savedArgTop := len(x.Args), e.argTop
	var args []any
	if savedArgTop+nargs <= len(e.argSlab) {
		args = e.argSlab[savedArgTop : savedArgTop+nargs]
		e.argTop = savedArgTop + nargs
	} else {
		args = make([]any, nargs)
	}
	for i, a := range x.Args {
		args[i] = e.eval(a, sc)
	}
	var ret any
	switch fn := x.Fun.(type) {
	case *ast.Ident:
		if allowedBuiltins[fn.Name] {
			ret = e.callBuiltin(fn.Name, args)
		} else if decl, ok := e.prog.funcs[fn.Name]; ok {
			ret = e.callFunc(decl, args)
		} else {
			e.failf("undefined function %q", fn.Name)
		}
	case *ast.SelectorExpr:
		if pid, ok := fn.X.(*ast.Ident); ok {
			if pkgPath, isImp := e.prog.imports[pid.Name]; isImp {
				ret = e.callPkg(pkgPath, fn.Sel.Name, args)
				break
			}
		}
		ret = e.callMethod(e.eval(fn.X, sc), fn.Sel.Name, args)
	default:
		e.failf("unsupported call target %T", x.Fun)
	}
	if e.argTop != savedArgTop {
		clear(e.argSlab[savedArgTop:e.argTop])
		e.argTop = savedArgTop
	}
	return ret
}

func (e *vm) evalMake(rawArgs []ast.Expr, sc *env) any {
	if len(rawArgs) < 1 || len(rawArgs) > 3 {
		e.failf("make expects 1..3 args")
	}
	var n int64
	if len(rawArgs) >= 2 {
		if n = e.int(e.eval(rawArgs[1], sc)); n < 0 {
			e.failf("make: negative length")
		}
	}
	switch t := rawArgs[0].(type) {
	case *ast.ArrayType:
		if elemTypeName(t.Elt) == "byte" {
			e.alloc(n)
			return make([]byte, int(n))
		}
		if n > e.memLimit/16 {
			e.fail(ErrMemoryLimit)
		}
		e.alloc(n * 16)
		return make([]any, int(n))
	case *ast.MapType:
		if n > e.memLimit/32 {
			e.fail(ErrMemoryLimit)
		}
		e.alloc(n*32 + 32)
		return make(map[string]any)
	}
	e.failf("unsupported make type %T", rawArgs[0])
	return nil
}

func (e *vm) callBuiltin(name string, args []any) any {
	switch name {
	case "len", "cap":
		if len(args) == 1 {
			return boxInt(int64(valueLen(args[0])))
		}
	case "append":
		if len(args) < 2 {
			e.failf("append expects >=2 args")
		}
		if s, ok := args[0].([]byte); ok {
			e.alloc(int64(len(s)))
			out := append([]byte(nil), s...)
			for _, a := range args[1:] {
				if b, ok := a.([]byte); ok {
					e.alloc(int64(len(b)))
					out = append(out, b...)
				} else {
					e.alloc(1)
					out = append(out, byte(e.int(a)))
				}
			}
			return out
		}
		if s, ok := args[0].([]any); ok {
			e.alloc(int64(len(s)+len(args)-1) * 16)
			return append(append([]any(nil), s...), args[1:]...)
		}
	case "delete":
		if len(args) == 2 {
			k := e.str(args[1])
			switch m := args[0].(type) {
			case map[string]any:
				delete(m, k)
				return nil
			case map[string][]string:
				e.forbidRO(e.isReadOnlyHeaders(m), "request headers are read-only")
				delete(m, k)
				return nil
			}
		}
	case "string":
		if len(args) == 1 {
			switch v := args[0].(type) {
			case string:
				return v
			case []byte:
				e.alloc(int64(len(v)))
				return string(v)
			case int64:
				return string(rune(v))
			}
		}
	case "int", "int64":
		return e.int(args[0])
	case "float64":
		return e.float(args[0])
	case "byte":
		return int64(byte(e.int(args[0])))
	case "panic":
		if len(args) == 1 {
			panic(args[0])
		}
		panic("hook panic")
	}
	e.failf("unsupported builtin %q", name)
	return nil
}

func (e *vm) callMethod(obj any, name string, args []any) any {
	var hdrs *map[string][]string
	var readOnly bool
	switch o := obj.(type) {
	case *Request:
		hdrs, readOnly = &o.Headers, o.readOnly
	case *Response:
		hdrs = &o.Headers
	case error:
		if name == "Error" && len(args) == 0 {
			return o.Error()
		}
		e.failf("unsupported method %s on error", name)
	default:
		e.failf("unsupported method %s on %T", name, obj)
	}
	if *hdrs == nil {
		*hdrs = map[string][]string{}
	}
	switch name {
	case "GetHeader":
		if len(args) == 1 {
			if vs := http.Header(*hdrs).Values(e.str(args[0])); len(vs) > 0 {
				return vs[0]
			}
			return ""
		}
	case "SetHeader", "AddHeader":
		e.forbidRO(readOnly, "request is read-only")
		if len(args) == 2 {
			k, v := e.str(args[0]), e.str(args[1])
			e.alloc(int64(len(k) + len(v) + 16))
			ck := http.CanonicalHeaderKey(k)
			if name == "SetHeader" {
				(*hdrs)[ck] = []string{v}
			} else {
				(*hdrs)[ck] = append((*hdrs)[ck], v)
			}
			return nil
		}
	case "DelHeader":
		e.forbidRO(readOnly, "request is read-only")
		if len(args) == 1 {
			k := e.str(args[0])
			for hk := range *hdrs {
				if strings.EqualFold(hk, k) {
					delete(*hdrs, hk)
				}
			}
			return nil
		}
	}
	e.failf("unsupported method %s", name)
	return nil
}

func assertType[T any](v any) (any, bool) { x, ok := v.(T); return x, ok }

var identTypeAsserts = map[string]func(any) (any, bool){
	"string": assertType[string], "bool": assertType[bool],
	"float64": assertType[float64], "int": assertType[int64], "int64": assertType[int64],
}

func (e *vm) evalTypeAssert(x *ast.TypeAssertExpr, sc *env) (any, bool) {
	v := e.eval(x.X, sc)
	switch t := x.Type.(type) {
	case *ast.Ident:
		if fn, ok := identTypeAsserts[t.Name]; ok {
			return fn(v)
		}
	case *ast.MapType:
		return assertType[map[string]any](v)
	case *ast.ArrayType:
		if elemTypeName(t.Elt) == "byte" {
			return assertType[[]byte](v)
		}
		return assertType[[]any](v)
	}
	e.failf("unsupported type assertion %T", x.Type)
	return nil, false
}

var reqGetters = map[string]func(*Request) any{
	"Scheme": func(o *Request) any { return o.Scheme }, "Host": func(o *Request) any { return o.Host },
	"Port": func(o *Request) any { return o.Port }, "Method": func(o *Request) any { return o.Method },
	"Path": func(o *Request) any { return o.Path }, "RawQuery": func(o *Request) any { return o.RawQuery },
	"Headers": func(o *Request) any { return o.Headers }, "Body": func(o *Request) any { return o.Body },
}

func (e *vm) getField(obj any, field string) any {
	switch o := obj.(type) {
	case *Request:
		if fn, ok := reqGetters[field]; ok {
			return fn(o)
		}
	case *Response:
		switch field {
		case "Status":
			return int64(o.Status)
		case "Headers":
			return o.Headers
		case "Body":
			return o.Body
		}
	}
	e.failf("unknown field %q on %T", field, obj)
	return nil
}

func parseBasicLit(l *ast.BasicLit) (any, error) {
	switch l.Kind {
	case token.INT:
		return strconv.ParseInt(l.Value, 0, 64)
	case token.FLOAT:
		return strconv.ParseFloat(l.Value, 64)
	case token.STRING:
		return strconv.Unquote(l.Value)
	case token.CHAR:
		s, err := strconv.Unquote(l.Value)
		if err != nil || len(s) == 0 {
			return nil, fmt.Errorf("invalid char literal %s", l.Value)
		}
		return int64([]rune(s)[0]), nil
	}
	return nil, fmt.Errorf("unsupported literal %s", l.Kind)
}

var zeroIdent = map[string]any{
	"string": "", "int": int64(0), "int64": int64(0), "byte": int64(0), "float64": float64(0), "bool": false,
}

func zeroValue(t ast.Expr) any {
	switch x := t.(type) {
	case *ast.Ident:
		return zeroIdent[x.Name]
	case *ast.MapType:
		return map[string]any(nil)
	case *ast.ArrayType:
		if elemTypeName(x.Elt) == "byte" {
			return []byte(nil)
		}
		return []any(nil)
	}
	return nil
}

func elemTypeName(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func valueLen(v any) int {
	switch x := v.(type) {
	case string:
		return len(x)
	case []byte:
		return len(x)
	case []any:
		return len(x)
	case []string:
		return len(x)
	case map[string]any:
		return len(x)
	case map[string][]string:
		return len(x)
	}
	return 0
}

func isNilValue(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	return (rv.Kind() == reflect.Slice || rv.Kind() == reflect.Map) && rv.IsNil()
}

func isUncomparable(v any) bool {
	switch v.(type) {
	case []byte, []any, []string, map[string]any, map[string][]string:
		return true
	}
	return false
}

func (e *vm) valuesEqual(a, b any) bool {
	if a == nil || b == nil {
		return isNilValue(a) && isNilValue(b)
	}
	if ua, ub := isUncomparable(a), isUncomparable(b); ua || ub {
		if ua && ub {
			e.failf("cannot compare %T and %T", a, b)
		}
		return false
	}
	if isFloat(a) || isFloat(b) {
		af, aok := toFloat(a)
		bf, bok := toFloat(b)
		return aok && bok && af == bf
	}
	if an, aok := toInt(a); aok {
		if bn, bok := toInt(b); bok {
			return an == bn
		}
	}
	return a == b
}

func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int64:
		return float64(x), true
	case int:
		return float64(x), true
	}
	return 0, false
}

func toInt(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case float64:
		return int64(x), true
	}
	return 0, false
}

func isFloat(v any) bool { _, ok := v.(float64); return ok }

func expect[T any](e *vm, v any, want string) T {
	if x, ok := v.(T); ok {
		return x
	}
	e.failf("expected %s, got %T", want, v)
	var zero T
	return zero
}

func (e *vm) bool(v any) bool  { return expect[bool](e, v, "bool") }
func (e *vm) str(v any) string { return expect[string](e, v, "string") }

func (e *vm) bytes(v any) []byte {
	if b, ok := v.([]byte); ok {
		return b
	}
	if s, ok := v.(string); ok {
		e.alloc(int64(len(s)))
		return []byte(s)
	}
	e.failf("expected []byte or string, got %T", v)
	return nil
}

func (e *vm) strSlice(v any) []string {
	if ss, ok := v.([]string); ok {
		return ss
	}
	sa := expect[[]any](e, v, "[]any of strings")
	e.alloc(int64(len(sa)) * 16)
	out := make([]string, len(sa))
	for i, el := range sa {
		out[i] = e.str(el)
	}
	return out
}

func (e *vm) int(v any) int64 {
	if n, ok := toInt(v); ok {
		return n
	}
	e.failf("expected int, got %T", v)
	return 0
}

func (e *vm) float(v any) float64 {
	if f, ok := toFloat(v); ok {
		return f
	}
	e.failf("expected float64, got %T", v)
	return 0
}
