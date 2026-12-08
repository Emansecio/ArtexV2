package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestNoWildcardCORSOrBlanketLoopbackWS(t *testing.T) {
	// 1. Static AST check: never emit literal "*" for Access-Control-Allow-Origin.
	fset := token.NewFileSet()
	for _, filename := range []string{"server.go", "ws_hub.go"} {
		f, err := parser.ParseFile(fset, filename, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", filename, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) < 2 {
				return true
			}
			lit0, ok0 := call.Args[0].(*ast.BasicLit)
			lit1, ok1 := call.Args[1].(*ast.BasicLit)
			if ok0 && ok1 && strings.EqualFold(strings.Trim(lit0.Value, `"`), "Access-Control-Allow-Origin") && strings.Trim(lit1.Value, `"`) == "*" {
				pos := fset.Position(call.Pos())
				t.Errorf("%s:%d: wildcard Access-Control-Allow-Origin is forbidden", pos.Filename, pos.Line)
			}
			return true
		})
	}

	// 2. Behavioral checks for CORS and WebSocket origin gating.
	t.Setenv("ARTEX_ALLOWED_ORIGINS", "")

	newReq := func(origin, host string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "http://"+host+"/api/ws", nil)
		r.Host = host
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		return r
	}

	if !wsUpgrader.CheckOrigin(newReq("http://127.0.0.1:8797", "127.0.0.1:8797")) {
		t.Fatal("same-origin loopback WS request should be allowed")
	}
	if wsUpgrader.CheckOrigin(newReq("http://127.0.0.1:9999", "127.0.0.1:8797")) {
		t.Fatal("different loopback port WS origin must be rejected by default")
	}
	if wsUpgrader.CheckOrigin(newReq("https://evil.example", "127.0.0.1:8797")) {
		t.Fatal("cross-site WS origin must be rejected")
	}

	// Verify CORS middleware never sets wildcard and blocks unallowed preflight.
	h := cors(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodOptions, "http://127.0.0.1:8797/api/tasks", nil)
	req.Host = "127.0.0.1:8797"
	req.Header.Set("Origin", "https://evil.example")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unallowed CORS preflight status = %d, want 403", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("unallowed CORS response set Access-Control-Allow-Origin=%q", got)
	}

	// Explicit ARTEX_ALLOWED_ORIGINS allows only the listed origin.
	t.Setenv("ARTEX_ALLOWED_ORIGINS", "http://127.0.0.1:5173")
	if !wsUpgrader.CheckOrigin(newReq("http://127.0.0.1:5173", "127.0.0.1:8797")) {
		t.Fatal("explicit ARTEX_ALLOWED_ORIGINS entry should be allowed")
	}
	if wsUpgrader.CheckOrigin(newReq("http://127.0.0.1:5174", "127.0.0.1:8797")) {
		t.Fatal("unlisted loopback port must stay rejected even when ARTEX_ALLOWED_ORIGINS is set")
	}
}

func TestUsageWriteQueueUsesEmitActivitySync(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "engine.go", nil, 0)
	if err != nil {
		t.Fatalf("parse engine.go: %v", err)
	}
	foundFn := false
	foundSync := false
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "usageWriteQueue" || fn.Body == nil {
			continue
		}
		foundFn = true
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if sel.Sel.Name == "emitActivity" {
				pos := fset.Position(call.Pos())
				t.Errorf("%s:%d: usageWriteQueue must call emitActivitySync, never recursive emitActivity", pos.Filename, pos.Line)
			}
			if sel.Sel.Name == "emitActivitySync" {
				foundSync = true
			}
			return true
		})
	}
	if !foundFn {
		t.Fatal("usageWriteQueue function not found in server/engine.go")
	}
	if !foundSync {
		t.Fatal("usageWriteQueue does not call emitActivitySync")
	}
}

func TestUntrustedBoundaryDefaultAndSecragNotePresent(t *testing.T) {
	t.Setenv("ARTEX_UNTRUSTED_BOUNDARY", "")
	if !agent.UntrustedBoundaryEnabled() {
		t.Fatal("ARTEX_UNTRUSTED_BOUNDARY must be enabled by default")
	}
	if strings.TrimSpace(mcpReferenceUntrustedNote) == "" {
		t.Fatal("mcpReferenceUntrustedNote must not be empty")
	}
}
