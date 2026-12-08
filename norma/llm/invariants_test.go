package llm

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// TestStreamToolEventsPropagateToolIndex enforces that every LLM provider
// adapter emitting SEToolInputJSON or SEToolUseStop sets ToolIndex on the
// StreamEvent literal so concurrent/interleaved tool calls stay correlated.
func TestStreamToolEventsPropagateToolIndex(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob norma/llm/*.go: %v", err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			cl, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			id, ok := cl.Type.(*ast.Ident)
			if !ok || id.Name != "StreamEvent" {
				return true
			}
			isToolEv := false
			hasToolIndex := false
			for _, elt := range cl.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				key, ok := kv.Key.(*ast.Ident)
				if !ok {
					continue
				}
				if key.Name == "Type" {
					if val, ok := kv.Value.(*ast.Ident); ok && (val.Name == "SEToolInputJSON" || val.Name == "SEToolUseStop") {
						isToolEv = true
					}
				}
				if key.Name == "ToolIndex" {
					hasToolIndex = true
				}
			}
			if isToolEv && !hasToolIndex {
				pos := fset.Position(cl.Pos())
				t.Errorf("%s:%d: StreamEvent for SEToolInputJSON/SEToolUseStop must set ToolIndex", pos.Filename, pos.Line)
			}
			return true
		})
	}
}
