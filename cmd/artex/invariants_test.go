package main

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMainWiresPoolShutdowns(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("parse main.go: %v", err)
	}
	want := map[string]bool{
		"ShutdownAntigravityPool": false,
		"ShutdownClaudeCLIPool":   false,
		"ShutdownQoderCLIPool":    false,
	}
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if ok {
			if _, exists := want[sel.Sel.Name]; exists {
				want[sel.Sel.Name] = true
			}
		}
		return true
	})
	for fn, seen := range want {
		if !seen {
			t.Errorf("cmd/artex/main.go must wire llm.%s()", fn)
		}
	}
}

func TestRunAvoidsLogFatalfSoDefersRun(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("parse main.go: %v", err)
	}
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "run" {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "log" && (sel.Sel.Name == "Fatal" || sel.Sel.Name == "Fatalf" || sel.Sel.Name == "Fatalln") {
				t.Errorf("run() must not call log.%s (bypasses shutdown defers)", sel.Sel.Name)
			}
			return true
		})
	}
}

func TestRepoPlatformAndHygieneInvariants(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	// 1. Check .gitignore covers mandatory local/secret artifacts.
	giRaw, err := os.ReadFile(filepath.Join(repoRoot, ".gitignore"))
	if err != nil {
		t.Fatalf("read .gitignore: %v", err)
	}
	gi := string(giRaw)
	for _, pat := range []string{"secret.key", "jwt.key", ".env", "data/", "artex", "tools/patchright-mcp/node_modules"} {
		if !strings.Contains(gi, pat) {
			t.Errorf(".gitignore missing required pattern %q", pat)
		}
	}

	// 2. Check package.json files have zero Playwright dependencies (Patchright-only).
	for _, rel := range []string{"web/package.json", "tools/patchright-mcp/package.json"} {
		raw, err := os.ReadFile(filepath.Join(repoRoot, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		var pkg struct {
			Dependencies    map[string]string `json:"dependencies"`
			DevDependencies map[string]string `json:"devDependencies"`
		}
		if err := json.Unmarshal(raw, &pkg); err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		for _, deps := range []map[string]string{pkg.Dependencies, pkg.DevDependencies} {
			for dep := range deps {
				low := strings.ToLower(dep)
				if low == "playwright" || strings.HasPrefix(low, "@playwright/") || strings.HasPrefix(low, "playwright-") {
					t.Errorf("%s must not depend on %q (Patchright-only policy)", rel, dep)
				}
			}
		}
	}

	// 3. Check git-tracked files for Zero-Docker and secret/runtime hygiene.
	cmd := exec.Command("git", "-C", repoRoot, "ls-files")
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("git ls-files unavailable: %v", err)
	}
	forbiddenExact := map[string]bool{
		"secret.key": true,
		"jwt.key":    true,
		".env":       true,
		"artex":      true,
	}
	for _, f := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if f == "" {
			continue
		}
		base := strings.ToLower(filepath.Base(f))
		if base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasPrefix(base, "docker-compose") {
			t.Errorf("Zero-Docker invariant violated: tracked file %s", f)
		}
		if forbiddenExact[f] || strings.HasPrefix(f, "data/") || strings.HasPrefix(f, "tools/patchright-mcp/node_modules/") {
			t.Errorf("forbidden secret/runtime artifact tracked in git: %s", f)
		}
	}
}
