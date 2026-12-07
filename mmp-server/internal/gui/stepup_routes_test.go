// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Every handler that calls stepUp must have its route in resumable (N357: job and batch cancel were missing, so a
// cancel refused for an old sign-in was lost after the step-up). The handlers and routes are read from the source,
// so a new step-up-guarded form fails here until resumable names it.
func TestStepUpRoutesResumable(t *testing.T) {
	fset := token.NewFileSet()
	files, _ := filepath.Glob("*.go")
	guarded := map[string]bool{} // handler method names whose body calls s.stepUp
	routes := map[string][]string{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.FuncDecl:
				if n.Recv == nil || n.Body == nil || n.Name.Name == "stepUp" {
					return true
				}
				ast.Inspect(n.Body, func(m ast.Node) bool {
					if sel, ok := m.(*ast.SelectorExpr); ok && sel.Sel.Name == "stepUp" {
						guarded[n.Name.Name] = true
					}
					return true
				})
			case *ast.CallExpr:
				sel, ok := n.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "HandleFunc" || len(n.Args) != 2 {
					return true
				}
				lit, ok := n.Args[0].(*ast.BasicLit)
				if !ok {
					return true
				}
				pattern, _ := strconv.Unquote(lit.Value)
				ast.Inspect(n.Args[1], func(m ast.Node) bool {
					if s, ok := m.(*ast.SelectorExpr); ok {
						if x, ok := s.X.(*ast.Ident); ok && x.Name == "s" && s.Sel.Name != "wrap" {
							routes[s.Sel.Name] = append(routes[s.Sel.Name], pattern)
						}
					}
					return true
				})
			}
			return true
		})
	}
	if len(guarded) < 4 {
		t.Fatalf("found only %d step-up-guarded handlers: %v", len(guarded), guarded)
	}
	fill := strings.NewReplacer("{id}", "01a21bab-92e1-796c-a9cc-195157c0abbc", "{kind}", "policy",
		"{hash}", strings.Repeat("ab", 32), "{action}", "x", "{digest}", "sha256:"+strings.Repeat("ab", 32))
	for h := range guarded {
		rs := routes[h]
		if len(rs) == 0 {
			t.Errorf("step-up handler %s has no route", h)
		}
		for _, r := range rs {
			method, path, _ := strings.Cut(r, " ")
			if method != "POST" {
				t.Errorf("step-up handler %s on %s: only POST forms can be resumed", h, r)
				continue
			}
			if p := fill.Replace(path); !resumable.MatchString(p) {
				t.Errorf("step-up route %s (%s) isn't resumable: add it to resumable and describe", r, h)
			}
		}
	}
}

func TestHumanDuration(t *testing.T) {
	for s, want := range map[int64]string{-5: "0 s", 45: "45 s", 119: "119 s", 600: "10 min", 7199: "119 min", 7200: "2 h",
		11100: "3 h 5 min", 118519: "32 h", 72 * 3600: "3 days"} {
		if got := humanDuration(s); got != want {
			t.Errorf("humanDuration(%d) = %q, want %q", s, got, want)
		}
	}
}
