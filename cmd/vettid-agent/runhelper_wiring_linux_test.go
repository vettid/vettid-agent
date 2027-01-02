//go:build linux

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// The run helper is given the agent's own build (the one the policy check
// writes into the part) before it starts: runRunHelper calls
// runhelper.SetOwnBuild(buildString(readVersion())), and before
// runhelper.Start. The function needs a socket-activated root process, so
// the call is looked for in its source.
func TestRunHelperIsGivenItsOwnBuildBeforeStart(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "runhelper_linux.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var setAt, startAt token.Pos
	var arg string
	for _, d := range file.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "runRunHelper" {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); ok && x.Name == "runhelper" {
				switch sel.Sel.Name {
				case "SetOwnBuild":
					setAt = call.Pos()
					if len(call.Args) == 1 {
						if inner, ok := call.Args[0].(*ast.CallExpr); ok {
							if id, ok := inner.Fun.(*ast.Ident); ok {
								arg = id.Name
								if len(inner.Args) == 1 {
									if rv, ok := inner.Args[0].(*ast.CallExpr); ok {
										if id, ok := rv.Fun.(*ast.Ident); ok {
											arg += "(" + id.Name + ")"
										}
									}
								}
							}
						}
					}
				case "Start":
					startAt = call.Pos()
				}
			}
			return true
		})
	}
	if setAt == token.NoPos || startAt == token.NoPos {
		t.Fatalf("runRunHelper: SetOwnBuild at %v, Start at %v", setAt, startAt)
	}
	if setAt > startAt {
		t.Error("the helper's build is given after it started")
	}
	if arg != "buildString(readVersion)" {
		t.Errorf("the build given is %q, not the one the policy check writes (buildString(readVersion()))", arg)
	}
}
