// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// writers are the calls that change a person's files in more than one step, or own a child process, by package.
var writers = map[string][]string{
	"rulefile":  {"AppendLive", "Create", "Replace", "Revert", "Undo"},
	"liveblock": {"AddReal", "Update"},
	"setup":     {"CreateAt"},
	"proc":      {"Start"},
}

// notInAHelper are the functions of the control plane that make such a call and never run in a filesystem helper: the
// serving process itself runs them, and it does not end with a request.
var notInAHelper = []string{
	"internal/control/cli/open.go openURL",
	"internal/control/runact/lift.go Restore",
	"internal/control/runact/lift.go lift",
	"internal/control/runact/pause.go Pause",
}

// A filesystem helper ends as soon as its caller has gone, in the middle of whatever its operation does. Each function
// of the control plane that changes files or starts a child therefore keeps the helper first (contracts.KeepWorker): a
// contract without its journal line could not be undone from any page, and a compiler child would be left behind.
func TestEveryWriterKeepsItsHelper(t *testing.T) {
	unkept := map[string]bool{}
	found := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			kept := token.NoPos
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				pkg, ok := call.X.(*ast.Ident)
				switch {
				case !ok:
				case pkg.Name == "contracts" && call.Sel.Name == "KeepWorker":
					kept = call.Pos()
				case slices.Contains(writers[pkg.Name], call.Sel.Name):
					found++
					if kept == token.NoPos {
						unkept["internal/control/"+filepath.ToSlash(path)+" "+fn.Name.Name] = true
					}
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if found < len(writers) {
		t.Fatalf("only %d writing calls found: the names this test looks for are not the code's any more", found)
	}
	for name := range unkept {
		if !slices.Contains(notInAHelper, name) {
			t.Errorf("%s changes files or starts a child and does not call contracts.KeepWorker before", name)
		}
	}
	for _, name := range notInAHelper {
		if !unkept[name] {
			t.Errorf("%s is excused here and needs no excuse", name)
		}
	}
}
