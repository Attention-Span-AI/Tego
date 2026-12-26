// SPDX-License-Identifier: AGPL-3.0-only

package rule

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"
)

// The file's own reading words an edit and picks where its lines go; it decides no direction. Which way an edit moves
// what the next run may do is the compiled comparison's (compiled.go, ADR 0156), because a reading of the
// text misses a profile's entries, links and built-in protections. The other direction here is the action's own word for
// "make this a rule" (Result.Direction), which gates nothing: no function, field or parameter of an edit carries one.
func TestOnlyAnActionHasADirectionHere(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		found = append(found, directionHolders(f)...)
	}
	slices.Sort(found)
	want := []string{"field Comparison.Direction", "field Result.Direction", "func CompiledDirection", "func JournaledDirection", "func actionDirection"}
	if !slices.Equal(found, want) {
		t.Errorf("a direction is held by %v, want only %v: an edit's direction is the compiled comparison's, not a reading of the text", found, want)
	}
}

// deletedReadings are the names the readings that gave an edit a direction had: the comparison of two accesses and its rank, the
// join of two directions, the direction of an unchanged entry, the relaxed-built-in count and the hook that carried it, and
// the flag of an edit that moves from an ask list into a refusal.
var deletedReadings = []string{"compare", "rank", "join", "staticDirection", "relaxesMore", "Relaxes", "BeforeRelaxes", "moved"}

// directionHolders names every function that returns a Direction or has a deleted reading's name, and every struct field that holds one or has such a name.
func directionHolders(f *ast.File) []string {
	isDirection := func(x ast.Expr) bool {
		id, ok := x.(*ast.Ident)
		return ok && id.Name == "Direction"
	}
	var found []string
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncDecl:
			if slices.Contains(deletedReadings, n.Name.Name) {
				found = append(found, "func "+n.Name.Name)
			}
			if n.Type.Results != nil {
				for _, r := range n.Type.Results.List {
					if isDirection(r.Type) {
						found = append(found, "func "+n.Name.Name)
					}
				}
			}
		case *ast.TypeSpec:
			if st, ok := n.Type.(*ast.StructType); ok {
				for _, fl := range st.Fields.List {
					if isDirection(fl.Type) || len(fl.Names) > 0 && slices.Contains(deletedReadings, fl.Names[0].Name) {
						found = append(found, "field "+n.Name.Name+"."+fl.Names[0].Name)
					}
				}
			}
		}
		return true
	})
	slices.Sort(found)
	return slices.Compact(found)
}

// TestTheDirectionCheckSeesTheReadingsThatWereDeleted holds that the check above can fail: it names the places the
// file's reading once gave an edit a direction (a function that compared two accesses, a sentence's field, the edit
// result's field).
func TestTheDirectionCheckSeesTheReadingsThatWereDeleted(t *testing.T) {
	src := `package rule
func compare(a, b access) Direction { return "" }
func staticDirection(c Change) Direction { return "" }
type Sentence struct{ Before, After string; Direction Direction }
type EditResult struct{ Text []byte; Direction Direction }
type EditRequest struct{ Relaxes func([]byte) (int, error) }
func (a access) rank() int { return 0 }
func relaxesMore() string { return "" }
`
	f, err := parser.ParseFile(token.NewFileSet(), "base.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := directionHolders(f)
	slices.Sort(got)
	want := []string{"field EditRequest.Relaxes", "field EditResult.Direction", "field Sentence.Direction", "func compare", "func rank", "func relaxesMore", "func staticDirection"}
	if !slices.Equal(got, want) {
		t.Errorf("holders = %v, want %v", got, want)
	}
}
