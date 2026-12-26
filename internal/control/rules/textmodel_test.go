// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// What the control plane still takes from the file-reading model (internal/check/rule), by name. The preview's
// sentences, "Always allow" and the live blocks read the compiled rows at each entry; the file's own reading stays
// where the rows cannot say (a side the helper reports as unknown, a contract no compiler was asked about), as the
// one condition besides the rows that C1 keeps, and in the edit itself (what the file spells, how an entry is
// written, the diff). A new reader of what the next run does, taken from the text, is a new name here, and a decision.
var textModelUse = []string{
	// the edit and the planner (what the file says, how an edit is written, the diff and its refusals)
	"Apply", "ApplyEdits", "EditRequest", "EditResult", "Request", "Result", "Edit", "EditKeys", "Diff", "ErrNothing", "NotFinishedWords",
	"MaxEdits", "MaxEntry", "Op", "OpAdd", "OpNever", "OpRemove",
	// what the file spells and what an event names
	"AskEntry", "Entries", "RunCommands", "Target", "TargetOf", "Change", "NetAdded", "HostOf", "CommandEntry", "EntryLevel", "Ancestors",
	// no reading of the file: what a person may write for the listen or the connect a line names
	"OwnServersHint",
	// the actions and kinds a menu offers
	"Action", "Allow", "Ask", "Block", "KindExec", "KindNet", "KindRead", "KindWrite",
	// the words and the direction the file's own reading gives
	"Direction", "Mixed", "Narrows", "Widens", "Sentence",
	// no reading of the file: the direction of the compiled rows, in the one place the command line takes it from too
	"CompiledDirection", "JournaledDirection",
	// no reading of the file either: the comparison's own words for what a change takes away, without an aside
	"LossWords",
}

func TestTheControlPlaneTakesFromTheFileReadingModelOnlyWhatThisListNames(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no files: %v", err)
	}
	used := map[string]string{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		local := ""
		for _, im := range f.Imports {
			if strings.Trim(im.Path.Value, `"`) == "github.com/attention-span-ai/tego/internal/check/rule" {
				local = "rule"
				if im.Name != nil {
					local = im.Name.Name
				}
			}
		}
		if local == "" {
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == local {
					used[sel.Sel.Name] = name
				}
			}
			return true
		})
	}
	for name, file := range used {
		if !slices.Contains(textModelUse, name) {
			t.Errorf("%s reads rule.%s: a reading of the file for what the next run does is not added to the control plane; "+
				"ask the compiled rows (entry facts), or name it in textModelUse with why the rows cannot say it", file, name)
		}
	}
	for _, name := range textModelUse {
		if _, ok := used[name]; !ok {
			t.Errorf("textModelUse names rule.%s, which no file of the control plane uses any more: take it off the list", name)
		}
	}
}
