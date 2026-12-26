// SPDX-License-Identifier: AGPL-3.0-only

package result

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

func TestShortTextKeepsSourceRowsVerbose(t *testing.T) {
	s := example(t)
	for _, verbose := range []bool{false, true} {
		var out, errs bytes.Buffer
		if err := Render(&out, &errs, s, false, verbose, nil); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "Source s-1") != verbose {
			t.Fatalf("verbose=%t source rows: %s", verbose, out.String())
		}
		if !strings.Contains(out.String(), "Not looked at:") || !strings.Contains(errs.String(), "Not looked at:") {
			t.Fatal("coverage footer missing")
		}
	}
}

func TestDecodeRejectsNonprintingPaths(t *testing.T) {
	for _, r := range []rune{'\u200e', '\u200f', '\u061c', '\u2028', '\u2029', '\u200b', '\u2060', '\u001b', '\ufffd'} {
		s := example(t)
		s.Project = Path("/home/a" + string(r) + "b")
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Decode(b); err == nil {
			t.Errorf("accepted nonprinting U+%04X", r)
		}
	}
}

func TestUnreadableProgramExitAndContract(t *testing.T) {
	s := example(t)
	s.Check = "unreadable-observed"
	s.Status = "partial"
	s.Counts.Running, s.Counts.Outside = 0, 0
	s.Items = s.Items[1:]
	s.Counts.UnreadablePrograms = 1
	s.UnreadableProgramPIDs = []int{99}
	s.Sources = append(s.Sources, Source{ID: "s-unreadable", Kind: "A", State: "unreadable-program", Reason: "permission", NotRead: 1})
	for _, tc := range []struct {
		check string
		exit  int
	}{
		{"unreadable-observed", 3}, {"none-observed-allow-unreadable", 0}, {"unknown", 125},
	} {
		s.Check = tc.check
		if _, err := Encode(s); err != nil {
			t.Fatalf("%s: %v", tc.check, err)
		}
		if got := s.ExitCode(); got != tc.exit {
			t.Errorf("%s: exit %d, want %d", tc.check, got, tc.exit)
		}
	}
	s.Check = "none-observed"
	if _, err := Encode(s); err == nil {
		t.Fatal("strict negative accepted unreadable programs")
	}
	s.Check = "unreadable-observed"
	s.UnreadableProgramPIDs = []int{99, 99}
	if _, err := Encode(s); err == nil {
		t.Fatal("duplicate pid accepted")
	}
}

func TestLimitedResultsDoNotPrintNegativeMatchStatement(t *testing.T) {
	base := example(t)
	s := New(base.Started, base.As.UID, "dev")
	s.Status = "partial"
	s.Limits = []string{"item-limit"}
	s.Rules = []Rule{{ID: "mcp-claude", Name: "claude", Origin: "catalog"}}
	s.Sources = []Source{{ID: "s-1", Kind: "D", Locator: Path("/home/me/.mcp.json"), State: "read", Read: 1, Reason: "none"}}
	if _, e := Encode(s); e != nil {
		t.Fatal(e)
	}
	var out, errs bytes.Buffer
	if e := Render(&out, &errs, s, false, false, nil); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(out.String(), "No match among") {
		t.Fatal("retention-limited rows became a negative match statement")
	}
}

const unreadableWarningWant = "Tego cannot tell whether these are agents; any program can make itself unreadable."

func TestUnreadableProgramsWarningInEveryOutput(t *testing.T) {
	s := New(example(t).Finished, 1000, "dev")
	s.Counts.UnreadablePrograms = 1
	s.UnreadableProgramPIDs = []int{99}
	for _, check := range []string{"not-requested", "unreadable-observed", "none-observed-allow-unreadable"} {
		for _, mode := range []string{"short", "verbose", "json"} {
			t.Run(check+"/"+mode, func(t *testing.T) {
				s.Check = check
				var out, footer bytes.Buffer
				if err := Render(&out, &footer, s, mode == "json", mode == "verbose", nil); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(footer.String(), unreadableWarningWant) {
					t.Fatal("footer omits unreadable agent uncertainty")
				}
				if mode == "json" {
					var wire map[string]any
					if err := json.Unmarshal(out.Bytes(), &wire); err != nil {
						t.Fatal(err)
					}
					if wire["unreadable_programs_warning"] != unreadableWarningWant {
						t.Fatal("JSON omits fixed unreadable agent warning field")
					}
				} else if !strings.Contains(out.String(), unreadableWarningWant) {
					t.Fatal("text omits unreadable agent uncertainty")
				}
			})
		}
	}
}

func TestDecodeRequiresUnreadableProgramsWarning(t *testing.T) {
	s := example(t)
	b, err := Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(b, &wire); err != nil {
		t.Fatal(err)
	}
	if wire["unreadable_programs_warning"] != unreadableWarningWant {
		t.Fatal("valid snapshot lacks the warning field")
	}
	for _, warning := range []any{nil, "", "All programs are classified."} {
		wire["unreadable_programs_warning"] = warning
		bad, err := json.Marshal(wire)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Decode(bad); err == nil {
			t.Fatalf("accepted warning %v", warning)
		}
	}
	delete(wire, "unreadable_programs_warning")
	bad, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(bad); err == nil {
		t.Fatal("accepted missing warning")
	}
}

func TestScanExitCodesAreNamed(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "types.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "ExitCode" {
			continue
		}
		found = true
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if ret, ok := n.(*ast.ReturnStmt); ok {
				for _, expr := range ret.Results {
					sel, ok := expr.(*ast.SelectorExpr)
					if !ok {
						t.Error("scan exit code must use a named identity constant")
						continue
					}
					pkg, ok := sel.X.(*ast.Ident)
					if !ok || pkg.Name != "identity" || !strings.HasPrefix(sel.Sel.Name, "Exit") {
						t.Error("scan exit code must use a named identity constant")
					}
				}
			}
			return true
		})
	}
	if !found {
		t.Fatal("missing scan exit function")
	}
}
