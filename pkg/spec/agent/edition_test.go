// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"cmp"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// The tests describe a source tree with every tier and live model routes, whichever edition they run in; this file's
// and model_routes_edition_test.go's name the other.
func init() {
	backend.RebuildAdvice = cmp.Or(backend.RebuildAdvice, "use a tego built with the BPF objects")
	LiveModelRoutes = true
}

// smallEdition describes, for one test, the edition without tiers cgroup and bpflsm.
func smallEdition(t *testing.T) {
	t.Helper()
	was := backend.RebuildAdvice
	backend.RebuildAdvice = ""
	t.Cleanup(func() { backend.RebuildAdvice = was })
}

// needsRootTier matches the words of a fix that sends a person to a tier that needs root.
var needsRootTier = regexp.MustCompile(`root tiers?|tier:? cgroup|bpflsm|plane tier|decision plane`)

// TestNoFixNamesATierTheEditionLacks: a contract that draws the notes about what landlock cannot hold gets no advice that
// this edition would then refuse.
func TestNoFixNamesATierTheEditionLacks(t *testing.T) {
	const contract = "version: 0\nname: reach\ncommand: [\"python\", \"agent.py\"]\nsetuid: true\nio_uring: true\n" +
		"fs:\n  write: [\"./out/\"]\n  deny_write: [\"./out/keep/\"]\n%snet:\n  assurance: kernel\n"
	count := func(t *testing.T, assurance string) (fixes, named int) {
		f := newFixture(t)
		_, ds := f.compile(f.load(strings.ReplaceAll(contract, "%s", assurance)), WithTiers(backend.TierLandlock))
		for _, d := range ds {
			fixes++
			if needsRootTier.MatchString(d.Fix) {
				named++
				if !backend.RootLevelsHere() {
					t.Errorf("%s: %s", d.Message, d.Fix)
				}
			}
		}
		return fixes, named
	}
	for _, assurance := range []string{"", "  assurance: kernel\n"} {
		full, named := count(t, assurance)
		if named < 4 {
			t.Errorf("assurance %q: %d fixes name such a tier where the edition has them, want 4 or more: the contract no longer draws them", assurance, named)
		}
		t.Run("small", func(t *testing.T) {
			smallEdition(t)
			if small, _ := count(t, assurance); small != full {
				t.Errorf("assurance %q: %d diagnostics, %d in the edition with every tier", assurance, small, full)
			}
		})
	}
}

// TestAFixThatNamesARootTierHasWordsForBothEditions reads the package's own source: such words in a plain fix would reach
// a person whose edition refuses that tier.
func TestAFixThatNamesARootTierHasWordsForBothEditions(t *testing.T) {
	reviewed := map[string]string{
		"set live.mode: locked, or tier: cgroup":                  "said only where the edition has the tiers",
		"add a net: section naming every endpoint the agent need": "said only of a run that may land at a root tier",
		"run the sandbox outside the agent's run; containers: ro": "says what is not supported",
		"one of landlock, cgroup, bpflsm, observe":                "lists the words a row of the checks may hold: a row for an absent tier is skipped",
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fixes := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		set := token.NewFileSet()
		file, err := parser.ParseFile(set, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			if sel, ok := call.Fun.(*ast.SelectorExpr); !ok || sel.Sel.Name != "fix" {
				return true
			}
			var words strings.Builder
			ast.Inspect(call.Args[0], func(n ast.Node) bool {
				if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					words.WriteString(strings.Trim(lit.Value, "\"`"))
				}
				return true
			})
			fixes++
			text := words.String()
			if needsRootTier.MatchString(text) && reviewed[text[:min(len(text), 55)]] == "" {
				t.Errorf("%s: use fixByLevels: %s", set.Position(call.Pos()), text)
			}
			return true
		})
	}
	if fixes < 100 {
		t.Errorf("read %d fixes, want the package's 100 or more", fixes)
	}
}

// TestAPinTheEditionLacksSaysWhatToDo: rules that pin tier cgroup or bpflsm keep their warning, and its fix says what
// this edition offers rather than a build nobody can make from it.
func TestAPinTheEditionLacksSaysWhatToDo(t *testing.T) {
	smallEdition(t)
	f := newFixture(t)
	for _, tier := range []string{"cgroup", "bpflsm"} {
		c := f.load("version: 0\nname: reach\ncommand: [\"python\", \"agent.py\"]\ntier: " + tier + "\nnet: {}\n")
		_, ds := f.compile(c, WithTiers(backend.TierLandlock))
		found := false
		for _, d := range ds {
			if d.Code == backend.CodeTierUnavailable {
				found = strings.Contains(d.Message, "every run of this contract is refused") && d.Fix == backend.NotBuiltFix()
			}
		}
		if !found {
			t.Errorf("tier: %s:\n%s", tier, render(ds))
		}
	}
}

// TestAdjustableIsRefusedWhereNoTierHoldsIt: in the edition without the root tiers an Adjustable contract does not
// compile, under tier: auto as under a pin, and the refusal says what works there instead.
func TestAdjustableIsRefusedWhereNoTierHoldsIt(t *testing.T) {
	smallEdition(t)
	f := newFixture(t)
	c := f.load("version: 0\nname: reach\ncommand: [\"python\", \"agent.py\"]\nnet: {}\nlive:\n  mode: adjustable\n")
	_, ds, err := Compile(c, f.machine, f.opts()...)
	said := false
	for _, d := range ds {
		if d.Code == CodeLiveTier && d.IsError() {
			said = strings.Contains(d.Message, "not in this edition of Tego") && strings.Contains(d.Message, "tego block") &&
				d.Fix == "set live.mode: locked; loosening a running session is now part of Tego for teams"
		}
	}
	if err == nil || !said {
		t.Errorf("compile: %v\n%s", err, render(ds))
	}
}
