// SPDX-License-Identifier: AGPL-3.0-only

package execmatchdiff_test

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/policy/execmatch/rows"
	compare "github.com/attention-span-ai/tego/test/execmatchdiff"
	old "github.com/attention-span-ai/tego/test/execmatchdiff/internal/baseline"
	oldrows "github.com/attention-span-ai/tego/test/execmatchdiff/internal/baseline/rows"
)

// The tests in this file generate the comparison classes GAPS C72 listed as missing: entries with a terminator, with
// extra name dashes, with an empty option name, with several options, values and globs, helper closures on supplied
// rows, contracts with several entries, bare lifting and implicit grants, and open prefixes on every route. Each
// pairs the current matcher with the frozen released one on the same inputs and applies the release bar
// (checkPair). An ordinary run visits a sample of the commands (one in five to one in fifteen, by the class's cost) and the first option of each; TEGO_EXECMATCH_LONG=1
// visits all of them (`make execmatch-classes-long`).

func longSweep() bool { return os.Getenv("TEGO_EXECMATCH_LONG") == "1" }

// visited reports whether the i-th command is in this run's sample: one in every, or all of them in the long sweep.
func visited(i, every int) bool { return longSweep() || i%every == 0 }

// spec is one entry of a contract and the list it is in.
type spec struct {
	entry string
	list  execmatch.List
}

func (s spec) String() string { return s.list.String() + ": " + s.entry }

// supplied is a contract's command rules over rows both matchers read: the built-in rows when nil.
type supplied struct {
	rs   *execmatch.Rows
	ors  *old.Rows
	opts execmatch.IndexOptions
	oldo old.IndexOptions
}

func builtinRows() supplied { return supplied{rs: rows.Builtin(), ors: oldrows.Builtin()} }

// suppliedRows is a contract over caller-supplied rows, built in both matchers from one description.
func suppliedRows(row *execmatch.Row) supplied {
	return supplied{rs: execmatch.NewRows(row), ors: compare.ReleasedRows(row)}
}

// newSet builds one contract's index in both matchers. ok is false when the contract is not compared: an entry
// invalid in both, or in the released one only (it had no behaviour there). An entry the released matcher took and the
// current one refuses to compile is counted in counts and not compared: a contract that does not compile does not run,
// so the refusal fails closed, and the logged counts show a compile regression as a number that moved.
func newSet(t *testing.T, s supplied, specs []spec, counts map[string]int) (pair, bool) {
	t.Helper()
	var np []*execmatch.Pattern
	var op []*old.Pattern
	names := make([]string, len(specs))
	for i, sp := range specs {
		names[i] = sp.String()
		a, err := execmatch.Parse(sp.entry, sp.list, s.rs)
		b, oldErr := old.Parse(sp.entry, old.List(sp.list), s.ors)
		switch {
		case err != nil && oldErr != nil:
			counts["invalid-in-both"]++
			return pair{}, false
		case err != nil:
			counts["now-rejected/"+sp.list.String()+"/"+rejectionShape(sp.entry, err)]++
			return pair{}, false
		case oldErr != nil:
			counts["released-invalid"]++
			return pair{}, false
		}
		np, op = append(np, a), append(op, b)
	}
	return pair{test: t, entry: strings.Join(names, "; "), list: specs[0].list,
		new: execmatch.NewIndex(s.rs, np, s.opts), old: old.NewIndex(s.ors, op, s.oldo)}, true
}

// rejectionShape is a compile error without the entry it names, so the refusals a generator meets are counted by
// kind.
func rejectionShape(entry string, err error) string {
	msg := strings.ReplaceAll(err.Error(), fmt.Sprintf("%q", entry), "<entry>")
	return optionName.ReplaceAllString(msg, "option <name>")
}

var optionName = regexp.MustCompile(`option "[^"]*"`)

// lists are the three lists an entry is generated in.
var lists = []execmatch.List{execmatch.ListDeny, execmatch.ListAsk, execmatch.ListAllow}

// eachList calls fn with the contract that holds entry alone in each list.
func eachList(t *testing.T, s supplied, entry string, counts map[string]int, fn func(pair)) {
	t.Helper()
	for _, l := range lists {
		if p, ok := newSet(t, s, []spec{{entry, l}}, counts); ok {
			fn(p)
		}
	}
}

// openPrefixes are the proper prefixes of f's argument vector as an open (still being read) one. A loaded program's
// own vector is cut with it: the outer vector holds the loader and the program's path before its arguments.
func openPrefixes(f execmatch.Facts) []execmatch.Facts {
	var out []execmatch.Facts
	for k := 1; k < len(f.Argv); k++ {
		pf := f
		pf.Argv, pf.ArgvComplete = f.Argv[:k], false
		if f.Loaded != nil {
			pf.Loaded = nil
			if k >= 2 {
				l := *f.Loaded
				l.Argv = f.Loaded.Argv[:min(k-1, len(f.Loaded.Argv))]
				pf.Loaded = &l
			}
		}
		out = append(out, pf)
	}
	return out
}

// checkVector compares one argument vector on every route, complete and, when prefixes is set, as every open prefix.
func checkVector(t *testing.T, p pair, tool string, vector []string, prefixes bool, counts map[string]int) {
	t.Helper()
	for route := 0; route < 4; route++ {
		f := routeFacts(tool, vector, route)
		checkPair(t, p, f, counts)
		if prefixes {
			for _, pf := range openPrefixes(f) {
				checkPair(t, p, pf, counts)
			}
		}
	}
}

// requireCompared fails a generator that compared nothing or whose every entry was refused: it would pass for no reason.
func requireCompared(t *testing.T, counts map[string]int, atLeast int) {
	t.Helper()
	if counts["decisions"] < atLeast {
		t.Errorf("the generator compared %d decisions, want at least %d: it no longer reaches the matcher", counts["decisions"], atLeast)
	}
	logCounts(t, counts)
}

// words joins a command path and more words into one entry's text.
func entryOf(c command, more ...string) string {
	return strings.Join(append([]string{c.tool}, append(slices.Clone(c.path), more...)...), " ")
}

// dashFamily is an option spelling with extra name dashes ("---force"), and a short one as a long one ("--f").
func dashFamily(spelling string) []string {
	switch {
	case strings.HasPrefix(spelling, "--"):
		return []string{spelling, "-" + spelling, "--" + spelling}
	case strings.HasPrefix(spelling, "-"):
		return []string{spelling, "-" + spelling}
	}
	return []string{spelling}
}

// leafSpellings are the option spellings readable at the end of c's path, with a value where the option takes one.
func leafSpellings(t *testing.T, c command) (spellings []string, valued []string) {
	t.Helper()
	_, options := levelOptions(t, c.tool, c.path)
	for _, o := range optionSpellings(&execmatch.Level{Opts: options}) {
		spellings = append(spellings, o[0])
		if len(o) > 1 {
			valued = append(valued, o[0])
		}
	}
	return spellings, valued
}

// TestClassTerminatorEntries: entries that hold a terminator, at the front, between the command words and at the
// end, against vectors with the terminator in every position.
func TestClassTerminatorEntries(t *testing.T) {
	counts := map[string]int{}
	for i, c := range commands() {
		if !visited(i, 5) {
			continue
		}
		last := len(c.path) - 1
		entries := []string{
			entryOf(c, "--"), entryOf(c, "--", "operand"), entryOf(c, "operand", "--"),
			c.tool + " -- " + strings.Join(c.path, " "),
			strings.TrimSpace(c.tool + " " + strings.Join(c.path[:last], " ") + " -- " + c.path[last]),
		}
		for _, e := range entries {
			eachList(t, builtinRows(), e, counts, func(p pair) {
				for at := 0; at <= len(c.path)+1; at++ {
					vector := slices.Clone(c.path)
					vector = append(vector[:min(at, len(vector))], append([]string{"--"}, vector[min(at, len(vector)):]...)...)
					checkVector(t, p, c.tool, vector, longSweep(), counts)
					checkVector(t, p, c.tool, append(slices.Clone(vector), "operand"), false, counts)
				}
				checkVector(t, p, c.tool, append(slices.Clone(c.path), "--", "--"), false, counts)
			})
		}
	}
	requireCompared(t, counts, 20000)
}

// TestClassNameDashes: an entry that names an option with extra dashes, against an input that spells it with each
// number of dashes, attached to a value or not, before or after the command.
func TestClassNameDashes(t *testing.T) {
	counts := map[string]int{}
	for i, c := range commands() {
		if !visited(i, 5) {
			continue
		}
		spellings, _ := leafSpellings(t, c)
		for j, sp := range spellings {
			if !longSweep() && j > 0 {
				break
			}
			for _, word := range dashFamily(sp) {
				eachList(t, builtinRows(), entryOf(c, word), counts, func(p pair) {
					for _, in := range dashFamily(sp) {
						for _, vector := range [][]string{
							append(slices.Clone(c.path), in), append(slices.Clone(c.path), in, "x"), append(slices.Clone(c.path), in+"=x"),
							append(slices.Clone(c.path[:len(c.path)-1]), in, "x", c.path[len(c.path)-1]),
						} {
							checkVector(t, p, c.tool, vector, longSweep(), counts)
						}
					}
				})
			}
		}
	}
	requireCompared(t, counts, 20000)
}

// emptyNames are option words with an empty name: two dashes and an equals sign, and a word of dashes only.
var emptyNames = []string{"--=", "--=x", "---", "----", "-----", "--=--", "-=x"}

// TestClassEmptyOptionNames: an entry word that is an option with an empty name, after each value option of every
// command that has one, and alone.
func TestClassEmptyOptionNames(t *testing.T) {
	counts := map[string]int{}
	for i, c := range commands() {
		_, valued := leafSpellings(t, c)
		if len(valued) == 0 || !visited(i, 15) {
			continue
		}
		for j, opt := range valued {
			if !longSweep() && j > 0 {
				break
			}
			for _, w := range emptyNames {
				for _, e := range []string{entryOf(c, w), entryOf(c, opt, w)} {
					eachList(t, builtinRows(), e, counts, func(p pair) {
						for _, in := range emptyNames {
							for _, vector := range [][]string{
								append(slices.Clone(c.path), in), append(slices.Clone(c.path), opt, in), append(slices.Clone(c.path), in, "x"),
								append(slices.Clone(c.path[:len(c.path)-1]), opt, in, c.path[len(c.path)-1]),
							} {
								checkVector(t, p, c.tool, vector, longSweep(), counts)
							}
						}
					})
				}
			}
		}
	}
	requireCompared(t, counts, 5000)
}

// TestClassSeveralOptionsValuesAndGlobs: entries that name two or three options in either order, an option with an
// attached value, an operand glob and a trailing `*`, against inputs that carry the options in every order.
func TestClassSeveralOptionsValuesAndGlobs(t *testing.T) {
	counts := map[string]int{}
	for i, c := range commands() {
		if !visited(i, 15) {
			continue
		}
		spellings, valued := leafSpellings(t, c)
		var entries []string
		if len(spellings) >= 2 {
			entries = append(entries, entryOf(c, spellings[0], spellings[1]), entryOf(c, spellings[1], spellings[0]))
		}
		if len(spellings) >= 3 {
			entries = append(entries, entryOf(c, spellings[0], spellings[1], spellings[2]))
		}
		if len(valued) > 0 {
			entries = append(entries, entryOf(c, valued[0]+"=value"), entryOf(c, valued[0], "value"))
		}
		for _, g := range []string{"oper*", "*", "?perand", "[a-z]*", "*.go"} {
			entries = append(entries, entryOf(c, g))
			if len(spellings) > 0 {
				entries = append(entries, entryOf(c, spellings[0], g))
			}
		}
		entries = append(entries, entryOf(c, "operand", "*"), entryOf(c, "*", "operand"), entryOf(c, "operand", "oper*"))
		for _, e := range entries {
			eachList(t, builtinRows(), e, counts, func(p pair) {
				var optionSets [][]string
				optionSets = append(optionSets, nil)
				for j := 0; j < min(len(spellings), 3); j++ {
					optionSets = append(optionSets, []string{spellings[j]})
				}
				if len(spellings) >= 2 {
					optionSets = append(optionSets, []string{spellings[0], spellings[1]}, []string{spellings[1], spellings[0]})
				}
				if len(valued) > 0 {
					optionSets = append(optionSets, []string{valued[0] + "=value"}, []string{valued[0], "value"})
				}
				for _, opts := range optionSets {
					for _, operands := range [][]string{nil, {"operand"}, {"operand", "x"}, {"x.go"}, {"operand", "operand"}} {
						vector := append(append(slices.Clone(c.path), opts...), operands...)
						checkVector(t, p, c.tool, vector, longSweep(), counts)
					}
				}
			})
		}
	}
	requireCompared(t, counts, 50000)
}

// helperRow is a supplied row with a helper closure and a root terminator: the case the combined release's note says
// a later row could bring (ADR 0048's third known difference).
func helperRow(term execmatch.Terminator, closure map[string][]string) *execmatch.Row {
	syntax := execmatch.Syntax{Terminator: term, LongEquals: true, Permute: true}
	force := execmatch.Opt{Name: "force", Long: []string{"force"}}
	out := execmatch.Opt{Name: "out", Long: []string{"out"}, Arg: execmatch.ArgRequired}
	return &execmatch.Row{Tool: "tool", Closure: closure, Root: &execmatch.Level{
		Syntax: syntax, Opts: []execmatch.Opt{force, out},
		Subs: map[string]*execmatch.Level{
			"run": {Syntax: syntax, Opts: []execmatch.Opt{force}}, "helper": {Syntax: syntax}, "leaf": {Syntax: syntax},
			"sub": {Syntax: syntax, Subs: map[string]*execmatch.Level{"deep": {Syntax: syntax}}},
		}}}
}

// TestClassHelperClosuresOnSuppliedRows: a supplied row where a subcommand runs others for itself, under each root
// terminator reading and for no closure, one closure and a closure that reaches a second helper.
func TestClassHelperClosuresOnSuppliedRows(t *testing.T) {
	counts := map[string]int{}
	closures := []map[string][]string{nil, {"run": {"helper"}}, {"run": {"helper"}, "helper": {"leaf"}}, {"sub": {"helper", "leaf"}}}
	words := []string{"run", "helper", "leaf", "sub", "deep", "--", "x", "--force", "--out", "v"}
	depth := 2
	if longSweep() {
		depth = 3
	}
	var vectors [][]string
	var grow func(prefix []string)
	grow = func(prefix []string) {
		vectors = append(vectors, slices.Clone(prefix))
		if len(prefix) == depth {
			return
		}
		for _, w := range words {
			grow(append(prefix, w))
		}
	}
	grow(nil)
	entries := []string{"tool run", "tool -- run", "tool run --", "tool run x", "tool run --force", "tool sub deep", "tool sub", "tool", "tool *", "tool run *", "tool helper"}
	contracts := [][]spec{}
	for _, e := range entries {
		for _, l := range lists {
			contracts = append(contracts, []spec{{e, l}})
		}
	}
	contracts = append(contracts,
		[]spec{{"tool run", execmatch.ListAllow}, {"tool helper", execmatch.ListDeny}},
		[]spec{{"tool -- run", execmatch.ListAllow}, {"tool leaf", execmatch.ListAsk}},
		[]spec{{"tool helper", execmatch.ListDeny}, {"tool run", execmatch.ListAllow}},
		[]spec{{"tool", execmatch.ListAllow}, {"tool helper", execmatch.ListDeny}})
	for _, term := range []execmatch.Terminator{execmatch.TerminatorBoth, execmatch.TerminatorCommand, execmatch.TerminatorCommandFlags, execmatch.TerminatorOperands} {
		for ci, closure := range closures {
			s := suppliedRows(helperRow(term, closure))
			for _, specs := range contracts {
				p, ok := newSet(t, s, specs, counts)
				if !ok {
					continue
				}
				for _, v := range vectors {
					for route := 0; route < 4; route++ {
						f := routeFacts("tool", v, route)
						checkPair(t, p, f, counts)
						if longSweep() || ci == 1 {
							for _, pf := range openPrefixes(f) {
								checkPair(t, p, pf, counts)
							}
						}
					}
				}
			}
		}
	}
	requireCompared(t, counts, 100000)
}

// TestClassSeveralEntries: contracts with entries in more than one list for one tool and for two of its commands,
// in both orders, and the same entry in two lists.
func TestClassSeveralEntries(t *testing.T) {
	counts := map[string]int{}
	cs := commands()
	for i, c := range cs {
		if !visited(i, 5) || i+1 >= len(cs) {
			continue
		}
		next := cs[i+1]
		if next.tool != c.tool {
			continue
		}
		e1, e2 := entryOf(c), entryOf(next)
		sets := [][]spec{
			{{e1, execmatch.ListAllow}, {e2, execmatch.ListAllow}},
			{{e1, execmatch.ListAllow}, {e2, execmatch.ListDeny}},
			{{e2, execmatch.ListDeny}, {e1, execmatch.ListAllow}},
			{{e1, execmatch.ListAsk}, {e2, execmatch.ListAllow}},
			{{e1, execmatch.ListAllow}, {e1, execmatch.ListAsk}},
			{{e1, execmatch.ListAllow}, {e1, execmatch.ListDeny}, {e2, execmatch.ListAsk}},
			{{e1, execmatch.ListDeny}, {e1 + " operand", execmatch.ListAllow}},
		}
		if spellings, _ := leafSpellings(t, c); len(spellings) > 0 {
			sets = append(sets, []spec{{e1, execmatch.ListAllow}, {entryOf(c, spellings[0]), execmatch.ListDeny}},
				[]spec{{entryOf(c, spellings[0]), execmatch.ListAllow}, {e1, execmatch.ListAsk}})
		}
		for _, specs := range sets {
			p, ok := newSet(t, builtinRows(), specs, counts)
			if !ok {
				continue
			}
			for _, target := range []command{c, next} {
				for _, tail := range [][]string{nil, {"operand"}, {"--"}, {"--", "operand"}} {
					checkVector(t, p, c.tool, append(slices.Clone(target.path), tail...), longSweep(), counts)
				}
			}
		}
	}
	requireCompared(t, counts, 20000)
}

// TestClassBareLiftingAndImplicitGrants: a bare allow entry that lifts a tool's constraint, before and after the
// constrained one, a bare path that must not lift it, and a tool an implicit grant (the contract's own command) frees.
func TestClassBareLiftingAndImplicitGrants(t *testing.T) {
	counts := map[string]int{}
	for i, c := range commands() {
		if !visited(i, 5) {
			continue
		}
		e := entryOf(c)
		bare, path := c.tool, "/usr/bin/"+c.tool
		type contract struct {
			specs      []spec
			unconstrIt bool
		}
		for _, k := range []contract{
			{specs: []spec{{bare, execmatch.ListAllow}, {e, execmatch.ListAllow}}},
			{specs: []spec{{e, execmatch.ListAllow}, {bare, execmatch.ListAllow}}},
			{specs: []spec{{bare, execmatch.ListAllow}, {e, execmatch.ListDeny}}},
			{specs: []spec{{bare, execmatch.ListAllow}, {e, execmatch.ListAsk}}},
			{specs: []spec{{path, execmatch.ListAllow}, {e, execmatch.ListAllow}}},
			{specs: []spec{{e, execmatch.ListAllow}, {path, execmatch.ListAllow}}},
			{specs: []spec{{e, execmatch.ListAllow}}, unconstrIt: true},
			{specs: []spec{{e, execmatch.ListAllow}, {e + " operand", execmatch.ListDeny}}, unconstrIt: true},
			{specs: []spec{{e, execmatch.ListAllow}, {e, execmatch.ListAsk}}, unconstrIt: true},
		} {
			s := builtinRows()
			if k.unconstrIt {
				s.opts.Unconstrained, s.oldo.Unconstrained = map[string]bool{c.tool: true}, map[string]bool{c.tool: true}
			}
			p, ok := newSet(t, s, k.specs, counts)
			if !ok {
				continue
			}
			for _, tail := range [][]string{nil, {"operand"}, {"--"}, {"--force"}} {
				checkVector(t, p, c.tool, append(slices.Clone(c.path), tail...), longSweep(), counts)
			}
			checkVector(t, p, c.tool, []string{"operand"}, false, counts)
		}
	}
	requireCompared(t, counts, 20000)
}

// TestClassOpenPrefixesOnEveryRoute: the open prefixes of each argument vector on the argv[0], loader and
// interpreter routes too; the matrices cut prefixes on the direct route only.
func TestClassOpenPrefixesOnEveryRoute(t *testing.T) {
	counts := map[string]int{}
	for i, c := range commands() {
		if !visited(i, 5) {
			continue
		}
		entry := entryOf(c)
		for _, e := range []string{entry, entry + " operand", entry + " --"} {
			eachList(t, builtinRows(), e, counts, func(p pair) {
				toks := strings.Fields(strings.TrimPrefix(e, c.tool+" "))
				for at := 0; at <= len(toks); at++ {
					vector := append(slices.Clone(toks[:at]), "--")
					vector = append(vector, toks[at:]...)
					for route := 1; route < 4; route++ {
						f := routeFacts(c.tool, vector, route)
						for _, pf := range openPrefixes(f) {
							checkPair(t, p, pf, counts)
						}
					}
				}
			})
		}
	}
	requireCompared(t, counts, 20000)
}
