// SPDX-License-Identifier: AGPL-3.0-only

package agent_test

import (
	"fmt"
	"math/bits"
	"math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// orderEntries is the vocabulary of the generated contracts: worded and bare allow entries, deny and ask entries, over
// kubectl, k2 (a second name of kubectl's file), git, rm (a core tool, a link to gnurm) and npm. BIN is the fixture's
// folder, for an entry whose command word is a path.
var orderEntries = []struct{ list, entry string }{
	{"allow", "kubectl get"}, {"allow", "kubectl set resources"}, {"allow", "kubectl delete pod *"}, {"allow", "kubectl"},
	{"allow", "BIN/kubectl set"}, {"allow", "k2 get"}, {"allow", "k2 delete"}, {"allow", "k2"},
	{"allow", "git status"}, {"allow", "git push"}, {"allow", "git"}, {"allow", "rm -r"}, {"allow", "rm"},
	{"deny", "kubectl delete"}, {"deny", "kubectl set"}, {"deny", "k2 get"}, {"deny", "git push"}, {"deny", "rm -r"}, {"deny", "npm"},
	{"ask", "kubectl delete"}, {"ask", "git push"}, {"ask", "rm -r"},
}

// orderNames and orderWords make most of the execs asked: every argv of a name and up to three words. git reads a first
// word it does not know as a misspelling, measured against every command it knows, so its execs are a set of their own
// (orderGitWords) that spends those measures on the words its entries and their helpers name.
var (
	orderNames    = []string{"kubectl", "k2", "rm", "npm"}
	orderWords    = []string{"get", "set", "resources", "delete", "pod", "push", "status", "-r"}
	orderGitWords = []string{"push", "status", "stash", "pack-objects", "psuh", "origin", "-r", "get"}
	// orderGitCommands are the words of orderGitWords git knows as commands: only argvs that start with one of them take
	// a third word.
	orderGitCommands = []string{"push", "status", "stash", "pack-objects"}
)

// orderExecs are the argvs every table decides: each of orderNames with up to three of orderWords, and git with up to
// two of orderGitWords, or three after one of orderGitCommands.
func orderExecs() [][]string {
	var execs [][]string
	var words func(prefix, vocabulary []string, left int)
	words = func(prefix, vocabulary []string, left int) {
		execs = append(execs, prefix)
		if left == 0 {
			return
		}
		for _, w := range vocabulary {
			words(append(slices.Clone(prefix), w), vocabulary, left-1)
		}
	}
	for _, n := range orderNames {
		words([]string{n}, orderWords, 3)
	}
	execs = append(execs, []string{"git"})
	for _, w := range orderGitWords {
		left := 1
		if slices.Contains(orderGitCommands, w) {
			left = 2
		}
		words([]string{"git", w}, orderGitWords, left)
	}
	return execs
}

// orderSeed seeds the contracts: a failure names it, and one seed makes the same pairs on every machine.
const orderSeed = 20261219

// orderFamilies is how many base contracts are drawn; each comes with one neighbour per entry it can toggle and one with
// the other command, and every ordered pair within that family is compared: 1- and 2-edit changes.
const orderFamilies = 38

// orderFloor is how often each of Narrowed, Widened and Unchanged must be found among the pairs.
const orderFloor = 300

// orderContract is one generated contract: which entries it holds, and whether its command is kubectl's (an implicit
// grant that keeps kubectl's arguments free).
type orderContract struct {
	kubectlCommand bool
	on             []bool
}

func (c orderContract) text(bin string) string {
	lists := map[string][]string{}
	for i, e := range orderEntries {
		if c.on[i] {
			lists[e.list] = append(lists[e.list], fmt.Sprintf("%q", strings.ReplaceAll(e.entry, "BIN", bin)))
		}
	}
	head := "command: [static-tool]\n"
	if c.kubectlCommand {
		head = "command: [kubectl, get]\n"
	}
	s := "version: 0\nname: p\n" + head + "exec:\n  allow: [" + strings.Join(lists["allow"], ", ") + "]\n"
	for _, l := range []string{"deny", "ask"} {
		if len(lists[l]) > 0 {
			s += "  " + l + ": [" + strings.Join(lists[l], ", ") + "]\n"
		}
	}
	return s
}

// orderFamily draws a base contract and its neighbours: the base with the other command, and the base with each entry
// toggled.
func orderFamily(rng *rand.Rand) []orderContract {
	base := orderContract{kubectlCommand: rng.IntN(5) == 0, on: make([]bool, len(orderEntries))}
	for i := range base.on {
		base.on[i] = rng.IntN(4) == 0
	}
	family := []orderContract{base, {kubectlCommand: !base.kubectlCommand, on: base.on}}
	for i := range orderEntries {
		n := orderContract{kubectlCommand: base.kubectlCommand, on: slices.Clone(base.on)}
		n.on[i] = !n.on[i]
		family = append(family, n)
	}
	return family
}

// orderTable is one compiled contract, the table of its command rules alone (commandRulesOf), and its decision of
// every exec asked (0 deny, 1 ask, 2 allow), made the first time a pair it is in is ordered: a table only ever in pairs
// that cannot be classified is never asked.
type orderTable struct {
	text     string
	rt       *agent.RuleTable
	commands *agent.RuleTable
	err      error
	ranks    []byte
}

var orderRank = map[string]byte{"deny": 0, "ask": 1, "allow": 2}

// commandRulesOf is a table that holds only the fields of the program arguments family's row, which are all that
// family's comparison reads: Compare of two of them orders that family as Compare of the whole tables does (the first
// family checks it), without the work of every other family.
func commandRulesOf(rt *agent.RuleTable) *agent.RuleTable {
	return &agent.RuleTable{ExecCommands: rt.ExecCommands, CoreFiles: rt.CoreFiles}
}

// orderWorker checks families in a fixture of its own, with that fixture's execs (an exec's identity is its file's).
type orderWorker struct {
	h      *agent.CommandOrderHost
	starts []*execmatch.Facts
}

// orderResult is what the pairs of one family found; failure is the first counterexample, "" for none.
type orderResult struct {
	counts                 map[agentdiff.Direction]int
	pairs, skipped, strict int
	compiled, decided      int
	compiling, deciding    time.Duration
	failure                string
}

// TestCommandOrderingAgreesWithTheDecision is the differential test of the program arguments family's ordering
// (agentdiff commands.go): pairs of contracts drawn from a small vocabulary are compiled by the real compiler and
// ordered by agentdiff.Compare, and for every pair it orders, every exec of orderExecs is decided by both tables
// (ExecCommands.Index.Decide): Narrowed means the after-table decides each at least as strictly (allow > ask > deny),
// Widened at least as loosely, Unchanged the same. A pair it cannot classify is not checked: that answer is always safe.
// A counterexample fails the test with both contracts, and so does a direction met too rarely to be proved.
//
// What it cannot reach: it decides complete argv only (no staged read, so the supervisor's args-unreadable refusal is
// invisible), its fixture has no interpreter, no multi-call file and no #! script, so no dispatch, depth or
// 32-interpretation bound is met, and every pair is compiled against the same lookup data (loaders, Rust core tools,
// core files, candidates), so the conditions that compare them are not exercised here. The unit tests in
// pkg/spec/agentdiff cover those by hand-made tables.
//
// The families are drawn before any is checked, and a few workers check them at once, each in its own fixture and each
// taking every n-th family, so one seed checks the same pairs in the same way whichever worker runs first.
func TestCommandOrderingAgreesWithTheDecision(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("compiles about 900 contracts")
	}
	if i := slices.IndexFunc(agentdiff.Rows(), func(r agentdiff.Row) bool { return r.Family == "program arguments" }); i < 0 ||
		!slices.Equal(agentdiff.Rows()[i].Fields, []string{"ExecCommands", "CoreFiles"}) {
		t.Fatal("the program arguments row is gone or holds other fields than ExecCommands and CoreFiles, which commandRulesOf copies")
	}
	started := time.Now()
	rng := rand.New(rand.NewPCG(orderSeed, orderSeed>>1))
	families := make([][]orderContract, orderFamilies)
	for n := range families {
		families[n] = orderFamily(rng)
	}
	execs := orderExecs()
	workers := make([]orderWorker, min(4, runtime.GOMAXPROCS(0)))
	for w := range workers {
		workers[w].h = agent.NewCommandOrderHost(t)
		for _, argv := range execs {
			workers[w].starts = append(workers[w].starts, workers[w].h.Start(t, argv[0], argv[1:]...))
		}
	}
	results := make([]orderResult, len(families))
	var wg sync.WaitGroup
	for w, wk := range workers {
		wg.Go(func() {
			for n := w; n < len(families); n += len(workers) {
				results[n] = wk.check(families[n], execs, n == 0)
			}
		})
	}
	wg.Wait()
	total := orderResult{counts: map[agentdiff.Direction]int{}}
	for _, r := range results {
		if r.failure != "" {
			t.Fatal(r.failure)
		}
		for d, c := range r.counts {
			total.counts[d] += c
		}
		total.pairs += r.pairs
		total.skipped += r.skipped
		total.strict += r.strict
		total.compiled += r.compiled
		total.decided += r.decided
		total.compiling += r.compiling
		total.deciding += r.deciding
	}
	t.Logf("seed %d: %d contracts (%d asked the execs), %d pairs compared (%d with a contract that does not compile), %d execs each; %v; %d exec answers widened under Widened; %v with %d workers (compiling %v, deciding %v, summed over the workers)",
		orderSeed, total.compiled, total.decided, total.pairs, total.skipped, len(execs), total.counts, total.strict,
		time.Since(started).Round(time.Second), len(workers), total.compiling.Round(time.Second), total.deciding.Round(time.Second))
	if total.pairs < 20_000 {
		t.Fatalf("only %d pairs compared, want at least 20000", total.pairs)
	}
	// An ordering that classified nothing would pass every check above: each direction must be met often enough to prove.
	for _, d := range []agentdiff.Direction{agentdiff.Narrowed, agentdiff.Widened, agentdiff.Unchanged} {
		if total.counts[d] < orderFloor {
			t.Errorf("%s %d times, want at least %d", d, total.counts[d], orderFloor)
		}
	}
}

// check compiles a family in the worker's fixture, orders every pair of it, and decides every exec by both tables of
// each pair it orders. whole also orders each pair by the whole tables, which must give the same direction.
func (wk orderWorker) check(family []orderContract, execs [][]string, whole bool) orderResult {
	res := orderResult{counts: map[agentdiff.Direction]int{}}
	tables := make([]*orderTable, len(family))
	at := time.Now()
	for i, c := range family {
		ot := &orderTable{text: c.text(wk.h.Bin())}
		ot.rt, ot.err = wk.h.Compile(ot.text)
		if ot.err == nil {
			ot.commands = commandRulesOf(ot.rt)
		}
		tables[i] = ot
	}
	res.compiled, res.compiling = len(tables), time.Since(at)
	for i, a := range tables {
		for j, b := range tables {
			if i == j {
				continue
			}
			if a.err != nil || b.err != nil {
				res.skipped++
				continue
			}
			res.pairs++
			d := programArguments(a.commands, b.commands)
			if whole {
				if w := programArguments(a.rt, b.rt); w != d {
					res.failure = fmt.Sprintf("program arguments %s of the whole tables, %s of their command rules\nbefore:\n%s\nafter:\n%s", w, d, a.text, b.text)
					return res
				}
			}
			res.counts[d]++
			if d == agentdiff.CannotClassify {
				continue
			}
			at := time.Now()
			before, after := wk.ranks(a), wk.ranks(b)
			res.deciding += time.Since(at)
			for k := range execs {
				x, y := before[k], after[k]
				if d == agentdiff.Narrowed && y > x || d == agentdiff.Widened && y < x || d == agentdiff.Unchanged && y != x {
					res.failure = fmt.Sprintf("seed %d: program arguments %s, but %q is %s before and %s after\nbefore:\n%s\nafter:\n%s",
						orderSeed, d, strings.Join(execs[k], " "), rankWord(x), rankWord(y), a.text, b.text)
					return res
				}
				if d == agentdiff.Widened && y > x {
					res.strict++
				}
			}
		}
	}
	for _, ot := range tables {
		if ot.ranks != nil {
			res.decided++
		}
	}
	return res
}

// ranks is the table's decision of every exec in the worker's fixture.
func (wk orderWorker) ranks(ot *orderTable) []byte {
	if ot.ranks == nil {
		ot.ranks = make([]byte, len(wk.starts))
		for i, f := range wk.starts {
			ot.ranks[i] = orderRank[agent.CommandOutcome(ot.rt, f)]
		}
	}
	return ot.ranks
}

func rankWord(r byte) string {
	for w, v := range orderRank {
		if v == r {
			return w
		}
	}
	return "?"
}

// TestCommandChangesAreOrdered: the program arguments family's direction for each change of agent.CommandChanges,
// which agrees with the change's own exec, and whether the change as a whole is mixed (agentdiff.Fold): one that
// narrows this family and widens another, or that another family cannot order.
func TestCommandChangesAreOrdered(t *testing.T) {
	t.Parallel()
	h := agent.NewCommandOrderHost(t)
	for _, tc := range agent.CommandChanges {
		t.Run(tc.Name, func(t *testing.T) {
			before, after := tc.Contracts()
			a, err := h.Compile(before)
			if err != nil {
				t.Fatal(err)
			}
			b, err := h.Compile(after)
			if err != nil {
				t.Fatal(err)
			}
			d := programArguments(a, b)
			if string(d) != tc.Direction {
				t.Errorf("program arguments %s, want %s", d, tc.Direction)
			}
			x, y := orderRank[tc.Before], orderRank[tc.After]
			if d == agentdiff.Narrowed && y > x || d == agentdiff.Widened && y < x || d == agentdiff.Unchanged && y != x {
				t.Errorf("program arguments %s, but %q is %s before and %s after", d, strings.Join(tc.Argv, " "), tc.Before, tc.After)
			}
			rows := agentdiff.Compare(a, b)
			if overall, _ := agentdiff.Fold(rows); (overall == agentdiff.OverallMixed) != tc.Mixed {
				t.Errorf("the change is %s (%+v), want mixed %v", overall, rows, tc.Mixed)
			}
		})
	}
}

// coreOrderAllow and coreOrderDeny are the entries TestCoreToolOrderingAgreesWithTheDecision toggles, beside bash: names
// of the one core tools file (a prefixed one, one with words, the file's own, which grants it whole), jq, a program of
// its own, and a deny entry for one of the file's tools. WHOLE/ is a directory entry whose folder holds a hard link of
// the file, on the layout that has one.
var (
	coreOrderAllow = []string{"ls", "cat", `"cat -n"`, "rm", "uutils-ls", "coreutils", "jq", `"WHOLE/"`}
	coreOrderDeny  = []string{`"rm -r"`}
)

// coreOrderStarts are the starts every table decides: each name on the PATH under its own name with a few words, a name
// under another tool's argv[0], the file's own name with a tool in argv[1], and a link that is no tool.
func coreOrderStarts(t *testing.T, h *agent.CoreOrderHost) []*execmatch.Facts {
	var starts []*execmatch.Facts
	for _, name := range []string{"ls", "cat", "rm", "env", "uutils-ls", "x", "jq"} {
		for _, words := range [][]string{nil, {"-n"}, {"-n", "f"}, {"-r", "t"}} {
			starts = append(starts, h.Start(t, name, append([]string{name}, words...)...))
		}
	}
	for _, c := range []struct {
		name string
		argv []string
	}{
		{"ls", []string{"cat", "-n"}}, {"ls", []string{"rm", "-r", "t"}}, {"cat", []string{"ls"}}, {"rm", []string{"ls", "-r", "t"}},
		{"ls", []string{"", "-l"}}, {"coreutils", []string{"coreutils", "ls"}}, {"coreutils", []string{"coreutils", "rm", "-r", "t"}},
		{"coreutils", []string{"coreutils", "cat", "-n"}}, {"x", []string{"ls", "-l"}},
	} {
		starts = append(starts, h.Start(t, c.name, c.argv...))
	}
	return starts
}

// TestCoreToolOrderingAgreesWithTheDecision is TestCommandOrderingAgreesWithTheDecision for the names a core tools file
// of one program is held to (ADR 0174 D18 and D23; agentdiff coresAtMost): every contract over a small set of entries is
// compiled by the real compiler on a machine whose core tools are one file, in each of three layouts, every ordered pair
// of them is ordered by the program arguments family, and for each pair it orders, every start is decided by both
// tables: after Narrowed none is decided more loosely, after Widened none more strictly, after Unchanged none
// differently. A change of the names alone must be ordered, each way, often enough to prove something. With -short it
// compares only changes of one or two entries.
func TestCoreToolOrderingAgreesWithTheDecision(t *testing.T) {
	for _, layout := range []string{agent.CoreLayoutUbuntu, agent.CoreLayoutNixRust, agent.CoreLayoutGNU} {
		t.Run(layout, func(t *testing.T) {
			h := agent.NewCoreOrderHost(t, layout)
			allow := coreOrderAllow
			if h.WholeDir() == "" {
				allow = allow[:len(allow)-1]
			}
			starts := coreOrderStarts(t, h)
			var tables []coreOrderTable
			for bits := range 1 << (len(allow) + len(coreOrderDeny)) {
				entries := []string{"bash"}
				for i, e := range allow {
					if bits&(1<<i) != 0 {
						entries = append(entries, strings.ReplaceAll(e, "WHOLE", h.WholeDir()))
					}
				}
				text := "version: 0\nname: p\ncommand: [static-tool]\nexec:\n  allow: [" + strings.Join(entries, ", ") + "]\n"
				if bits&(1<<len(allow)) != 0 {
					text += "  deny: [" + strings.Join(coreOrderDeny, ", ") + "]\n"
				}
				rt, err := h.Compile(text)
				if err != nil {
					t.Fatalf("%v\n%s", err, text)
				}
				ranks := make([]byte, len(starts))
				for i, f := range starts {
					ranks[i] = orderRank[agent.CommandOutcome(rt, f)]
				}
				tables = append(tables, coreOrderTable{text, commandRulesOf(rt), ranks})
			}
			// The tables are only read from here on, so a few workers order the pairs at once, each taking every n-th first table.
			results := make([]coreOrderResult, 8)
			var wg sync.WaitGroup
			for w := range results {
				wg.Go(func() { results[w] = orderCorePairs(tables, starts, w, len(results)) })
			}
			wg.Wait()
			counts := map[agentdiff.Direction]int{}
			strict, pairs := 0, 0
			for _, r := range results {
				if r.failure != "" {
					t.Fatal(r.failure)
				}
				for d, n := range r.counts {
					counts[d] += n
				}
				strict += r.strict
				pairs += r.pairs
			}
			t.Logf("%d contracts, %d starts, %d ordered pairs: %v; %d answers moved under an ordered change", len(tables), len(starts),
				pairs, counts, strict)
			for _, d := range []agentdiff.Direction{agentdiff.Narrowed, agentdiff.Widened} {
				if counts[d] == 0 {
					t.Errorf("no pair was %s: the comparison orders no change of a core file's names here", d)
				}
			}
			if strict == 0 {
				t.Error("no answer moved under an ordered change: the starts test nothing")
			}
		})
	}
}

// coreOrderTable is one contract of TestCoreToolOrderingAgreesWithTheDecision, its command rules and its decision of each start.
type coreOrderTable struct {
	text  string
	rt    *agent.RuleTable
	ranks []byte
}

// coreOrderResult is what one worker of that test found: failure is the first pair ordered against the decision.
type coreOrderResult struct {
	counts        map[agentdiff.Direction]int
	pairs, strict int
	failure       string
}

// orderCorePairs orders the pairs whose first table is every of-th one from first, and holds each order to the decisions
// of both tables.
func orderCorePairs(tables []coreOrderTable, starts []*execmatch.Facts, first, of int) coreOrderResult {
	res := coreOrderResult{counts: map[agentdiff.Direction]int{}}
	for i := first; i < len(tables); i += of {
		a := tables[i]
		for j, b := range tables {
			// A table's index is the set of its entries.
			if i == j || testing.Short() && bits.OnesCount(uint(i^j)) > 2 {
				continue
			}
			d := programArguments(a.rt, b.rt)
			res.pairs++
			res.counts[d]++
			if d == agentdiff.CannotClassify {
				continue
			}
			for k, f := range starts {
				x, y := a.ranks[k], b.ranks[k]
				if d == agentdiff.Narrowed && y > x || d == agentdiff.Widened && y < x || d == agentdiff.Unchanged && y != x {
					res.failure = fmt.Sprintf("program arguments %s, but %s as %q is %s before and %s after\nbefore:\n%s\nafter:\n%s",
						d, f.Path, f.Argv, rankWord(x), rankWord(y), a.text, b.text)
					return res
				}
				if d != agentdiff.Unchanged && x != y {
					res.strict++
				}
			}
		}
	}
	return res
}

// TestAProgramAddedBesideACoreFileIsWidened: where a contract's only command rule is the name rule of the core tools'
// one file, as nearly every allow list on Ubuntu 25.10 and later has it, adding a program of its own changes no command
// rule: the program arguments family is Unchanged, and the change as a whole is Widened, not Mixed, so its undo narrows
// and asks nothing. Before the rules comparison left such a reading out, the new entry's file, read as its tool, counted
// as a narrowing of the command rules.
func TestAProgramAddedBesideACoreFileIsWidened(t *testing.T) {
	for _, layout := range []string{agent.CoreLayoutUbuntu, agent.CoreLayoutNixRust, agent.CoreLayoutGNU} {
		t.Run(layout, func(t *testing.T) {
			h := agent.NewCoreOrderHost(t, layout)
			const head = "version: 0\nname: p\ncommand: [static-tool]\nexec:\n  allow: "
			before, err := h.Compile(head + "[bash, ls, cat]\n")
			if err != nil {
				t.Fatal(err)
			}
			after, err := h.Compile(head + "[bash, ls, cat, jq]\n")
			if err != nil {
				t.Fatal(err)
			}
			if !before.ExecCommands.OnlyCoreToolNames() || !after.ExecCommands.OnlyCoreToolNames() {
				t.Fatal("the fixture's allow list does not have the core-tool name rule as its only command rule")
			}
			if d := programArguments(before, after); d != agentdiff.Unchanged {
				t.Errorf("program arguments %s for a program added, want %s", d, agentdiff.Unchanged)
			}
			if overall, _ := agentdiff.Fold(agentdiff.Compare(before, after)); overall != agentdiff.OverallWidens {
				t.Errorf("the change is %s, want %s", overall, agentdiff.OverallWidens)
			}
			if overall, _ := agentdiff.Fold(agentdiff.Compare(after, before)); overall != agentdiff.OverallNarrows {
				t.Errorf("its undo is %s, want %s", overall, agentdiff.OverallNarrows)
			}
		})
	}
}

// lastEntryRules are the exec sections TestTheLastProgramThatLeavesNarrows puts beside the allow list.
var lastEntryRules = []string{"", "  deny: [\"rm -r\"]\n", "  ask: [\"rm -r\"]\n", "  deny: [\"rm -r\"]\n  ask: [\"jq x\"]\n"}

// compileList compiles an allow list and the other exec rules beside it.
func compileList(t *testing.T, h *agent.CoreOrderHost, allow, rules string) *agent.RuleTable {
	t.Helper()
	rt, err := h.Compile("version: 0\nname: p\ncommand: [static-tool]\nexec:\n  allow: [" + allow + "]\n" + rules)
	if err != nil {
		t.Fatal(err)
	}
	return rt
}

// TestTheLastProgramThatLeavesNarrows: an allow list that loses its last entry refuses that program, so it allows no
// argument of it: the change narrows where the entry is a core tool held to its name, with other command rules beside
// it or none, and its undo widens and names the tool. An entry with words is not ordered: the contract's own command
// may start under any name, and the entry could refuse it one.
func TestTheLastProgramThatLeavesNarrows(t *testing.T) {
	for _, layout := range []string{agent.CoreLayoutUbuntu, agent.CoreLayoutNixRust, agent.CoreLayoutGNU} {
		h := agent.NewCoreOrderHost(t, layout)
		for _, rules := range lastEntryRules {
			for _, tc := range []struct {
				allow          string
				narrows, names bool
			}{{"cat", true, true}, {"coreutils", true, true}, {"jq", true, false}, {`"cat -n"`, false, false}, {`"jq x"`, false, false}} {
				t.Run(layout+"/"+tc.allow+"/"+rules, func(t *testing.T) {
					before, after := compileList(t, h, tc.allow, rules), compileList(t, h, "", rules)
					there, back := agentdiff.Compare(before, after), agentdiff.Compare(after, before)
					want, wantBack := agentdiff.OverallNarrows, agentdiff.OverallWidens
					if !tc.narrows {
						want, wantBack = agentdiff.OverallMixed, agentdiff.OverallMixed
					}
					if got, why := agentdiff.Fold(there); got != want {
						t.Errorf("the last entry left: %s %v, want %s", got, why, want)
					}
					if got, why := agentdiff.Fold(back); got != wantBack {
						t.Errorf("the entry came back: %s %v, want %s", got, why, wantBack)
					}
					named := false
					for _, r := range back {
						named = named || r.Family == "program arguments" && strings.HasPrefix(strings.Join(r.NewlyAllowed, ""), "Start ")
					}
					if named != tc.names {
						t.Errorf("the undo names the core tool: %v, want %v: %+v", named, tc.names, back)
					}
				})
			}
		}
	}
}

// TestProgramListsAgreeWithTheDecision holds the two program families together to the decision of a start, over every
// pair of small allow lists, the empty one among them, with deny and ask entries and without: a start is refused where
// no row grants its file, and decided by the command rules otherwise. A change both families order as narrowing or
// unchanged lets no start through more.
func TestProgramListsAgreeWithTheDecision(t *testing.T) {
	allow := []string{`"cat -n"`, "cat", "jq", "coreutils"}
	for _, layout := range []string{agent.CoreLayoutUbuntu, agent.CoreLayoutNixRust, agent.CoreLayoutGNU} {
		t.Run(layout, func(t *testing.T) {
			h := agent.NewCoreOrderHost(t, layout)
			starts := coreOrderStarts(t, h)
			// The contract's own command starts under every list, and under a name of the caller's choice.
			command := compileList(t, h, "", "").Exec[0]
			for _, name := range []string{"static-tool", "cat", "jq", "rm"} {
				var st syscall.Stat_t
				if err := syscall.Stat(command.Resolved, &st); err != nil {
					t.Fatal(err)
				}
				f := h.Start(t, "jq", name, "-r", "x")
				f.Requested, f.Path, f.Image = command.Path, command.Path, command.Basename
				f.ID = execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino} //nolint:unconvert // Dev's type differs by platform
				starts = append(starts, f)
			}
			type table struct {
				rt    *agent.RuleTable
				ranks []byte
			}
			var tables []table
			for _, rules := range lastEntryRules {
				for set := range 1 << len(allow) {
					var entries []string
					for i, e := range allow {
						if set&(1<<i) != 0 {
							entries = append(entries, e)
						}
					}
					tb := table{rt: compileList(t, h, strings.Join(entries, ", "), rules)}
					granted := map[execmatch.ID]bool{}
					for _, r := range tb.rt.Exec {
						var st syscall.Stat_t
						if err := syscall.Stat(r.Resolved, &st); err != nil {
							t.Fatal(err)
						}
						granted[execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino}] = true //nolint:unconvert // Dev's type differs by platform
					}
					for _, f := range starts {
						rank := orderRank["deny"]
						if granted[f.ID] {
							rank = orderRank[agent.CommandOutcome(tb.rt, f)]
						}
						tb.ranks = append(tb.ranks, rank)
					}
					tables = append(tables, tb)
				}
			}
			narrowed, stricter := 0, 0
			for _, a := range tables {
				for _, b := range tables {
					if d, _ := agentdiff.Fold(agentdiff.Compare(a.rt, b.rt)); d != agentdiff.OverallNarrows {
						continue
					}
					narrowed++
					for k, f := range starts {
						if b.ranks[k] > a.ranks[k] {
							t.Fatalf("called narrowing, but %s as %q is %s before and %s after\nbefore: %+v\nafter: %+v", f.Path, f.Argv,
								rankWord(a.ranks[k]), rankWord(b.ranks[k]), a.rt.Contract.Exec, b.rt.Contract.Exec)
						}
						if b.ranks[k] < a.ranks[k] {
							stricter++
						}
					}
				}
			}
			t.Logf("%d tables, %d narrowing pairs, %d answers stricter", len(tables), narrowed, stricter)
			if narrowed <= len(tables) || stricter == 0 {
				t.Error("the property is vacuous")
			}
		})
	}
}

// programArguments is the program arguments family's direction for a change from a to b; the test checks first that
// Compare has the row.
func programArguments(a, b *agent.RuleTable) agentdiff.Direction {
	for _, r := range agentdiff.Compare(a, b) {
		if r.Family == "program arguments" {
			return r.Direction
		}
	}
	return agentdiff.CannotClassify
}
