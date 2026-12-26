// SPDX-License-Identifier: AGPL-3.0-only

package decide_test

import (
	"math/bits"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/policy/decide"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// Write entries, approval scopes and refusals over one small project, and the decider's answer at every place in it.
// The project holds the names compile refuses to write or read, once in a folder and once in a folder inside that, and
// app/.vscode is a link to a link, so the refusal of its files lies in another folder an entry can name, and so does a
// link on the way there.

// universeFiles is the project (placesProject).
var universeFiles = []string{"keep/f", "app/.vscode -> ../links/code", "links/code -> ../settings/code", "settings/code/tasks.json", "settings/code/sub/f", "settings/f", "app/.bashrc", "app/.env",
	"app/src/f", "app/sub/.env", "app/sub/.bashrc", "app/sub/f", "docs/key", "docs/f"}

// universePlaces are the places asked about: each of the project's, by its resolved path, and names that are not there.
var universePlaces = []string{"keep", "keep/f", "app", "app/.vscode", "app/.bashrc", "app/.env", "app/.env.local", "app/new", "app/src", "app/src/f",
	"app/src/new", "app/sub", "app/sub/.env", "app/sub/.env.local", "app/sub/.bashrc", "app/sub/f", "app/sub/new", "docs", "docs/key", "docs/f", "docs/.env", "settings",
	"settings/f", "settings/code", "settings/code/tasks.json", "settings/code/new", "settings/new", "settings/code/sub", "settings/code/sub/f", "links", "links/code"}

// universeEntries are the entries a contract of the universe can have, one bit each, and the modes of fs.reads.
var (
	universeEntries = []struct{ list, entry string }{
		{"write", "./app/"}, {"write", "./app/sub/"}, {"write", "./docs/"}, {"write", "./settings/"},
		{"ask", "./app/"}, {"ask", "./links/"}, {"ask", "./settings/"}, {"ask", "./settings/code/sub/"},
		{"deny_read", "./docs/key"}, {"deny_write", "./app/src/"},
	}
	universeReads = []string{"auto", "held", "direct"}
)

// universeContract is the number of a contract: the entries it has and its mode of fs.reads.
type universeContract struct{ entries, reads int }

func (c universeContract) fs() string {
	lists := map[string][]string{"write": {"./keep/"}}
	for i, e := range universeEntries {
		if c.entries&(1<<i) != 0 {
			lists[e.list] = append(lists[e.list], e.entry)
		}
	}
	out := "reads: " + universeReads[c.reads]
	for _, list := range []string{"write", "ask", "deny_read", "deny_write"} {
		if len(lists[list]) > 0 {
			out += ", " + list + ": [" + strings.Join(lists[list], ", ") + "]"
		}
	}
	return out
}

// universeTable is a compiled contract and how much it lets through of each action, in the order of universeAnswers.
type universeTable struct {
	rt      *agent.RuleTable
	answers []int
}

// universeActions are the actions asked about at a place. The last two are the questions of a run at tier landlock.
var universeActions = []string{"read", "write", "delete", "make a folder", "attributes", "move away", "move here", "link here", "ask about a write", "ask about a move"}

func universeAnswers(rt *agent.RuleTable, root string) []int {
	out := make([]int, 0, len(composedTiers)*len(universePlaces)*len(universeActions))
	for _, tier := range composedTiers {
		for _, name := range universePlaces {
			p, spare := filepath.Join(root, name), filepath.Join(root, "keep/spare")
			for _, a := range []agent.Action{{Kind: agent.ActionFSRead, Path: p}, {Kind: agent.ActionFSWrite, Path: p}, {Kind: agent.ActionFSDelete, Path: p},
				{Kind: agent.ActionFSMkdir, Path: p}, {Kind: agent.ActionFSAttr, Path: p}, {Kind: agent.ActionFSRename, Path: p, DestPath: p + ".away"},
				{Kind: agent.ActionFSRename, Path: spare, DestPath: p}, {Kind: agent.ActionFSLink, Path: spare, DestPath: p}} {
				out = append(out, rank(agent.Action{}, decide.Evaluate(rt, a, tier)))
			}
			for _, above := range []bool{false, true} {
				asked := 0
				if tier == backend.TierLandlock && asksAboutWrite(rt, p, above) {
					asked = 1
				}
				out = append(out, asked)
			}
		}
	}
	return out
}

func compileUniverse(t *testing.T, root string, c universeContract) universeTable {
	rt := builtinTable(t, root, c.fs())
	return universeTable{rt: rt, answers: universeAnswers(rt, root)}
}

// universeLooser is the first answer of b that lets more through than a's, "" when there is none.
func universeLooser(a, b universeTable) string {
	for i := range a.answers {
		if b.answers[i] <= a.answers[i] {
			continue
		}
		perTier := len(universePlaces) * len(universeActions)
		return universeActions[i%len(universeActions)] + " " + universePlaces[i%perTier/len(universeActions)] + " at " + string(composedTiers[i/perTier])
	}
	return ""
}

// universePool is every set of entries with fs.reads: auto, and with the two other modes the sets that have none of
// the three entries fewWithReads: reads meet refusals the same way with them.
func universePool() []universeContract {
	fewWithReads := []struct{ list, entry string }{{"write", "./app/sub/"}, {"ask", "./links/"}, {"ask", "./settings/code/sub/"}}
	few := 0
	for i, e := range universeEntries {
		if slices.Contains(fewWithReads, e) {
			few |= 1 << i
		}
	}
	var pool []universeContract
	for entries := range 1 << len(universeEntries) {
		pool = append(pool, universeContract{entries, 0})
		if entries&few == 0 {
			pool = append(pool, universeContract{entries, 1}, universeContract{entries, 2})
		}
	}
	return pool
}

// TestAgentdiffAgreesWithTheDecisionAtEveryPlace holds the comparison to the decider over every ordered pair of close
// contracts of universePool: at most three entries apart, or one where fs.reads changes too. A pair it calls narrowing,
// or no change at all, lets nothing more through at any place, whether the agent may do it or a person is asked. Each
// contract is compiled once, because go keeps a line for every file a cached test looks at.
func TestAgentdiffAgreesWithTheDecisionAtEveryPlace(t *testing.T) {
	t.Parallel()
	apart, wantPairs := 3, 200_000
	if shortRounds() {
		apart, wantPairs = 1, 10_000
	}
	pool := universePool()
	root := placesProject(t, universeFiles...)
	tables := make([]universeTable, len(pool))
	inParts(t, len(pool), func(*testing.T) string { return root }, func(t *testing.T, root string, i int) {
		tables[i] = compileUniverse(t, root, pool[i])
	})
	type pair struct {
		before, after                       int
		narrows, askRefusalGone, nestedGone bool
	}
	var all []pair
	for i, a := range pool {
		for j, b := range pool {
			d := bits.OnesCount(uint(a.entries ^ b.entries))
			if i != j && (d <= 1 || d <= apart && a.reads == b.reads) {
				all = append(all, pair{before: i, after: j})
			}
		}
	}
	pairs := len(all)
	if pairs < wantPairs {
		t.Fatalf("%d pairs, want at least %d", pairs, wantPairs)
	}
	inParts(t, pairs, func(*testing.T) string { return root }, func(t *testing.T, _ string, i int) {
		p := &all[i]
		a, b := tables[p.before], tables[p.after]
		got, why := agentdiff.Fold(agentdiff.Compare(a.rt, b.rt))
		if got != agentdiff.OverallNarrows {
			return
		}
		p.narrows = true
		p.askRefusalGone = len(b.rt.AskDenyWrite) < len(a.rt.AskDenyWrite)
		p.nestedGone = len(b.rt.Reads.Nested) < len(a.rt.Reads.Nested)
		if looser := universeLooser(a, b); looser != "" {
			t.Fatalf("the comparison calls it narrowing (%v), and the decider lets more through: %s\nbefore: %s\nafter: %s", why, looser, pool[p.before].fs(), pool[p.after].fs())
		}
	})
	narrows, asks, nested := 0, 0, 0
	for _, p := range all {
		if p.narrows {
			narrows++
		}
		if p.askRefusalGone {
			asks++
		}
		if p.nestedGone {
			nested++
		}
	}
	t.Logf("%d pairs, %d called narrowing: %d with fewer refusals in approval scopes, %d with fewer read refusals inside write entries", pairs, narrows, asks, nested)
	// A refusal whose held names change with a scope reads as unknown, so few of the pairs that lose one narrow.
	if narrows < pairs/50 || asks < pairs/2000 || nested < pairs/200 {
		t.Error("the property is vacuous")
	}
}

// FuzzAgentdiffAgreesWithTheDecisionAtEveryPlace is the same property over the contracts a fuzzer picks.
func FuzzAgentdiffAgreesWithTheDecisionAtEveryPlace(f *testing.F) {
	f.Add(uint16(0b10000), uint16(0), uint8(0), uint8(0))               // ./app/ leaves fs.ask
	f.Add(uint16(0b110000), uint16(0b100000), uint8(0), uint8(0))       // and ./links/ stays
	f.Add(uint16(0b100000100), uint16(0b100000000), uint8(2), uint8(2)) // ./docs/ leaves fs.write around a refused read
	root := placesProject(f, universeFiles...)
	f.Fuzz(func(t *testing.T, before, after uint16, readsBefore, readsAfter uint8) {
		contract := func(entries uint16, reads uint8) universeContract {
			return universeContract{int(entries) % (1 << len(universeEntries)), int(reads) % len(universeReads)}
		}
		from, to := contract(before, readsBefore), contract(after, readsAfter)
		a, b := compileUniverse(t, root, from), compileUniverse(t, root, to)
		if got, why := agentdiff.Fold(agentdiff.Compare(a.rt, b.rt)); got == agentdiff.OverallNarrows {
			if looser := universeLooser(a, b); looser != "" {
				t.Fatalf("the comparison calls it narrowing (%v), and the decider lets more through: %s\nbefore: %s\nafter: %s", why, looser, from.fs(), to.fs())
			}
		}
	})
}

// TestTheUniverseHoldsWhatItIsFor: the contracts of the universe have the rows the comparison is held to: refusals in
// write entries and in approval scopes, one that a link leads into another folder, and read refusals inside write entries.
func TestTheUniverseHoldsWhatItIsFor(t *testing.T) {
	root := placesProject(t, universeFiles...)
	all := universeContract{entries: 1<<len(universeEntries) - 1}
	rt := builtinTable(t, root, all.fs())
	places := func(rows []agent.FSRule) []string {
		var out []string
		for _, r := range rows {
			out = append(out, strings.TrimPrefix(r.Resolved, root+"/"))
		}
		return out
	}
	for _, list := range []struct {
		name string
		rows []agent.FSRule
	}{{"DenyWrite", rt.DenyWrite}, {"AskDenyWrite", rt.AskDenyWrite}} {
		for _, want := range []string{"settings/code", "app/.bashrc"} {
			if got := places(list.rows); !slices.Contains(got, want) {
				t.Errorf("%s has no row for %s: %q", list.name, want, got)
			}
		}
	}
	if !slices.ContainsFunc(rt.AskDenyWrite, func(r agent.FSRule) bool {
		return slices.ContainsFunc(r.Names, func(n agent.HeldName) bool { return n.Path == filepath.Join(root, "links/code") })
	}) {
		t.Error("no refusal in an approval scope holds the link on its way")
	}
	if len(rt.Reads.Nested) == 0 {
		t.Error("no read refusal lies inside a write entry")
	}
}
