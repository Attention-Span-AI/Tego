// SPDX-License-Identifier: AGPL-3.0-only

package decide_test

import (
	"fmt"
	"maps"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/policy/decide"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// A change can narrow every family and still widen what a run may do, because a grant meets another family's refusal
// (agentdiff's package comment). This holds the comparison to the composed table: composedWidening decides every cell of
// the probe space two tables name, as compile --test does a row (decide.Evaluate, at each tier), and reports a cell
// that goes from refused or asked to allowed. A change the comparison folds to narrows must have none.

var composedTiers = []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM}

// composedProbes is the probe space of two tables: each place a rule names (a file or folder, with a file in it and a
// name to be made in it, read and written), each home file a built-in row guards, every destination host with every
// port either table names, every program either table grants, and the command lines the caller adds.
func composedProbes(a, b *agent.RuleTable, argvs [][]string) []agent.Action {
	var out []agent.Action
	places := map[string]bool{}
	for _, t := range []*agent.RuleTable{a, b} {
		for _, rows := range [][]agent.FSRule{t.FS, t.FSAsk, t.DenyWrite, t.AskDenyWrite} {
			for _, r := range rows {
				for _, p := range []string{r.Path, r.Resolved} {
					if p != "" && !strings.ContainsAny(p, "*?[") {
						places[p] = true
					}
				}
			}
		}
	}
	for _, p := range slices.Sorted(maps.Keys(places)) {
		for _, q := range []string{p, p + "/f", p + "/new"} {
			out = append(out, agent.Action{Kind: agent.ActionFSRead, Path: q}, agent.Action{Kind: agent.ActionFSWrite, Path: q})
		}
	}
	hosts, ports := map[string]bool{}, map[int]bool{}
	progs := map[string]bool{}
	for _, t := range []*agent.RuleTable{a, b} {
		for _, rows := range [][]agent.NetRule{t.Net, t.NetAsk} {
			for _, r := range rows {
				if r.Proto == "unix" {
					continue
				}
				for _, ip := range r.IPs {
					hosts[ip.String()] = true
				}
				if r.Host != "" {
					hosts[r.Host] = true
				}
				ports[r.Port] = true
			}
		}
		for _, r := range t.Exec {
			progs[r.Path] = true
		}
	}
	for _, h := range slices.Sorted(maps.Keys(hosts)) {
		for _, port := range slices.Sorted(maps.Keys(ports)) {
			out = append(out, agent.Action{Kind: agent.ActionNetConnect, Host: h, Port: port, Proto: "tcp"})
		}
	}
	for _, p := range slices.Sorted(maps.Keys(progs)) {
		out = append(out, agent.Action{Kind: agent.ActionExec, Path: p, Argv: []string{filepath.Base(p)}})
		for _, argv := range argvs {
			if argv[0] == filepath.Base(p) {
				out = append(out, agent.Action{Kind: agent.ActionExec, Path: p, Argv: argv})
			}
		}
	}
	return out
}

// composedWidening names every cell of the probe space the second table lets through more than the first, at any tier.
func composedWidening(root string, a, b *agent.RuleTable, argvs [][]string) []string {
	var out []string
	for _, p := range composedProbes(a, b, argvs) {
		for _, tier := range composedTiers {
			before, after := decide.Evaluate(a, p, tier), decide.Evaluate(b, p, tier)
			if rank(p, after) > rank(p, before) {
				what := strings.TrimPrefix(p.Path+p.Host, root)
				if p.Port != 0 {
					what += fmt.Sprintf(":%d", p.Port)
				}
				if len(p.Argv) > 1 {
					what += " " + strings.Join(p.Argv[1:], " ")
				}
				out = append(out, fmt.Sprintf("%s %s at %s: %s -> %s (%s)", p.Kind, what, tier, before.Verdict, after.Verdict, after.Rule))
			}
		}
	}
	return out
}

// composedProject is propertyProject with the shell startup files a built-in refusal holds beneath a write entry.
func composedProject(t *testing.T) string {
	t.Helper()
	root := propertyProject(t)
	for _, f := range []string{"a/.bashrc", "a/.profile", "a/x/.bashrc"} {
		if err := os.WriteFile(filepath.Join(root, f), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func composedYAML(sections ...string) string {
	return "version: 0\nname: comp\ncommand: [sh]\ntier: landlock\n" + strings.Join(sections, "")
}

// The pairs where one family's change meets another family's rows. widens says the composed table lets a cell through
// more (the case then holds the comparison to something); the direction the comparison gives may be widens or mixed,
// never narrows.
func TestAgentdiffComposedPairs(t *testing.T) {
	base := "exec:\n  allow: [sh, cat, ls]\nnet:\n  allow: [192.0.2.9:443]\n"
	for _, tc := range []struct {
		name          string
		before, after string
		argvs         [][]string
		widens        bool
	}{
		{"a folder written, then one shell startup file of it (the built-in refusal lifted)",
			composedYAML(base, "fs:\n  write: [./a/]\n"), composedYAML(base, "fs:\n  write: [./a/.bashrc]\n"), nil, true},
		{"a write entry naming a built-in target in place of the folder beside it",
			composedYAML(base, "fs:\n  write: [./a/, ./b/]\n"), composedYAML(base, "fs:\n  write: [./a/.profile, ./b/]\n"), nil, true},
		{"a narrower write set beside a removed deny_write entry",
			composedYAML(base, "fs:\n  write: [./a/, ./b/]\n  deny_write: [./a/x/]\n"), composedYAML(base, "fs:\n  write: [./a/]\n"), nil, true},
		{"an exec allow narrowed while a command rule is lifted",
			composedYAML("exec:\n  allow: [sh, cat, ls]\n  deny: [cat /etc/shadow]\nnet:\n  allow: [192.0.2.9:443]\n"),
			composedYAML("exec:\n  allow: [sh, cat]\nnet:\n  allow: [192.0.2.9:443]\n"), [][]string{{"cat", "/etc/shadow"}}, true},
		{"a network host removed while a port widens",
			composedYAML("exec:\n  allow: [sh]\nnet:\n  allow: [192.0.2.1:443, 192.0.2.2:443]\n"),
			composedYAML("exec:\n  allow: [sh]\nnet:\n  allow: [192.0.2.1:443, 192.0.2.1:80]\n"), nil, true},
		{"an approval entry turned into a write entry",
			composedYAML(base, "fs:\n  ask: [./a/]\n"), composedYAML(base, "fs:\n  write: [./a/]\n"), nil, true},
		{"an approval entry turned into a narrower write entry",
			composedYAML(base, "fs:\n  ask: [./a/]\n"), composedYAML(base, "fs:\n  write: [./a/x/]\n"), nil, true},
		{"a write entry narrowed to a folder beside a refused read",
			composedYAML(base, "fs:\n  write: [./a/]\n  deny_read: [./a/x/]\n"), composedYAML(base, "fs:\n  write: [./a/y/]\n  deny_read: [./a/x/]\n"), nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := composedProject(t)
			a, errA := compilePropertyErr(t, root, tc.before)
			b, errB := compilePropertyErr(t, root, tc.after)
			if errA != nil || errB != nil {
				t.Fatalf("a contract does not compile: before %v, after %v", errA, errB)
			}
			got, why := agentdiff.Fold(agentdiff.Compare(a, b))
			cells := composedWidening(root, a, b, tc.argvs)
			t.Logf("direction %s %v; composed check: %d cells widen %v", got, why, len(cells), cells)
			if (len(cells) > 0) != tc.widens {
				t.Errorf("the composed check finds %d widened cells, want that to be %v: the case no longer holds what it was written for", len(cells), tc.widens)
			}
			if len(cells) > 0 && got == agentdiff.OverallNarrows {
				t.Errorf("the comparison folds the change to narrows %v, and the composed table lets through: %v", why, cells)
			}
		})
	}
}

// The extra entries of the composed property: shell startup files a built-in refusal holds (a write entry naming one
// lifts the refusal), and command rules that the exec allow list meets.
var (
	composedStartupFiles = []string{"./a/.bashrc", "./a/.profile", "./a/x/.bashrc"}
	composedCommands     = []string{"cat /etc/shadow", "ls -R"}
	composedArgvs        = [][]string{{"cat", "/etc/shadow"}, {"ls", "-R"}, {"cat", "-n"}}
)

// composedStart is a random contract of the property test with some of the extra entries.
func composedStart(r *rand.Rand) propertyEntries {
	e := randomEntries(r)
	e.write = append(slices.Clone(e.write), pick(r, composedStartupFiles)...)
	e.execDeny = pick(r, composedCommands)
	return e
}

// composedEdit is the property test's own edit of a contract, and half the time one of the extra entries put in or
// taken out.
func composedEdit(r *rand.Rand, before propertyEntries) propertyEntries {
	after := before.edited(r)
	if r.Intn(2) == 0 {
		return after
	}
	list, entries := &after.write, composedStartupFiles
	if r.Intn(2) == 0 {
		list, entries = &after.execDeny, composedCommands
	}
	entry := entries[r.Intn(len(entries))]
	if i := slices.Index(*list, entry); i >= 0 {
		*list = slices.Delete(slices.Clone(*list), i, i+1)
	} else {
		*list = append(slices.Clone(*list), entry)
	}
	return after
}

// composedRun makes walks of random contracts (propertyWalk) and returns, for the direction fold gives each pair of
// them, the pairs where the composed check finds a widened cell and fold says narrows (or no change): each as the two
// contracts and the cells.
func composedRun(t *testing.T, seed int64, walks int, fold func([]agentdiff.Result) (agentdiff.Overall, []string)) (pairs, widened int, disagreements []string) {
	t.Helper()
	type found struct {
		pairs, widened int
		disagreements  []string
	}
	all := make([]found, walks)
	inParts(t, walks, composedProject, func(t *testing.T, root string, i int) {
		eachPair(propertyWalk(t, root, rand.New(rand.NewSource(seed+int64(i))), composedStart, composedEdit), func(a, b propertyTable) {
			all[i].pairs++
			cells := composedWidening(root, a.rt, b.rt, composedArgvs)
			if len(cells) == 0 {
				return
			}
			all[i].widened++
			if got, why := fold(agentdiff.Compare(a.rt, b.rt)); got == agentdiff.OverallNarrows {
				all[i].disagreements = append(all[i].disagreements, fmt.Sprintf("folded to narrows %v, composed table lets through %v\nbefore:\n%s\nafter:\n%s",
					why, cells[:min(len(cells), 3)], a.entries.yaml(), b.entries.yaml()))
			}
		})
	})
	for _, x := range all {
		pairs, widened, disagreements = pairs+x.pairs, widened+x.widened, append(disagreements, x.disagreements...)
	}
	return pairs, widened, disagreements
}

// TestAgentdiffNeverNarrowsAComposedWidening: over random pairs, a change after which the composed table lets a probe
// through that it refused or asked before folds to widens or mixed.
func TestAgentdiffNeverNarrowsAComposedWidening(t *testing.T) {
	t.Parallel()
	walks := 36
	if shortRounds() {
		walks = 12
	}
	pairs, widened, bad := composedRun(t, 20261221, walks, agentdiff.Fold)
	t.Logf("%d compiled pairs, %d widen the composed table, %d folded to narrows", pairs, widened, len(bad))
	for _, d := range bad[:min(len(bad), 3)] {
		t.Error(d)
	}
	if widened < pairs/10 {
		t.Fatalf("the property is vacuous: %d pairs, %d widening", pairs, widened)
	}
}

// TestComposedPropertyCatchesAFoldThatAlwaysNarrows shows the property can fail: a fold that answers narrows for every
// change is caught.
func TestComposedPropertyCatchesAFoldThatAlwaysNarrows(t *testing.T) {
	t.Parallel()
	_, widened, bad := composedRun(t, 20261221, 4, func([]agentdiff.Result) (agentdiff.Overall, []string) {
		return agentdiff.OverallNarrows, nil
	})
	if widened == 0 || len(bad) != widened {
		t.Fatalf("%d pairs widen the composed table and the always-narrows fold was caught on %d", widened, len(bad))
	}
}
