// SPDX-License-Identifier: AGPL-3.0-only

package decide_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/policy/decide"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// exhaustiveSlot is one entry a universe's contracts hold or do not: the fs list it goes in and its text.
type exhaustiveSlot struct {
	list  string // write, ask_read, deny_read, ask or deny_write
	entry string
}

// TestAgentdiffNeverCallsLooserTighterExhaustively is the property of TestAgentdiffNeverCallsLooserTighter over whole
// universes, not a random stream: every contract that can be made of a few fs entries at four nested folders and a
// sibling, every pair of them one entry apart (or one or two), in both directions, and the engine's answers at the
// three tiers for a read and a write at each folder, at a file in it, at a name to be made in it and, where the
// universe has them, at .env names. A pair the comparison folds to "narrows" must not let any of those through more
// than before. The random test finds shapes nobody wrote down; this one leaves no shape of its universes out.
//
// The first universe always runs; the other two are left to a run that is neither -short nor a race build (together they
// take about a minute of compiles).
func TestAgentdiffNeverCallsLooserTighterExhaustively(t *testing.T) {
	plain := []string{"", "/f", "/new"}
	env := []string{"", "/f", "/new", "/.env", "/.env.local", "/p/.env"}
	for _, u := range []struct {
		name string
		// envs are .env files the universe's project holds beside the property project's own, so the built-in name rows
		// and file rows are in its tables.
		envs     []string
		slots    []exhaustiveSlot
		apart    int // a pair differs by at most so many entries
		suffixes []string
		long     bool
	}{
		{name: "write at four levels with read refusals, write refusals and approvals between, one entry apart",
			slots: []exhaustiveSlot{
				{"write", "./a/"}, {"write", "./a/x/"}, {"write", "./a/x/deep/"}, {"write", "./a/x/deep/p/"},
				{"deny_read", "./a/x/deep/"}, {"deny_read", "./a/x/deep/p/"},
				{"deny_write", "./a/x/"}, {"deny_write", "./a/x/deep/"},
				{"ask", "./a/x/"}, {"ask", "./a/x/deep/"},
			}, apart: 1, suffixes: env},
		{name: "write, read questions, read refusals, approvals and a write refusal at three levels and a sibling, one or two entries apart",
			slots: []exhaustiveSlot{
				{"write", "./a/"}, {"write", "./a/x/deep/"}, {"write", "./a/x/deep/p/"}, {"write", "./a/y/"},
				{"ask_read", "./a/x/"}, {"ask_read", "./a/x/deep/"},
				{"deny_read", "./a/x/deep/"}, {"deny_read", "./a/x/deep/p/"},
				{"ask", "./a/x/"}, {"ask", "./a/x/deep/"},
				{"deny_write", "./a/x/deep/"},
			}, apart: 2, suffixes: plain, long: true},
		{name: "the same lists over a project with .env files at every level, one or two entries apart",
			envs: []string{"a/x/.env", "a/x/deep/.env", "a/x/deep/p/.env", "a/y/.env"},
			slots: []exhaustiveSlot{
				{"write", "./a/"}, {"write", "./a/x/"}, {"write", "./a/x/deep/"}, {"write", "./a/x/deep/p/"},
				{"deny_read", "./a/x/deep/"}, {"deny_read", "./a/x/deep/p/"},
				{"ask", "./a/x/deep/"}, {"deny_write", "./a/x/deep/"}, {"deny_write", "./a/x/"},
			}, apart: 2, suffixes: env, long: true},
	} {
		if u.long && shortRounds() {
			continue
		}
		t.Run(u.name, func(t *testing.T) {
			root := propertyProject(t)
			for _, f := range u.envs {
				if err := os.WriteFile(filepath.Join(root, f), []byte("S=1"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			var probes []agent.Action
			for _, folder := range []string{"a", "a/x", "a/x/deep", "a/x/deep/p", "a/y"} {
				for _, s := range u.suffixes {
					p := filepath.Join(root, folder) + s
					probes = append(probes, agent.Action{Kind: agent.ActionFSRead, Path: p}, agent.Action{Kind: agent.ActionFSWrite, Path: p})
				}
			}
			tiers := []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM}
			type compiled struct {
				rt    *agent.RuleTable
				yaml  string
				ranks []int // the engine's answer to each probe at each tier (rank)
			}
			all := make([]*compiled, 1<<len(u.slots))
			contracts := 0
			contradicts := make([]bool, len(all))
			for m := range all {
				// Entries that contradict still do beside another one, so a set that holds such a set is not compiled:
				// that is most of a universe. A set's subsets have smaller numbers, so they are decided.
				for i := range u.slots {
					contradicts[m] = contradicts[m] || m>>i&1 == 1 && contradicts[m^1<<i]
				}
				if contradicts[m] {
					continue
				}
				var e propertyEntries
				for i, s := range u.slots {
					if m>>i&1 == 0 {
						continue
					}
					switch s.list {
					case "write":
						e.write = append(e.write, s.entry)
					case "ask_read":
						e.askRead = append(e.askRead, s.entry)
					case "deny_read":
						e.denyRead = append(e.denyRead, s.entry)
					case "ask":
						e.ask = append(e.ask, s.entry)
					case "deny_write":
						e.denyWrite = append(e.denyWrite, s.entry)
					default:
						t.Fatalf("no list %q", s.list)
					}
				}
				rt, err := compilePropertyErr(t, root, e.yaml())
				if err != nil { // a contract the compiler refuses is no side of a pair
					var d agent.Diagnostic
					contradicts[m] = errors.As(err, &d) && d.Code == agent.CodeContradiction
					continue
				}
				c := &compiled{rt: rt, yaml: e.yaml()}
				for _, tier := range tiers {
					for _, p := range probes {
						c.ranks = append(c.ranks, rank(p, decide.Evaluate(rt, p, tier)))
					}
				}
				all[m] = c
				contracts++
			}
			pairs, narrowing, violations := 0, 0, 0
			check := func(a, b int) {
				before, after := all[a], all[b]
				if before == nil || after == nil {
					return
				}
				pairs++
				direction, why := agentdiff.Fold(agentdiff.Compare(before.rt, after.rt))
				if direction != agentdiff.OverallNarrows {
					return
				}
				narrowing++
				for i := range before.ranks {
					if after.ranks[i] > before.ranks[i] {
						if violations++; violations <= 8 {
							p := probes[i%len(probes)]
							t.Errorf("a change the comparison calls narrowing (%v) lets %s %s through more at %s: %d -> %d\nbefore:\n%s\nafter:\n%s",
								why, p.Kind, strings.TrimPrefix(p.Path, root), tiers[i/len(probes)], before.ranks[i], after.ranks[i], before.yaml, after.yaml)
						}
						return
					}
				}
			}
			for m := range all {
				for i := range u.slots {
					check(m, m^1<<i)
					for j := i + 1; u.apart > 1 && j < len(u.slots); j++ {
						check(m, m^1<<i^1<<j)
					}
				}
			}
			t.Logf("%d of %d contracts compile; %d pairs, %d called narrowing, %d of those let a probe through more", contracts, len(all), pairs, narrowing, violations)
			if contracts < 100 || narrowing < 100 {
				t.Fatalf("the universe is vacuous: %d contracts compile and %d pairs are called narrowing", contracts, narrowing)
			}
		})
	}
}
