// SPDX-License-Identifier: AGPL-3.0-only

package decide_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/policy/decide"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// builtinPlaces are files at and beneath places the built-in refusals hold, one beside them, and one in a write entry.
var builtinPlaces = []string{"home/.ssh/id", "home/.aws/credentials", "home/.aws/config", "home/notes", ".env", "out/.env", "out/sub/f",
	"out/.git/hooks/pre-commit", "out/f"}

func builtinProject(t *testing.T) string {
	t.Helper()
	root := projectDir(t)
	for _, f := range builtinPlaces {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, f)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func builtinTable(t *testing.T, root, fs string) *agent.RuleTable {
	t.Helper()
	rt, err := compilePropertyErr(t, root, "version: 0\nname: b\ncommand: [sh]\ntier: landlock\nfs: {"+fs+"}\n")
	if err != nil {
		t.Fatalf("%s: %v", fs, err)
	}
	return rt
}

// TestADeclaredRefusalAtABuiltInPlaceIsOrdered: a refusal the contract writes where a built-in one already is changes
// nothing, one it writes elsewhere narrows, and an empty deny_read, which switches the built-in list off, is never
// called narrowing or unchanged.
func TestADeclaredRefusalAtABuiltInPlaceIsOrdered(t *testing.T) {
	root := builtinProject(t)
	const w = "write: [./out/]"
	for _, tc := range []struct {
		name, before, after string
		there, back         agentdiff.Overall
		changed             bool
	}{
		{"a built-in place", w, w + ", deny_read: [~/.ssh]", agentdiff.OverallNarrows, agentdiff.OverallNarrows, false},
		{"a built-in place written twice", w, w + ", deny_read: [~/.ssh, ~/.ssh/]", agentdiff.OverallNarrows, agentdiff.OverallNarrows, false},
		{"a file of the .env scan", w, w + ", deny_read: [./.env]", agentdiff.OverallNarrows, agentdiff.OverallNarrows, false},
		{"a file of the .env scan inside a write entry", w, w + ", deny_read: [./out/.env]", agentdiff.OverallNarrows, agentdiff.OverallNarrows, false},
		{"a built-in place and another", w, w + ", deny_read: [~/.ssh, ./out/sub]", agentdiff.OverallNarrows, agentdiff.OverallWidens, true},
		{"beneath a built-in place", w, w + ", deny_read: [~/.aws/credentials]", agentdiff.OverallNarrows, agentdiff.OverallNarrows, true},
		{"a built-in write refusal", w, w + ", deny_write: [./out/.git/hooks]", agentdiff.OverallNarrows, agentdiff.OverallNarrows, false},
		{"the built-in list switched off", w, w + ", deny_read: []", agentdiff.OverallMixed, agentdiff.OverallMixed, true},
		{"a declared built-in place, then the list off", w + ", deny_read: [~/.ssh]", w + ", deny_read: []", agentdiff.OverallMixed, agentdiff.OverallMixed, true},
		{"a question at a built-in place", w, w + ", ask_read: [./.env]", agentdiff.OverallMixed, agentdiff.OverallMixed, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := builtinTable(t, root, tc.before), builtinTable(t, root, tc.after)
			got, why := agentdiff.Fold(agentdiff.Compare(a, b))
			if got != tc.there || (len(why) > 0) != tc.changed {
				t.Errorf("before to after: %s %v, want %s, changed %v", got, why, tc.there, tc.changed)
			}
			if got, why := agentdiff.Fold(agentdiff.Compare(b, a)); got != tc.back {
				t.Errorf("after to before: %s %v, want %s", got, why, tc.back)
			}
		})
	}
	off := agentdiff.Compare(builtinTable(t, root, w), builtinTable(t, root, w+", deny_read: []"))
	if r := off[0]; r.Family != "filesystem" || r.Direction != agentdiff.Widened || !strings.Contains(strings.Join(r.NewlyAllowed, "|"), "home/.ssh") {
		t.Errorf("the built-in list switched off: %+v, want the filesystem widened, naming the places", r)
	}
}

// TestBuiltInRefusalsAgreeWithTheDecision holds the comparison to the engine over every pair of contracts made of
// refusals at, beneath and beside built-in places: one called narrowing lets no read or write through more at any
// tier, and one with no change in it answers every read and write the same.
func TestBuiltInRefusalsAgreeWithTheDecision(t *testing.T) {
	root := builtinProject(t)
	type table struct {
		text  string
		rt    *agent.RuleTable
		ranks []int
	}
	var tables []table
	for _, write := range []string{"write: [./out/]", "write: [./out/, ./out/sub/]"} {
		for _, read := range []string{"", ", deny_read: []", ", deny_read: [~/.ssh]", ", deny_read: [./.env]", ", deny_read: [./out/.env]", ", deny_read: [~/.aws/credentials]",
			", deny_read: ['~/.ss*']", ", deny_read: [~/.ssh, ./out/.env, ./home/notes]", ", ask_read: [./.env]"} {
			for _, refuse := range []string{"", ", deny_write: [./out/.git/hooks]", ", deny_write: [./out/.git/]"} {
				tb := table{text: write + read + refuse}
				tb.rt = builtinTable(t, root, tb.text)
				for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM} {
					for _, f := range builtinPlaces {
						for _, kind := range []agent.ActionKind{agent.ActionFSRead, agent.ActionFSWrite} {
							a := agent.Action{Kind: kind, Path: filepath.Join(root, f)}
							tb.ranks = append(tb.ranks, rank(a, decide.Evaluate(tb.rt, a, tier)))
						}
					}
				}
				tables = append(tables, tb)
			}
		}
	}
	same, narrowed := 0, 0
	for i, a := range tables {
		for j, b := range tables {
			d, why := agentdiff.Fold(agentdiff.Compare(a.rt, b.rt))
			if i == j || d != agentdiff.OverallNarrows {
				continue
			}
			if len(why) == 0 {
				same++
			} else {
				narrowed++
			}
			for k := range a.ranks {
				if b.ranks[k] > a.ranks[k] || len(why) == 0 && b.ranks[k] != a.ranks[k] {
					t.Fatalf("%s %v, but answer %d goes from %d to %d\nbefore: %s\nafter: %s", d, why, k, a.ranks[k], b.ranks[k], a.text, b.text)
				}
			}
		}
	}
	t.Logf("%d tables: %d pairs without a change, %d narrowing", len(tables), same, narrowed)
	if same == 0 || narrowed == 0 {
		t.Error("the property is vacuous")
	}
}
