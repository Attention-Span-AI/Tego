// SPDX-License-Identifier: AGPL-3.0-only

package decide_test

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/policy/decide"
	"github.com/attention-span-ai/tego/internal/profilesrc"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// The rule editor and the builder tell a person which way a change moves what the next run may do from
// agentdiff.Compare of the two compiled tables, never from the file's text. This holds that comparison to the decision
// engine, which agentdiff never links: over random pairs of contracts, a pair the comparison folds to "narrows" must
// not let any probed action through more than before, at any tier. The reverse (widens) is not held: a family that
// widened may narrow elsewhere. A pair it will not order says mixed and is never narrowing.

// propertyFiles are the places the engine is asked about: each folder an edit can name (propertyEdits; the test fails
// when one is missing here), and a file in most of them. An entry changes the engine's answers at and beneath its own
// folder only, so a folder with no probe in it is a place where the comparison would be held to nothing.
const propertyFiles = "a b a/x a/y a/x/f a/y/f b/x b/x/f a/x/deep a/x/deep/f a/x/deep/p a/x/deep/p/f"

// propertyFolders are the project's folders. Every folder an entry can name holds two subfolders, so compile records
// the same facts of each.
var propertyFolders = []string{"home", "ledger", "a/x/deep/p/u", "a/x/deep/p/v", "a/x/deep/q", "a/x/s", "a/y/s", "a/y/t", "b/x/s", "b/x/t", "b/s"}

// projectDir is a new folder for a test's project, with no link in its path. Its name is short: a compile looks at each
// folder on the way to every place, and go keeps a line with the path for each file a cached test looks at.
func projectDir(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "p")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func propertyProject(t *testing.T) string {
	t.Helper()
	root := projectDir(t)
	for _, d := range propertyFolders {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range strings.Fields(propertyFiles) {
		if st, err := os.Stat(filepath.Join(root, f)); err == nil && st.IsDir() {
			continue
		}
		if err := os.WriteFile(filepath.Join(root, f), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

type propertyEntries struct {
	// profile is the body of the profile the contract extends ("" for none): its own fs entries.
	profile                                  string
	write, denyRead, askRead, ask, denyWrite []string
	execAllow, netAllow, netAsk              []string
	// execDeny holds command rules (exec.deny entries with words); only the composed property sets it.
	execDeny []string
}

func pick(r *rand.Rand, from []string) []string {
	var out []string
	for _, e := range from {
		if r.Intn(3) == 0 {
			out = append(out, e)
		}
	}
	return out
}

// scenarios are the shapes the plain random pick reaches too rarely: a deny_write beneath a write grant, a pattern, a
// refusal nested inside a write grant, a refusal and a question side by side, and a refusal of each kind with a write
// grant above it and a folder beneath it that an edit can add an entry at.
func scenario(r *rand.Rand, e propertyEntries) propertyEntries {
	switch r.Intn(9) {
	case 5:
		e.write, e.denyRead = []string{"./a/"}, []string{"./a/x/"}
	case 6:
		e.write, e.denyWrite = []string{"./a/"}, []string{"./a/x/"}
	case 7:
		e.write, e.denyRead = []string{"./a/"}, []string{"./a/*/deep"}
	case 8:
		e.write, e.denyRead, e.ask = []string{"./a/", "./a/x/"}, []string{"./a/x/deep/"}, []string{"./a/y/"}
	case 0:
		e.write, e.denyWrite = []string{"./a/"}, []string{"./a/x/", "./a/y/"}
	case 1:
		e.write, e.denyRead = []string{"./a/"}, append(e.denyRead, "./a/y/")
	case 2:
		e.denyRead = append(e.denyRead, "./a/*/f")
	case 3:
		e.denyRead, e.askRead = []string{"./b/x/"}, []string{"./b/"}
	case 4:
		e.profile = []string{"fs:\n  ask_read: [./docs-none/]\n", "fs:\n  write: [./a/]\n", "fs:\n  deny_read: [./b/x/]\n  write: [./a/]\n"}[r.Intn(3)]
	}
	return e
}

func randomEntries(r *rand.Rand) propertyEntries {
	e := plainEntries(r)
	if r.Intn(2) == 0 {
		e = scenario(r, e)
	}
	if r.Intn(5) == 0 && e.profile == "" {
		e.profile = []string{"fs:\n  write: [./a/]\n", "fs:\n  deny_read: [./b/x/]\n", "fs:\n  ask: [./a/y/]\n"}[r.Intn(3)]
	}
	return e
}

func plainEntries(r *rand.Rand) propertyEntries {
	return propertyEntries{
		write:     pick(r, []string{"./a/", "./b/", "./a/x/", "./b/x/", "./a/x/deep/"}),
		denyRead:  pick(r, []string{"./a/", "./a/y/", "./b/", "./b/x/", "./a/x/f", "./a/*/f"}),
		askRead:   pick(r, []string{"./a/x/", "./b/x/", "./a/y/f", "./b/"}),
		ask:       pick(r, []string{"./a/", "./a/y/", "./b/x/"}),
		denyWrite: pick(r, []string{"./a/x/", "./b/x/", "./a/y/"}),
		execAllow: pick(r, []string{"sh", "cat", "ls"}),
		netAllow:  pick(r, []string{"192.0.2.1:443", "192.0.2.2:443", "192.0.2.3:80"}),
		netAsk:    pick(r, []string{"192.0.2.1:443", "192.0.2.4:443"}),
	}
}

func (e propertyEntries) yaml() string {
	list := func(name string, es []string) string {
		if len(es) == 0 {
			return ""
		}
		return "  " + name + ": [" + strings.Join(es, ", ") + "]\n"
	}
	var b strings.Builder
	b.WriteString("version: 0\nname: prop\ncommand: [sh]\ntier: landlock\n")
	if e.profile != "" {
		b.WriteString("extends: shared\n")
	}
	b.WriteString("exec:\n  allow: [sh" + strings.Join(append([]string{""}, e.execAllow...), ", ") + "]\n" + list("deny", e.execDeny))
	b.WriteString("fs:\n" + list("write", e.write) + list("deny_read", e.denyRead) + list("ask_read", e.askRead) +
		list("ask", e.ask) + list("deny_write", e.denyWrite))
	b.WriteString("net:\n  allow: [" + strings.Join(append([]string{"192.0.2.9:443"}, e.netAllow...), ", ") + "]\n" + list("ask", e.netAsk))
	return b.String()
}

// propertyEdits are the entries an edit can add to or take from each list, in the order of edited's lists (write,
// deny_read, ask_read, ask, deny_write, exec.allow, net.allow, net.ask); propertyDeepest are the two an edit adds or
// removes beneath the others.
var (
	propertyEdits = [][]string{
		{"./a/", "./b/", "./a/x/", "./b/x/", "./a/x/deep/", "./a/x/deep/p/"}, {"./a/", "./a/y/", "./b/", "./b/x/", "./a/x/f", "./a/*/f"}, {"./a/x/", "./b/x/", "./a/y/f", "./b/"},
		{"./a/", "./a/y/", "./b/x/", "./a/x/deep/"}, {"./a/x/", "./b/x/", "./a/y/"}, {"cat", "ls"}, {"192.0.2.1:443", "192.0.2.2:443", "192.0.2.3:80"}, {"192.0.2.1:443", "192.0.2.4:443"},
	}
	propertyDeepest = []string{"./a/x/deep/", "./a/x/deep/p/"}
)

// edited returns e with one list changed: an entry added, removed, or an ask moved to a refusal.
func (e propertyEntries) edited(r *rand.Rand) propertyEntries {
	out := e
	lists := []*[]string{&out.write, &out.denyRead, &out.askRead, &out.ask, &out.denyWrite, &out.execAllow, &out.netAllow, &out.netAsk}
	universe := propertyEdits
	switch r.Intn(8) {
	case 6, 7: // an entry goes in, or out, beneath the others: a write grant or an approval row at the deepest folders
		list, entry := &out.write, propertyDeepest[r.Intn(2)]
		if r.Intn(3) == 0 {
			list, entry = &out.ask, "./a/x/deep/"
		}
		if j := slices.Index(*list, entry); j >= 0 {
			*list = slices.Delete(slices.Clone(*list), j, j+1)
		} else {
			*list = append(slices.Clone(*list), entry)
		}
		return out
	case 0: // a refusal made a question, or a question a refusal, at the same path
		if len(out.denyRead) > 0 {
			out.askRead = append(append([]string(nil), out.askRead...), out.denyRead[0])
			out.denyRead = out.denyRead[1:]
			return out
		}
	case 1: // a deny_write, a pattern or a nested refusal goes
		if len(out.denyWrite) > 0 {
			out.denyWrite = out.denyWrite[1:]
			return out
		}
		for j, d := range out.denyRead {
			if strings.Contains(d, "*") || len(out.write) > 0 {
				out.denyRead = append(append([]string(nil), out.denyRead[:j]...), out.denyRead[j+1:]...)
				return out
			}
		}
	}
	for range 1 + r.Intn(2) {
		i := r.Intn(len(lists))
		cur := append([]string(nil), *lists[i]...)
		if len(cur) > 0 && r.Intn(2) == 0 {
			j := r.Intn(len(cur))
			if i == 2 && r.Intn(2) == 0 { // never: an ask_read entry moves to deny_read
				out.denyRead = append(append([]string(nil), out.denyRead...), cur[j])
			}
			cur = append(cur[:j], cur[j+1:]...)
		} else {
			cur = append(cur, universe[i][r.Intn(len(universe[i]))])
		}
		*lists[i] = cur
	}
	return out
}

func compileProperty(t *testing.T, root, text string) *agent.RuleTable {
	t.Helper()
	rt, _ := compilePropertyErr(t, root, text)
	return rt
}

// propertyOwnerUID owns the runs these contracts are for. A compile searches the owner's /run/user/<uid>, and under the
// real uid that is the live session of whoever runs the tests: files no contract here names, some fifteen hundred on a
// desktop, looked at again for every contract. This uid lies above every range a login is given, so it has no such
// folder.
const propertyOwnerUID = 2147480043

// compilePropertyErr is compileProperty with the reason a contract does not compile.
func compilePropertyErr(t *testing.T, root, text string) (*agent.RuleTable, error) {
	t.Helper()
	path := filepath.Join(root, "agent.yaml")
	chain := &agent.ProfileChain{}
	chain.WithDir(profilesrc.Dir{Root: filepath.Join(root, "profiles")})
	c, _, err := agent.LoadBytes(path, []byte(text), chain)
	if err != nil {
		return nil, err
	}
	m := config.Builtin()
	m.LedgerRoot.Value = filepath.Join(root, "ledger")
	home := filepath.Join(root, "home")
	rt, _, err := agent.Compile(c, m, agent.WithCwd(root), agent.WithHome(home), agent.WithMountInfo(""), agent.Offline(), agent.WithPATH("/usr/bin:/bin"),
		agent.WithOwnerUID(propertyOwnerUID), agent.WithCallerContext(config.CallerContext{Cwd: root, UID: propertyOwnerUID, Username: "property-owner", Home: home}))
	if err != nil {
		return nil, err
	}
	return rt, nil
}

// rank is how much the engine lets one probe through: 2 allowed, 1 asked (the person is asked: the engine says refused
// with an ask rule's name, or asks), 0 refused. Telling a question from a refusal is what orders deny_read below
// ask_read, and a pair that turns a refusal into a question lets the person approve a read.
func rank(a agent.Action, res agent.EvalResult) int {
	switch {
	case res.Verdict == agent.VerdictAllow:
		return 2
	case res.Verdict == agent.VerdictAsk,
		a.Kind == agent.ActionFSRead && strings.HasPrefix(res.Rule, "fs.ask_read["),
		a.Kind == agent.ActionFSWrite && strings.HasPrefix(res.Rule, "fs.ask["),
		a.Kind == agent.ActionNetConnect && strings.HasPrefix(res.Rule, "net.ask["):
		return 1
	}
	return 0
}

func propertyProbes(root string) []agent.Action {
	var out []agent.Action
	for _, f := range strings.Fields(propertyFiles) {
		p := filepath.Join(root, f)
		out = append(out, agent.Action{Kind: agent.ActionFSRead, Path: p}, agent.Action{Kind: agent.ActionFSWrite, Path: p},
			agent.Action{Kind: agent.ActionFSWrite, Path: p + "/new"}, agent.Action{Kind: agent.ActionFSRead, Path: p + "/new"})
	}
	for _, h := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.9"} {
		for _, port := range []int{443, 80} {
			out = append(out, agent.Action{Kind: agent.ActionNetConnect, Host: h, Port: port, Proto: "tcp"})
		}
	}
	for _, p := range []string{"/usr/bin/sh", "/usr/bin/cat", "/usr/bin/ls"} {
		out = append(out, agent.Action{Kind: agent.ActionExec, Path: p})
	}
	return out
}

// shortRounds says the properties over many pairs take their short number of rounds. A -short run asks for it. A race build
// gets it too: more rounds look for a wrong answer, which the run without the detector does in full, while the detector sees
// every goroutine these tests start in the first ones and makes the full number take most of an hour on two processors.
func shortRounds() bool { return testing.Short() || raceEnabled }

// propertyParts is how many parallel subtests share the rounds of a property over random pairs.
const propertyParts = 12

// inParts calls do for every round below n, shared over propertyParts parallel subtests, each with a project of its own,
// and returns when all have run. The caller has made the pairs before, from its one seeded stream, so the number of
// parts changes no pair.
func inParts(t *testing.T, n int, project func(*testing.T) string, do func(t *testing.T, root string, i int)) {
	t.Helper()
	t.Run("rounds", func(t *testing.T) {
		for part := range propertyParts {
			t.Run(strconv.Itoa(part), func(t *testing.T) {
				t.Parallel()
				root := project(t)
				for i := part; i < n; i += propertyParts {
					do(t, root, i)
				}
			})
		}
	})
}

// propertyTable is a random contract that compiles, and its table.
type propertyTable struct {
	entries propertyEntries
	rt      *agent.RuleTable
}

// propertyWalkSteps is how many contracts a walk has: every ordered pair of them is a pair of the property.
const propertyWalkSteps = 6

// propertyWalk compiles propertyWalkSteps contracts in root: one that start makes, and then each an edit of the one
// before it. A contract that does not compile is drawn again. Every contract is compiled once and compared with all
// the others of its walk, because a compile looks at many files and go keeps a line for each a cached test looks at.
func propertyWalk(t *testing.T, root string, r *rand.Rand, start func(*rand.Rand) propertyEntries, edit func(*rand.Rand, propertyEntries) propertyEntries) []propertyTable {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, "profiles"), 0o755); err != nil {
		t.Fatal(err)
	}
	var walk []propertyTable
	for range 20 * propertyWalkSteps {
		var e propertyEntries
		if len(walk) > 0 {
			e = edit(r, walk[len(walk)-1].entries)
		} else {
			e = start(r)
			if err := os.WriteFile(filepath.Join(root, "profiles", "shared.yaml"), []byte("version: 0\nname: shared\n"+e.profile), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if rt := compileProperty(t, root, e.yaml()); rt != nil {
			if walk = append(walk, propertyTable{e, rt}); len(walk) == propertyWalkSteps {
				return walk
			}
		}
	}
	t.Fatalf("a walk ends after %d contracts that compile, want %d", len(walk), propertyWalkSteps)
	return nil
}

// eachPair calls do for every ordered pair of a walk's contracts.
func eachPair(walk []propertyTable, do func(before, after propertyTable)) {
	for i := range walk {
		for j := range walk {
			if i != j {
				do(walk[i], walk[j])
			}
		}
	}
}

func TestAgentdiffNeverCallsLooserTighter(t *testing.T) {
	t.Parallel()
	// Every folder an edit can name is probed (propertyFiles says why).
	for _, entry := range slices.Concat(slices.Concat(propertyEdits[:5]...), propertyDeepest) {
		if folder, ok := strings.CutSuffix(strings.TrimPrefix(entry, "./"), "/"); ok && !slices.Contains(strings.Fields(propertyFiles), folder) {
			t.Fatalf("an edit can name the folder %s and no probe lies in it: add it to propertyFiles", entry)
		}
	}
	walks := 36
	if shortRounds() {
		walks = 12
	}
	type found struct{ pairs, narrowing, refusals, strictly int }
	all := make([]found, walks)
	inParts(t, walks, propertyProject, func(t *testing.T, root string, i int) {
		walk := propertyWalk(t, root, rand.New(rand.NewSource(20261121+int64(i))), randomEntries, func(r *rand.Rand, e propertyEntries) propertyEntries { return e.edited(r) })
		probes := propertyProbes(root)
		eachPair(walk, func(a, b propertyTable) {
			all[i].pairs++
			got, why := agentdiff.Fold(agentdiff.Compare(a.rt, b.rt))
			if got != agentdiff.OverallNarrows {
				return
			}
			all[i].narrowing++
			if slices.Contains(why, "filesystem") || slices.Contains(why, "filesystem protection") {
				all[i].refusals++
			}
			for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM} {
				for _, p := range probes {
					before, after := decide.Evaluate(a.rt, p, tier), decide.Evaluate(b.rt, p, tier)
					if rank(p, after) > rank(p, before) {
						t.Fatalf("a change the comparison calls narrowing (%v) lets %s %s through more at %s: %s -> %s (%s)\nbefore:\n%s\nafter:\n%s",
							why, p.Kind, strings.TrimPrefix(p.Path+p.Host, root), tier, before.Verdict, after.Verdict, after.Rule, a.entries.yaml(), b.entries.yaml())
					}
					if rank(p, after) < rank(p, before) {
						all[i].strictly++
					}
				}
			}
		})
	})
	var sum found
	for _, x := range all {
		sum = found{sum.pairs + x.pairs, sum.narrowing + x.narrowing, sum.refusals + x.refusals, sum.strictly + x.strictly}
	}
	t.Logf("%d pairs, %d called narrowing (%d by a file family), %d probes made stricter", sum.pairs, sum.narrowing, sum.refusals, sum.strictly)
	// The floors are proportional to the walks, so -short holds the property to the same fraction of its pairs.
	if sum.narrowing < sum.pairs/10 || sum.strictly == 0 || sum.refusals < walks {
		t.Fatalf("the property is vacuous: %s", fmt.Sprint(sum))
	}
}

// TestAgentdiffOrdersAnEntryInsideAnotherListsPlace holds the comparison to the engine where one entry lies inside a
// place another list holds, in the property test's project (propertyProject).
// Each case is a contract and the same contract with one entry added. Where the engine lets a probe through more at
// any tier, the comparison must not fold the change to narrows, which is also its word for no change; it may say
// widens where the engine changes nothing. With nothing between the two entries the added one changes nothing, and
// the comparison says so.
func TestAgentdiffOrdersAnEntryInsideAnotherListsPlace(t *testing.T) {
	type added struct{ write, ask string }
	for _, tc := range []struct {
		name    string
		before  propertyEntries
		add     added
		loosens bool // the engine lets a probe through more: the case holds the comparison to something
	}{
		{"a write entry inside a read refusal", propertyEntries{write: []string{"./a/"}, denyRead: []string{"./a/x/"}}, added{write: "./a/x/deep/"}, true},
		{"a write entry inside a write refusal", propertyEntries{write: []string{"./a/"}, denyWrite: []string{"./a/x/"}}, added{write: "./a/x/deep/"}, true},
		{"a write entry inside a folder a read pattern matched", propertyEntries{write: []string{"./a/"}, denyRead: []string{"'./a/*/deep'"}}, added{write: "./a/x/deep/p/"}, true},
		{"a write entry inside a read refusal, two write entries above", propertyEntries{write: []string{"./a/", "./a/x/"}, denyRead: []string{"./a/x/deep/"}}, added{write: "./a/x/deep/p/"}, true},
		{"a write entry inside a read refusal an approval entry also holds", propertyEntries{write: []string{"./a/"}, ask: []string{"./a/x/"}, denyRead: []string{"./a/x/deep/"}}, added{write: "./a/x/deep/p/"}, true},
		{"a write entry inside an approval entry", propertyEntries{write: []string{"./a/"}, ask: []string{"./a/x/"}}, added{write: "./a/x/deep/"}, false},
		{"an approval entry inside a read refusal", propertyEntries{ask: []string{"./a/"}, denyRead: []string{"./a/x/"}}, added{ask: "./a/x/deep/"}, false},
		{"an approval entry inside a write refusal", propertyEntries{ask: []string{"./a/"}, denyWrite: []string{"./a/x/"}}, added{ask: "./a/x/deep/"}, false},
		{"a write entry inside a write entry, nothing between", propertyEntries{write: []string{"./a/"}}, added{write: "./a/x/deep/"}, false},
		{"an approval entry inside an approval entry, nothing between", propertyEntries{ask: []string{"./a/"}}, added{ask: "./a/x/deep/"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := propertyProject(t)
			after := tc.before
			at := tc.add.write + tc.add.ask
			if tc.add.write != "" {
				after.write = append(slices.Clone(after.write), tc.add.write)
			} else {
				after.ask = append(slices.Clone(after.ask), tc.add.ask)
			}
			a, b := compileProperty(t, root, tc.before.yaml()), compileProperty(t, root, after.yaml())
			if a == nil || b == nil {
				t.Fatalf("a contract does not compile (before %v, after %v)", a != nil, b != nil)
			}
			got, why := agentdiff.Fold(agentdiff.Compare(a, b))
			dir := filepath.Join(root, strings.Trim(strings.TrimPrefix(at, "./"), "/"))
			looser := ""
			for _, p := range []agent.Action{{Kind: agent.ActionFSRead, Path: filepath.Join(dir, "f")}, {Kind: agent.ActionFSWrite, Path: filepath.Join(dir, "f")},
				{Kind: agent.ActionFSWrite, Path: filepath.Join(dir, "new")}, {Kind: agent.ActionFSRead, Path: dir}} {
				for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM} {
					if before, now := decide.Evaluate(a, p, tier), decide.Evaluate(b, p, tier); rank(p, now) > rank(p, before) && looser == "" {
						looser = fmt.Sprintf("%s %s at %s: %s -> %s (%s)", p.Kind, strings.TrimPrefix(p.Path, root), tier, before.Verdict, now.Verdict, now.Rule)
					}
				}
			}
			if (looser != "") != tc.loosens {
				t.Fatalf("the engine lets a probe through more: %q, want that to be %v: the case no longer holds what it was written for", looser, tc.loosens)
			}
			if looser != "" && got == agentdiff.OverallNarrows {
				t.Errorf("the comparison folds the change to narrows %v, and the engine lets %s", why, looser)
			}
			if between := len(tc.before.denyRead)+len(tc.before.denyWrite) > 0 || tc.add.write != "" && len(tc.before.ask) > 0; !between && (got != agentdiff.OverallNarrows || len(why) != 0) {
				t.Errorf("with nothing between the two entries the comparison says %s %v, want no change", got, why)
			}
		})
	}
}
