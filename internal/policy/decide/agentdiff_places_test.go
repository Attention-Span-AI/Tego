// SPDX-License-Identifier: AGPL-3.0-only

package decide_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/policy/decide"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// placesProject makes files in a new folder, each given as its path beneath it, and links as "name -> target".
func placesProject(t testing.TB, entries ...string) string {
	t.Helper()
	root := projectDir(t)
	for _, e := range entries {
		name, target, link := strings.Cut(e, " -> ")
		at := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(at), 0o700); err != nil {
			t.Fatal(err)
		}
		var err error
		if link {
			err = os.Symlink(target, at)
		} else {
			err = os.WriteFile(at, []byte("x"), 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// familyOf is one family's result of comparing two compiled contracts, with root left out of its sentences.
func familyOf(t *testing.T, root, family string, a, b *agent.RuleTable) agentdiff.Result {
	t.Helper()
	for _, r := range agentdiff.Compare(a, b) {
		if r.Family == family {
			for _, lines := range [][]string{r.NewlyAllowed, r.NoLongerAllowed} {
				for i := range lines {
					lines[i] = strings.ReplaceAll(lines[i], root+"/", "")
				}
			}
			return r
		}
	}
	t.Fatalf("no family %s", family)
	return agentdiff.Result{}
}

// asksAboutWrite reports whether a run at tier landlock puts a write of p, or with above a move of the folder p, to a
// person: the floors of the supervisor's question flows that the table alone decides (ask_open.go, ask_mutation.go).
func asksAboutWrite(rt *agent.RuleTable, p string, above bool) bool {
	covered := slices.ContainsFunc(rt.FSAsk, func(r agent.FSRule) bool { return agent.Covers(r.Governed(), p) })
	if _, refused := rt.DenyWriteTarget(p, above); refused || !covered {
		return false
	}
	_, refused := rt.AskDenyWriteTarget(p, above)
	return !refused
}

// TestADestinationThatAServersURLStillAdmits: a net.allow or net.ask entry goes, and the url of a tool server names the
// same address. The run still connects over TCP and no longer over UDP, asks no more, or loses nothing, as the decider
// says at every tier, and the comparison says that and no more.
func TestADestinationThatAServersURLStillAdmits(t *testing.T) {
	root := placesProject(t, "keep/f")
	compile := func(net string, servers ...string) *agent.RuleTable {
		text := "version: 0\nname: b\ncommand: [sh]\ntier: landlock\nnet: {" + net + "}\nmcp:\n"
		for _, s := range servers {
			text += "  - {name: " + s + ", url: \"https://192.0.2.1/" + s + "\"}\n"
		}
		rt, err := compilePropertyErr(t, root, text)
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		return rt
	}
	for _, tc := range []struct {
		name         string
		a, b         *agent.RuleTable
		there, back  agentdiff.Direction
		opened, lost []string // what the change allows, and what it takes away
	}{
		{"a net.allow entry", compile("allow: ['192.0.2.1:443']", "one"), compile("allow: []", "one"), agentdiff.Narrowed, agentdiff.Widened, nil, []string{"Connect to udp://192.0.2.1:443"}},
		{"a TCP entry", compile("allow: ['tcp://192.0.2.1:443']", "one"), compile("allow: []", "one"), agentdiff.Unchanged, agentdiff.Unchanged, nil, nil},
		{"a UDP entry", compile("allow: ['udp://192.0.2.1:443']", "one"), compile("allow: []", "one"), agentdiff.Narrowed, agentdiff.Widened, nil, []string{"Connect to udp://192.0.2.1:443"}},
		{"a net.ask entry", compile("allow: [], ask: ['192.0.2.1:443']", "one"), compile("allow: []", "one"), agentdiff.Widened, agentdiff.Narrowed, []string{"Connect to tcp://192.0.2.1:443"}, nil},
		{"the server under another name", compile("allow: []", "one"), compile("allow: []", "two"), agentdiff.Unchanged, agentdiff.Unchanged, nil, nil},
		{"the only server", compile("allow: []", "one"), compile("allow: []"), agentdiff.Narrowed, agentdiff.Widened, nil, []string{"Connect to tcp://192.0.2.1:443"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if r := familyOf(t, root, "destinations", tc.a, tc.b); r.Direction != tc.there || !slices.Equal(r.NewlyAllowed, tc.opened) || !slices.Equal(r.NoLongerAllowed, tc.lost) {
				t.Errorf("it goes: %+v, want %s, opened %q, lost %q", r, tc.there, tc.opened, tc.lost)
			}
			if r := familyOf(t, root, "destinations", tc.b, tc.a); r.Direction != tc.back || !slices.Equal(r.NewlyAllowed, tc.lost) || !slices.Equal(r.NoLongerAllowed, tc.opened) {
				t.Errorf("it comes: %+v, want %s, opened %q, lost %q", r, tc.back, tc.lost, tc.opened)
			}
			for _, tier := range composedTiers {
				var opened, lost []string
				for _, proto := range []string{agent.ProtoTCP, agent.ProtoUDP} {
					connect := agent.Action{Kind: agent.ActionNetConnect, Host: "192.0.2.1", Port: 443, Proto: proto}
					before, after := decide.Evaluate(tc.a, connect, tier).Verdict == agent.VerdictAllow, decide.Evaluate(tc.b, connect, tier).Verdict == agent.VerdictAllow
					switch line := "Connect to " + proto + "://192.0.2.1:443"; {
					case after && !before:
						opened = append(opened, line)
					case before && !after:
						lost = append(lost, line)
					}
				}
				if !slices.Equal(opened, tc.opened) || !slices.Equal(lost, tc.lost) {
					t.Errorf("%s: the decider opens %q and takes away %q, want %q and %q", tier, opened, lost, tc.opened, tc.lost)
				}
			}
		})
	}
}

// TestAFolderThatGoesKeepsItsReadRefusals: a write entry that goes takes no read refusal beneath it away while the
// place's own row stays. The comparison speaks of a read only where the decider lets one through that it refused: the
// row goes too, fs.reads: direct leaves it without enforcement, or the last such refusal goes under fs.reads: auto and
// reads are no longer held.
func TestAFolderThatGoesKeepsItsReadRefusals(t *testing.T) {
	const (
		unheld = "Read protected files that are made or linked during a run, at Basic protection (they were refused)"
		key    = "Read app/key (it was refused)"
		basic  = "Read app/key at Basic protection (it was refused)"
	)
	alone := placesProject(t, "keep/f", "app/key", "app/.env", "app/src/f")
	others := placesProject(t, "keep/f", "keep/.env", "app/key", "app/.env", "app/src/f")
	for _, tc := range []struct {
		name, root, before, after string
		opened, back              []string // the sentences about reads when the entry goes, and when it comes
	}{
		{"another refusal keeps reads held", others, "write: [./keep/, ./app/]", "write: [./keep/]", nil, nil},
		{"the last refusal inside a write entry", alone, "write: [./keep/, ./app/]", "write: [./keep/]", []string{unheld}, nil},
		{"reads held by the contract", alone, "reads: held, write: [./keep/, ./app/]", "reads: held, write: [./keep/]", nil, nil},
		{"a declared refusal that stays", others, "write: [./keep/, ./app/], deny_read: [./app/key]", "write: [./keep/], deny_read: [./app/key]", nil, nil},
		{"a declared refusal that goes too", others, "write: [./keep/, ./app/], deny_read: [./app/key]", "write: [./keep/]", []string{key}, nil},
		{"direct reads, a write entry around the refusal", others, "reads: direct, write: [./keep/, ./app/], deny_read: [./app/key]", "reads: direct, write: [./keep/], deny_read: [./app/key]", nil,
			[]string{"Read app/.env at Basic protection (it was refused)", basic}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := builtinTable(t, tc.root, tc.before), builtinTable(t, tc.root, tc.after)
			for _, way := range []struct {
				name     string
				from, to *agent.RuleTable
				want     []string
			}{{"goes", a, b, tc.opened}, {"comes", b, a, tc.back}} {
				var said []string
				for _, family := range []string{"filesystem", "filesystem protection"} {
					for _, line := range familyOf(t, tc.root, family, way.from, way.to).NewlyAllowed {
						if strings.HasPrefix(line, "Read ") {
							said = append(said, line)
						}
					}
				}
				slices.Sort(said)
				if said = slices.Compact(said); !slices.Equal(said, way.want) {
					t.Errorf("the entry %s: %q, want %q", way.name, said, way.want)
				}
				// app/.env.local is not there when the contract is compiled: no row names it.
				opened := map[string]bool{}
				for _, name := range []string{"app/key", "app/.env", "app/.env.local"} {
					for _, tier := range composedTiers {
						read := agent.Action{Kind: agent.ActionFSRead, Path: filepath.Join(tc.root, name)}
						if decide.Evaluate(way.from, read, tier).Verdict != agent.VerdictAllow && decide.Evaluate(way.to, read, tier).Verdict == agent.VerdictAllow {
							opened[name] = true
						}
					}
				}
				for name, start := range map[string]string{"app/key": "Read app/key ", "app/.env": "Read app/.env ", "app/.env.local": unheld} {
					if about := slices.ContainsFunc(said, func(s string) bool { return strings.HasPrefix(s, start) }); opened[name] != about {
						t.Errorf("the entry %s: the decider opens a read of %s: %v, and the comparison says %q", way.name, name, opened[name], said)
					}
				}
			}
		})
	}
}

// TestAFolderThatGoesTakesItsWriteRefusalsAlong: a folder the agent may write, or ask about, holds files compile
// refuses to write there. When the folder's entry goes, no write of them comes through, and the comparison says so.
// What does come through, beneath an entry of fs.write, is a change of their mode, owner and attributes: a run refuses
// one only at such a refusal, so the comparison says that, and holds the change wider.
func TestAFolderThatGoesTakesItsWriteRefusalsAlong(t *testing.T) {
	root := placesProject(t, "keep/f", "app/.vscode/tasks.json", "app/.bashrc", "app/src/f")
	held := []string{"app/.vscode", "app/.bashrc"}
	attributes := []string{"Change the mode, owner or attributes of app/.bashrc (it was refused)", "Change the mode, owner or attributes of app/.vscode (it was refused)"}
	for _, tc := range []struct {
		name, before, after string
		there, back         agentdiff.Direction
		opened              []string
		attributesOpen      bool
	}{
		{"an fs.ask entry", "write: [./keep/], ask: [./app/]", "write: [./keep/]", agentdiff.Unchanged, agentdiff.Unchanged, nil, false},
		{"an fs.write entry", "write: [./keep/, ./app/]", "write: [./keep/]", agentdiff.Widened, agentdiff.Narrowed, attributes, true},
		{"an fs.write entry that becomes an fs.ask one", "write: [./keep/, ./app/]", "write: [./keep/], ask: [./app/]", agentdiff.Widened, agentdiff.Narrowed, attributes, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := builtinTable(t, root, tc.before), builtinTable(t, root, tc.after)
			if r := familyOf(t, root, "filesystem protection", a, b); r.Direction != tc.there || !slices.Equal(r.NewlyAllowed, tc.opened) {
				t.Errorf("the entry goes: %+v, want %s %q", r, tc.there, tc.opened)
			}
			if r := familyOf(t, root, "filesystem protection", b, a); r.Direction != tc.back || !slices.Equal(r.NoLongerAllowed, tc.opened) {
				t.Errorf("the entry comes: %+v, want %s without %q", r, tc.back, tc.opened)
			}
			for _, name := range held {
				p := filepath.Join(root, name)
				for _, tier := range composedTiers {
					w := agent.Action{Kind: agent.ActionFSWrite, Path: p}
					for _, rt := range []*agent.RuleTable{a, b} {
						if decide.Evaluate(rt, w, tier).Verdict == agent.VerdictAllow || asksAboutWrite(rt, p, false) {
							t.Errorf("%s: a write of %s comes through", tier, name)
						}
					}
					attr := agent.Action{Kind: agent.ActionFSAttr, Path: p}
					opens := decide.Evaluate(a, attr, tier).Verdict != agent.VerdictAllow && decide.Evaluate(b, attr, tier).Verdict == agent.VerdictAllow
					if opens != tc.attributesOpen {
						t.Errorf("%s: an attribute change of %s opens: %v, want %v", tier, name, opens, tc.attributesOpen)
					}
				}
			}
		})
	}
}
