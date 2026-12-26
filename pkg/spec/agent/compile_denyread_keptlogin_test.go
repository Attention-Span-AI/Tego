// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The folders `tego setup` keeps Codex's own login in (internal/agentknow KeptLogins; internal/setup holds the two lists together).
const (
	keptPlan = ".local/share/tego/codex-chatgpt"
	keptKey  = ".local/share/tego/codex-api-key"
)

// keptFixture is a machine whose person signed Codex in with a plan: that folder is there, the API key's is not.
func keptFixture(t *testing.T) (f *fixture, login string) {
	t.Helper()
	f = newFixture(t)
	login = filepath.Join(f.home, keptPlan, "auth.json")
	if err := os.MkdirAll(filepath.Dir(login), 0o700); err != nil {
		t.Fatal(err)
	}
	f.file(login, `{"tokens":{}}`, 0o600)
	return f, login
}

// TestAnotherAgentIsRefusedTheKeptLogin: the login `tego setup` keeps for one agent is the credential the vendor's own
// store holds, so the rules of every other agent refuse it, there or not, and a wide write entry opens it for nobody.
func TestAnotherAgentIsRefusedTheKeptLogin(t *testing.T) {
	f, login := keptFixture(t)
	absent := filepath.Join(f.home, keptKey)
	rt, ds := f.compile(f.load("version: 0\nname: a\ncommand: [python]\n"))
	if r := findFS(rt, FSDenyRead, filepath.Dir(login)); r == nil || !r.BuiltIn {
		t.Fatalf("no built-in row for ~/%s:\n%s", keptPlan, render(ds))
	}
	if !slices.ContainsFunc(rt.AbsentDenyRead, func(a AbsentRow) bool { return a.Path == absent }) {
		t.Errorf("~/%s is not there and not among the absent rows", keptKey)
	}
	for _, tier := range enforcingTiers() {
		if got := rt.Evaluate(Action{Kind: ActionFSRead, Path: login}, tier); got.Verdict != VerdictRefused || got.Rule != "fs.deny_read["+filepath.Dir(login)+"]" {
			t.Errorf("tier %s: read of ~/%s/auth.json is %q (rule %s), want refused by its folder's row", tier, keptPlan, got.Verdict, got.Rule)
		}
	}

	rt, ds = f.compile(f.load("version: 0\nname: a\ncommand: [python]\nfs:\n  write: [\"" + filepath.Join(f.home, ".local/share") + "/\"]\n"))
	if r := findFS(rt, FSDenyRead, filepath.Dir(login)); r == nil || !r.Unenforced {
		t.Errorf("under a wider write entry the row is %+v, want it kept, with its warning:\n%s", r, render(ds))
	}
}

// TestTheAgentTheLoginIsForReadsIt: the rules file that names the folder in its own fs.write is that agent's, so the
// agent reads its login and renews it, also through a link on the way; the other login's folder stays refused.
func TestTheAgentTheLoginIsForReadsIt(t *testing.T) {
	for _, linked := range []bool{false, true} {
		t.Run(map[bool]string{false: "as made", true: "through a link"}[linked], func(t *testing.T) {
			f, login := keptFixture(t)
			if linked {
				share := filepath.Join(f.home, ".local/share")
				if err := os.Rename(share, filepath.Join(f.home, "disk")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(f.home, "disk"), share); err != nil {
					t.Fatal(err)
				}
			}
			rt, ds := f.compile(f.load("version: 0\nname: codex\ncommand: [python]\nfs:\n  write: [\"" + filepath.Dir(login) + "/\"]\n"))
			if HasErrors(ds) || findFS(rt, FSDenyRead, filepath.Dir(login)) != nil {
				t.Fatalf("the agent's own folder is refused:\n%s", render(ds))
			}
			if strings.Contains(render(ds), keptPlan) {
				t.Errorf("a diagnostic about the agent's own folder at every start:\n%s", render(ds))
			}
			other := filepath.Join(f.home, keptKey, "auth.json")
			real, err := filepath.EvalSymlinks(login)
			if err != nil {
				t.Fatal(err)
			}
			for _, tier := range enforcingTiers() {
				if got := rt.Evaluate(Action{Kind: ActionFSRead, Path: real}, tier); got.Verdict == VerdictRefused {
					t.Errorf("tier %s: the agent's read of its login is refused (rule %s)", tier, got.Rule)
				}
			}
			if d, ok := rt.DenyReadPatternOf(other); !ok {
				t.Errorf("%s is not refused (%+v)", other, d)
			}
		})
	}
}

// TestAProfileDoesNotOpenAKeptLogin: a profile cannot remove a built-in protection (ADR 0043 D3), so its write entry at
// the folder is a contradiction, and the message says where the entry belongs.
func TestAProfileDoesNotOpenAKeptLogin(t *testing.T) {
	f, login := keptFixture(t)
	src := writeProfile(t, f, "borrowed", "fs:\n  write: [\""+filepath.Dir(login)+"/\"]\n")
	path := filepath.Join(f.project, "agent.yaml")
	f.file(path, "version: 0\nname: a\nextends: borrowed\ncommand: [python]\n", 0o644)
	c, ds, err := Load(path, src)
	if err != nil {
		t.Fatalf("load: %v\n%s", err, render(ds))
	}
	_, ds, err = Compile(c, f.machine, f.opts()...)
	if err == nil || !hasCode(ds, CodeContradiction) || !strings.Contains(render(ds), "in fs.write of the rules file itself") {
		t.Errorf("a profile opened ~/%s: %v\n%s", keptPlan, err, render(ds))
	}
}
