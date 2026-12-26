// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// tegoSignInRel is where `tego start` keeps every saved agent sign-in (internal/cli agentEnvRel, TestTegoWrittenSecrets
// holds the two together): one VAR='value' line per sign-in, so the file is the credential.
const tegoSignInRel = ".config/tego/agent.env"

// tegoConfigKept are the files beside it that stay readable: the registry's contracts, the project `tego start` set up
// last, and the list of what Tego made. A run (or a nested tego) reads them, and none holds a credential.
var tegoConfigKept = []string{".config/tego/agents/a.yaml", ".config/tego/last-project", ".config/tego/created.json"}

// TestBuiltInDenyReadCoversTegoSaveSignIns: Tego's own copy of every saved sign-in is a built-in row, read-denied at
// every enforcing tier whether it exists when the contract compiles or not, and the files beside it stay readable.
// ADR 0067 denied the vendors' own stores and left Tego's copy of the same tokens open to every run.
func TestBuiltInDenyReadCoversTegoSaveSignIns(t *testing.T) {
	t.Parallel()
	for _, present := range []bool{true, false} {
		name := "absent"
		if present {
			name = "present"
		}
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			secret := filepath.Join(f.home, tegoSignInRel)
			if err := os.MkdirAll(filepath.Join(f.home, ".config/tego/agents"), 0o700); err != nil {
				t.Fatal(err)
			}
			if present {
				f.file(secret, "CLAUDE_CODE_OAUTH_TOKEN='tok'\n", 0o600)
			}
			for _, k := range tegoConfigKept {
				f.file(filepath.Join(f.home, k), "x", 0o600)
			}
			rt, ds := f.compile(f.load("version: 0\nname: a\ncommand: [python]\n"))
			rule := "fs.deny_read[" + secret + "]"
			switch r := findFS(rt, FSDenyRead, secret); {
			case present && r == nil:
				t.Fatalf("no built-in deny_read rule for ~/%s:\n%s", tegoSignInRel, render(ds))
			case present && !r.BuiltIn:
				t.Errorf("~/%s: BuiltIn = false", tegoSignInRel)
			case !present && r != nil:
				t.Errorf("an absent ~/%s compiled a rule", tegoSignInRel)
			case !present:
				if !slices.ContainsFunc(rt.AbsentDenyRead, func(a AbsentRow) bool { return a.Path == secret }) {
					t.Errorf("absent ~/%s is not in AbsentDenyRead", tegoSignInRel)
				}
				if d, ok := rt.DenyReadPatternOf(secret); !ok || d.Rule != rule {
					t.Errorf("%s matches deny_read pattern %q, %v; want %s", secret, d.Rule, ok, rule)
				}
			}
			for _, tier := range enforcingTiers() {
				if got := rt.Evaluate(Action{Kind: ActionFSRead, Path: secret}, tier); got.Verdict != VerdictRefused || got.Rule != rule {
					t.Errorf("tier %s: read of %s is %q (rule %s), want refused by %s", tier, secret, got.Verdict, got.Rule, rule)
				}
				for _, k := range tegoConfigKept {
					p := filepath.Join(f.home, k)
					if got := rt.Evaluate(Action{Kind: ActionFSRead, Path: p}, tier); got.Verdict == VerdictRefused {
						t.Errorf("tier %s: read of ~/%s is refused (rule %s); it is no row", tier, k, got.Rule)
					}
				}
			}
		})
	}
}
