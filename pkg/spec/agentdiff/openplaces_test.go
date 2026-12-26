// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import (
	"slices"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

func refusedWrite(path, resolved string, names ...agent.HeldName) agent.FSRule {
	return agent.FSRule{Kind: agent.FSDenyWrite, Path: path, Resolved: resolved, BuiltIn: true, Unenforced: true, Names: names}
}

func askScope(path string) agent.FSRule {
	return agent.FSRule{Kind: agent.FSAsk, Path: path, Resolved: path}
}

// TestAWriteRefusalThatGoesIsReadAgainstWhatStays takes one write refusal away and leaves one thing in the new table that
// could let a write, or a question about one, through where it refused. Each case is one way the deciders have: with it
// the refusal's going widens and names the place, from either list. Without any (the first case), an approval scope's
// refusal goes unseen and an ordinary one leaves only its file's mode, owner and attributes open.
func TestAWriteRefusalThatGoesIsReadAgainstWhatStays(t *testing.T) {
	// The folder's own .vscode is a link into a folder of settings, and the way to that one goes over a link in a third.
	protected := refusedWrite("/w/app/.vscode", "/w/settings/code", agent.HeldName{Path: "/w/links/code"}, agent.HeldName{Path: "/w/late/dir", Missing: true})
	grantVia := func(path, resolved string) agent.FSRule {
		r := writeGrant(path)
		r.Resolved = resolved
		return r
	}
	alias := func(r agent.FSRule, of string) agent.FSRule {
		r.AliasOf = of
		return r
	}
	device := agent.FSRule{Kind: agent.FSWrite, Path: "/dev/null", Resolved: "/dev/null", Access: agent.AccessWriteFile, BuiltIn: true, StdDevice: true}
	implicit := agent.FSRule{Kind: agent.FSImplicit, Path: "/w/app", Resolved: "/w/app", Access: agent.AccessWriteFile}
	linkInside := deny("/w/app/.vscode/out", false)
	linkInside.Resolved = "/w/other"
	for _, tc := range []struct {
		name string
		row  agent.FSRule
		fs   []agent.FSRule // the new table's rows
		ask  []agent.FSRule
		open bool
	}{
		{"nothing near", protected, []agent.FSRule{writeGrant("/w/app/src"), writeGrant("/w/apple"), deny("/w/app", false), device}, []agent.FSRule{askScope("/w/settings/codex")}, false},
		{"a write place at the written path", protected, []agent.FSRule{writeGrant("/w/app/.vscode")}, nil, true},
		{"a write place above the written path", protected, []agent.FSRule{writeGrant("/w/app")}, nil, true},
		{"a write place above the resolved path", protected, []agent.FSRule{writeGrant("/w/settings")}, nil, true},
		{"a write place that leads above the resolved path", protected, []agent.FSRule{grantVia("/x", "/w/settings")}, nil, true},
		{"a write place written above it that leads elsewhere", protected, []agent.FSRule{grantVia("/w/app", "/x")}, nil, true},
		{"a write place around a link on the way", protected, []agent.FSRule{writeGrant("/w/links")}, nil, true},
		{"a write place around a name on the way that is missing", protected, []agent.FSRule{writeGrant("/w/late")}, nil, true},
		{"a write place beneath a name on the way that is missing", protected, []agent.FSRule{writeGrant("/w/late/dir/x")}, nil, true},
		{"a write place beneath the written path", protected, []agent.FSRule{writeGrant("/w/app/.vscode/tasks")}, nil, true},
		{"a write place beneath the resolved path", protected, []agent.FSRule{writeGrant("/w/settings/code/tasks")}, nil, true},
		{"everything a write place", protected, []agent.FSRule{writeGrant("/")}, nil, true},
		{"an approval scope above it", protected, nil, []agent.FSRule{askScope("/w/app")}, true},
		{"an approval scope around a link on the way", protected, nil, []agent.FSRule{askScope("/w/links")}, true},
		{"an approval scope beneath it", protected, nil, []agent.FSRule{askScope("/w/settings/code/tasks")}, true},
		{"a standard device", refusedWrite("/dev/null", "/dev/null"), []agent.FSRule{device}, nil, true},
		{"a row of another kind with a write right", protected, []agent.FSRule{implicit}, nil, true},
		{"another name of a target whose own place is written", alias(refusedWrite("/mnt/x", "/mnt/x"), "/w/app/.vscode"), []agent.FSRule{writeGrant("/w/app")}, nil, true},
		{"a write place that is another name of the folder", protected, []agent.FSRule{alias(writeGrant("/mnt/app"), "/w/app")}, nil, true},
		{"a link beneath it that leads out", protected, []agent.FSRule{linkInside}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, list := range []struct {
				name string
				set  func(*agent.RuleTable)
				gone string // what goes with the refusal when nothing near is open
			}{
				{"deny_write", func(t *agent.RuleTable) { t.DenyWrite = []agent.FSRule{tc.row} }, "Change the mode, owner or attributes of "},
				{"approval scope", func(t *agent.RuleTable) { t.AskDenyWrite = []agent.FSRule{tc.row} }, ""},
			} {
				with, without := tableWith(tc.fs...), tableWith(tc.fs...)
				with.FSAsk, without.FSAsk = tc.ask, tc.ask
				list.set(with)
				want, wantBack, allowed := Widened, Narrowed, []string{"Write " + tc.row.Resolved + " (it was refused)"}
				if !tc.open {
					allowed = []string{list.gone + tc.row.Resolved + " (it was refused)"}
					if list.gone == "" {
						want, wantBack, allowed = Unchanged, Unchanged, nil
					}
				}
				if r := rowResult(t, "filesystem protection", with, without); r.Direction != want || !slices.Equal(r.NewlyAllowed, allowed) {
					t.Errorf("%s, the refusal goes: %+v, want %s %q", list.name, r, want, allowed)
				}
				if r := rowResult(t, "filesystem protection", without, with); r.Direction != wantBack || !slices.Equal(r.NoLongerAllowed, allowed) {
					t.Errorf("%s, the refusal comes: %+v, want %s without %q", list.name, r, wantBack, allowed)
				}
			}
		})
	}
}

// TestARefusalThatStaysInTheOrdinaryListIsHeld: a built-in refusal beneath a write entry refuses all that the same one
// refused in an approval scope beside it. A declared one does not stand in for it, since a write entry beneath reopens
// it, nor does one that holds fewer names on the way.
func TestARefusalThatStaysInTheOrdinaryListIsHeld(t *testing.T) {
	builtIn := refusedWrite("/w/app/.vscode", "/w/app/.vscode", agent.HeldName{Path: "/w/app/.vscode", Missing: true})
	declared, fewer := builtIn, builtIn
	declared.BuiltIn, declared.Raw = false, "./app/.vscode"
	fewer.Names = nil
	for _, tc := range []struct {
		name      string
		row, held agent.FSRule
		want      Direction
	}{
		{"the same built-in one", builtIn, builtIn, Unchanged},
		{"a declared one", builtIn, declared, Widened},
		{"a declared one for a declared one", declared, declared, Widened},
		{"one that holds fewer names", builtIn, fewer, Widened},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := tableWith(writeGrant("/w")), tableWith(writeGrant("/w"))
			a.AskDenyWrite = []agent.FSRule{tc.row}
			a.DenyWrite, b.DenyWrite = []agent.FSRule{tc.held}, []agent.FSRule{tc.held}
			if r := rowResult(t, "filesystem protection", a, b); r.Direction != tc.want {
				t.Errorf("%+v, want %s", r, tc.want)
			}
		})
	}
}

// TestAnApprovalRefusalThatGoesWithTheEnforcementShows: a table that enforces nothing lets every write through, and that
// is the protection tier's change: the whole comparison is never narrower for it.
func TestAnApprovalRefusalThatGoesWithTheEnforcementShows(t *testing.T) {
	a, b := table(), table()
	a.Tier, b.Tier = backend.TierLandlock, backend.TierObserve
	a.FSAsk, a.AskDenyWrite = []agent.FSRule{askScope("/w")}, []agent.FSRule{refusedWrite("/w/.vscode", "/w/.vscode")}
	if d, why := Fold(Compare(a, b)); d != OverallMixed {
		t.Errorf("%s %v, want mixed", d, why)
	}
}
