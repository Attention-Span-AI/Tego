// SPDX-License-Identifier: AGPL-3.0-only

package decide

import (
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// TestAGitDirectoryOfTheTableTakesNoLink: in a git directory of RuleTable.GitDirs a symbolic link made there is refused
// under agent.GitDirLinkRule at every enforcing tier, and a file written there is the write entry's. A link made in the
// checkout beside it, and one beneath a write entry that lies inside the git directory, are the write entries'. Observe
// refuses nothing.
func TestAGitDirectoryOfTheTableTakesNoLink(t *testing.T) {
	rt := &agent.RuleTable{
		Contract: &agent.Contract{},
		FS: []agent.FSRule{
			{Kind: agent.FSWrite, Path: "/w/repo", Resolved: "/w/repo", Access: agent.AccessWriteSet},
			{Kind: agent.FSWrite, Path: "/w/repo/.git/inner", Resolved: "/w/repo/.git/inner", Access: agent.AccessWriteSet},
		},
		GitDirs: []string{"/w/repo/.git"},
	}
	link := func(p string) agent.Action { return agent.Action{Kind: agent.ActionFSWrite, Path: p, Link: true} }
	for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM} {
		rt.Tier = tier
		for _, c := range []struct {
			what string
			a    agent.Action
			rule string
		}{
			{"a link made in the git directory", link("/w/repo/.git/COMMIT_EDITMSG"), agent.GitDirLinkRule},
			{"a file written in the git directory", agent.Action{Kind: agent.ActionFSWrite, Path: "/w/repo/.git/COMMIT_EDITMSG"}, "fs.write[/w/repo]"},
			{"a link made in the checkout", link("/w/repo/src/link"), "fs.write[/w/repo]"},
			{"a link made beneath a write entry inside the git directory", link("/w/repo/.git/inner/link"), "fs.write[/w/repo/.git/inner]"},
		} {
			got := Evaluate(rt, c.a, tier)
			if want := c.rule == agent.GitDirLinkRule; (got.Verdict == agent.VerdictRefused) != want || got.Rule != c.rule {
				t.Errorf("%s at %s: %+v, want rule %q refused %v", c.what, tier, got, c.rule, want)
			}
		}
	}
	rt.Tier = backend.TierObserve
	if got := Evaluate(rt, link("/w/repo/.git/COMMIT_EDITMSG"), backend.TierObserve); got.Verdict == agent.VerdictRefused {
		t.Errorf("observe refuses a link in the git directory: %+v", got)
	}
}
