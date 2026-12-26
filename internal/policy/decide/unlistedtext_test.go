// SPDX-License-Identifier: AGPL-3.0-only

package decide

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/policy/execmatch/rows"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/reason"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestUnlistedStartIsToldByTheRuleTheMatcherWrites: the sentence an agent reads for a start no entry lists is chosen
// by the rule's prefix, which the matcher writes (execmatch.Result.Rule) and pkg/spec/reason reads. Neither package
// imports the other, so this test runs both: the rule of each real refusal, given to reason.Text, takes the sentence
// of an unlisted start, for a tool named with command words, for a name of a one-file core-tools program that no
// entry grants, and for the run's own grant of its harness hook; a deny entry's refusal keeps the program's sentence.
func TestUnlistedStartIsToldByTheRuleTheMatcherWrites(t *testing.T) {
	const unlisted = ": this run's rules list the names and commands that may start, and this start of that program is not among them (rule "
	const program = ": that program is not allowed to run in this run (rule "
	pattern := func(list execmatch.List, body string) *execmatch.Pattern {
		t.Helper()
		p, err := execmatch.Parse(body, list, rows.Builtin())
		if err != nil {
			t.Fatalf("Parse(%q): %v", body, err)
		}
		return p
	}
	index := func(o execmatch.IndexOptions, ps ...*execmatch.Pattern) *execmatch.Index {
		return execmatch.NewIndex(rows.Builtin(), ps, o)
	}
	start := func(name string, argv ...string) *execmatch.Facts {
		return &execmatch.Facts{Requested: name, Path: "/usr/bin/" + name, Image: name, Argv0: argv[0], Argv: argv, ArgvComplete: true}
	}
	core := execmatch.ID{Dev: 7, Ino: 4242} // the one file every core tool is, on such a system
	rm := start("rm", "rm", "-rf", "src")
	rm.Image, rm.ID, rm.HasID, rm.Links = "coreutils", core, true, 1
	hook := []string{"/opt/tego/bin/tego", "hook", "claude-code"}
	for _, tc := range []struct {
		name     string
		ix       *execmatch.Index
		f        *execmatch.Facts
		unlisted bool
		rule     string
		told     string
	}{
		{"a tool named with command words, another command",
			index(execmatch.IndexOptions{}, pattern(execmatch.ListAllow, "kubectl get")),
			start("kubectl", "kubectl", "set", "resources", "deployment/web"), true, "exec.args[kubectl]", unlisted},
		{"a core-tools name no entry grants",
			index(execmatch.IndexOptions{Applets: map[execmatch.ID][]string{core: {"ls"}}}, pattern(execmatch.ListAllow, "ls")),
			rm, true, "exec.args[rm]", unlisted},
		{"the hook's binary, another command",
			index(execmatch.IndexOptions{}, execmatch.ExactPattern(agent.HarnessHookGrant, "tego", hook)),
			&execmatch.Facts{Requested: "tego", Path: hook[0], Image: "tego", Argv0: hook[0], Argv: []string{hook[0], "events"}, ArgvComplete: true},
			true, "exec." + agent.HarnessHookGrant + "[" + hook[0] + "]", unlisted},
		{"a deny entry",
			index(execmatch.IndexOptions{}, pattern(execmatch.ListDeny, "git push")),
			start("git", "git", "push"), false, "exec.deny[git push]", program},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := tc.ix.Decide(tc.f)
			if res.Outcome != execmatch.OutcomeRefused || res.Unlisted != tc.unlisted || res.Rule() != tc.rule {
				t.Fatalf("the matcher: outcome %s, unlisted %v, rule %q; want refused, unlisted %v, rule %q", res.Outcome, res.Unlisted, res.Rule(), tc.unlisted, tc.rule)
			}
			if got := reason.Text(record.ReasonExecNotAllowed, "exec", tc.f.Path, res.Rule()); !strings.Contains(got, tc.told) {
				t.Errorf("rule %q is told as\n%s\nwant it to hold %q", res.Rule(), got, tc.told)
			}
		})
	}
}
