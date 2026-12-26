// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import (
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/policy/execmatch/rows"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// ruled is a table whose command rules are entries ("deny:rm -r") parsed with the built-in rows and extra patterns,
// indexed with opts, and whose ExecCommands fields are those options, as compile sets them.
func ruled(t *testing.T, opts execmatch.IndexOptions, extra []*execmatch.Pattern, entries ...string) *agent.RuleTable {
	t.Helper()
	lists := map[string]execmatch.List{"allow": execmatch.ListAllow, "deny": execmatch.ListDeny, "ask": execmatch.ListAsk}
	var patterns []*execmatch.Pattern
	for _, e := range entries {
		list, entry, _ := strings.Cut(e, ":")
		p, err := execmatch.Parse(entry, lists[list], rows.Builtin())
		if err != nil {
			t.Fatal(err)
		}
		patterns = append(patterns, p)
	}
	patterns = append(patterns, extra...)
	ec := &agent.ExecCommands{Index: execmatch.NewIndex(rows.Builtin(), patterns, opts), Identities: opts.Identities,
		IdentitiesMore: opts.IdentitiesMore, Uutils: opts.Uutils, Loaders: opts.Loaders, Candidates: opts.Candidates}
	for tool := range opts.Unconstrained {
		if ec.Unconstrained == nil {
			ec.Unconstrained = map[string]string{}
		}
		ec.Unconstrained[tool] = "command"
	}
	return &agent.RuleTable{ExecCommands: ec}
}

// The program arguments family orders a change of the command rules only where every exec's decision moves one way;
// TestCommandOrderingAgreesWithTheDecision (pkg/spec/agent) checks the answers against the decisions of compiled
// contracts. These are the conditions one at a time, on tables made by hand.
func TestCommandRulesAreOrderedByWhatTheyDecide(t *testing.T) {
	var none execmatch.IndexOptions
	file := execmatch.ID{Dev: 1, Ino: 2}
	one := execmatch.IndexOptions{Identities: map[execmatch.ID]string{file: "kubectl"}}
	two := execmatch.IndexOptions{Identities: map[execmatch.ID]string{file: "kubectl"}, IdentitiesMore: map[execmatch.ID][]string{file: {"k2"}}}
	git := rows.Builtin().Lookup("git")
	cand := func(more ...string) execmatch.IndexOptions {
		return execmatch.IndexOptions{Candidates: execmatch.NewCandidates(append(slices.Clone(git.Builtins), more...), git.Common)}
	}
	grant := []*execmatch.Pattern{execmatch.ExactPattern("harness-hook", "tego", []string{"/opt/tego", "hook"})}
	cores := func(names ...string) *agent.RuleTable {
		rt := ruled(t, none, nil, "deny:rm -r")
		rt.CoreFiles = []agent.CoreFile{{ID: file, Path: "/store/coreutils", Names: names}}
		return rt
	}
	// whole, rust and withUnknown change the one core file of a table cores made.
	whole := func(rt *agent.RuleTable) *agent.RuleTable {
		rt.CoreFiles[0].Whole = true
		return rt
	}
	rust := func(rt *agent.RuleTable) *agent.RuleTable {
		rt.CoreFiles[0].Kind = agent.CoreKindRust
		return rt
	}
	withUnknown := func(rt *agent.RuleTable, names ...string) *agent.RuleTable {
		rt.CoreFiles[0].Unknown, rt.CoreFiles[0].OtherPaths = names, []string{"/usr/bin/relpath"}
		return rt
	}
	for _, tc := range []struct {
		name   string
		a, b   *agent.RuleTable
		want   Direction
		allows []string
	}{
		{"a worded entry added to a constrained tool", ruled(t, none, nil, "allow:kubectl get"), ruled(t, none, nil, "allow:kubectl get", "allow:kubectl set resources"),
			Widened, []string{"Run kubectl set resources"}},
		{"that entry removed", ruled(t, none, nil, "allow:kubectl get", "allow:kubectl set resources"), ruled(t, none, nil, "allow:kubectl get"), Narrowed, nil},
		{"a worded entry added beside a bare one", ruled(t, none, nil, "allow:kubectl", "allow:kubectl get"),
			ruled(t, none, nil, "allow:kubectl", "allow:kubectl get", "allow:kubectl describe"), Unchanged, nil},
		{"a bare entry added", ruled(t, none, nil, "allow:kubectl get"), ruled(t, none, nil, "allow:kubectl get", "allow:kubectl"),
			Widened, []string{"Run kubectl with any arguments"}},
		{"an implicit grant taken away", ruled(t, execmatch.IndexOptions{Unconstrained: map[string]bool{"kubectl": true}}, nil, "allow:kubectl get"),
			ruled(t, none, nil, "allow:kubectl get"), Narrowed, nil},
		{"a deny entry added beside one of its tool", ruled(t, none, nil, "deny:rm -r"), ruled(t, none, nil, "deny:rm -r", "deny:rm -f"), Narrowed, nil},
		{"that deny entry removed", ruled(t, none, nil, "deny:rm -r", "deny:rm -f"), ruled(t, none, nil, "deny:rm -r"),
			Widened, []string{"Run rm -f (no longer refused by exec.deny)"}},
		{"a tool's first deny entry", ruled(t, none, nil, "deny:git push"), ruled(t, none, nil, "deny:git push", "deny:rm -r"), Narrowed, nil},
		{"a tool's first deny entry beside an ask entry", ruled(t, none, nil, "ask:git push"), ruled(t, none, nil, "ask:git push", "deny:rm -r"), CannotClassify, nil},
		{"a tool's first deny entry beside a runtime grant", ruled(t, none, grant, "deny:git push"), ruled(t, none, grant, "deny:git push", "deny:rm -r"), CannotClassify, nil},
		{"a dispatching tool's first deny entry", ruled(t, none, nil, "deny:git push"), ruled(t, none, nil, "deny:git push", "deny:python"), CannotClassify, nil},
		{"an ask entry added", ruled(t, none, nil, "allow:kubectl get"), ruled(t, none, nil, "allow:kubectl get", "ask:kubectl delete"), CannotClassify, nil},
		{"an ask entry removed", ruled(t, none, nil, "allow:kubectl get", "ask:kubectl delete"), ruled(t, none, nil, "allow:kubectl get"), CannotClassify, nil},
		// The tool has a deny entry already, so nothing new is read: the ask alone moves kubectl delete from unlisted to asked.
		{"an ask entry added to a tool with a deny entry", ruled(t, none, nil, "allow:kubectl get", "deny:kubectl set"),
			ruled(t, none, nil, "allow:kubectl get", "deny:kubectl set", "ask:kubectl delete"), CannotClassify, nil},
		{"a file read as one more tool", ruled(t, one, nil, "allow:kubectl get"), ruled(t, two, nil, "allow:kubectl get", "allow:k2 describe"), Narrowed, nil},
		{"that tool taken off the file", ruled(t, two, nil, "allow:kubectl get", "allow:k2 describe"), ruled(t, one, nil, "allow:kubectl get"),
			Widened, []string{"Run k2 with any arguments"}},
		{"no command rule before", &agent.RuleTable{}, ruled(t, none, nil, "deny:rm -r"), Narrowed, nil},
		{"no command rule after", ruled(t, none, nil, "deny:rm -r"), &agent.RuleTable{}, Widened, []string{"Run rm -r (no longer refused by exec.deny)"}},
		{"other dynamic loaders", ruled(t, none, nil, "deny:rm -r", "deny:rm -f"), ruled(t, execmatch.IndexOptions{Loaders: map[execmatch.ID]bool{file: true}}, nil, "deny:rm -r"),
			CannotClassify, nil},
		{"another Rust core tools file", ruled(t, none, nil, "deny:rm -r", "deny:rm -f"),
			ruled(t, execmatch.IndexOptions{Uutils: map[execmatch.ID]execmatch.UutilsFile{file: {Names: []string{"rm"}}}}, nil, "deny:rm -r"), CannotClassify, nil},
		{"another git candidate set", ruled(t, cand(), nil, "deny:git push", "deny:git pull"), ruled(t, cand("remote-https"), nil, "deny:git push"), CannotClassify, nil},
		{"a git candidate set where only one table rules git", ruled(t, none, nil, "deny:rm -r"), ruled(t, cand("remote-https"), nil, "deny:rm -r", "deny:git push"), Narrowed, nil},
		// A bare entry rules nothing of its tool, so its file read as that tool decides nothing: no change of this family.
		{"a bare entry's file read as its tool, beside other rules", ruled(t, none, nil, "deny:rm -r"), ruled(t, one, nil, "deny:rm -r", "allow:kubectl"), Unchanged, nil},
		{"that bare entry removed", ruled(t, one, nil, "deny:rm -r", "allow:kubectl"), ruled(t, none, nil, "deny:rm -r"), Unchanged, nil},
		{"a bare entry of a tool that starts others, read from a file", ruled(t, none, nil, "deny:rm -r"),
			ruled(t, execmatch.IndexOptions{Identities: map[execmatch.ID]string{file: "python"}}, nil, "deny:rm -r", "allow:python"), CannotClassify, nil},
		{"a core file held to fewer names", cores("cat", "ls"), cores("ls"), Narrowed, nil},
		{"a core file held to one more name", cores("ls"), cores("cat", "ls"), Widened, []string{"Start cat from /store/coreutils, the core tools as one program file"}},
		{"two spellings of one GNU program", cores("install", "ls"), cores("ginstall", "ls"), Unchanged, nil},
		{"other names of a core file, neither set within the other", cores("cat"), cores("ls"), CannotClassify, nil},
		{"a core file that is whole in one table", cores("ls"), whole(cores("ls")), CannotClassify, nil},
		{"a core file of another kind", cores("ls"), rust(cores("ls")), CannotClassify, nil},
		{"a core file only one table has", cores("ls"), ruled(t, none, nil, "deny:rm -r"), CannotClassify, nil},
		{"a Rust core file held to fewer tools", rust(cores("cat", "ls")), rust(cores("ls")), Narrowed, nil},
		{"a Rust core file held to one more tool", rust(cores("ls")), rust(cores("cat", "ls")), Widened, []string{"Start cat from /store/coreutils, the core tools as one program file"}},
		{"a name of a Rust core file that picks no tool", rust(cores("ls")), withUnknown(rust(cores("ls")), "relpath"), Unchanged, nil},
		{"whole in both tables, other names", whole(cores("cat", "ls")), whole(cores("ls")), Unchanged, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := rowResult(t, "program arguments", tc.a, tc.b)
			if got.Direction != tc.want || !slices.Equal(got.NewlyAllowed, tc.allows) || got.Swapped {
				t.Fatalf("%+v, want %s %q", got, tc.want, tc.allows)
			}
		})
	}
}

// A file read as a tool only by its identity (here python, through a name that is no row's) is that tool's invocation,
// and an interpreter's invocation runs others: taking the reading away lets `-m pip install` pass a deny entry of pip,
// though no rule of python's own changed. The change is never Narrowed or Unchanged.
func TestAnInterpreterReadByIdentityOnlyIsNotLetGo(t *testing.T) {
	file := execmatch.ID{Dev: 1, Ino: 2}
	before := ruled(t, execmatch.IndexOptions{Identities: map[execmatch.ID]string{file: "python"}}, nil, "allow:python", "deny:pip install")
	after := ruled(t, execmatch.IndexOptions{}, nil, "deny:pip install")
	start := &execmatch.Facts{Requested: "py-x", Image: "py-x", Argv0: "py-x", Argv: []string{"py-x", "-m", "pip", "install", "x"},
		ArgvComplete: true, ID: file, HasID: true, Links: 1}
	if got := before.ExecCommands.Index.Decide(start).Outcome; got != execmatch.OutcomeRefused {
		t.Fatalf("before: %s, want refused", got)
	}
	if got := after.ExecCommands.Index.Decide(start).Outcome; got == execmatch.OutcomeRefused {
		t.Fatalf("after: %s, want not refused", got)
	}
	if got := rowResult(t, "program arguments", before, after); got.Direction == Narrowed || got.Direction == Unchanged {
		t.Fatalf("%+v, want %s or %s", got, Widened, CannotClassify)
	}
}

// An ask entry decides before the refusal of an unlisted invocation, so a file read as one more tool can turn a
// refusal into an ask: here `cat -r x` is refused as unlisted before, and after rm's reading of the same file meets the
// ask entry for `rm -r` first. The order is allow, ask, refuse, so that is a loosening; the change is never Narrowed.
func TestGrowthBesideAnAskEntryIsNotOrdered(t *testing.T) {
	file := execmatch.ID{Dev: 1, Ino: 2}
	before := ruled(t, execmatch.IndexOptions{Identities: map[execmatch.ID]string{file: "cat"}}, nil, "allow:cat foo", "ask:rm -r")
	after := ruled(t, execmatch.IndexOptions{Identities: map[execmatch.ID]string{file: "cat"}, IdentitiesMore: map[execmatch.ID][]string{file: {"rm"}}},
		nil, "allow:cat foo", "ask:rm -r", "allow:rm -i")
	start := &execmatch.Facts{Requested: "link", Image: "link", Argv0: "link", Argv: []string{"link", "-r", "x"},
		ArgvComplete: true, ID: file, HasID: true, Links: 1}
	if got := before.ExecCommands.Index.Decide(start); got.Outcome != execmatch.OutcomeRefused || !got.Unlisted {
		t.Fatalf("before: %+v, want an unlisted refusal", got)
	}
	if got := after.ExecCommands.Index.Decide(start); got.Outcome != execmatch.OutcomeRefused || got.List != execmatch.ListAsk {
		t.Fatalf("after: %+v, want the ask entry to decide", got)
	}
	if got := rowResult(t, "program arguments", before, after); got.Direction == Narrowed || got.Direction == Unchanged {
		t.Fatalf("%+v, want %s or %s", got, Widened, CannotClassify)
	}
}

// Candidates are compared only where both tables rule an autocorrect tool, because they change that tool's readings
// alone: an autocorrect row starts no invocation of its own, so its readings reach no other tool.
func TestNoAutocorrectRowDispatches(t *testing.T) {
	for _, r := range rows.Builtin().All() {
		if r.Autocorrect && (r.Multicall || r.Interp != nil) {
			t.Errorf("the %s row reads autocorrected words and dispatches: commandsAtMost compares Candidates only where both tables rule it", r.Tool)
		}
	}
}
