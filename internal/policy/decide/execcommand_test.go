// SPDX-License-Identifier: AGPL-3.0-only

package decide

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/policy/execmatch/rows"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// commandTable is a hand-built deny-list table with the given entries ("deny: git push").
func commandTable(t *testing.T, entries ...string) *agent.RuleTable {
	t.Helper()
	sec := &agent.ExecSection{}
	var ps []*execmatch.Pattern
	for _, e := range entries {
		list, body, _ := strings.Cut(e, ": ")
		l := map[string]execmatch.List{"allow": execmatch.ListAllow, "deny": execmatch.ListDeny, "ask": execmatch.ListAsk}[list]
		switch l {
		case execmatch.ListAllow:
			sec.Allow = append(sec.Allow, body)
		case execmatch.ListDeny:
			sec.Deny = append(sec.Deny, body)
		case execmatch.ListAsk:
			sec.Ask = append(sec.Ask, body)
		}
		p, err := execmatch.Parse(body, l, rows.Builtin())
		if err != nil {
			t.Fatal(err)
		}
		ps = append(ps, p)
	}
	if sec.Allow == nil && sec.Deny == nil {
		sec.Deny = []string{}
	}
	ec := &agent.ExecCommands{Index: execmatch.NewIndex(rows.Builtin(), ps, execmatch.IndexOptions{})}
	for _, p := range ps {
		ec.Entries = append(ec.Entries, agent.ExecCommandEntry{Pattern: p})
	}
	return &agent.RuleTable{Contract: &agent.Contract{Exec: sec}, ExecCommands: ec, Tier: backend.TierLandlock,
		Reach: []backend.Tier{backend.TierLandlock}, Record: agent.RecordSummary}
}

// TestEvaluateExecCommand: compile --test's exec rows run through the image floor, then the command rules, then the
// gate (ADR 0048 (4)); a refusal names the entry, its list and how it matched, and an ask is completion_unsupported.
func TestEvaluateExecCommand(t *testing.T) {
	rt := commandTable(t, "deny: git push", "ask: npm install")
	for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM} {
		got := Evaluate(rt, agent.Action{Kind: agent.ActionExec, Argv: []string{"git", "-C", ".", "push"}}, tier)
		if got.Verdict != agent.VerdictRefused || got.Rule != "exec.deny[git push]" || got.Reason != record.ReasonExecNotAllowed ||
			got.CommandRule != "git push" || got.CommandList != "deny" || got.CommandMatch != "definite" || got.ArgvFacts != "test_row" {
			t.Errorf("%s: git -C . push: %+v", tier, got)
		}
		got = Evaluate(rt, agent.Action{Kind: agent.ActionExec, Argv: []string{"npm", "i", "x"}}, tier)
		if got.Verdict != agent.VerdictRefused || got.Rule != "exec.ask[npm install]" || !got.CompletionUnsupported {
			t.Errorf("%s: npm i: %+v", tier, got)
		}
		got = Evaluate(rt, agent.Action{Kind: agent.ActionExec, Argv: []string{"git", "status"}}, tier)
		if got.Verdict != agent.VerdictAllow || got.CommandRule != "" {
			t.Errorf("%s: git status: %+v", tier, got)
		}
	}
	if got := Evaluate(rt, agent.Action{Kind: agent.ActionExec, Argv: []string{"git", "push"}}, backend.TierObserve); got.Verdict != agent.VerdictAllow {
		t.Errorf("observe enforces nothing: %+v", got)
	}
	// A #! script through an interpreter row: python3 -m pip under deny pip install.
	rt = commandTable(t, "deny: pip install")
	got := Evaluate(rt, agent.Action{Kind: agent.ActionExec, Path: "/usr/local/bin/pipx-shim", Script: "/usr/bin/python3", ScriptArg: "",
		Argv: []string{"pipx-shim", "install", "x"}}, backend.TierLandlock)
	if got.Verdict != agent.VerdictAllow {
		t.Errorf("an unrelated script: %+v", got)
	}
	got = Evaluate(rt, agent.Action{Kind: agent.ActionExec, Argv: []string{"python3", "-m", "pip", "install", "x"}}, backend.TierLandlock)
	if got.Verdict != agent.VerdictRefused || got.CommandVia != "interpreter" {
		t.Errorf("python3 -m pip install: %+v", got)
	}
}

// TestEvaluateExecCommandFloorFirst: an image the floor refuses is never asked about, and an allow-list table's
// constrained tool refuses an unlisted invocation under exec.args[<tool>].
func TestEvaluateExecCommandFloorFirst(t *testing.T) {
	rt := commandTable(t, "allow: git status")
	rt.Exec = []agent.ExecRule{{Raw: "git", Path: "/usr/bin/git", Basename: "git", ByName: true, Verdict: agent.VerdictAllow, Source: agent.ExecSourceAllow}}
	got := Evaluate(rt, agent.Action{Kind: agent.ActionExec, Path: "/usr/bin/git", Argv: []string{"git", "push"}}, backend.TierLandlock)
	if got.Verdict != agent.VerdictRefused || got.Rule != "exec.args[git]" || got.CommandList != "unlisted" || got.CommandMatch != "" {
		t.Errorf("git push under allow git status: %+v (an unlisted refusal has no command_match)", got)
	}
	got = Evaluate(rt, agent.Action{Kind: agent.ActionExec, Path: "/usr/bin/git", Argv: []string{"git", "status", "-s"}}, backend.TierLandlock)
	if got.Verdict != agent.VerdictAllow || got.Rule != "exec[git]" || got.CommandRule != "git status" || got.CommandList != "allow" {
		t.Errorf("git status -s: %+v", got)
	}
	got = Evaluate(rt, agent.Action{Kind: agent.ActionExec, Path: "/usr/bin/curl", Argv: []string{"curl", "x"}}, backend.TierLandlock)
	if got.Verdict != agent.VerdictRefused || got.Rule != agent.UnmatchedRule || got.CommandRule != "" {
		t.Errorf("an unlisted image is refused by the floor alone: %+v", got)
	}
}

// TestEvaluateExecCommandLoader: compile --test reads the program a directly-invoked dynamic loader runs, as the
// supervisor does (ADR 0048 (3)): `ld-linux-x86-64.so.2 /usr/bin/rm -rf tree` under deny: [rm -r]
// is refused via loader, behind loader options too, and as a #! line's interpreter with rm as its argument; rm -f
// through the loader is allowed. An image is a loader by its name only, as in the run: a
// static-pie program's words are its own operands, so `rg git push` and `backup /usr/bin/rm -rf old` run.
func TestEvaluateExecCommandLoader(t *testing.T) {
	rt := commandTable(t, "deny: rm -r", "deny: git push")
	const ld = "/lib64/ld-linux-x86-64.so.2"
	for _, c := range []struct {
		a    agent.Action
		want agent.Verdict
	}{
		{agent.Action{Kind: agent.ActionExec, Path: ld, Argv: []string{ld, "/usr/bin/rm", "-rf", "tree"}}, agent.VerdictRefused},
		{agent.Action{Kind: agent.ActionExec, Path: ld, Argv: []string{ld, "--preload", "x.so", "/usr/bin/rm", "-r", "t"}}, agent.VerdictRefused},
		{agent.Action{Kind: agent.ActionExec, Path: "/work/s", Script: ld, ScriptArg: "/usr/bin/rm", Argv: []string{"./s", "-r", "tree"}}, agent.VerdictRefused},
		{agent.Action{Kind: agent.ActionExec, Path: ld, Argv: []string{ld, "/usr/bin/rm", "-f", "x"}}, agent.VerdictAllow},
		{agent.Action{Kind: agent.ActionExec, Path: "/work/rg", Argv: []string{"rg", "git", "push"}}, agent.VerdictAllow},
		{agent.Action{Kind: agent.ActionExec, Path: "/work/backup", Argv: []string{"backup", "/usr/bin/rm", "-rf", "/old"}}, agent.VerdictAllow},
	} {
		got := Evaluate(rt, c.a, backend.TierLandlock)
		if got.Verdict != c.want || (c.want == agent.VerdictRefused && (got.Rule != "exec.deny[rm -r]" || got.CommandVia != "loader")) {
			t.Errorf("%v: %+v, want %s", c.a.Argv, got, c.want)
		}
	}
}

// TestCommandFactsDirEntry: a directory exec.allow entry grants any file under it, so compile reads the image as the
// requested file's basename, never the directory's last component. Under allow: ["/work/t/"]
// and deny: [git push], `/work/t/mytool push` is allowed (mytool is not git); a real git under the directory is still
// read as git and its push refused, so the fix does not open a hole.
func TestCommandFactsDirEntry(t *testing.T) {
	rt := commandTable(t, "deny: git push")
	// The directory's own last component is "git", a ruled tool: the bug read it as the image, so mytool's push was
	// refused as git push. The image is the requested file's basename.
	rt.Exec = []agent.ExecRule{
		{Raw: "/work/git/", Path: "/work/git/", IsDir: true, Verdict: agent.VerdictAllow, Source: agent.ExecSourceAllow},
		{Raw: "/bin/sh", Path: "/bin/sh", Basename: "sh", Verdict: agent.VerdictAllow, Source: agent.ExecSourceAllow},
	}
	got := Evaluate(rt, agent.Action{Kind: agent.ActionExec, Path: "/work/git/mytool", Argv: []string{"mytool", "push"}}, backend.TierLandlock)
	if got.Verdict != agent.VerdictAllow || got.CommandRule != "" {
		t.Errorf("/work/git/mytool push under a directory grant: %+v, want allow with no command rule (mytool is not git)", got)
	}
	got = Evaluate(rt, agent.Action{Kind: agent.ActionExec, Path: "/work/git/git", Argv: []string{"git", "push"}}, backend.TierLandlock)
	if got.Verdict != agent.VerdictRefused || got.Rule != "exec.deny[git push]" {
		t.Errorf("/work/git/git push under a directory grant: %+v, want refused exec.deny[git push] (its basename is git)", got)
	}
}

// TestExecCommandAsksOnlyATableThatHasRules: the supervisor asks the command rules only of a table that has some
// (HasRules), so compile --test and the dashboard's facts must not show a refusal the run does not make. A table whose
// only command entries are lifted (a worded entry beside a bare one) has none, and a dispatch past the matcher's bounds
// would be refused command-unresolved by the index alone.
func TestExecCommandAsksOnlyATableThatHasRules(t *testing.T) {
	lifted := func() *agent.RuleTable {
		var ps []*execmatch.Pattern
		for _, e := range []string{"kubectl", "kubectl get"} {
			p, err := execmatch.Parse(e, execmatch.ListAllow, rows.Builtin())
			if err != nil {
				t.Fatal(err)
			}
			ps = append(ps, p)
		}
		ec := &agent.ExecCommands{Index: execmatch.NewIndex(rows.Builtin(), ps, execmatch.IndexOptions{})}
		for _, p := range ps {
			ec.Entries = append(ec.Entries, agent.ExecCommandEntry{Pattern: p})
		}
		return &agent.RuleTable{Contract: &agent.Contract{Exec: &agent.ExecSection{Allow: []string{"kubectl", "kubectl get"}}},
			ExecCommands: ec, Tier: backend.TierLandlock, Reach: []backend.Tier{backend.TierLandlock}, Record: agent.RecordSummary}
	}
	argv := []string{"busybox", "busybox", "busybox", "busybox", "busybox", "busybox", "kubectl", "get", "pods"}
	f := execmatch.Facts{Requested: "busybox", Image: "busybox", Argv0: "busybox", Argv: argv, ArgvComplete: true}
	rt := lifted()
	if rt.ExecCommands.HasRules() {
		t.Fatal("the table has command rules: the case proves nothing")
	}
	if got := rt.ExecCommands.Index.Decide(&f); got.Outcome != execmatch.OutcomeRefused || !got.Overflow {
		t.Fatalf("the index alone: %+v, want the overflow refusal the case needs", got)
	}
	if got := ExecCommand(rt, &f); got.Outcome != execmatch.OutcomeNone || !got.Final {
		t.Errorf("a table with no command rules decided an exec: %+v", got)
	}
	// With a rule the table asks, as the run does: a deny entry makes the same dispatch refuse.
	rt = commandTable(t, "deny: rm -r")
	if got := ExecCommand(rt, &f); got.Outcome != execmatch.OutcomeRefused || !got.Overflow {
		t.Errorf("a table with a deny entry: %+v, want refused command-unresolved", got)
	}
}

// TestCommandFactsCoreFile: a compile --test row whose floor rule grants a GNU coreutils file the table constrains
// (ADR 0174 D18) is decided as a start of that file, as the run decides it: `ls` started as rm is refused exec.args[rm],
// and as ls it is allowed.
func TestCommandFactsCoreFile(t *testing.T) {
	rt := commandTable(t, "allow: ls")
	id := execmatch.ID{Dev: 3, Ino: 77}
	core := "/nix/store/x-coreutils/bin/coreutils"
	rt.Exec = []agent.ExecRule{{Raw: "ls", Path: "/sw/bin/ls", Resolved: core, Basename: "ls", ByName: true, Verdict: agent.VerdictAllow, Source: agent.ExecSourceAllow}}
	rt.CoreFiles = []agent.CoreFile{{ID: id, Path: core, Names: []string{"ls"}}}
	p, err := execmatch.Parse("ls", execmatch.ListAllow, rows.Builtin())
	if err != nil {
		t.Fatal(err)
	}
	rt.ExecCommands.Index = execmatch.NewIndex(rows.Builtin(), []*execmatch.Pattern{p}, execmatch.IndexOptions{Applets: map[execmatch.ID][]string{id: {"ls"}}})
	got := Evaluate(rt, agent.Action{Kind: agent.ActionExec, Path: "/sw/bin/ls", Argv: []string{"rm", "-rf", "src"}}, backend.TierLandlock)
	if got.Verdict != agent.VerdictRefused || got.Rule != "exec.args[rm]" {
		t.Errorf("ls started as rm: %+v, want refused exec.args[rm]", got)
	}
	if got := Evaluate(rt, agent.Action{Kind: agent.ActionExec, Path: "/sw/bin/ls", Argv: []string{"ls", "x"}}, backend.TierLandlock); got.Verdict != agent.VerdictAllow {
		t.Errorf("ls: %+v, want allow", got)
	}
}

// TestCommandFactsCoreFileScript: a script row whose #! interpreter is a core tools file held to names is decided as the
// run decides it (ADR 0174 D18 and D23): the file's identity is the interpreter's, never the script's; the names are the
// #! path and the script's own, as spelled and not as the walk landed them; and what a script's own name may do is the
// build's. The tables are Ubuntu's layout (a hard link per tool), NixOS's Rust package and NixOS's GNU file (one link
// the profile's names all lead to).
func TestCommandFactsCoreFileScript(t *testing.T) {
	id := execmatch.ID{Dev: 3, Ino: 77}
	const ubuntu, store = "/usr/lib/cargo/bin/coreutils/env", "/nix/store/u-uutils/bin/coreutils"
	type row struct {
		name    string
		a       agent.Action
		refused string // the refusal's rule, "" for an allow
	}
	script := func(path, spelled, interp, landed string) agent.Action {
		return agent.Action{Kind: agent.ActionExec, Path: path, Spelled: spelled, Script: landed, ScriptSpelled: interp, ScriptArg: "bash"}
	}
	for name, tc := range map[string]struct {
		kind, path, resolved string
		rust                 execmatch.UutilsFile
		rows                 []row
	}{
		"Ubuntu": {agent.CoreKindRust, "/usr/bin/env", ubuntu, execmatch.UutilsFile{Checked: true, Build: "0.10.0", Names: []string{"env", "ls", "rm", "install"}}, []row{
			{"a name that ends with no tool", script("/w/build.py", "", "/usr/bin/env", ubuntu), ""},
			{"a name that ends with a tool", script("/w/install.sh", "", "/usr/bin/env", ubuntu), "exec.args[install]"},
			{"the name the agent spells decides", script("/w/build.py", "/w/install.sh", "/usr/bin/env", ubuntu), "exec.args[install]"},
			{"a row no walk landed", agent.Action{Kind: agent.ActionExec, Path: "/w/install.sh", Script: "/usr/bin/env"}, "exec.args[install]"},
		}},
		"NixOS, the Rust package": {agent.CoreKindRust, "/sw/bin/env", store, execmatch.UutilsFile{Build: "0.13.0", Names: []string{"env", "ls", "rm", "install"}}, []row{
			{"a name that ends with no tool", script("/w/build.py", "", "/usr/bin/env", store), "exec.args[coreutils]"},
			{"a name that ends with a tool", script("/w/install", "", "/usr/bin/env", store), "exec.args[install]"},
			{"env started by its path", agent.Action{Kind: agent.ActionExec, Path: store, Spelled: "/usr/bin/env"}, ""},
			{"the package's own link by its path", agent.Action{Kind: agent.ActionExec, Path: store}, "exec.args[coreutils]"},
		}},
		"NixOS, GNU's file": {"", "/sw/bin/env", store, execmatch.UutilsFile{}, []row{
			{"a name that ends with no tool", script("/w/build.py", "", "/usr/bin/env", store), ""},
			{"a name that ends with a tool", script("/w/install.sh", "", "/usr/bin/env", store), ""},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			rt := commandTable(t, "allow: env")
			rt.Exec = []agent.ExecRule{
				{Raw: "env", Path: tc.path, Resolved: tc.resolved, Basename: "env", ByName: true, Verdict: agent.VerdictAllow, Source: agent.ExecSourceAllow},
				{Raw: "/w/", Path: "/w", Resolved: "/w", IsDir: true, Verdict: agent.VerdictAllow, Source: agent.ExecSourceAllow},
			}
			rt.CoreFiles = []agent.CoreFile{{ID: id, Kind: tc.kind, Path: tc.resolved, Names: []string{"env"}}}
			o := execmatch.IndexOptions{Applets: map[execmatch.ID][]string{id: {"env"}}}
			if tc.kind == agent.CoreKindRust {
				files := map[execmatch.ID]execmatch.UutilsFile{id: tc.rust}
				rt.ExecCommands.Uutils = files
				o = execmatch.IndexOptions{Uutils: files, UutilsTools: map[execmatch.ID][]string{id: {"env"}}}
			}
			rt.ExecCommands.Index = execmatch.NewIndex(rows.Builtin(), nil, o)
			for _, r := range tc.rows {
				got := Evaluate(rt, r.a, backend.TierLandlock)
				want := agent.VerdictAllow
				if r.refused != "" {
					want = agent.VerdictRefused
				}
				if got.Verdict != want || r.refused != "" && got.Rule != r.refused {
					t.Errorf("%s: %+v, want %s %s", r.name, got, want, r.refused)
				}
			}
		})
	}
}

// TestCommandFactsRustCoreFile: a compile --test row whose floor rule grants the Rust core tools' file the table holds
// to its grants' tools (ADR 0174 D23) is decided as a start of that file, as the run decides it, through whichever hard
// link of the file the row's entry leads to: `cat` started as rm is refused exec.args[rm], and as cat it is allowed.
func TestCommandFactsRustCoreFile(t *testing.T) {
	rt := commandTable(t, "allow: ls")
	id := execmatch.ID{Dev: 3, Ino: 77}
	const dir = "/usr/lib/cargo/bin/coreutils/"
	rt.Exec = []agent.ExecRule{
		{Raw: "ls", Path: "/usr/bin/ls", Resolved: dir + "ls", Basename: "ls", ByName: true, Verdict: agent.VerdictAllow, Source: agent.ExecSourceAllow},
		{Raw: "cat", Path: "/usr/bin/cat", Resolved: dir + "cat", Basename: "cat", ByName: true, Verdict: agent.VerdictAllow, Source: agent.ExecSourceAllow},
	}
	rt.CoreFiles = []agent.CoreFile{{ID: id, Kind: agent.CoreKindRust, Path: dir + "ls", OtherPaths: []string{dir + "cat"}, Names: []string{"cat", "ls"}}}
	files := map[execmatch.ID]execmatch.UutilsFile{id: {Checked: true, Build: "0.2.2", Names: []string{"ls", "cat", "rm"}}}
	rt.ExecCommands.Uutils = files
	rt.ExecCommands.Index = execmatch.NewIndex(rows.Builtin(), nil, execmatch.IndexOptions{Uutils: files, UutilsTools: map[execmatch.ID][]string{id: {"cat", "ls"}}})
	for _, tc := range []struct {
		path string
		argv []string
		want agent.Verdict
		rule string
	}{
		{"/usr/bin/cat", []string{"rm", "-rf", "src"}, agent.VerdictRefused, "exec.args[rm]"},
		{"/usr/bin/cat", []string{"cat", "f"}, agent.VerdictAllow, ""},
		{"/usr/bin/ls", []string{"x"}, agent.VerdictRefused, "exec.args[coreutils]"},
		{"/usr/bin/ls", []string{"ls", "-l"}, agent.VerdictAllow, ""},
	} {
		got := Evaluate(rt, agent.Action{Kind: agent.ActionExec, Path: tc.path, Argv: tc.argv}, backend.TierLandlock)
		if got.Verdict != tc.want || tc.rule != "" && got.Rule != tc.rule {
			t.Errorf("%s as %v: %+v, want %s %s", tc.path, tc.argv, got, tc.want, tc.rule)
		}
	}
}
