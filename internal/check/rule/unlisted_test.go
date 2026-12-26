// SPDX-License-Identifier: AGPL-3.0-only

package rule

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// kubectlContract allows kubectl for the commands it lists: any other kubectl command is refused under
// exec.args[kubectl] (ADR 0048).
const kubectlContract = `version: 0
name: sre
command: [sh, agent.sh]
exec:
  allow:
    - sh
    - kubectl get
    - kubectl logs
tier: landlock
`

// unlisted is the line of a kubectl command the contract does not list, as the supervisor records it.
func unlisted(t *testing.T, argv ...string) *record.Event {
	t.Helper()
	return ev(t, record.KindExec, record.VerdictRefused, "exec.args[kubectl]", record.ReasonExecNotAllowed,
		record.ExecPayload{Path: "/usr/local/bin/kubectl", Argv: argv, CommandRule: "kubectl", CommandList: "unlisted", CommandVia: "name"})
}

// TestAllowNextTimeAddsTheUnlistedCommand: Allow at the command scope of a line exec.args[<tool>] refused adds that
// command's words, as Command spells them with the tool's grammar row, to exec.allow, and nothing else: never the bare
// program, which would lift the whole list, and never a shorter command. The preview says which command runs.
func TestAllowNextTimeAddsTheUnlistedCommand(t *testing.T) {
	for _, argv := range [][]string{
		{"kubectl", "set", "resources", "deployment/web", "--limits=memory=512Mi"},
		{"kubectl", "-n", "shop", "set", "resources", "deployment/web", "-c", "web", "--limits", "memory=512Mi"},
	} {
		res, err := scoped(t, kubectlContract, unlisted(t, argv...), Allow, func(r *Request) { r.Command = true })
		if err != nil {
			t.Fatalf("%q: %v", argv, err)
		}
		if len(res.Changes) != 1 || res.Changes[0] != (Change{Key: "exec.allow", Entry: "kubectl set resources", Comment: "# from run r-1 line #7, 2026-10-26"}) {
			t.Errorf("%q: changes %+v, want exec.allow += kubectl set resources alone", argv, res.Changes)
		}
		if !strings.Contains(string(res.Text), "    - kubectl logs\n    - kubectl set resources # from run r-1 line #7") {
			t.Errorf("%q: the contract is\n%s", argv, res.Text)
		}
		if want := "allow `kubectl set resources` to run; other kubectl commands the rules do not list stay refused"; res.Effect != want {
			t.Errorf("%q: effect %q, want %q", argv, res.Effect, want)
		}
		if res.Direction != Widens {
			t.Errorf("%q: direction %s", argv, res.Direction)
		}
	}
	// What the program scope offers instead: an entry for the program's path does not lift the list
	// (execmatch.NewIndex), so it would not allow this command; it says so and names the command scope.
	if _, err := scoped(t, kubectlContract, unlisted(t, "kubectl", "set", "resources", "x"), Allow, func(*Request) {}); !errors.Is(err, ErrRefused) ||
		!strings.Contains(err.Error(), "allow the command instead") {
		t.Errorf("program scope: %v", err)
	}
	// Cases that keep a refusal: a line with no subcommand; a tool another program starts (the refusal names kubectl,
	// the line env); a file with no exec.allow list, which an allow list would turn to allow-list mode; an entry the
	// file already holds; a tool with no grammar row, whose entry would allow every run holding the word.
	for name, c := range map[string]struct {
		contract string
		e        *record.Event
	}{
		"no subcommand": {kubectlContract, unlisted(t, "kubectl", "--help")},
		"another program": {kubectlContract, ev(t, record.KindExec, record.VerdictRefused, "exec.args[kubectl]", record.ReasonExecNotAllowed,
			record.ExecPayload{Path: "/usr/bin/env", Argv: []string{"env", "kubectl", "delete", "pod", "x"}, CommandVia: "name"})},
		"no allow list": {"version: 0\nname: sre\ncommand: [sh]\nexec:\n  deny:\n    - kubectl delete\ntier: landlock\n",
			unlisted(t, "kubectl", "set", "resources", "x")},
		"already listed": {strings.Replace(kubectlContract, "    - kubectl logs\n", "    - kubectl logs\n    - kubectl set resources\n", 1),
			unlisted(t, "kubectl", "set", "resources", "x")},
		"no grammar row": {"version: 0\nname: b\ncommand: [sh]\nexec:\n  allow:\n    - sh\n    - make test\ntier: landlock\n",
			ev(t, record.KindExec, record.VerdictRefused, "exec.args[make]", record.ReasonExecNotAllowed,
				record.ExecPayload{Path: "/usr/bin/make", Argv: []string{"make", "deploy"}, CommandVia: "name"})},
	} {
		if res, err := scoped(t, c.contract, c.e, Allow, func(r *Request) { r.Command = true }); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v %+v", name, err, res)
		}
	}
	// The other refusals of the command scope stay: a whole-program deny entry, and an allowed line.
	allowed := ev(t, record.KindExec, record.VerdictAllow, "exec.allow[kubectl get]", "", record.ExecPayload{Path: "/usr/local/bin/kubectl", Argv: []string{"kubectl", "get", "pods"}})
	if _, err := scoped(t, kubectlContract, allowed, Allow, func(r *Request) { r.Command = true }); !errors.Is(err, ErrNothing) {
		t.Errorf("an allowed line: %v", err)
	}
}

// TestAllowNextTimeWritesOnlyAWholeCommand: Allow at the command scope writes an entry only for a whole command the
// tool's grammar locates, read from an argv the recorder kept whole. A command entry matches as a prefix of the
// subcommand path, so an entry for a group (`kubectl set`, which a run can start at will: it prints help) would admit
// `kubectl set image` and every other command under it; an entry read past an option the grammar does not list would
// not admit the line at all. Each case names the guard that refuses it.
func TestAllowNextTimeWritesOnlyAWholeCommand(t *testing.T) {
	const gitContract = "version: 0\nname: g\ncommand: [sh]\nexec:\n  allow:\n    - sh\n    - git status\ntier: landlock\n"
	cut := ev(t, record.KindExec, record.VerdictRefused, "exec.args[kubectl]", record.ReasonExecNotAllowed, struct {
		record.ExecPayload
		ArgvTruncated bool `json:"argv_truncated"`
	}{record.ExecPayload{Path: "/usr/local/bin/kubectl", Argv: []string{"kubectl", "set", "resources", "deployment/w"}, CommandVia: "name"}, true})
	for name, c := range map[string]struct {
		contract string
		e        *record.Event
		says     string
	}{
		"a group":                 {kubectlContract, unlisted(t, "kubectl", "set"), "kubectl set is a group of commands"},
		"a group's help":          {kubectlContract, unlisted(t, "kubectl", "set", "--help"), "kubectl set is a group of commands"},
		"a group of git":          {gitContract, ev(t, record.KindExec, record.VerdictRefused, "exec.args[git]", record.ReasonExecNotAllowed, record.ExecPayload{Path: "/usr/bin/git", Argv: []string{"git", "remote"}, CommandVia: "name"}), "git remote is a group of commands"},
		"an unknown option first": {kubectlContract, unlisted(t, "kubectl", "--bogus-flag=v", "set", "resources", "x"), "an option it does not list comes first"},
		"a cut argv":              {kubectlContract, cut, "argv_truncated"},
		// The refusing rule names the tool by its image, and the line's program can carry another name (a link, a
		// wrapper): a rule about kubectl never makes an entry for git's command.
		"another tool's rule": {kubectlContract, ev(t, record.KindExec, record.VerdictRefused, "exec.args[kubectl]", record.ReasonExecNotAllowed,
			record.ExecPayload{Path: "/usr/bin/git", Argv: []string{"git", "push", "origin"}, CommandVia: "name"}),
			"running /usr/bin/git was refused by exec.args[kubectl], which is kubectl's command list, not git's"},
	} {
		res, err := scoped(t, c.contract, c.e, Allow, func(r *Request) { r.Command = true })
		if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v, wrote %v, want a refusal that says %q", name, err, written(res), c.says)
		}
	}
	// Words no entry may hold: a newline, a colon, a comment mark, a letter outside ASCII, an invisible character, the
	// end of options and an empty word. Command spells none of them, so nothing malformed or wider is written.
	for _, argv := range [][]string{
		{"kubectl", "set", "res\nources", "a"},
		{"kubectl", "set", "resources: {x: y}", "a"},
		{"kubectl", "set", "resources #x", "a"},
		{"kubectl", "set", "résources", "a"},
		{"kubectl", "set\u200b", "resources", "x"},
		{"kubectl", "--", "set", "resources", "x"},
		{"kubectl", "", "set", "x"},
	} {
		if cmd, _ := Command("/usr/local/bin/kubectl", argv); cmd != "" {
			t.Errorf("Command(%q) = %q, want none", argv, cmd)
		}
		if res, err := scoped(t, kubectlContract, unlisted(t, argv...), Allow, func(r *Request) { r.Command = true }); !errors.Is(err, ErrRefused) {
			t.Errorf("%q: %v, wrote %v", argv, err, written(res))
		}
	}
}

// TestProgramScopeOnACoreToolApplet: exec.args[<tool>] also refuses a GNU single-binary core tool (NixOS's coreutils)
// started under a name its grants did not name (execmatch appletRefusal). There an exec.allow entry for the program's
// path names the applet and admits it, so This program writes that entry, as it did before the command list's refusal:
// the refusal holds only where the file gives the tool a command list.
func TestProgramScopeOnACoreToolApplet(t *testing.T) {
	const coreContract = "version: 0\nname: n\ncommand: [bash]\nexec:\n  allow:\n    - bash\n    - ls\ntier: landlock\n"
	rm := ev(t, record.KindExec, record.VerdictRefused, "exec.args[rm]", record.ReasonExecNotAllowed,
		record.ExecPayload{Path: "/run/current-system/sw/bin/rm", Argv: []string{"rm", "notes.txt"}, CommandRule: "rm", CommandList: "unlisted", CommandVia: "argv0"})
	res, err := scoped(t, coreContract, rm, Allow, func(*Request) {})
	if err != nil {
		t.Fatalf("program scope on an applet: %v", err)
	}
	if len(res.Changes) != 1 || res.Changes[0].Key != "exec.allow" || res.Changes[0].Entry != "/run/current-system/sw/bin/rm" ||
		res.Effect != "allow /run/current-system/sw/bin/rm to run" {
		t.Errorf("program scope on an applet: %v %q", res.Changes, res.Effect)
	}
	// With a command list for the tool in the file, the program's entry would change nothing: it still refuses.
	listed := strings.Replace(coreContract, "    - ls\n", "    - ls\n    - rm -i\n", 1)
	if _, err := scoped(t, listed, rm, Allow, func(*Request) {}); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "only for the commands they list") {
		t.Errorf("program scope with rm's command list: %v", err)
	}
}

// written is the changes a result holds, nil for none.
func written(res *Result) []Change {
	if res == nil {
		return nil
	}
	return res.Changes
}

// TestAllowedUnlistedCommandRunsNextTime: the real compiler takes the new text, and the compiled command rules admit
// the refused line's argv, and still refuse the tool's other unlisted commands.
func TestAllowedUnlistedCommandRunsNextTime(t *testing.T) {
	dir := t.TempDir()
	bin, proj := filepath.Join(dir, "bin"), filepath.Join(dir, "proj")
	for _, d := range []string{bin, proj} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	kubectl := filepath.Join(bin, "kubectl")
	if err := os.WriteFile(kubectl, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	cp := filepath.Join(proj, "agent.yaml")
	compile := func(b []byte) (*agent.RuleTable, error) {
		c, _, err := agent.LoadBytes(cp, b, nil)
		if err != nil {
			return nil, err
		}
		rt, _, err := agent.Compile(c, config.Builtin(), agent.WithPATH(bin+":/usr/bin:/bin"), agent.WithCwd(proj), agent.Offline())
		return rt, err
	}
	if _, err := compile([]byte(kubectlContract)); err != nil {
		t.Skipf("the fixture does not compile here: %v", err)
	}
	decide := func(rt *agent.RuleTable, argv ...string) execmatch.Outcome {
		f := execmatch.Facts{Requested: "kubectl", Path: kubectl, Image: "kubectl", Argv0: argv[0], Argv: argv, ArgvComplete: true}
		return rt.ExecCommands.Index.Decide(&f).Outcome
	}
	argv := []string{"kubectl", "set", "resources", "deployment/web", "--limits=memory=512Mi"}
	before, _ := compile([]byte(kubectlContract))
	if got := decide(before, argv...); got != execmatch.OutcomeRefused {
		t.Fatalf("before: %s, want refused", got)
	}
	e := ev(t, record.KindExec, record.VerdictRefused, "exec.args[kubectl]", record.ReasonExecNotAllowed,
		record.ExecPayload{Path: kubectl, Argv: argv, CommandRule: "kubectl", CommandList: "unlisted", CommandVia: "name"})
	res, err := Apply(Request{Contract: []byte(kubectlContract), ContractPath: cp, Cwd: proj, Event: e, Action: Allow, Command: true, Date: "d",
		Check: func(b []byte) error { _, err := compile(b); return err }})
	if err != nil {
		t.Fatal(err)
	}
	after, err := compile(res.Text)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		argv []string
		want execmatch.Outcome
	}{
		{argv, execmatch.OutcomeAllowed},
		{[]string{"kubectl", "-n", "shop", "set", "resources", "deploy/web", "-c", "web"}, execmatch.OutcomeAllowed},
		{[]string{"kubectl", "set", "image", "deployment/web", "web=evil"}, execmatch.OutcomeRefused},
		{[]string{"kubectl", "delete", "pod", "web-1"}, execmatch.OutcomeRefused},
		{[]string{"kubectl", "get", "pods"}, execmatch.OutcomeAllowed},
	} {
		if got := decide(after, c.argv...); got != c.want {
			t.Errorf("after: %q is %s, want %s", c.argv, got, c.want)
		}
	}
}
