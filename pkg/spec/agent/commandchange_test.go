// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
)

// commandOrderFixture is the command fixture (git, rm as a link to gnurm, npm, git's exec-path) with kubectl and k2, a
// second name of kubectl's file (a symlink): two ruled names one file resolves to.
func commandOrderFixture(t *testing.T) *fixture {
	t.Helper()
	f := commandFixture(t)
	f.file(filepath.Join(f.bin, "kubectl"), string(elf64("", 2)), 0o755)
	mustSymlink(t, "kubectl", filepath.Join(f.bin, "k2"))
	return f
}

// commandStart is an exec of bin/name as the supervisor reads it: the requested name and pathname, the walked file's
// own name, its identity and link count, and argv.
func commandStart(t testing.TB, bin, name string, args ...string) *execmatch.Facts {
	t.Helper()
	p := filepath.Join(bin, name)
	res, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(res, &st); err != nil {
		t.Fatal(err)
	}
	return &execmatch.Facts{Requested: name, Path: p, Image: filepath.Base(res), Argv0: name, Argv: append([]string{name}, args...),
		ArgvComplete: true, ID: execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino}, HasID: true, Links: uint64(st.Nlink), //nolint:unconvert // Dev's type differs by platform
		HardlinksProtected: true}
}

// commandOutcome is a table's command-rule decision of one exec in the comparison's order, loosest first: allow (no
// rule refuses it, or an entry admits it), ask (an exec.ask entry decides it) or deny (a deny entry, an unlisted
// invocation of a constrained tool, a GNU file's name, a dispatch past the bounds).
func commandOutcome(rt *RuleTable, f *execmatch.Facts) string {
	if rt.ExecCommands == nil {
		return "allow"
	}
	switch r := rt.ExecCommands.Index.Decide(f); {
	case r.Outcome != execmatch.OutcomeRefused:
		return "allow"
	case r.List == execmatch.ListAsk && !r.Unlisted && !r.Overflow:
		return "ask"
	}
	return "deny"
}

// CommandChange is one change of the command rules that moves what an exec may do other than its entry's own words say:
// two contracts (each a head and an exec section), an exec and its decision before and after, and the direction the
// program arguments family gives the change (agentdiff's word for it), which the external test package checks
// (TestCommandChangesAreOrdered: agentdiff imports this package). Mixed says the change as a whole is mixed.
type CommandChange struct {
	Name                       string
	HeadA, ExecA, HeadB, ExecB string
	Argv                       []string
	Before, After              string
	Direction                  string
	Mixed                      bool
}

// Contracts are the change's two contracts in full.
func (c CommandChange) Contracts() (before, after string) {
	return "version: 0\nname: p\n" + c.HeadA + "exec:\n" + c.ExecA, "version: 0\nname: p\n" + c.HeadB + "exec:\n" + c.ExecB
}

const plainCommand = "command: [static-tool]\n"

// CommandChanges are the cases the ordering of the program arguments family (agentdiff commands.go) has to keep apart.
var CommandChanges = []CommandChange{
	// 1. A bare entry lifts the words of a tool's worded entries.
	{"a bare entry removed narrows", plainCommand, "  allow: [kubectl, kubectl get]\n", plainCommand, "  allow: [kubectl get]\n",
		[]string{"kubectl", "delete", "pod", "x"}, "allow", "deny", "narrowed", false},
	{"a bare entry added widens", plainCommand, "  allow: [kubectl get]\n", plainCommand, "  allow: [kubectl get, kubectl]\n",
		[]string{"kubectl", "delete", "pod", "x"}, "deny", "allow", "widened", false},
	{"a worded entry added beside a bare one changes nothing", plainCommand, "  allow: [kubectl, kubectl get]\n", plainCommand,
		"  allow: [kubectl, kubectl get, kubectl describe]\n", []string{"kubectl", "delete", "pod", "x"}, "allow", "allow", "unchanged", false},
	// 2. k2 is another name of kubectl's file: that file is read as both tools, and the stricter decides, so an allow
	// entry for k2 narrows what kubectl may do, while the program k2 is granted: the change as a whole is mixed.
	{"an allow entry for a second name of a file narrows", plainCommand, "  allow: [kubectl get]\n", plainCommand, "  allow: [kubectl get, k2 describe]\n",
		[]string{"kubectl", "get", "pods"}, "allow", "deny", "narrowed", true},
	// 3. A deny entry: the mirror of an allow entry. An ask entry stands between them, and decides before an unlisted
	// refusal, so where a tool is constrained an ask entry turns a refusal into an ask: no ask change is ordered.
	{"a deny entry added narrows", plainCommand, "  deny: [git push]\n", plainCommand, "  deny: [git push, rm -r]\n",
		[]string{"rm", "-r", "x"}, "allow", "deny", "narrowed", false},
	{"a deny entry removed widens", plainCommand, "  deny: [git push, rm -r]\n", plainCommand, "  deny: [git push]\n",
		[]string{"rm", "-r", "x"}, "deny", "allow", "widened", false},
	{"an ask entry added to an unconstrained tool narrows", plainCommand, "  deny: [git push]\n", plainCommand, "  deny: [git push]\n  ask: [kubectl delete]\n",
		[]string{"kubectl", "delete", "pod", "x"}, "allow", "ask", "cannot classify", true},
	{"an ask entry added to a constrained tool widens", plainCommand, "  allow: [kubectl get]\n", plainCommand, "  allow: [kubectl get]\n  ask: [kubectl delete]\n",
		[]string{"kubectl", "delete", "pod", "x"}, "deny", "ask", "cannot classify", true},
	// 4. git: an allow entry admits its helper closure, words it does not name; a deny entry refuses the spellings
	// git autocorrects to it, read from the candidate set compile lists from git's exec-path.
	{"git fetch admits its helpers", plainCommand, "  allow: [git status]\n", plainCommand, "  allow: [git status, git fetch]\n",
		[]string{"git", "index-pack", "x.pack"}, "deny", "allow", "widened", false},
	{"git push refuses what git corrects to push", plainCommand, "  allow: [git]\n  deny: [rm -r]\n", plainCommand, "  allow: [git]\n  deny: [rm -r, git push]\n",
		[]string{"git", "psuh", "origin"}, "allow", "deny", "narrowed", false},
	// 5. An implicit grant (here the contract's command) keeps any arguments: changing it constrains the tool, and the
	// launch command's own family cannot be ordered.
	{"an implicit grant taken away narrows", "command: [kubectl, get]\n", "  allow: [kubectl get]\n", plainCommand, "  allow: [kubectl get]\n",
		[]string{"kubectl", "delete", "pod", "x"}, "allow", "deny", "narrowed", true},
}

// TestCommandRuleChangesAreNotMonotone shows, with two compiled contracts and one exec, each way a change to the command
// rules (ADR 0048 (1), (2)) moves what an exec may do (CommandChanges).
func TestCommandRuleChangesAreNotMonotone(t *testing.T) {
	t.Parallel()
	f := commandOrderFixture(t)
	compile := func(t *testing.T, text string) *RuleTable {
		t.Helper()
		rt, ds := f.compile(f.load(text))
		if HasErrors(ds) {
			t.Fatalf("compile:\n%s", render(ds))
		}
		return rt
	}
	for _, tc := range CommandChanges {
		t.Run(tc.Name, func(t *testing.T) {
			before, after := tc.Contracts()
			a, b := compile(t, before), compile(t, after)
			start := commandStart(t, f.bin, tc.Argv[0], tc.Argv[1:]...)
			if got := commandOutcome(a, start); got != tc.Before {
				t.Errorf("before: %s is %s, want %s", strings.Join(tc.Argv, " "), got, tc.Before)
			}
			if got := commandOutcome(b, start); got != tc.After {
				t.Errorf("after: %s is %s, want %s", strings.Join(tc.Argv, " "), got, tc.After)
			}
		})
	}
}

// TestCoreFileNamesMoveWhatAStartMayDo is case 6 of the ordering (ADR 0174 D18): where the core tools are one GNU file,
// a start of it is admitted only under a name a grant named. More names widen, fewer narrow, and a file a grant held
// whole that becomes constrained narrows.
func TestCoreFileNamesMoveWhatAStartMayDo(t *testing.T) {
	compile := func(t *testing.T, h *nixHost, allow ...string) *RuleTable {
		t.Helper()
		rt, ds := h.f.compile(h.f.load(contractAllow(allow...)), WithPATH(h.usr+":"+h.sys+":"+h.f.bin))
		if HasErrors(ds) {
			t.Fatalf("compile: %s", render(ds))
		}
		return rt
	}
	for _, tc := range []struct {
		name          string
		allowA        []string
		allowB        []string
		argv          []string
		before, after string
	}{
		{"a name added widens", []string{"bash", "ls"}, []string{"bash", "ls", "cat"}, []string{"cat", "x"}, "deny", "allow"},
		{"a name taken away narrows", []string{"bash", "ls", "cat"}, []string{"bash", "ls"}, []string{"cat", "x"}, "allow", "deny"},
		{"a file held whole becomes constrained", []string{"bash", "ls", "coreutils"}, []string{"bash", "ls"}, []string{"rm", "x"}, "allow", "deny"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, file := coreHost(t)
			h.link("coreutils", file)
			a, b := compile(t, h, tc.allowA...), compile(t, h, tc.allowB...)
			start := coreutilsFacts(t, file, filepath.Join(h.sys, tc.argv[0]), tc.argv...)
			if got := commandOutcome(a, start); got != tc.before {
				t.Errorf("before: %s is %s, want %s (core files %+v)", strings.Join(tc.argv, " "), got, tc.before, a.CoreFiles)
			}
			if got := commandOutcome(b, start); got != tc.after {
				t.Errorf("after: %s is %s, want %s (core files %+v)", strings.Join(tc.argv, " "), got, tc.after, b.CoreFiles)
			}
		})
	}
}
