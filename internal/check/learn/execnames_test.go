// SPDX-License-Identifier: AGPL-3.0-only

package learn

import (
	"errors"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// A fake machine for the names tests: files by path, the files each name reaches on the recorded PATH, the files a name's
// store wrapper starts (D3, the interpreter ones only when the kind is named too), and the toolchain packages (D12).
type fakeMachine struct {
	names    map[string]string   // name -> the file it reaches on the PATH
	same     map[string]string   // a path -> the file it is (a link and its target)
	derives  map[string][]string // a name -> the files its wrapper starts
	interp   map[string]string   // a derived interpreter file -> the kind name that must be named too
	packages map[string][]string // a name -> the files package:<name> grants
	dirsSeen [][]string
	shebang  map[string]string // a script -> its #! line
}

func (m *fakeMachine) resolve(name string, dirs []string) (string, bool) {
	m.dirsSeen = append(m.dirsSeen, dirs)
	f, ok := m.names[name]
	return f, ok
}

func (m *fakeMachine) sameFile(a, b string) bool {
	canon := func(p string) string {
		if t, ok := m.same[p]; ok {
			return t
		}
		return p
	}
	return canon(a) == canon(b)
}

type fakeAdmission struct {
	m       *fakeMachine
	entries []string
}

func (a fakeAdmission) AdmitsAs(file, _ string) bool { return a.Admits(file) }

func (a fakeAdmission) RefusesScript(string) (agent.CoreScript, string, bool) {
	return agent.CoreScript{}, "", false
}

func (a fakeAdmission) Admits(file string) bool {
	for _, e := range a.entries {
		switch {
		case e == file:
			return true
		case strings.HasPrefix(e, "package:"):
			if slices.Contains(a.m.packages[strings.TrimPrefix(e, "package:")], file) {
				return true
			}
		case !strings.Contains(e, "/"):
			f := a.m.names[e]
			if a.m.sameFile(f, file) {
				return true
			}
			if slices.Contains(a.m.derives[e], file) {
				if kind, ok := a.m.interp[file]; ok && !slices.Contains(a.entries, kind) {
					continue
				}
				return true
			}
		default:
			if f, ok := a.m.same[e]; ok && f == file {
				return true
			}
		}
	}
	return false
}

func (a fakeAdmission) PackageFiles(entry string) int {
	return len(a.m.packages[strings.TrimPrefix(entry, "package:")])
}

func (m *fakeMachine) options() Options {
	return Options{
		ResolveName: m.resolve, SameFile: m.sameFile, UserChain: func(string) string { return "" },
		Shebang: func(f string) string { return m.shebang[f] },
		Admission: func(entries, _ []string, _ string) (ExecAdmission, error) {
			for _, e := range entries {
				if n, ok := strings.CutPrefix(e, "package:"); ok && m.packages[n] == nil {
					return nil, errors.New("package:" + n + " is not a toolchain")
				}
			}
			return fakeAdmission{m, entries}, nil
		},
	}
}

// namesRun is a record at revision 43 whose start names the PATH, and whose execs carry argv[0] and the rule.
func namesRun(t *testing.T, execPath ...string) *run {
	t.Helper()
	r := newRun(t, ws)
	p := record.RunStartPayload{Command: []string{"agent"}, Cwd: ws, Tier: "observe", RecordMinor: record.MinorAskResolverPath,
		ExecPath: execPath, ExecPathFrom: record.ExecPathInherited}
	if err := r.events[0].SetPayload(p); err != nil {
		t.Fatal(err)
	}
	r.start(100, "exec[agent]", "/usr/bin/agent", "agent") // the command, which the contract admits on its own
	return r
}

func (r *run) start(pid int, rule, file string, argv ...string) {
	r.t.Helper()
	e := r.add(record.KindExec, record.VerdictObserved, record.ExecPayload{Path: file, Argv: argv, ExecID: "r/" + itoa(pid) + "/1"})
	e.Rule = rule
}

func execEntries(p *Proposal) []string {
	var out []string
	for _, it := range p.Exec {
		out = append(out, it.Value)
	}
	return out
}

func note(p *Proposal, value string) string {
	for _, it := range p.Exec {
		if it.Value == value {
			return it.Note
		}
	}
	return "<no such entry>"
}

const (
	gccWrapper = "/nix/store/w-gcc-wrapper-16.2.0/bin/gcc"
	gccReal    = "/nix/store/v-gcc-16.2.0/bin/gcc"
	cc1        = "/nix/store/v-gcc-16.2.0/libexec/gcc/x86_64-unknown-linux-gnu/16.2.0/cc1"
	ghWrapper  = "/nix/store/z-gh-2.106.1/bin/gh"
	ghBash     = "/nix/store/y-bash-5.3p20/bin/bash"
	loginBash  = "/nix/store/b-bash-5.3p9/bin/bash"
)

// TestLearnWritesANameThatReachesTheFile: a program the run started that a bare name reaches on the PATH its start line
// recorded is written as the name, and the store path it was is not; the compile that checks the proposal admits it.
func TestLearnWritesANameThatReachesTheFile(t *testing.T) {
	m := &fakeMachine{names: map[string]string{"gcc": gccWrapper}, derives: map[string][]string{"gcc": {gccReal}}}
	r := namesRun(t, "/run/current-system/sw/bin", "", "relative/bin", "/usr/bin")
	r.start(200, "unmatched", gccWrapper, "gcc", "-c", "a.c")
	r.start(201, "unmatched", gccReal, ".gcc-wrapped", "-c", "a.c")
	p := r.propose(m.options())
	if got := execEntries(p); !slices.Equal(got, []string{"gcc"}) {
		t.Fatalf("exec.allow = %q, want the one name\n%s", got, p.Contract())
	}
	if !strings.Contains(note(p, "gcc"), "store wrapper starts") {
		t.Errorf("the name's note does not say it covers the wrapper's target: %q", note(p, "gcc"))
	}
	for _, dirs := range m.dirsSeen {
		if !slices.Equal(dirs, []string{"/run/current-system/sw/bin", "", "relative/bin", "/usr/bin"}) {
			t.Errorf("a name was resolved on %q: the whole recorded PATH, in order, is what the search (which stops at an element that is not absolute) is given", dirs)
		}
	}
	if strings.Contains(p.Contract(), "/nix/store/") {
		t.Errorf("a store path is left in the proposal:\n%s", p.Contract())
	}
	load(t, p.Contract())
}

// TestLearnUsesTheEntryRuleUnderAContract: under a contract the line's rule names the entry that admitted the program,
// and learn proposes that entry: exec[gh] and exec[gh].interpreter give gh, exec[package:gcc] gives package:gcc.
func TestLearnUsesTheEntryRuleUnderAContract(t *testing.T) {
	m := &fakeMachine{names: map[string]string{"gh": ghWrapper, "gcc": gccWrapper},
		derives:  map[string][]string{"gh": {ghBash}, "gcc": nil},
		packages: map[string][]string{"gcc": {cc1, gccReal}}}
	r := namesRun(t, "/usr/bin")
	r.start(200, "exec[gh]", ghWrapper, "gh")
	r.start(201, "exec[gh].interpreter", ghBash, "bash", ghWrapper)
	r.start(202, "exec[gcc]", gccWrapper, "gcc")
	r.start(203, "exec[package:gcc]", cc1, cc1)
	r.start(204, "exec[package:gcc]", gccReal, ".gcc-wrapped")
	p := r.propose(m.options())
	if got := execEntries(p); !slices.Equal(got, []string{"gcc", "gh", "package:gcc"}) {
		t.Fatalf("exec.allow = %q\n%s", got, p.Contract())
	}
	if !strings.Contains(note(p, "package:gcc"), "the entry that admitted it") || !strings.Contains(note(p, "gh"), "the entry that admitted it") {
		t.Errorf("notes: %q, %q", note(p, "package:gcc"), note(p, "gh"))
	}
}

// TestLearnKeepsThePathWhenTheNameIsShadowed: a name that reaches another file on the PATH (the person's own gcc first)
// is not the file the run started, so the store path is written, with the note that the next update replaces it.
func TestLearnKeepsThePathWhenTheNameIsShadowed(t *testing.T) {
	m := &fakeMachine{names: map[string]string{"gcc": "/home/u/.local/bin/gcc"}}
	r := namesRun(t, "/home/u/.local/bin", "/run/current-system/sw/bin")
	r.start(200, "unmatched", gccWrapper, "gcc")
	p := r.propose(m.options())
	if got := execEntries(p); !slices.Equal(got, []string{gccWrapper}) {
		t.Fatalf("exec.allow = %q, want the store path\n%s", got, p.Contract())
	}
	if !strings.Contains(note(p, gccWrapper), "names one build; the next update replaces it") {
		t.Errorf("the store path's note: %q", note(p, gccWrapper))
	}
}

// TestLearnAddsTheKindAWrapperNeeds: a wrapper's interpreter is admitted by D3 only when a program of its kind is named,
// so learn adds bash as an item of its own, with the note that it is wider than the one file the run used, and drops it
// when it admits nothing the names did not.
func TestLearnAddsTheKindAWrapperNeeds(t *testing.T) {
	m := &fakeMachine{names: map[string]string{"gh": ghWrapper, "bash": loginBash},
		derives: map[string][]string{"gh": {ghBash}}, interp: map[string]string{ghBash: "bash"}}
	r := namesRun(t, "/run/current-system/sw/bin")
	r.start(200, "unmatched", ghWrapper, "gh", "--version")
	r.start(201, "unmatched", ghBash, "bash", ghWrapper, "--version")
	p := r.propose(m.options())
	if got := execEntries(p); !slices.Equal(got, []string{"bash", "gh"}) {
		t.Fatalf("exec.allow = %q\n%s", got, p.Contract())
	}
	for _, want := range []string{"added because", "shell script's interpreter", "any script", "wider than the one file the run used", "any other bash the PATH finds", "cannot start"} {
		if !strings.Contains(note(p, "bash"), want) {
			t.Errorf("the kind's note lacks %q: %q", want, note(p, "bash"))
		}
	}
	// With no bash on the PATH there is no name to add: the interpreter is written by its store path.
	delete(m.names, "bash")
	r2 := namesRun(t, "/run/current-system/sw/bin")
	r2.start(200, "unmatched", ghWrapper, "gh")
	r2.start(201, "unmatched", ghBash, "bash", ghWrapper)
	if got := execEntries(r2.propose(m.options())); !slices.Equal(got, []string{ghBash, "gh"}) && !slices.Equal(got, []string{"gh", ghBash}) {
		t.Errorf("without a bash on the PATH: %q", got)
	}
}

// TestLearnWritesPackageForHelpers: the helpers of a toolchain whose name is proposed are written as the package: entry
// the compiler accepts, with the count of files it grants beyond those the run used; a name no package: entry exists for
// (the compile refuses it) is skipped and its helper keeps its path.
func TestLearnWritesPackageForHelpers(t *testing.T) {
	m := &fakeMachine{names: map[string]string{"gcc": gccWrapper, "ls": "/nix/store/c-coreutils/bin/ls"},
		derives:  map[string][]string{"gcc": {gccReal}},
		packages: map[string][]string{"gcc": {gccReal, cc1, "/nix/store/v-gcc-16.2.0/libexec/gcc/collect2", "/nix/store/v-gcc-16.2.0/libexec/gcc/lto1"}}}
	r := namesRun(t, "/run/current-system/sw/bin")
	r.start(200, "unmatched", gccWrapper, "gcc")
	r.start(201, "unmatched", gccReal, ".gcc-wrapped")
	r.start(202, "unmatched", cc1, "cc1")
	r.start(203, "unmatched", "/nix/store/c-coreutils/bin/ls", "ls")
	r.start(204, "unmatched", "/nix/store/q-other/bin/helper", "helper")
	p := r.propose(m.options())
	if got := execEntries(p); !slices.Equal(got, []string{"gcc", "ls", "package:gcc", "/nix/store/q-other/bin/helper"}) {
		t.Fatalf("exec.allow = %q\n%s", got, p.Contract())
	}
	if n := note(p, "package:gcc"); !strings.Contains(n, "grants 2 files beyond the 2 the run used") {
		t.Errorf("the package note: %q", n)
	}
}

// TestLearnProfilePathWhenNoNameReaches: a program that no name reaches but a root profile path does is written by that
// path, which an update keeps.
func TestLearnProfilePathWhenNoNameReaches(t *testing.T) {
	m := &fakeMachine{names: map[string]string{}, same: map[string]string{
		"/nix/store/h-hello/bin/hello": "/nix/store/h-hello/bin/hello", "/run/current-system/sw/bin/hello": "/nix/store/h-hello/bin/hello"}}
	opts := m.options()
	r := namesRun(t, "/home/u/work/bin")
	r.start(200, "unmatched", "/nix/store/h-hello/bin/hello", "hello")
	got := execEntries(r.propose(opts))
	if len(got) != 1 {
		t.Fatalf("exec.allow = %q", got)
	}
	// The file system is the fake's, so the profile check (a real Lstat) finds none here: the store path is written.
	if got[0] != "/nix/store/h-hello/bin/hello" && got[0] != "/run/current-system/sw/bin/hello" {
		t.Errorf("entry %q", got[0])
	}
}

// TestLearnSelfCheckAddsBackUnadmitted: a name the compile does not admit the program with (the machine changed since the
// run) is added back by its path with the note that says which names did not reach it.
func TestLearnSelfCheckAddsBackUnadmitted(t *testing.T) {
	m := &fakeMachine{names: map[string]string{"tool": "/opt/a/tool"}, same: map[string]string{"/opt/a/tool": "/opt/a/tool"}}
	opts := m.options()
	calls := 0
	opts.Admission = func(entries, _ []string, _ string) (ExecAdmission, error) {
		calls++
		if calls == 1 {
			return fakeAdmission{m, entries}, nil // the names alone reach the file
		}
		return fakeAdmission{&fakeMachine{names: map[string]string{}}, entries}, nil // the whole proposal's compile does not
	}
	r := namesRun(t, "/opt/a")
	r.start(200, "unmatched", "/opt/a/tool", "tool")
	p := r.propose(opts)
	if got := execEntries(p); !slices.Equal(got, []string{"/opt/a/tool"}) {
		t.Fatalf("exec.allow = %q\n%s", got, p.Contract())
	}
	if !strings.Contains(note(p, "/opt/a/tool"), "did not reach it") || calls < 2 {
		t.Errorf("note %q after %d compiles", note(p, "/opt/a/tool"), calls)
	}
}

// TestLearnOldLedgerKeepsPaths: a record without the PATH (below revision 43, or a run with none) is written by path as
// before, and the exec section says that names could not be checked; so is a compile that fails.
func TestLearnOldLedgerKeepsPaths(t *testing.T) {
	m := &fakeMachine{names: map[string]string{"gcc": gccWrapper}}
	old := newRun(t, ws) // no exec_path, revision 0
	old.start(100, "exec[agent]", "/usr/bin/agent", "agent")
	old.start(200, "unmatched", gccWrapper, "gcc")
	p := old.propose(m.options())
	if got := execEntries(p); !slices.Equal(got, []string{gccWrapper}) || !strings.Contains(p.Contract(), "Names could not be checked: this run's record does not say which PATH") {
		t.Fatalf("exec.allow = %q\n%s", got, p.Contract())
	}
	// Omitted, as a record of too long a PATH says.
	long := newRun(t, ws)
	if err := long.events[0].SetPayload(record.RunStartPayload{Command: []string{"agent"}, Cwd: ws, Tier: "observe",
		RecordMinor: record.MinorAskResolverPath, ExecPathOmitted: true, ExecPathFrom: record.ExecPathInherited}); err != nil {
		t.Fatal(err)
	}
	long.start(100, "exec[agent]", "/usr/bin/agent", "agent")
	long.start(200, "unmatched", gccWrapper, "gcc")
	if p := long.propose(m.options()); !strings.Contains(p.ExecNote, "too long") || len(p.Exec) != 1 || p.Exec[0].Value != gccWrapper {
		t.Errorf("an omitted PATH: %+v, %q", p.Exec, p.ExecNote)
	}
	// A compile that fails.
	r := namesRun(t, "/usr/bin")
	r.start(200, "unmatched", gccWrapper, "gcc")
	o := m.options()
	o.Admission = func(_, _ []string, _ string) (ExecAdmission, error) { return nil, errors.New("exec-not-on-path") }
	p = r.propose(o)
	if len(p.Exec) != 1 || p.Exec[0].Value != gccWrapper {
		t.Errorf("a failed compile left %+v", p.Exec)
	}
	// With no Admission at all the proposal is what it always was, and says nothing.
	q := namesRun(t, "/usr/bin")
	q.start(200, "unmatched", gccWrapper, "gcc")
	if p := q.propose(Options{}); p.ExecNote != "" || len(p.Exec) != 1 || p.Exec[0].Value != gccWrapper {
		t.Errorf("no admission: %+v, %q", p.Exec, p.ExecNote)
	}
}

// TestLearnSaysWhenANameLeadsThroughAPlaceYouOwn: a name found through a user's own profile is the user's, and so the
// agent's, to change: the entry's note says so.
func TestLearnSaysWhenANameLeadsThroughAPlaceYouOwn(t *testing.T) {
	m := &fakeMachine{names: map[string]string{"gh": "/home/u/.nix-profile/bin/gh"}, same: map[string]string{"/home/u/.nix-profile/bin/gh": ghWrapper}}
	opts := m.options()
	opts.UserChain = func(f string) string {
		if strings.HasPrefix(f, "/home/u/.nix-profile") {
			return "/home/u/.nix-profile"
		}
		return ""
	}
	r := namesRun(t, "/home/u/.nix-profile/bin")
	r.start(200, "unmatched", ghWrapper, "gh")
	p := r.propose(opts)
	if n := note(p, "gh"); !strings.Contains(n, "/home/u/.nix-profile, a folder you own") {
		t.Errorf("note %q", n)
	}
	_ = path.Base
}

// TestUserControlledChainOfTheRealFileSystem: a file under a directory the test owns is a user's chain, and the first such
// place is named; /usr is root's.
func TestUserControlledChainOfTheRealFileSystem(t *testing.T) {
	dir := t.TempDir()
	if got := userControlled(dir + "/x"); got == "" {
		t.Errorf("a file under a directory this user owns is not a chain the user controls")
	}
	if got := userControlled("/usr/bin/env"); got != "" {
		t.Errorf("/usr/bin/env is controlled through %q", got)
	}
	if got := userControlled("/does/not/exist"); got != "" {
		t.Errorf("a file that cannot be read claims %q", got)
	}
}

// TestEveryNameNoteSaysWhatTheNameAdmits: the rule for learn is that a proposal admits at most what ran or says exactly where
// it is wider. Each name entry, from the rule of the line or from the PATH, says that it binds to the files the PATH finds for
// the name at every tier, that a file of that name the agent writes cannot start (Landlock's grant is by file), and the cure.
func TestEveryNameNoteSaysWhatTheNameAdmits(t *testing.T) {
	m := &fakeMachine{names: map[string]string{"gh": ghWrapper, "gcc": gccWrapper}, derives: map[string][]string{"gh": nil}}
	r := namesRun(t, "/usr/bin")
	r.start(200, "exec[gh]", ghWrapper, "gh")
	r.start(202, "unmatched", gccWrapper, "gcc")
	p := r.propose(m.options())
	for _, name := range []string{"gh", "gcc"} {
		for _, want := range []string{"binds to the files the PATH finds for this name each time a run starts", "at every tier", "a file of that name the agent writes cannot start", "write that file's path instead"} {
			if !strings.Contains(note(p, name), want) {
				t.Errorf("%s's note lacks %q: %q", name, want, note(p, name))
			}
		}
	}
}

// TestLearnSaysWhenTheNamesCouldNotBeChecked: a compile that fails writes every program by its path and says so in the exec
// section (the sentence was built and dropped); and a file a wrapper's derived rule admits that no entry is its wrapper's name of
// is written by its own path, never credited to an unrelated entry.
func TestLearnSaysWhenTheNamesCouldNotBeChecked(t *testing.T) {
	m := &fakeMachine{names: map[string]string{"gcc": gccWrapper}}
	r := namesRun(t, "/usr/bin")
	r.start(200, "unmatched", gccWrapper, "gcc")
	o := m.options()
	o.Admission = func(_, _ []string, _ string) (ExecAdmission, error) { return nil, errors.New("exec-not-on-path") }
	p := r.propose(o)
	if !strings.Contains(p.ExecNote, "could not compile") || !strings.Contains(p.Contract(), "Names could not be checked: tego could not compile") {
		t.Errorf("note %q:\n%s", p.ExecNote, p.Contract())
	}

	m = &fakeMachine{names: map[string]string{"gh": ghWrapper}, derives: map[string][]string{"gh": {"/nix/store/q-unrelated/bin/helper"}}}
	r = namesRun(t, "/usr/bin")
	r.start(200, "unmatched", ghWrapper, "gh")
	r.start(201, "unmatched", "/nix/store/q-unrelated/bin/helper", "helper")
	p = r.propose(m.options())
	if got := execEntries(p); !slices.Equal(got, []string{"gh", "/nix/store/q-unrelated/bin/helper"}) || strings.Contains(note(p, "gh"), "store wrapper starts") {
		t.Errorf("exec.allow = %q, gh's note %q", got, note(p, "gh"))
	}
}

const ghWrapped = "/nix/store/z-gh-2.106.1/bin/.gh-wrapped"

// wrapperMachine is a NixOS machine in the tests: gh is a wrapper script whose #! names a store bash (loginBash is the login one,
// a different file), and the wrapper starts .gh-wrapped with the same argv (exec -a). The compile follows the wrapper for the
// name gh, and grants its interpreter only beside a name of its kind.
func wrapperMachine() *fakeMachine {
	return &fakeMachine{names: map[string]string{"gh": ghWrapper, "bash": loginBash},
		derives: map[string][]string{"gh": {ghWrapped, ghBash}}, interp: map[string]string{ghBash: "bash"},
		shebang: map[string]string{ghWrapper: "#!" + ghBash}}
}

// admitsEverything asserts that the compiled proposal admits every file the run started that learn claims to admit (the
// entries it wrote), the interpreters of scripts included: the check a clean tree's run would make.
func admitsEverything(t *testing.T, m *fakeMachine, p *Proposal, files ...string) {
	t.Helper()
	a := fakeAdmission{m, execEntries(p)}
	for _, f := range files {
		if !a.Admits(f) {
			t.Errorf("the proposal %q does not admit %s", execEntries(p), f)
		}
	}
}

// TestLadderUnitWithAFakeCompileAnOwnWrapperNameAndItsKind (the guest's round 23, B3): `tego watch -- gh --version`. gh is the command and so the first
// program; its wrapper re-executes .gh-wrapped with the very same argv. The two are two starts, not one PATH search (the
// second has another file name), so .gh-wrapped is not taken for the command; the command's name becomes an entry so the compile
// follows its wrapper, and the wrapper's interpreter needs the kind name: [bash, gh], no store path.
func TestLadderUnitWithAFakeCompileAnOwnWrapperNameAndItsKind(t *testing.T) {
	m := wrapperMachine()
	r := namesRun(t, "/run/current-system/sw/bin")
	r.events = r.events[:1]
	r.start(100, "unmatched", ghWrapper, "gh", "--version")
	r.start(100, "unmatched", ghWrapped, "gh", "--version")
	p := r.propose(m.options())
	if got := execEntries(p); !slices.Equal(got, []string{"bash", "gh"}) {
		t.Fatalf("exec.allow = %q, want [bash gh]\n%s", got, p.Contract())
	}
	for _, want := range []string{"wider than the one file the run used", "script's interpreter"} {
		if !strings.Contains(note(p, "bash"), want) {
			t.Errorf("bash's note lacks %q: %q", want, note(p, "bash"))
		}
	}
	admitsEverything(t, m, p, ghWrapped, ghBash)
}

// TestLadderUnitWithAFakeCompileAProgramStartedThroughBash: `tego watch -- bash -c 'gh --version'`: the same entries, and the interpreter the
// run never started by name is granted, which the guest's run stopped at ("script interpreter is not granted").
func TestLadderUnitWithAFakeCompileAProgramStartedThroughBash(t *testing.T) {
	m := wrapperMachine()
	r := namesRun(t, "/run/current-system/sw/bin")
	r.events = r.events[:1]
	r.start(100, "unmatched", loginBash, "bash", "-c", "gh --version")
	r.start(101, "unmatched", ghWrapper, "gh", "--version")
	r.start(101, "unmatched", ghWrapped, "gh", "--version")
	p := r.propose(m.options())
	if got := execEntries(p); !slices.Equal(got, []string{"bash", "gh"}) {
		t.Fatalf("exec.allow = %q, want [bash gh]\n%s", got, p.Contract())
	}
	admitsEverything(t, m, p, ghWrapper, ghWrapped, ghBash)
}

// TestLearnLeavesOutAProgramTheRunBuilt (round 23, B2): a C build whose script ends by running ./hello. The program is a file
// the run wrote: a run under rules cannot start it, and an entry for it fails to compile on a clean tree [path-missing], so it is
// not written, and the proposal says why in one sentence.
func TestLearnLeavesOutAProgramTheRunBuilt(t *testing.T) {
	m := &fakeMachine{names: map[string]string{"gcc": gccWrapper}}
	r := namesRun(t, "/run/current-system/sw/bin")
	r.start(200, "unmatched", gccWrapper, "gcc", "hello.c")
	r.open("/w/b/hello", wronly|creat)
	r.start(201, "unmatched", "/w/b/hello", "./hello")
	p := r.propose(m.options())
	if got := execEntries(p); !slices.Equal(got, []string{"gcc"}) {
		t.Fatalf("exec.allow = %q, want [gcc]\n%s", got, p.Contract())
	}
	var said bool
	for _, ex := range p.Left {
		said = said || (ex.Section == "exec" && ex.What == "/w/b/hello" && strings.Contains(ex.Why, "the run wrote this file itself") && strings.Contains(ex.Why, "cannot start a file it wrote"))
	}
	if !said || !strings.Contains(p.Contract(), "observed, not allowed: /w/b/hello") {
		t.Errorf("the program the run built is not listed with its reason:\n%s", p.Contract())
	}
}

// TestLearnAUserOwnedNameSaysSoFirst (round 23, B4): a gcc script in ~/shadow first on the PATH. The name is acceptable only
// with the plain note, first in the note, that anyone who can write that folder decides what gcc is.
func TestLearnAUserOwnedNameSaysSoFirst(t *testing.T) {
	m := &fakeMachine{names: map[string]string{"gcc": "/home/u/shadow/gcc"}, same: map[string]string{"/home/u/shadow/gcc": "/home/u/shadow/gcc"}}
	o := m.options()
	o.UserChain = func(f string) string {
		if strings.HasPrefix(f, "/home/u/shadow") {
			return "/home/u/shadow"
		}
		return ""
	}
	r := namesRun(t, "/home/u/shadow", "/run/current-system/sw/bin")
	r.start(200, "unmatched", "/home/u/shadow/gcc", "gcc", "hello.c")
	p := r.propose(o)
	n := note(p, "gcc")
	want := "NOTE: this name is reached through /home/u/shadow, a folder you own: anyone who can write that folder (you, and so the agent) decides what `gcc` is"
	if !strings.HasPrefix(n, want) {
		t.Fatalf("the note as printed:\n%s\nwant it to begin:\n%s", n, want)
	}
	admitsEverything(t, m, p, "/home/u/shadow/gcc")
}

// TestLearnCatchesAStartTheProposalCannotMake: an interpreter that no name's kind can grant (no bash on the PATH) is written by its
// path; one the compile cannot admit even so is listed as not admitted with the reason, never promised.
func TestLearnCatchesAStartTheProposalCannotMake(t *testing.T) {
	m := wrapperMachine()
	delete(m.names, "bash")
	r := namesRun(t, "/run/current-system/sw/bin")
	r.events = r.events[:1]
	r.start(100, "unmatched", ghWrapper, "gh", "--version")
	r.start(100, "unmatched", ghWrapped, "gh", "--version")
	p := r.propose(m.options())
	if got := execEntries(p); !slices.Equal(got, []string{"gh", ghBash}) {
		t.Fatalf("exec.allow = %q, want gh and the interpreter's path", got)
	}
	o := m.options()
	adm := o.Admission
	o.Admission = func(entries, pth []string, cwd string) (ExecAdmission, error) {
		a, err := adm(entries, pth, cwd)
		return refusingPaths{a}, err
	}
	p = r.propose(o)
	var listed bool
	for _, ex := range p.Left {
		listed = listed || strings.Contains(ex.Why, "no rule of it admits this file")
	}
	if !listed {
		t.Errorf("a start the compile cannot admit is not listed:\n%s", p.Contract())
	}
}

// refusingPaths admits nothing that is written by its path, as a compile that refuses it would.
type refusingPaths struct{ ExecAdmission }

func (r refusingPaths) Admits(f string) bool { return false }

func (r refusingPaths) AdmitsAs(f, _ string) bool { return false }
