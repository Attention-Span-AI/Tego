// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
)

// coreHost is the fixture host with NixOS's core tools (nixCoreutils) under more names: env, cat and dd too.
func coreHost(t *testing.T) (h *nixHost, file string) {
	t.Helper()
	h = newNixHost(t)
	file = nixCoreutils(t, h)
	for _, n := range []string{"env", "cat", "dd"} {
		mustSymlink(t, "coreutils", filepath.Join(filepath.Dir(file), n))
		h.link(n, filepath.Join(filepath.Dir(file), n))
	}
	return h, file
}

// coreFileOf is the table's entry for a GNU file, false when the table has none.
func coreFileOf(t *testing.T, rt *RuleTable, file string) (CoreFile, bool) {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Stat(file, &st); err != nil {
		t.Fatal(err)
	}
	return rt.CoreFileOf(execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino}) //nolint:unconvert // as fileKeyOf
}

// decides asks the table about one start of the GNU file, false when the table has no command rules.
func decides(t *testing.T, rt *RuleTable, f *execmatch.Facts) (refused bool) {
	t.Helper()
	if rt.ExecCommands == nil {
		return false
	}
	return rt.ExecCommands.Index.Decide(f).Outcome == execmatch.OutcomeRefused
}

// TestImplicitEnvGrantAdmitsOnlyEnv is the review's attack 2.A and ADR 0174 D18: an agent CLI whose first line is
// #!/usr/bin/env node gets env granted as its interpreter, and on NixOS env is GNU's one coreutils file. With exec.allow
// [bash] and no core tool listed, env starts (as the script's interpreter and by its own name) and rm, ls and dd do not.
func TestImplicitEnvGrantAdmitsOnlyEnv(t *testing.T) {
	h, file := coreHost(t)
	sys := func(n string) string { return filepath.Join(h.sys, n) }
	h.f.file(filepath.Join(h.f.bin, "claude"), "#!"+sys("env")+" node\nconsole.log(1)\n", 0o755)
	rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [claude]\nexec:\n  allow: [bash]\n")
	cf, ok := coreFileOf(t, rt, file)
	if !ok || cf.Whole || !slices.Equal(cf.Names, []string{"env"}) {
		t.Fatalf("core file %+v (found %v), want the names [env]:\n%s", cf, ok, render(ds))
	}
	if !rt.ExecCommands.HasRules() {
		t.Fatal("a table with a constrained GNU file has no command rules")
	}
	script := &execmatch.Facts{Requested: "claude", Path: filepath.Join(h.f.bin, "claude"), Image: "claude", Form: execmatch.FormScript,
		Interp: []execmatch.Stage{{Path: sys("env"), Arg: "node", Image: "coreutils", ID: coreutilsFacts(t, file, "x").ID, HasID: true, Links: 1}},
		Argv:   []string{"claude", "-p", "hi"}, Argv0: "claude", ArgvComplete: true}
	for name, tc := range map[string]struct {
		f      *execmatch.Facts
		refuse bool
	}{
		"the command's #! env":          {script, false},
		"env node":                      {coreutilsFacts(t, file, sys("env"), "env", "node", "x.js"), false},
		"rm -rf src":                    {coreutilsFacts(t, file, sys("rm"), "rm", "-rf", "src"), true},
		"ls":                            {coreutilsFacts(t, file, sys("ls"), "ls"), true},
		"dd":                            {coreutilsFacts(t, file, sys("dd"), "dd", "if=/dev/zero"), true},
		"env called as rm":              {coreutilsFacts(t, file, sys("env"), "rm", "x"), true},
		"coreutils --coreutils-prog=rm": {coreutilsFacts(t, file, file, "coreutils", "--coreutils-prog=rm", "x"), true},
	} {
		if got := decides(t, rt, tc.f); got != tc.refuse {
			t.Errorf("%s: refused %v, want %v", name, got, tc.refuse)
		}
	}
}

// TestEveryGrantOfAGNUFileNamesItsProgram is condition 1 of the review: each grant that reaches GNU's file names the
// program it starts it as, whatever its source: an exec.allow name, an entry with words, the command, an MCP server's
// command, the command tego run was given, a #! interpreter; and a grant naming coreutils itself, or a directory entry
// holding the file, keeps it whole.
func TestEveryGrantOfAGNUFileNamesItsProgram(t *testing.T) {
	for name, tc := range map[string]struct {
		contract string
		opts     []CompileOption
		names    []string
		whole    bool
	}{
		"allow names":         {contract: contractAllow("bash", "ls", "cat"), names: []string{"cat", "ls"}},
		"an entry with words": {contract: contractAllow("bash", "ls", `"cat -n"`), names: []string{"cat", "ls"}},
		"the command":         {contract: "version: 0\nname: w\ncommand: [mkdir, d]\nexec:\n  allow: [bash]\n", names: []string{"mkdir"}},
		"an MCP server":       {contract: "version: 0\nname: w\ncommand: [static-tool]\nmcp:\n  - name: m\n    command: [ln, -s]\nexec:\n  allow: [bash]\n", names: []string{"ln"}},
		"the run command":     {contract: contractAllow("bash"), opts: []CompileOption{WithRunCommand("dd")}, names: []string{"dd"}},
		"coreutils named":     {contract: contractAllow("bash", "ls", "coreutils"), whole: true},
	} {
		t.Run(name, func(t *testing.T) {
			h, file := coreHost(t)
			h.link("coreutils", file)
			rt, ds := h.f.compile(h.f.load(tc.contract), append([]CompileOption{WithPATH(h.usr + ":" + h.sys + ":" + h.f.bin)}, tc.opts...)...)
			if HasErrors(ds) {
				t.Fatalf("compile: %s", render(ds))
			}
			cf, ok := coreFileOf(t, rt, file)
			if !ok || cf.Whole != tc.whole || !tc.whole && !slices.Equal(cf.Names, tc.names) {
				t.Fatalf("core file %+v (found %v), want names %v whole %v:\n%s", cf, ok, tc.names, tc.whole, render(ds))
			}
			rm := decides(t, rt, coreutilsFacts(t, file, filepath.Join(h.sys, "rm"), "rm", "x"))
			if rm == tc.whole {
				t.Errorf("rm refused %v, want %v", rm, !tc.whole)
			}
		})
	}
	t.Run("a directory entry holding the file", func(t *testing.T) {
		h, file := coreHost(t)
		rt, ds := h.compile(t, contractAllow("bash", "ls", strings.TrimSuffix(filepath.Dir(file), "/")+"/"))
		if cf, ok := coreFileOf(t, rt, file); !ok || !cf.Whole {
			t.Fatalf("core file %+v (found %v), want whole:\n%s", cf, ok, render(ds))
		}
	})
}

// TestTwoGNUFilesAreEachConstrained: a contract that reaches two GNU files (the system's and another build's) holds
// each to the names that reached it.
func TestTwoGNUFilesAreEachConstrained(t *testing.T) {
	h, file := coreHost(t)
	other := h.file("aaaa9999aaaa9999aaaa9999aaaa9999-coreutils-9.5/bin/coreutils", string(elf64("", 2))+gnuMarkers)
	for _, n := range []string{"head", "tail"} {
		mustSymlink(t, "coreutils", filepath.Join(filepath.Dir(other), n))
		h.link(n, filepath.Join(filepath.Dir(other), n))
	}
	rt, ds := h.compile(t, contractAllow("bash", "ls", "head"))
	a, okA := coreFileOf(t, rt, file)
	b, okB := coreFileOf(t, rt, other)
	if !okA || !okB || !slices.Equal(a.Names, []string{"ls"}) || !slices.Equal(b.Names, []string{"head"}) {
		t.Fatalf("core files %+v %+v, want [ls] and [head]:\n%s", a, b, render(ds))
	}
	if !decides(t, rt, coreutilsFacts(t, other, filepath.Join(h.sys, "tail"), "tail", "-f", "x")) {
		t.Error("tail from the second file was admitted")
	}
	if !decides(t, rt, coreutilsFacts(t, file, filepath.Join(h.sys, "ls"), "head", "x")) {
		t.Error("head from the first file was admitted")
	}
}

// TestGNUFileConstraintNeedsRestrictedImages: a deny-list restricts no image, so no GNU file is constrained there.
func TestGNUFileConstraintNeedsRestrictedImages(t *testing.T) {
	h, file := coreHost(t)
	rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [ls]\nexec:\n  deny: [dd]\n")
	if _, ok := coreFileOf(t, rt, file); ok {
		t.Fatalf("a deny-list constrained a GNU file:\n%s", render(ds))
	}
	if decides(t, rt, coreutilsFacts(t, file, filepath.Join(h.sys, "rm"), "rm", "x")) {
		t.Error("a deny-list without rm refused rm")
	}
}

// TestCommandRulesFollowFromAConstrainedGNUFile is condition 2 of the review: a table whose only command rule is a
// constrained GNU file has command rules, so its execs are decided on facts a pin can hold (ExecFactsDecided, which
// the launcher's crun.ExecPin reads), its start line lists exec.rules/argv where no pin holds them, and exec.assurance:
// kernel has something to hold.
func TestCommandRulesFollowFromAConstrainedGNUFile(t *testing.T) {
	h, _ := coreHost(t)
	rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, ls]\n  assurance: kernel\n")
	if !rt.ExecCommands.HasRules() {
		t.Fatalf("no command rules:\n%s", render(ds))
	}
	if !rt.ExecFactsDecided() {
		t.Error("ExecFactsDecided is false")
	}
	if cells := rt.bestEffortCells(false, false); !slices.Contains(cells, BestEffortExecRules) {
		t.Errorf("best effort cells %v lack %s", cells, BestEffortExecRules)
	}
	if cells := rt.bestEffortCells(false, true); slices.Contains(cells, BestEffortExecRules) {
		t.Errorf("pinned: best effort cells %v hold %s", cells, BestEffortExecRules)
	}
	for _, d := range ds {
		if strings.Contains(d.Message, "holds nothing here") {
			t.Errorf("exec.assurance: kernel was told it holds nothing: %s", d.Message)
		}
	}
}

// TestPackageGrantOfAGNUFileNamesItsLinks: a package: entry (a compiler toolchain) does not reach a GNU file through a
// link out of its own folders, so a toolchain's link named env into the core tools grants nothing of that file; a
// package whose folders hold the file grant it under the names they give it, coreutils among them (whole).
func TestPackageGrantOfAGNUFileNamesItsLinks(t *testing.T) {
	h, file := coreHost(t)
	gccToolchain(t, h)
	mustSymlink(t, filepath.Join(filepath.Dir(file), "env"), filepath.Join(h.store, gccPkg, "bin", "env"))
	rt, ds := h.compile(t, contractAllow("bash", "gcc", "package:gcc"))
	if cf, ok := coreFileOf(t, rt, file); ok {
		t.Fatalf("a toolchain's link out of its package granted the GNU file: %+v\n%s", cf, render(ds))
	}
}

// TestInterpreterGrantOfAnotherCoreFile is NixOS as measured on a guest: /usr/bin/env is GNU's coreutils package file
// while the system profile's core tools (ls, rm, env) are coreutils-full's, another file. An agent CLI whose first line
// is #!/usr/bin/env node, under exec.allow [bash], gets a grant of /usr/bin/env's file only: no rule grants the
// profile's file, so rm by name is refused by the image floor, and the env file starts as env only, so a start of it
// under another name (exec -a rm /usr/bin/env, a link the agent makes to it) is refused too.
func TestInterpreterGrantOfAnotherCoreFile(t *testing.T) {
	h, profile := coreHost(t)
	usrEnv := h.file("aaaa7777aaaa7777aaaa7777aaaa7777-coreutils-9.12/bin/coreutils", string(elf64("", 2))+gnuMarkers)
	mustSymlink(t, "coreutils", filepath.Join(filepath.Dir(usrEnv), "env"))
	usrBin := filepath.Join(h.f.root, "usr", "bin")
	if err := os.MkdirAll(usrBin, 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, filepath.Join(filepath.Dir(usrEnv), "env"), filepath.Join(usrBin, "env"))
	h.f.file(filepath.Join(h.f.bin, "tool.js"), "#!"+filepath.Join(usrBin, "env")+" node\nconsole.log(1)\n", 0o755)
	rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [tool.js]\nexec:\n  allow: [bash]\n")
	if _, ok := coreFileOf(t, rt, profile); ok {
		t.Fatalf("the profile's coreutils file is granted:\n%s", render(ds))
	}
	if i := slices.IndexFunc(rt.Exec, func(r ExecRule) bool { return !r.IsDir && resolvePath(r.Path) == profile }); i >= 0 {
		t.Fatalf("rule %+v grants the profile's coreutils file", rt.Exec[i])
	}
	cf, ok := coreFileOf(t, rt, usrEnv)
	if !ok || cf.Whole || !slices.Equal(cf.Names, []string{"env"}) {
		t.Fatalf("/usr/bin/env's file %+v (found %v), want the names [env]:\n%s", cf, ok, render(ds))
	}
	for name, tc := range map[string]struct {
		f      *execmatch.Facts
		refuse bool
	}{
		"/usr/bin/env node":          {coreutilsFacts(t, usrEnv, filepath.Join(usrBin, "env"), "/usr/bin/env", "node", "x.js"), false},
		"exec -a rm /usr/bin/env":    {coreutilsFacts(t, usrEnv, filepath.Join(usrBin, "env"), "rm", "-rf", "src"), true},
		"a link work/rm to the file": {coreutilsFacts(t, usrEnv, "/home/u/work/rm", "work/rm", "-rf", "src"), true},
	} {
		if got := decides(t, rt, tc.f); got != tc.refuse {
			t.Errorf("%s: refused %v, want %v", name, got, tc.refuse)
		}
	}
}

// multicallNotes are the exec-multicall findings' messages.
func multicallNotes(ds []Diagnostic) []string {
	var out []string
	for _, d := range ds {
		if d.Code == CodeExecMulticall {
			out = append(out, d.Message)
		}
	}
	return out
}

// TestCoreFileNoteSaysWhatStarts is conditions 7 and 9 of the review: compile's note for a constrained GNU file says
// which names start from it, where that holds (by the start line's best-effort cell, not by level names), what a
// program that can trace another can do where it does not, and that fs, not exec, decides what is changed; a #!
// interpreter's grant is named as the interpreter of its script, not as an entry the person wrote; a file granted
// whole keeps the note that every program it holds starts.
func TestCoreFileNoteSaysWhatStarts(t *testing.T) {
	h, _ := coreHost(t)
	_, ds := h.compile(t, contractAllow("bash", "ls", "cat"))
	notes := multicallNotes(ds)
	if len(notes) != 1 {
		t.Fatalf("exec-multicall findings %q, want one", notes)
	}
	for _, want := range []string{"GNU's core tools as one program file", "only cat and ls start from it", "exec.rules/argv",
		"trace another", "as fs allows", "load its own code", "dynamic loader run directly", "GAPS C31"} {
		if !strings.Contains(notes[0], want) {
			t.Errorf("note %q lacks %q", notes[0], want)
		}
	}
	if strings.Contains(notes[0], "admits every program it holds") {
		t.Errorf("note %q says every program starts", notes[0])
	}

	h, _ = coreHost(t)
	h.f.file(filepath.Join(h.f.bin, "tool.js"), "#!"+filepath.Join(h.sys, "env")+" node\nconsole.log(1)\n", 0o755)
	_, ds = h.compile(t, "version: 0\nname: w\ncommand: [tool.js]\nexec:\n  allow: [bash]\n")
	notes = multicallNotes(ds)
	if len(notes) != 1 || !strings.Contains(notes[0], "the #! interpreter of tool.js") || !strings.Contains(notes[0], "only env starts") ||
		strings.Contains(notes[0], "exec entry") {
		t.Errorf("interpreter grant: notes %q, want one naming the #! interpreter of tool.js, env alone starting", notes)
	}

	h, file := coreHost(t)
	h.link("coreutils", file)
	_, ds = h.compile(t, contractAllow("bash", "ls", "coreutils"))
	if notes = multicallNotes(ds); len(notes) != 1 || !strings.Contains(notes[0], "admits every program it holds") {
		t.Errorf("whole file: notes %q, want the note that every program it holds starts", notes)
	}
}

// TestGNUProgramAt: a name is a program of GNU's file when its own folder holds a link of that name to it; coreutils
// itself, an empty name, a path and a name the folder lacks are not.
func TestGNUProgramAt(t *testing.T) {
	h, file := coreHost(t)
	sys := filepath.Join(h.sys, "ls")
	for name, want := range map[string]bool{"ls": true, "rm": true, "cat": true, "coreutils": false, "": false, "gls": false, "../coreutils": false, "xcoreutils": false} {
		core, program := GNUProgramAt(sys, name)
		if !core || program != want {
			t.Errorf("GNUProgramAt(%q, %q) = %v, %v; want true, %v", sys, name, core, program, want)
		}
	}
	if core, program := GNUProgramAt(file+"-absent", "ls"); core || program {
		t.Errorf("a path that leads nowhere: %v, %v", core, program)
	}
}

// TestAGrantNameGNUDoesNotRunKeepsTheFileWhole is follow item 4 of the review: a link the contract's author named gls
// leads to GNU's file, and GNU runs a name it does not know as coreutils itself, which takes its program from argv[1] or
// --coreutils-prog=. A name admitted by that spelling would admit every program, so the file is whole, as for coreutils
// named, and the note says so; a name the file's folder holds as a program keeps its single name.
func TestAGrantNameGNUDoesNotRunKeepsTheFileWhole(t *testing.T) {
	h, file := coreHost(t)
	h.link("gls", file)
	rt, ds := h.compile(t, contractAllow("bash", "ls", "gls"))
	cf, ok := coreFileOf(t, rt, file)
	if !ok || !cf.Whole {
		t.Fatalf("core file %+v (found %v), want it whole:\n%s", cf, ok, render(ds))
	}
	if decides(t, rt, coreutilsFacts(t, file, filepath.Join(h.sys, "rm"), "rm", "x")) {
		t.Error("rm refused, though a grant named gls keeps the file whole")
	}
	notes := multicallNotes(ds)
	if len(notes) != 1 || !strings.Contains(notes[0], "admits every program it holds") || strings.Contains(notes[0], "only ls") {
		t.Errorf("notes %q, want the note that every program starts", notes)
	}

	h, file = coreHost(t)
	rt, ds = h.compile(t, contractAllow("bash", "ls"))
	if cf, ok := coreFileOf(t, rt, file); !ok || cf.Whole {
		t.Errorf("core file %+v (found %v), want ls alone:\n%s", cf, ok, render(ds))
	}
}

// TestCoreToolNameRuleAloneGivesNotesNotWarnings is follow item 5 of the review: where the only command rule a contract
// has is the core-tool name rule (its allow entries are bare names), the two lines about command rules (the #! read at
// tier landlock and the best-effort cell) are notes, since a person who wrote no word rule cannot act on them; with a
// worded allow or a deny entry beside it they stay warnings.
func TestCoreToolNameRuleAloneGivesNotesNotWarnings(t *testing.T) {
	const head = "version: 0\nname: w\ncommand: [static-tool]\ntier: landlock\nexec:\n"
	for name, tc := range map[string]struct {
		contract string
		class    string
	}{
		"bare names only": {head + "  allow: [bash, ls]\n", ClassNote},
		"a worded allow":  {head + "  allow: [bash, ls, \"cat -n\"]\n", SeverityWarning},
		"a deny entry":    {head + "  allow: [bash, ls]\n  deny: [rm -r]\n", SeverityWarning},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := coreHost(t)
			_, ds := h.compile(t, tc.contract)
			seen := 0
			for _, d := range ds {
				if d.Code == CodeExecRuleCoverage && strings.Contains(d.Message, "#! line") || d.Code == CodeUnenforced && strings.Contains(d.Message, BestEffortExecRules) {
					seen++
					if d.Class() != tc.class {
						t.Errorf("%s: printed as %q, want %q: %s", d.Code, d.Class(), tc.class, d.Message)
					}
					if tc.class == ClassNote && !strings.Contains(d.Message, "core-tool name rule") {
						t.Errorf("%s: a note that does not say it is the core-tool name rule: %s", d.Code, d.Message)
					}
				}
			}
			if seen != 2 {
				t.Errorf("%d command-rule lines, want the #! read and the best-effort cell:\n%s", seen, render(ds))
			}
		})
	}
}

// TestGNUDispatchComments is follow item 9 of the review: the matcher's package comment and dispatcherFile's say the same
// of how GNU's coreutils treats a name it has no program for (whether it reads argv[1] and --coreutils-prog= for every
// such name or only one ending in coreutils): that it is not established here, and that the decisions do not depend on it.
func TestGNUDispatchComments(t *testing.T) {
	for _, path := range []string{"../../policy/execmatch/applets.go", "compile_execcommands.go"} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Join(strings.Fields(strings.ReplaceAll(string(b), "\n//", "\n")), " ")
		if !strings.Contains(text, "is not established") {
			t.Errorf("%s does not say that GNU's treatment of an unknown argv[0] is not established", path)
		}
		if strings.Contains(text, `only when that name ends in "coreutils"`) {
			t.Errorf("%s states as read what the other comment disagrees with", path)
		}
	}
}
