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

// An allow of one Rust core tool admits that tool only (ADR 0174 D23), as compile builds it.

// ubuntu2604Note is the package note of Ubuntu 26.04's Rust core tools, a version whose reading of a script's name was read.
const ubuntu2604Note = "\x00{\"type\":\"deb\",\"os\":\"ubuntu\",\"name\":\"rust-coreutils\",\"version\":\"0.10.0-1ubuntu2~26.04.1\",\"architecture\":\"amd64\"}\x00"

// rustHost is the fixture host with the Rust core tools as Ubuntu lays them out (ubuntuRustTools): one file with a hard
// link per tool in its packaged folder, the tools' names on the system profile, and relpath, which is no tool. It returns
// the file and its folder.
func rustHost(t *testing.T) (h *nixHost, file, dir string) {
	t.Helper()
	h = newNixHost(t)
	names := []string{"rm", "ls", "cat", "env", "mkdir", "ln", "dd", "relpath"}
	dir = ubuntuRustTools(t, h, ubuntuCheckMarkers+ubuntu2604Note, names, names)
	return h, filepath.Join(dir, "coreutils"), dir
}

// rustStart is a start of the Rust core tools' file as the supervisor reads it on Ubuntu: the requested pathname, the
// walked link's name, the file's identity and argv.
func rustStart(t *testing.T, file, requested, walked string, argv ...string) *execmatch.Facts {
	t.Helper()
	f := coreutilsFacts(t, file, requested, argv...)
	f.Image, f.Links = walked, 9
	return f
}

// TestEveryGrantOfARustFileNamesItsTool: each grant that reaches the Rust core tools' file names the tool it starts it
// as, whatever its source: an exec.allow name, an entry with words, the command, an MCP server's command, the command
// tego run was given, a #! interpreter, a name with a prefix; and a grant naming coreutils itself keeps the file whole.
func TestEveryGrantOfARustFileNamesItsTool(t *testing.T) {
	for name, tc := range map[string]struct {
		contract string
		opts     []CompileOption
		tools    []string
		whole    bool
	}{
		"allow names":          {contract: contractAllow("bash", "ls", "cat"), tools: []string{"cat", "ls"}},
		"an entry with words":  {contract: contractAllow("bash", "ls", `"cat -n"`), tools: []string{"cat", "ls"}},
		"the command":          {contract: "version: 0\nname: w\ncommand: [mkdir, d]\nexec:\n  allow: [bash]\n", tools: []string{"mkdir"}},
		"an MCP server":        {contract: "version: 0\nname: w\ncommand: [static-tool]\nmcp:\n  - name: m\n    command: [ln, -s]\nexec:\n  allow: [bash]\n", tools: []string{"ln"}},
		"the run command":      {contract: contractAllow("bash"), opts: []CompileOption{WithRunCommand("dd")}, tools: []string{"dd"}},
		"a name with a prefix": {contract: contractAllow("bash", "uutils-ls"), tools: []string{"ls"}},
		"coreutils named":      {contract: contractAllow("bash", "ls", "coreutils"), tools: []string{"ls"}, whole: true},
	} {
		t.Run(name, func(t *testing.T) {
			h, file, dir := rustHost(t)
			h.link("coreutils", file)
			h.link("uutils-ls", filepath.Join(dir, "ls"))
			rt, ds := h.f.compile(h.f.load(tc.contract), append([]CompileOption{WithPATH(h.usr + ":" + h.sys + ":" + h.f.bin)}, tc.opts...)...)
			if HasErrors(ds) {
				t.Fatalf("compile: %s", render(ds))
			}
			cf, ok := coreFileOf(t, rt, file)
			if !ok || cf.Kind != CoreKindRust || cf.Whole != tc.whole || !slices.Equal(cf.Names, tc.tools) || len(cf.Unknown) != 0 {
				t.Fatalf("core file %+v (found %v), want the Rust file's tools %v whole %v:\n%s", cf, ok, tc.tools, tc.whole, render(ds))
			}
			if rm := decides(t, rt, rustStart(t, file, filepath.Join(h.sys, "rm"), "rm", "rm", "x")); rm == tc.whole {
				t.Errorf("rm refused %v, want %v", rm, !tc.whole)
			}
			tool := tc.tools[len(tc.tools)-1] // the one no entry gives words
			if decides(t, rt, rustStart(t, file, filepath.Join(h.sys, tool), tool, tool)) {
				t.Errorf("%s, which a grant names, is refused", tool)
			}
		})
	}
	t.Run("a #! interpreter", func(t *testing.T) {
		h, file, _ := rustHost(t)
		h.f.file(filepath.Join(h.f.bin, "claude"), "#!"+filepath.Join(h.sys, "env")+" node\nconsole.log(1)\n", 0o755)
		rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [claude]\nexec:\n  allow: [bash]\n")
		cf, ok := coreFileOf(t, rt, file)
		if !ok || cf.Whole || !slices.Equal(cf.Names, []string{"env"}) {
			t.Fatalf("core file %+v (found %v), want the tools [env]:\n%s", cf, ok, render(ds))
		}
		script := &execmatch.Facts{Requested: "claude", Path: filepath.Join(h.f.bin, "claude"), Image: "claude", Form: execmatch.FormScript,
			Interp: []execmatch.Stage{{Path: filepath.Join(h.sys, "env"), Arg: "node", Image: "env", ID: cf.ID, HasID: true, Links: 9}},
			Argv:   []string{"claude", "-p", "hi"}, Argv0: "claude", ArgvComplete: true, HardlinksProtected: true}
		if decides(t, rt, script) {
			t.Error("the command, a #! env script, is refused")
		}
		if !decides(t, rt, rustStart(t, file, filepath.Join(h.sys, "rm"), "rm", "rm", "-rf", "src")) {
			t.Error("rm runs under a grant of env alone")
		}
	})
}

// TestCompileRecordsAScriptOfAHeldRustFile: a granted script whose #! interpreter is the Rust core tools' file held to
// names carries what its line runs, on Ubuntu's layout and on NixOS's, so a reader of the table decides its start with
// the script's own name (ADR 0174 D23): install.sh is refused on both, build.py on NixOS's build alone, whose reading of
// a script's name was not read. A script of another interpreter, a program and a file held whole carry nothing.
func TestCompileRecordsAScriptOfAHeldRustFile(t *testing.T) {
	type refusal struct {
		as      string
		refused bool
	}
	for name, tc := range map[string]struct {
		host func(t *testing.T) (h *nixHost, file string)
		want map[string]refusal
	}{
		"Ubuntu": {func(t *testing.T) (*nixHost, string) { h, file, _ := rustHost(t); return h, file },
			map[string]refusal{"install.sh": {"install", true}, "build.py": {}}},
		"NixOS": {func(t *testing.T) (*nixHost, string) {
			h := newNixHost(t)
			return h, uutilsStore(t, h, "env", "ls", "rm")
		},
			map[string]refusal{"install.sh": {"coreutils", true}, "build.py": {"coreutils", true}}},
	} {
		t.Run(name, func(t *testing.T) {
			h, file := tc.host(t)
			h.link("coreutils", file)
			env := filepath.Join(h.sys, "env")
			var entries []string
			for script := range tc.want {
				p := filepath.Join(h.f.bin, script)
				h.f.file(p, "#!"+env+" bash\ntrue\n", 0o755)
				entries = append(entries, p)
			}
			direct := filepath.Join(h.f.bin, "plain.sh")
			h.f.file(direct, "#!"+filepath.Join(h.sys, "bash")+"\ntrue\n", 0o755)
			rt, ds := h.compile(t, contractAllow(append(entries, direct, "bash", "env", "ls")...))
			for _, r := range rt.Exec {
				want, script := tc.want[filepath.Base(r.Path)]
				if !script {
					if r.Script != nil {
						t.Errorf("%s carries the script line %+v", r.Path, *r.Script)
					}
					continue
				}
				if r.Script == nil || r.Script.Interp != env || r.Script.Arg != "bash" || r.Script.Real != resolvePath(env) {
					t.Fatalf("%s carries %+v, want its #! line's interpreter %s with bash:\n%s", r.Path, r.Script, env, render(ds))
				}
				line, as, refused := rt.RefusesCoreScript(r.Path)
				if refused != want.refused || refused && (as != want.as || line != *r.Script) {
					t.Errorf("%s: refused %v as %q by %+v, want %+v", r.Path, refused, as, line, want)
				}
			}
			if _, _, refused := rt.RefusesCoreScript(direct); refused {
				t.Error("a script of another interpreter is refused by the core tools' name rule")
			}
			whole, _ := h.compile(t, contractAllow(append(entries, "bash", "env", filepath.Join(h.sys, "coreutils"))...))
			for _, r := range whole.Exec {
				if r.Script != nil {
					t.Errorf("a file held whole: %s carries %+v", r.Path, *r.Script)
				}
			}
		})
	}
}

// TestRustFileWholeAndUnknown: a directory entry whose folder holds a hard link of the file keeps it whole, also when
// that folder is not the one the tools' names are in (Ubuntu links the file as /usr/bin/coreutils too); a folder that
// holds only symlinks to it does not. A grant name that picks no tool of the file (relpath, a link the author named)
// admits nothing and is warned of.
func TestRustFileWholeAndUnknown(t *testing.T) {
	t.Run("a directory entry holding a link in another folder", func(t *testing.T) {
		h, file, _ := rustHost(t)
		usrBin := filepath.Join(h.f.root, "usr", "bin")
		if err := os.MkdirAll(usrBin, 0o755); err != nil {
			t.Fatal(err)
		}
		mustLink(t, file, filepath.Join(usrBin, "coreutils"))
		rt, ds := h.compile(t, contractAllow("bash", "ls", usrBin+"/"))
		if cf, ok := coreFileOf(t, rt, file); !ok || !cf.Whole {
			t.Fatalf("core file %+v (found %v), want whole:\n%s", cf, ok, render(ds))
		}
		if decides(t, rt, rustStart(t, file, filepath.Join(usrBin, "coreutils"), "coreutils", "coreutils", "rm", "x")) {
			t.Error("coreutils rm is refused though a directory entry grants the file")
		}
	})
	t.Run("a directory entry holding only symlinks", func(t *testing.T) {
		h, file, _ := rustHost(t)
		rt, ds := h.compile(t, contractAllow("bash", "ls", h.sys+"/"))
		if cf, ok := coreFileOf(t, rt, file); !ok || cf.Whole {
			t.Fatalf("core file %+v (found %v), want it held to ls:\n%s", cf, ok, render(ds))
		}
	})
	t.Run("names that pick no tool", func(t *testing.T) {
		h, file, dir := rustHost(t)
		h.link("gls", filepath.Join(dir, "ls"))
		rt, ds := h.compile(t, contractAllow("bash", "cat", "relpath", "gls"))
		cf, ok := coreFileOf(t, rt, file)
		if !ok || cf.Whole || !slices.Equal(cf.Names, []string{"cat"}) || !slices.Equal(cf.Unknown, []string{"gls", "relpath"}) {
			t.Fatalf("core file %+v (found %v), want the tool cat and the unknown names gls and relpath:\n%s", cf, ok, render(ds))
		}
		if !slices.ContainsFunc(ds, func(d Diagnostic) bool {
			return d.Code == CodeExecMulticall && !d.Informational() && strings.Contains(d.Message, `"gls" and "relpath"`) &&
				strings.Contains(d.Message, "every start under it is refused")
		}) {
			t.Errorf("no warning for the names that pick no tool:\n%s", render(ds))
		}
		for name, f := range map[string]*execmatch.Facts{
			"relpath ls":            rustStart(t, file, filepath.Join(h.sys, "relpath"), "relpath", "relpath", "ls"),
			"ls under the name gls": rustStart(t, file, filepath.Join(h.sys, "gls"), "ls", "gls"),
			"ls":                    rustStart(t, file, filepath.Join(h.sys, "ls"), "ls", "ls"),
		} {
			if !decides(t, rt, f) {
				t.Errorf("%s runs under grants of cat, relpath and gls", name)
			}
		}
		if decides(t, rt, rustStart(t, file, filepath.Join(h.sys, "cat"), "cat", "cat", "f")) {
			t.Error("cat, which a grant names, is refused")
		}
	})
}

// TestCommandRulesFollowFromAConstrainedRustFile: a table whose only command rule is a Rust core tools file held to its
// grants' tools has command rules, so every exec is decided, the run asks to be pinned, the start line lists
// exec.rules/argv where no pin holds the facts, and exec.assurance: kernel is not told it holds nothing.
func TestCommandRulesFollowFromAConstrainedRustFile(t *testing.T) {
	h, _, _ := rustHost(t)
	rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, ls]\n  assurance: kernel\n")
	if rt.ExecCommands == nil || !rt.ExecCommands.HasRules() {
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

// TestRustCoreNoteSaysWhatStarts: compile's note for a Rust core tools file held to its grants' tools says which tools
// start from it, what is refused, where that holds (by the start line's best-effort cell), what a program of the run can
// do where it does not, and that fs decides what is changed. Where env is granted it adds that a #!/usr/bin/env script
// whose own name ends with another tool's is refused, and on a build whose reading of a script's own name was not read
// that a script whose #! interpreter is the file is; a file granted whole keeps the note that every program it holds
// starts.
func TestRustCoreNoteSaysWhatStarts(t *testing.T) {
	h, _, _ := rustHost(t)
	_, ds := h.compile(t, contractAllow("bash", "ls", "cat"))
	notes := multicallNotes(ds)
	if len(notes) != 1 {
		t.Fatalf("exec-multicall findings %q, want one", notes)
	}
	for _, want := range []string{"the Rust core tools as one program file under 9 names", "only cat and ls start from it",
		"pick no one core tool", "exec.rules/argv", "trace another", "change a link or file a start reads", "as fs allows",
		"load its own code", "dynamic loader run directly", "GAPS C31"} {
		if !strings.Contains(notes[0], want) {
			t.Errorf("note %q lacks %q", notes[0], want)
		}
	}
	for _, not := range []string{"admits every program it holds", "#! interpreter is this file", "GNU's", "#!/usr/bin/env script"} {
		if strings.Contains(notes[0], not) {
			t.Errorf("note %q says %q", notes[0], not)
		}
	}
	_, withEnv := h.compile(t, contractAllow("bash", "ls", "env"))
	if n := multicallNotes(withEnv); len(n) != 1 || !strings.Contains(n[0], "a #!/usr/bin/env script whose name ends with another core tool's") ||
		!strings.Contains(n[0], "start it through its interpreter") {
		t.Errorf("env granted: notes %q, want one that says which scripts are refused and what to do", n)
	}
	for _, d := range ds {
		if d.Code == CodeExecMulticall && !d.Informational() {
			t.Errorf("a finding that is no note: %s", d.Message)
		}
	}

	h = newNixHost(t)
	uutilsStore(t, h, "rm", "ls", "cat", "env")
	_, ds = h.compile(t, contractAllow("bash", "ls"))
	if notes = multicallNotes(ds); len(notes) != 1 || !strings.Contains(notes[0], "only ls starts from it") ||
		!strings.Contains(notes[0], "a script whose #! interpreter is this file is refused unless the contract lists coreutils") {
		t.Errorf("a build without Ubuntu's check: notes %q, want one that says ls alone starts and a #! script is refused", notes)
	}

	h, file, _ := rustHost(t)
	h.link("coreutils", file)
	_, ds = h.compile(t, contractAllow("bash", "ls", "coreutils"))
	if notes = multicallNotes(ds); len(notes) != 1 || !strings.Contains(notes[0], "admits every program it holds") {
		t.Errorf("whole file: notes %q, want the note that every program it holds starts", notes)
	}
}

// TestRustCoreWordedAllowReadsTheToolAlone: a worded allow of one tool of a Rust core tools file held to its grants'
// tools gets no whole-file reading: cat -n runs, cat with other words and rm -n do not, and ls keeps any arguments.
// Before the file was held to its tools, the file's identity read every start of it as the worded tool.
func TestRustCoreWordedAllowReadsTheToolAlone(t *testing.T) {
	for _, layout := range []string{"Ubuntu", "NixOS"} {
		t.Run(layout, func(t *testing.T) {
			h := newNixHost(t)
			var file string
			walked := func(string) string { return "coreutils" }
			if layout == "Ubuntu" {
				h, file, _ = rustHost(t)
				walked = func(tool string) string { return tool }
			} else {
				file = uutilsStore(t, h, "rm", "ls", "cat")
			}
			rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, ls, \"cat -n\"]\n  deny: [\"rm -r\"]\n")
			cf, ok := coreFileOf(t, rt, file)
			if !ok || cf.Whole || !slices.Equal(cf.Names, []string{"cat", "ls"}) {
				t.Fatalf("core file %+v (found %v), want the tools cat and ls:\n%s", cf, ok, render(ds))
			}
			if tool, kept := rt.ExecCommands.Identities[cf.ID]; kept {
				t.Errorf("the file keeps an identity reading as %q", tool)
			}
			for name, tc := range map[string]struct {
				f      *execmatch.Facts
				refuse bool
			}{
				"cat -n f": {rustStart(t, file, filepath.Join(h.sys, "cat"), walked("cat"), "cat", "-n", "f"), false},
				"cat f":    {rustStart(t, file, filepath.Join(h.sys, "cat"), walked("cat"), "cat", "f"), true},
				"ls -l":    {rustStart(t, file, filepath.Join(h.sys, "ls"), walked("ls"), "ls", "-l"), false},
				"rm -n":    {rustStart(t, file, filepath.Join(h.sys, "rm"), walked("rm"), "rm", "-n"), true},
				"rm -r t":  {rustStart(t, file, filepath.Join(h.sys, "rm"), walked("rm"), "rm", "-r", "t"), true},
			} {
				if got := decides(t, rt, tc.f); got != tc.refuse {
					t.Errorf("%s: refused %v, want %v", name, got, tc.refuse)
				}
			}
		})
	}
}

// TestHarnessHookKeepsTheRustFileHeld: the table the runtime builds when it grants the harness hook holds the Rust core
// tools' file to its grants' tools as the compiled one does.
func TestHarnessHookKeepsTheRustFileHeld(t *testing.T) {
	h, file, _ := rustHost(t)
	tego := filepath.Join(h.f.bin, "tego")
	h.f.file(tego, string(elf64("", 2)), 0o755)
	rt, _ := h.compile(t, contractAllow("bash", "ls"))
	got, err := rt.WithHarnessHook([]string{tego, "hook", "claude-code", "--reason", "/run/user/1000/tego/R/last-refusal.json", "--mode", "json"})
	if err != nil {
		t.Fatal(err)
	}
	if !decides(t, got, rustStart(t, file, filepath.Join(h.sys, "rm"), "rm", "rm", "x")) {
		t.Error("rm runs in the table with the harness hook")
	}
	if decides(t, got, rustStart(t, file, filepath.Join(h.sys, "ls"), "ls", "ls")) {
		t.Error("ls is refused in the table with the harness hook")
	}
}

// TestIsCoreFile: the run's recogniser of a core tools file compile holds to names answers for GNU's file and for the
// Rust one, each with its kind and identity, and for no other file.
func TestIsCoreFile(t *testing.T) {
	check := func(path, wantKind string, want bool) {
		t.Helper()
		kind, id, ok := IsCoreFile(path)
		if ok != want || kind != wantKind {
			t.Errorf("IsCoreFile(%s) = %q, %v; want %q, %v", path, kind, ok, wantKind, want)
		}
		var st syscall.Stat_t
		if ok && (syscall.Stat(path, &st) != nil || id != execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino}) { //nolint:unconvert // as fileKeyOf
			t.Errorf("IsCoreFile(%s): identity %v is not the file's", path, id)
		}
	}
	h, file, dir := rustHost(t)
	check(filepath.Join(h.sys, "cat"), CoreKindRust, true)
	check(filepath.Join(dir, "ls"), CoreKindRust, true)
	check(file, CoreKindRust, true)
	check(h.bash, "", false)
	check(filepath.Join(dir, "absent"), "", false)
	if _, ok := IsGNUCoreFile(file); ok {
		t.Error("the Rust file is read as GNU's")
	}
	for name, want := range map[string]string{"cat": "cat", "uutils-cat": "cat", "relpath": "", "coreutils": "", "gls": "", "kill": ""} {
		if kind, tool, core := CoreToolAt(file, name); !core || kind != CoreKindRust || tool != want {
			t.Errorf("CoreToolAt(the Rust file, %q) = %q, %q, %v; want the tool %q", name, kind, tool, core, want)
		}
	}
	// Another host: the fixture's stand-in for root's ownership answers for one host at a time.
	g := newNixHost(t)
	gnu := nixCoreutils(t, g)
	check(gnu, "", true)
	for name, want := range map[string]string{"ls": "ls", "coreutils": "", "absent": ""} {
		if kind, tool, core := CoreToolAt(gnu, name); !core || kind != "" || tool != want {
			t.Errorf("CoreToolAt(GNU's file, %q) = %q, %q, %v; want the tool %q", name, kind, tool, core, want)
		}
	}
	if _, _, core := CoreToolAt(g.bash, "bash"); core {
		t.Error("bash is read as a core tools file")
	}
}
