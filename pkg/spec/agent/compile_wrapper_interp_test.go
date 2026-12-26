// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// pi is nixpkgs' package of Pi as read on NixOS 26.11 in December 2026: bin/pi is wrapProgram's script (it sets two
// variables and execs .pi-wrapped by the name rule), and bin/.pi-wrapped is makeWrapper's, whose one line execs the
// package's node with Pi's script. That node is the full nodejs build's, a link into its nodejs-slim, here another
// build than the node on the system's PATH (h.node), so nothing the contract names covers it.
func (h *nixHost) pi() (script, wrapped, node string) {
	h.f.t.Helper()
	const build = "5k2mzq8lw3a7x9c0d1e4f6g8h0j2k4m6-pi-1.6.0"
	node = h.file("4bn0q3c7pw1x2y3z4a5b6c7d8e9f0g1h-nodejs-slim-22.21.1/bin/node", string(elf64("", 2)))
	full := filepath.Join(h.store, "9xq1w2e3r4t5y6u7i8o9p0a1s2d3f4g5-nodejs-22.21.1", "bin", "node")
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		h.f.t.Fatal(err)
	}
	if err := os.Symlink(node, full); err != nil {
		h.f.t.Fatal(err)
	}
	wrapped = h.makeWrapper(build, ".pi-wrapped",
		"exec \""+full+"\" "+filepath.Join(h.store, build, "lib/node_modules/pi-monorepo/dist/bundle/cli.js")+" \"$@\"\n")
	script = h.makeWrapper(build, "pi",
		"export PI_SKIP_VERSION_CHECK='1'\nexport PI_TELEMETRY='0'\nexec -a \"$0\" \""+wrapped+"\"  \"$@\" \n")
	h.link("pi", script)
	return script, wrapped, node
}

// TestWrapperExecTargetInterpreterOfANamedKind is ADR 0174 D3's amendment of 2026-12-22: a wrapper's exec target that is
// a general interpreter is derived at level interpreter, as a #! interpreter is, when exec.allow names a program of its
// kind; [bash, node, pi] starts nixpkgs' pi whatever node the PATH has. Without the kind the target is not derived and
// the warning names the name to add.
func TestWrapperExecTargetInterpreterOfANamedKind(t *testing.T) {
	h := newNixHost(t)
	script, wrapped, node := h.pi()
	rt, ds := h.compile(t, contractAllow("bash", "node", "pi"))
	w, ok := derivedRule(rt, wrapped)
	if !ok || w.Derived == nil || w.Derived.Level != DerivedMakeWrapper || w.RuleName() != "exec[pi]" {
		t.Fatalf(".pi-wrapped: %+v (found %v)\n%s", w, ok, render(ds))
	}
	r, ok := derivedRule(rt, node)
	if !ok || r.ByName || r.Derived == nil || r.Derived.Entry != "pi" || r.Derived.Level != DerivedInterpreter ||
		r.RuleName() != "exec[pi].interpreter" || !slices.Equal(r.Derived.Chain, []string{script, wrapped, node}) {
		t.Fatalf("the package's node: %+v (found %v)\n%s", r, ok, render(ds))
	}
	if f := wrapperFindings(ds, false); f != "" {
		t.Errorf("warnings %q, want none", f)
	}
	if note := wrapperFindings(ds, true); !strings.Contains(note, node+" ("+DerivedInterpreter+")") {
		t.Errorf("note %q, want the node with its level", note)
	}

	rt, ds = h.compile(t, contractAllow("bash", "pi"))
	if _, ok := derivedRule(rt, node); ok {
		t.Fatalf("[bash, pi] derived the package's node with no node in exec.allow:\n%s", render(ds))
	}
	if f := wrapperFindings(ds, false); !strings.Contains(f, node) || !strings.Contains(f, "add node to exec.allow") {
		t.Errorf("[bash, pi]: warnings %q, want one naming %s and the name to add", f, node)
	}
}

// TestWrapperNoteNamesAFileOnce: pi and .pi-wrapped both start the build's bash, here another file than the bash on the
// PATH, so the walk finds it twice; the note lists it once.
func TestWrapperNoteNamesAFileOnce(t *testing.T) {
	h := newNixHost(t)
	if err := os.Remove(filepath.Join(h.sys, "bash")); err != nil {
		t.Fatal(err)
	}
	h.link("bash", h.file("8a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p-bash-interactive-5.3p20/bin/bash", string(elf64("", 2))))
	h.pi()
	_, ds := h.compile(t, contractAllow("bash", "node", "pi"))
	if note := wrapperFindings(ds, true); strings.Count(note, h.bash+" ("+DerivedInterpreter+")") != 1 {
		t.Errorf("note %q, want %s once", note, h.bash)
	}
}

// TestWrapperExecTargetInterpreterAllowedByItsPath: an interpreter exec.allow names by its store path needs no name of
// its kind. Nothing is derived for it, nothing is warned, and the path entry's rule stays the author's own. A deny or an
// ask still has its warning, and so does an entry with words: it allows the file with those words only, so the wrapper's
// start of it is refused.
func TestWrapperExecTargetInterpreterAllowedByItsPath(t *testing.T) {
	h := newNixHost(t)
	_, wrapped, node := h.pi()
	links, err := filepath.Glob(filepath.Join(h.store, "*-nodejs-22.21.1", "bin", "node"))
	if err != nil || len(links) != 1 {
		t.Fatalf("the full nodejs's node: %q, %v", links, err)
	}
	// The file itself, and the path .pi-wrapped spells, a link to it.
	for _, p := range []string{node, links[0]} {
		rt, ds := h.compile(t, contractAllow("pi", "bash", p))
		if f := wrapperFindings(ds, false); f != "" {
			t.Errorf("%s: warnings %q, want none", p, f)
		}
		r, ok := derivedRule(rt, p)
		if !ok || r.Derived != nil || r.Source != ExecSourceAllow || r.RuleName() != "exec["+p+"]" {
			t.Errorf("%s: %+v (found %v), want the path entry's own rule", p, r, ok)
		}
		if n, ok := derivedRule(rt, node); ok && n.Derived != nil {
			t.Errorf("%s: a rule was derived for the node: %+v", p, n)
		}
		if _, ok := derivedRule(rt, wrapped); !ok {
			t.Errorf("%s: .pi-wrapped not derived:\n%s", p, render(ds))
		}
		if note := wrapperFindings(ds, true); strings.Contains(note, "bin/node") {
			t.Errorf("%s: note %q names the node as derived", p, note)
		}
		// The entry still names one build, which the warning for every store path says.
		if !slices.ContainsFunc(ds, func(d Diagnostic) bool { return d.Code == CodeStorePath && strings.Contains(d.Message, p) }) {
			t.Errorf("%s: no %s warning for an entry that names one build:\n%s", p, CodeStorePath, render(ds))
		}
	}

	for _, list := range []string{"deny", "ask"} {
		_, ds := h.compile(t, contractAllow("pi", "bash", node)+"  "+list+": [node]\n")
		if f := wrapperFindings(ds, false); !strings.Contains(f, "exec."+list+" \"node\"") {
			t.Errorf("%s [node]: warnings %q, want the one that names it", list, f)
		}
	}

	_, ds := h.compile(t, contractAllow("pi", "bash", `"`+node+` --version"`))
	if f := wrapperFindings(ds, false); !strings.Contains(f, "add node to exec.allow") {
		t.Errorf("an entry with words: warnings %q, want the name to add", f)
	}
}

// unlink takes a name out of the system profile: the package that has it is not installed.
func (h *nixHost) unlink(name string) {
	h.f.t.Helper()
	if err := os.Remove(filepath.Join(h.sys, name)); err != nil {
		h.f.t.Fatal(err)
	}
}

// TestWrapperKindAdviceWithoutTheNameOnPATH: a bare exec.allow name that is not on the run's PATH stops the run at its
// start, so the warning does not say to add one. It names the interpreter's store path, which works, except where that
// path alone would not: an interpreter that is itself a wrapper starts another file, and an entry with words constrains
// the tool until a name lifts it. There it says to install a program of the kind.
func TestWrapperKindAdviceWithoutTheNameOnPATH(t *testing.T) {
	advice := func(t *testing.T, ds []Diagnostic, name, path string, pathWorks bool) {
		t.Helper()
		f := wrapperFindings(ds, false)
		if !strings.Contains(f, "no "+name+" is on the run's PATH") || !strings.Contains(f, "install") {
			t.Errorf("warnings %q, want them to say that %s is not on the run's PATH", f, name)
		}
		if strings.Contains(f, "add "+name+" to exec.allow (the grant") {
			t.Errorf("warnings %q say to add a name that stops the run at its start", f)
		}
		if got := strings.Contains(f, "add "+path+" to exec.allow"); got != pathWorks {
			t.Errorf("warnings %q: the store path %s offered: %v, want %v", f, path, got, pathWorks)
		}
	}
	const cwrapper = "\x00\n\nmakeCWrapper '"

	t.Run("node", func(t *testing.T) {
		h := newNixHost(t)
		_, _, node := h.pi()
		h.unlink("node")
		if _, ds, err := h.f.compileErr(h.f.load(contractAllow("bash", "node", "pi")), WithPATH(h.sys+":"+h.f.bin)); err == nil ||
			!slices.ContainsFunc(ds, func(d Diagnostic) bool { return d.Code == CodeExecNotOnPath }) {
			t.Fatalf("a name that is not on PATH compiled: %v\n%s", err, render(ds))
		}
		_, ds := h.compile(t, contractAllow("bash", "pi"))
		advice(t, ds, "node", node, true)

		rt, ds := h.compile(t, contractAllow("bash", "pi", node))
		if f := wrapperFindings(ds, false); f != "" {
			t.Errorf("the advice, followed: warnings %q, want none", f)
		}
		if r, ok := derivedRule(rt, node); !ok || r.Derived != nil {
			t.Errorf("the advice, followed: %+v (found %v), want the path entry's own rule", r, ok)
		}

		_, ds = h.compile(t, contractAllow("bash", "pi", `"`+node+` --version"`))
		advice(t, ds, "node", node, false)
	})
	t.Run("the shell of a #! line", func(t *testing.T) {
		h := newNixHost(t)
		_, target := h.gh()
		h.unlink("bash")
		_, ds := h.compile(t, contractAllow("gh"))
		advice(t, ds, "bash", h.bash, true)
		rt, ds := h.compile(t, contractAllow("gh", h.bash))
		if _, ok := derivedRule(rt, target); !ok || wrapperFindings(ds, false) != "" {
			t.Errorf("the advice, followed, does not reach %s:\n%s", target, render(ds))
		}
	})
	t.Run("python3 of a compiled wrapper", func(t *testing.T) {
		h := newNixHost(t)
		h.link("tool", h.file("ffff5555ffff5555ffff5555ffff5555-tool-1.0/bin/tool", string(elf64("", 2))+cwrapper+h.py+"' \\\n\x00"))
		_, ds := h.compile(t, contractAllow("tool"))
		advice(t, ds, "python3", h.py, true)
	})
	t.Run("python3 that is itself a wrapper", func(t *testing.T) {
		// A withPackages environment: its python3 is a compiled wrapper of the plain build's.
		h := newNixHost(t)
		env := h.file("aaaa7777aaaa7777aaaa7777aaaa7777-python3-3.14.10-env/bin/python3.14", string(elf64("", 2))+cwrapper+h.py+"' \\\n\x00")
		h.link("tool", h.file("bbbb7777bbbb7777bbbb7777bbbb7777-tool-1.0/bin/tool", string(elf64("", 2))+cwrapper+env+"' \\\n\x00"))
		_, ds := h.compile(t, contractAllow("tool"))
		advice(t, ds, "python3", env, false)

		h.link("python3", h.file("cccc7777cccc7777cccc7777cccc7777-python3-3.13.9/bin/python3.13", string(elf64("", 2))))
		rt, ds := h.compile(t, contractAllow("python3", "tool"))
		for _, p := range []string{env, h.py} {
			if _, ok := derivedRule(rt, p); !ok {
				t.Errorf("the advice, followed, does not reach %s:\n%s", p, render(ds))
			}
		}
	})
}

// TestCommandKindReadsTheOneTable: every program a relayed server's command was read as an interpreter for is still
// one, with a version after its name too, and so are the other kinds of the table that run their first operand; a kind
// that takes something else there is no such interpreter. The exec.allow kind of a name stays what it was: a version
// after a dash gives commandKind a kind and wrapperKind none.
func TestCommandKindReadsTheOneTable(t *testing.T) {
	for name, want := range map[string]string{
		"python": "python", "python3.12": "python", "python3.13t": "python", "python-3.12": "python", "pypy3": "python",
		"node": "node", "nodejs": "node", "node-20": "node", "node20.1": "node", "ruby3.3": "ruby", "perl5": "perl", "php8.3": "php",
		"lua5.4": "lua", "luajit-2.1": "lua", "sh": "shell", "bash": "shell", "bash-5.2": "shell", "dash": "shell", "zsh": "shell", "ksh": "shell",
		"fish": "shell", "mksh": "shell", "ksh93": "shell", "tclsh8.6": "tcl", "guile-3.0": "guile", ".python3-wrapped": "python",
	} {
		if kind, operand := commandKind(name); kind != want || !operand {
			t.Errorf("%s: kind %q, runs its first operand %v; want %q, true", name, kind, operand, want)
		}
	}
	for name, want := range map[string]string{"bun": "bun", "deno": "deno", "awk": "awk", "env": "env", "busybox": "multicall",
		"pythonista": "", "node_modules": "", "shfmt": "", "server.py": "", "npx": "", "": ""} {
		if kind, operand := commandKind(name); kind != want || operand {
			t.Errorf("%s: kind %q, runs its first operand %v; want %q, false", name, kind, operand, want)
		}
	}
	if kind := wrapperKind("python-3.12"); kind != "" {
		t.Errorf("exec.allow's kind of python-3.12 is %q, want none", kind)
	}
}

// TestWrapperKindExampleIsOfItsKind: the name a warning says to add is one of the kind it is added for, so the advice,
// followed, derives the program: a wrapper that execs a Tcl script's tclsh is one case end to end.
func TestWrapperKindExampleIsOfItsKind(t *testing.T) {
	for _, k := range wrapperKinds {
		if got := wrapperKind(kindExample(k.kind)); got != k.kind {
			t.Errorf("kind %s: the example %q is of kind %q", k.kind, kindExample(k.kind), got)
		}
	}

	h := newNixHost(t)
	elf := string(elf64("", 2))
	tclsh := h.file("aaaa6666aaaa6666aaaa6666aaaa6666-tcl-8.6.16/bin/tclsh8.6", elf)
	h.link("tclsh", h.file("bbbb6666bbbb6666bbbb6666bbbb6666-tcl-9.0.2/bin/tclsh9.0", elf))
	h.link("tool", h.makeWrapper("cccc6666cccc6666cccc6666cccc6666-tool-1.0", "tool", "exec "+tclsh+" /nix/store/x-tool/lib/main.tcl \"$@\"\n"))
	rt, ds := h.compile(t, contractAllow("bash", "tool"))
	if _, ok := derivedRule(rt, tclsh); ok {
		t.Fatalf("[bash, tool] derived a tclsh with no Tcl in exec.allow:\n%s", render(ds))
	}
	if f := wrapperFindings(ds, false); !strings.Contains(f, "add tclsh to exec.allow") {
		t.Errorf("[bash, tool]: warnings %q, want tclsh as the name to add", f)
	}
	rt, ds = h.compile(t, contractAllow("bash", "tclsh", "tool"))
	if r, ok := derivedRule(rt, tclsh); !ok || r.Derived == nil || r.Derived.Level != DerivedInterpreter {
		t.Errorf("[bash, tclsh, tool]: %+v (found %v)\n%s", r, ok, render(ds))
	}
}

// TestWrapperExecTargetInterpreterStaysNarrow: what the amendment does not admit. env and the multi-call files are
// never derived as an exec target of another name; a path named as an interpreter that leads to a file of no such kind
// is not either; a deny or ask by the interpreter's name keeps it out; and a pi reached through a folder the user owns
// (where an agent that may write could put one) is not followed at all.
func TestWrapperExecTargetInterpreterStaysNarrow(t *testing.T) {
	h := newNixHost(t)
	elf := string(elf64("", 2))
	// The names on PATH are one build; the wrappers name another, which no entry covers.
	for _, name := range []string{"env", "coreutils", "busybox", "python3"} {
		h.link(name, h.file("9999222299992222999922229999222"+name[:1]+"-system/bin/"+name, elf))
	}
	coreutils := h.file("bbbb2222bbbb2222bbbb2222bbbb2222-coreutils-9.12/bin/coreutils", elf)
	env := h.file("cccc2222cccc2222cccc2222cccc2222-coreutils-9.12/bin/env", elf)
	busybox := h.file("dddd2222dddd2222dddd2222dddd2222-busybox-1.37/bin/busybox", elf)
	jq := h.file("eeee2222eeee2222eeee2222eeee2222-jq-1.8.2-bin/bin/jq", elf)
	python := h.file("eeee4444eeee4444eeee4444eeee4444-python3-3.13.9/bin/python3.13", elf)
	links := filepath.Join(h.store, "ffff2222ffff2222ffff2222ffff2222-links", "bin")
	named := func(folder, name, target string) string {
		t.Helper()
		at := filepath.Join(links, folder, name)
		if err := os.MkdirAll(filepath.Dir(at), 0o755); err != nil {
			t.Fatal(err)
		}
		mustSymlink(t, target, at)
		return at
	}
	for name, tc := range map[string]struct {
		allow        []string
		target, file string
	}{
		"env":                        {[]string{"bash", "env", "node"}, env + " node", env},
		"coreutils":                  {[]string{"bash", "coreutils"}, coreutils, coreutils},
		"busybox":                    {[]string{"bash", "busybox"}, busybox + " sh", busybox},
		"node that is jq":            {[]string{"bash", "node"}, named("jq", "node", jq), jq},
		"bash that is busybox":       {[]string{"bash", "busybox"}, named("bb", "bash", busybox), busybox},
		"node that is python":        {[]string{"bash", "node", "python3"}, named("py", "node", python), python},
		"an interpreter Tego has no": {[]string{"bash", "node"}, h.file("eeee5555eeee5555eeee5555eeee5555-nushell-0.110/bin/nu", elf), ""},
	} {
		t.Run(name, func(t *testing.T) {
			tool := "tool-" + strings.ReplaceAll(name, " ", "-")
			h.link(tool, h.makeWrapper("aaaa2222aaaa2222aaaa2222aaaa2222-"+tool, tool, "exec "+tc.target+" cli.js \"$@\"\n"))
			if tc.file == "" {
				tc.file = tc.target
			}
			rt, ds := h.compile(t, contractAllow(append(tc.allow, tool)...))
			if r, ok := derivedRule(rt, tc.file); ok && r.Derived != nil {
				t.Fatalf("derived %s:\n%s", tc.file, render(ds))
			}
			if f := wrapperFindings(ds, false); !strings.Contains(f, "not followed") {
				t.Errorf("warnings %q, want one saying it is not followed", f)
			}
		})
	}

	_, _, node := h.pi()
	for _, lists := range []string{"  deny: [node]\n", "  ask: [node]\n"} {
		rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, node, pi]\n"+lists)
		if _, ok := derivedRule(rt, node); ok {
			t.Errorf("%s: the package's node was derived:\n%s", strings.TrimSpace(lists), render(ds))
		}
	}

	u := newNixHost(t)
	script, wrapped, unode := u.pi()
	mustSymlink(t, script, filepath.Join(u.usr, "pi"))
	rt, ds := u.compile(t, contractAllow("bash", "node", "pi"))
	for _, p := range []string{wrapped, unode} {
		if _, ok := derivedRule(rt, p); ok {
			t.Errorf("a pi reached through a folder the user owns was followed to %s", p)
		}
	}
	if f := wrapperFindings(ds, false); !strings.Contains(f, "is not owned by root") {
		t.Errorf("warnings %q, want the user's folder named as not root's", f)
	}
}

// TestWrapperExecTargetShellAndCompiledForms: the amendment holds for every interpreter kind of the table and for
// makeBinaryWrapper's form: a script wrapper that execs bash with a script beside [bash] (the system's bash here, so the
// entry's own rule grants it and nothing is warned), and a compiled wrapper whose makeCWrapper target is a Python of
// another build beside [python3].
func TestWrapperExecTargetShellAndCompiledForms(t *testing.T) {
	h := newNixHost(t)
	h.link("sh2", h.makeWrapper("dddd3333dddd3333dddd3333dddd3333-forms", "sh2", "exec "+h.bash+" /nix/store/x/lib/run.sh \"$@\"\n"))
	rt, ds := h.compile(t, contractAllow("bash", "sh2"))
	if f := wrapperFindings(ds, false); f != "" {
		t.Errorf("[bash, sh2]: warnings %q, want none", f)
	}
	if !slices.ContainsFunc(rt.Exec, func(r ExecRule) bool { return r.Resolved == h.bash || r.Path == h.bash }) {
		t.Errorf("[bash, sh2]: no rule grants %s", h.bash)
	}

	py := h.file("eeee3333eeee3333eeee3333eeee3333-python3-3.13.9/bin/python3.13", string(elf64("", 2)))
	tool := h.file("ffff3333ffff3333ffff3333ffff3333-tool-1.0/bin/tool",
		string(elf64("", 2))+"\x00\n\n# ------\n# The C-code for this binary wrapper has been generated using the following command:\n\nmakeCWrapper '"+py+"' \\\n    --add-flags /nix/store/x-tool/lib/main.py\x00")
	h.link("tool", tool)
	h.link("python3", h.py)
	rt, ds = h.compile(t, contractAllow("python3", "tool"))
	if r, ok := derivedRule(rt, py); !ok || r.Derived == nil || r.Derived.Level != DerivedInterpreter || r.RuleName() != "exec[tool].interpreter" {
		t.Fatalf("[python3, tool]: %+v (found %v)\n%s", r, ok, render(ds))
	}
	rt, ds = h.compile(t, contractAllow("tool"))
	if _, ok := derivedRule(rt, py); ok {
		t.Fatalf("[tool] derived a Python with no Python in exec.allow:\n%s", render(ds))
	}
	if f := wrapperFindings(ds, false); !strings.Contains(f, "add python3 to exec.allow") {
		t.Errorf("[tool]: warnings %q, want the name to add", f)
	}
}
