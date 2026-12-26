// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// nixHost is a NixOS-shaped machine inside a fixture, with the wrappers measured on NixOS 26.11 in December 2026: a
// store, a system profile's bin directory of symlinks into it (sys), and a user profile (user) the test makes
// user-owned. The host running the test has no store and no root-owned file, so the lstat compile reads through
// stands in owner root, and no group or other write bit, for everything at or above the fixture's root, except
// beneath user; the store directory is root's and sticky, as NixOS makes it (root:nixbld 1775).
type nixHost struct {
	f               *fixture
	store, sys, usr string
	bash, node, py  string
	// over adjusts the stood-in stat of one path after the defaults, for a test that needs a component that is not
	// root's or is writable (the defaults make every path of the fixture root's and clear its write bits).
	over map[string]func(*syscall.Stat_t)
}

func newNixHost(t *testing.T) *nixHost {
	t.Helper()
	f := newFixture(t)
	h := &nixHost{f: f, store: filepath.Join(f.root, "nix", "store"), sys: filepath.Join(f.root, "sw", "bin"), usr: filepath.Join(f.home, ".nix-profile", "bin"),
		over: map[string]func(*syscall.Stat_t){}}
	for _, d := range []string{h.store, h.sys, h.usr} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	prevStore, prevLstat := wrapperStore, wrapperLstat
	t.Cleanup(func() { wrapperStore, wrapperLstat = prevStore, prevLstat })
	wrapperStore = h.store
	userOwned := filepath.Join(f.home, ".nix-profile")
	wrapperLstat = func(p string, st *syscall.Stat_t) error {
		if err := syscall.Lstat(p, st); err != nil {
			return err
		}
		if p == userOwned || strings.HasPrefix(p, userOwned+"/") {
			return nil
		}
		if p == f.root || strings.HasPrefix(f.root, p+"/") || p == "/" || strings.HasPrefix(p, f.root+"/") {
			st.Uid = 0
			if st.Mode&syscall.S_IFMT != syscall.S_IFLNK {
				st.Mode &^= 0o022
			}
			if p == h.store {
				st.Mode |= 0o1775
			}
		}
		if o := h.over[p]; o != nil {
			o(st)
		}
		return nil
	}
	h.bash = h.file("0pyz2yqh3dicxn8sgiqgbvp052rxm42h-bash-5.3p20/bin/bash", string(elf64("", 2)))
	h.node = h.file("7phivgbpbdd1dd1ckg21gyyxqy6dyjgq-nodejs-slim-24.22.3/bin/node", string(elf64("", 2)))
	h.py = h.file("phzh0ymkfypfmmcgcdmj6rhd73iypiax-python3-3.14.10/bin/python3.14", string(elf64("", 2)))
	h.link("bash", h.bash)
	h.link("node", h.node)
	return h
}

// file writes a store file, 0555, and returns its path.
func (h *nixHost) file(rel, content string) string {
	h.f.t.Helper()
	p := filepath.Join(h.store, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		h.f.t.Fatal(err)
	}
	h.f.file(p, content, 0o555)
	return p
}

// link makes the system profile's name for a store file.
func (h *nixHost) link(name, target string) {
	h.f.t.Helper()
	if err := os.Symlink(target, filepath.Join(h.sys, name)); err != nil {
		h.f.t.Fatal(err)
	}
}

// makeWrapper writes a makeWrapper script for name in build that execs target with the given last line, as nixpkgs
// writes it, and returns the script's path.
func (h *nixHost) makeWrapper(build, name, body string) string {
	h.f.t.Helper()
	return h.file(build+"/bin/"+name, "#! "+h.bash+" -e\n"+body)
}

// gh is the measured gh wrapper: a bash script ending in exec -a "$0" of .gh-wrapped, a Go program.
func (h *nixHost) gh() (script, target string) {
	target = h.file("nkflbpqryrj4x4pwsns5lcb1cwf15rsx-gh-2.106.1/bin/.gh-wrapped", string(elf64("", 2)))
	script = h.makeWrapper("nkflbpqryrj4x4pwsns5lcb1cwf15rsx-gh-2.106.1", "gh",
		"PATH=${PATH:+':'$PATH':'}\nPATH=${PATH/':''/nix/store/x-git/bin'':'/':'}\nexport PATH\nexec -a \"$0\" \""+target+"\"  \"$@\" \n")
	h.link("gh", script)
	return script, target
}

func (h *nixHost) compile(t *testing.T, contract string) (*RuleTable, []Diagnostic) {
	t.Helper()
	rt, ds := h.f.compile(h.f.load(contract), WithPATH(h.usr+":"+h.sys+":"+h.f.bin))
	if HasErrors(ds) {
		t.Fatalf("compile: %s", render(ds))
	}
	return rt, ds
}

func contractAllow(allow ...string) string {
	return "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [" + strings.Join(allow, ", ") + "]\n"
}

func derivedRule(rt *RuleTable, p string) (ExecRule, bool) {
	i := slices.IndexFunc(rt.Exec, func(r ExecRule) bool { return r.Path == p })
	if i < 0 {
		return ExecRule{}, false
	}
	return rt.Exec[i], true
}

func wrapperFindings(ds []Diagnostic, note bool) string {
	var out []string
	for _, d := range ds {
		if d.Code == CodeWrapper && d.Informational() == note {
			out = append(out, d.Message+" | "+d.Fix)
		}
	}
	return strings.Join(out, "\n")
}

// TestWrapperGhAloneIsNotFollowedIntoBash: [gh] alone does not grant the build's bash (condition 3: a general
// interpreter only beside a name of its kind), and says what to add.
func TestWrapperGhAloneIsNotFollowedIntoBash(t *testing.T) {
	h := newNixHost(t)
	_, target := h.gh()
	rt, ds := h.compile(t, contractAllow("gh"))
	if _, ok := derivedRule(rt, h.bash); ok {
		t.Fatal("exec.allow [gh] granted the build's bash")
	}
	if _, ok := derivedRule(rt, target); ok {
		t.Fatal("exec.allow [gh] granted .gh-wrapped without the interpreter of its wrapper")
	}
	if w := wrapperFindings(ds, false); !strings.Contains(w, h.bash) || !strings.Contains(w, "add bash to exec.allow") {
		t.Errorf("warnings %q, want one naming %s and the line to add", w, h.bash)
	}
}

// TestWrapperBashAndGh: [bash, gh] derives the build's bash and .gh-wrapped as exact files of entry gh, never a name
// row (condition 2), named exec[gh] (condition 5), noted with the chain, and the [interpreter] warning is gone.
func TestWrapperBashAndGh(t *testing.T) {
	h := newNixHost(t)
	script, target := h.gh()
	rt, ds := h.compile(t, contractAllow("bash", "gh"))
	for _, want := range []struct{ path, level string }{{h.bash, DerivedInterpreter}, {target, DerivedMakeWrapper}} {
		if want.path == h.bash {
			// The system's bash entry is this very file in the fixture: the entry's rule grants it, and nothing is derived.
			if !slices.ContainsFunc(rt.Exec, func(r ExecRule) bool { return r.Resolved == h.bash && r.Derived == nil }) {
				t.Fatalf("no rule grants %s:\n%s", h.bash, render(ds))
			}
			continue
		}
		r, ok := derivedRule(rt, want.path)
		if !ok {
			t.Fatalf("no rule for %s:\n%s", want.path, render(ds))
		}
		if r.ByName || r.Derived == nil || r.Derived.Entry != "gh" || r.Derived.Level != want.level || r.RuleName() != "exec[gh]" ||
			!slices.Equal(r.Derived.Chain, []string{script, target}) {
			t.Errorf("rule %+v (%s), want an exact rule derived from gh at %s", r, r.RuleName(), want.level)
		}
	}
	if note := wrapperFindings(ds, true); !strings.Contains(note, target+" ("+DerivedMakeWrapper+")") {
		t.Errorf("note %q, want the chain", note)
	}
	for _, d := range ds {
		if d.Code == CodeInterpreter {
			t.Errorf("an [interpreter] warning remains: %s", d.Message)
		}
	}
}

// TestWrapperBuildBashIsDerivedExactly: the build's bash is another file than the system's (bash-interactive); with
// [bash, gh] it is derived as an exact store path from gh, with no tier-3 name row.
func TestWrapperBuildBashIsDerivedExactly(t *testing.T) {
	h := newNixHost(t)
	interactive := h.file("8a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p-bash-interactive-5.3p20/bin/bash", string(elf64("", 2)))
	if err := os.Remove(filepath.Join(h.sys, "bash")); err != nil {
		t.Fatal(err)
	}
	h.link("bash", interactive)
	h.gh()
	rt, ds := h.compile(t, contractAllow("bash", "gh"))
	r, ok := derivedRule(rt, h.bash)
	if !ok || r.ByName || r.Derived == nil || r.Derived.Level != DerivedInterpreter || r.Source != ExecSourceDerived+":gh" ||
		r.RuleName() != "exec[gh].interpreter" {
		t.Fatalf("the build's bash: %+v (found %v)\n%s", r, ok, render(ds))
	}
	if sys, ok := derivedRule(rt, filepath.Join(h.sys, "bash")); !ok || !sys.ByName || sys.Derived != nil {
		t.Errorf("the system's bash entry: %+v", sys)
	}
}

// TestWrapperFormsNotFollowed: condition 4. A last line that is fi (gcc's cc-wrapper), two execs, a variable in the
// path, a target named otherwise that is no interpreter (coreutils; an interpreter such as bash is
// TestWrapperExecTargetShellAndCompiledForms'), and a compiled wrapper with two makeCWrapper strings are not
// followed, each with a warning naming the file.
func TestWrapperFormsNotFollowed(t *testing.T) {
	h := newNixHost(t)
	gccReal := h.file("aaaa0000aaaa0000aaaa0000aaaa0000-gcc-16.2.0/bin/gcc", string(elf64("", 2)))
	coreutils := h.file("bbbb0000bbbb0000bbbb0000bbbb0000-coreutils-9.12/bin/coreutils", string(elf64("", 2)))
	tool := h.file("cccc0000cccc0000cccc0000cccc0000-tool/bin/.tool-wrapped", string(elf64("", 2)))
	cases := map[string]string{
		"gcc":    "if [ -n \"$NIX_CC_USE_RESPONSE_FILE\" ]; then\n  exec " + gccReal + " @\"$rsp\"\nelse\n  exec " + gccReal + " \"$@\"\nfi\n",
		"twoexe": "exec " + tool + "\nexec " + tool + " \"$@\"\n",
		"varexe": "exec ${FOO:-" + tool + "} \"$@\"\n",
		"cu":     "exec " + coreutils + " \"$@\"\n",
		"fnexe":  "exec() { :; }\nexec " + tool + "\n",
		"quoted": "'ex'ec " + tool + "\nexec " + tool + "\n",
		"heredo": "cat <<EOF\nexec " + tool + "\n",
	}
	for name, body := range cases {
		h.link(name, h.makeWrapper("dddd0000dddd0000dddd0000dddd0000-forms", name, body))
	}
	two := h.file("eeee0000eeee0000eeee0000eeee0000-two/bin/two", string(elf64("", 2))+"\n\nmakeCWrapper '"+tool+"' \\\n\nmakeCWrapper '"+tool+"'\x00")
	h.link("two", two)
	for name := range cases {
		rt, ds := h.compile(t, contractAllow("bash", name))
		for _, p := range []string{gccReal, coreutils, tool} {
			if r, ok := derivedRule(rt, p); ok && r.Derived != nil {
				t.Errorf("%s: derived %s", name, p)
			}
		}
		if w := wrapperFindings(ds, false); !strings.Contains(w, "not followed") && !strings.Contains(w, "not named as the wrapper is") {
			t.Errorf("%s: warnings %q, want one saying it is not followed", name, w)
		}
	}
	rt, ds := h.compile(t, contractAllow("two"))
	if _, ok := derivedRule(rt, tool); ok {
		t.Error("two makeCWrapper strings: followed")
	}
	if w := wrapperFindings(ds, false); !strings.Contains(w, "2 makeCWrapper strings") {
		t.Errorf("two makeCWrapper strings: warnings %q", w)
	}
}

// TestWrapperThroughUserProfileNotFollowed: condition 1. A name the user's own profile (first on NixOS's PATH, owned
// by the user) resolves is not followed, and the warning says why.
func TestWrapperThroughUserProfileNotFollowed(t *testing.T) {
	h := newNixHost(t)
	script, target := h.gh()
	if err := os.Symlink(script, filepath.Join(h.usr, "gh")); err != nil {
		t.Fatal(err)
	}
	rt, ds := h.compile(t, contractAllow("bash", "gh"))
	if _, ok := derivedRule(rt, target); ok {
		t.Fatal("a name reached through a user-owned profile was followed")
	}
	w := wrapperFindings(ds, false)
	if !strings.Contains(w, "is not owned by root") || !strings.Contains(w, "users.users.<name>.packages") || !strings.Contains(w, "dev shell") {
		t.Errorf("warnings %q, want the profile named as not root's and the declarative and dev-shell ways", w)
	}
	// The dev shell is not offered as a place root decides: its project's files choose what its names lead to.
	if !strings.Contains(w, "where root decides") || !strings.Contains(w, "[dev-shell-writable]") || strings.Contains(w, "whose files only root can change") {
		t.Errorf("warnings %q, want the declarative way as root's place and the dev shell's caveat", w)
	}
}

// TestWrapperCompiledPython: python3 from python3.withPackages is a makeBinaryWrapper ELF whose docstring line is
// `makeCWrapper '<python3.14>' \`; [python3] derives the interpreter, a program of the entry's own kind.
func TestWrapperCompiledPython(t *testing.T) {
	h := newNixHost(t)
	env := h.file("8v6qc7rgf1anmv312idjiqki14kfw4sp-python3-3.14.10-env/bin/python3.14",
		string(elf64("", 2))+"\x00\n\n# ------\n# The C-code for this binary wrapper has been generated using the following command:\n\nmakeCWrapper '"+h.py+"' \\\n    --inherit-argv0\x00")
	if err := os.Symlink("python3.14", filepath.Join(filepath.Dir(env), "python3")); err != nil {
		t.Fatal(err)
	}
	h.link("python3", filepath.Join(filepath.Dir(env), "python3"))
	rt, ds := h.compile(t, contractAllow("python3"))
	r, ok := derivedRule(rt, h.py)
	if !ok || r.Derived == nil || r.Derived.Level != DerivedMakeCWrapper || r.ByName || r.RuleName() != "exec[python3]" {
		t.Fatalf("python3.14: %+v (found %v)\n%s", r, ok, render(ds))
	}
}

// TestWrapperDenyWins: condition 2. exec.deny [python3] keeps a derived Python out of an [aws] grant, even where
// exec.allow names a Python of its own.
func TestWrapperDenyWins(t *testing.T) {
	h := newNixHost(t)
	pyOther := h.file("ffff0000ffff0000ffff0000ffff0000-python3-3.13/bin/python3.13", string(elf64("", 2)))
	h.link("python", pyOther)
	awsTarget := h.file("kr3c4aa0vjwzav5dx79b0g0rfv85kyxy-awscli2-2.36.31/bin/.aws-wrapped", "#!"+h.py+"\nimport awscli\n")
	h.link("aws", h.makeWrapper("kr3c4aa0vjwzav5dx79b0g0rfv85kyxy-awscli2-2.36.31", "aws", "exec -a \"$0\" \""+awsTarget+"\"  \"$@\"\n"))
	rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, python, aws]\n  deny: [python3]\n")
	if _, ok := derivedRule(rt, h.py); ok {
		t.Fatalf("exec.deny [python3] did not keep the derived python out:\n%s", render(ds))
	}
	if _, ok := derivedRule(rt, awsTarget); ok {
		t.Error(".aws-wrapped derived without its interpreter")
	}
	if w := wrapperFindings(ds, false); !strings.Contains(w, `exec.deny "python3" refuses it`) {
		t.Errorf("warnings %q", w)
	}
	rt, ds = h.compile(t, contractAllow("bash", "python", "aws"))
	if _, ok := derivedRule(rt, h.py); !ok {
		t.Errorf("without the deny, [bash, python, aws] does not derive the python:\n%s", render(ds))
	}
	if _, ok := derivedRule(rt, awsTarget); !ok {
		t.Errorf("without the deny, .aws-wrapped is not derived:\n%s", render(ds))
	}
}

// TestWrapperNpmNeedsNode: npm is a JavaScript file whose #! names a node of the store; [npm] alone warns, [node, npm]
// is admitted (the system's node is that very node here: nothing is derived beyond the entry's own rule).
func TestWrapperNpmNeedsNode(t *testing.T) {
	h := newNixHost(t)
	other := h.file("bf8l35gnhcq5qxn5yfi9y8fdy72j8m8h-nodejs-24.22.3/bin/node", string(elf64("", 2)))
	cli := h.file("nwkx2ps6m201964nv8a5rb0gp6zlnacn-yarn-1.22.22/libexec/yarn/bin/yarn.js", "#!"+other+"\nrequire('./cli')\n")
	h.link("yarn", cli)
	_, ds := h.compile(t, contractAllow("yarn"))
	if w := wrapperFindings(ds, false); !strings.Contains(w, other) || !strings.Contains(w, "add node to exec.allow") {
		t.Errorf("[yarn]: warnings %q", w)
	}
	rt, ds := h.compile(t, contractAllow("node", "yarn"))
	if r, ok := derivedRule(rt, other); !ok || r.Derived == nil || r.Derived.Level != DerivedInterpreter {
		t.Errorf("[node, yarn]: %+v (found %v)\n%s", r, ok, render(ds))
	}
}

// TestWrapperPlainELFUnchanged: an ELF entry that is no wrapper compiles exactly as before: no derived rule and no
// wrapper finding.
func TestWrapperPlainELFUnchanged(t *testing.T) {
	h := newNixHost(t)
	h.link("jq", h.file("c6jla31hdxqnyqsjqjaapic672frynyz-jq-1.8.2-bin/bin/jq", string(elf64("", 2))))
	rt, ds := h.compile(t, contractAllow("jq"))
	for _, r := range rt.Exec {
		if r.Derived != nil {
			t.Errorf("derived %+v", r)
		}
	}
	for _, d := range ds {
		if d.Code == CodeWrapper {
			t.Errorf("finding %s", d.Message)
		}
	}
}

// TestMakeWrapperTarget is the parser alone on the measured last lines.
func TestMakeWrapperTarget(t *testing.T) {
	const s = "/nix/store/nkflbpqryrj4x4pwsns5lcb1cwf15rsx-gh-2.106.1/bin/.gh-wrapped"
	prev := wrapperStore
	t.Cleanup(func() { wrapperStore = prev })
	wrapperStore = "/nix/store"
	for name, tc := range map[string]struct{ body, want string }{
		"gh":    {"exec -a \"$0\" \"" + s + "\"  \"$@\" \n", s},
		"nvim":  {"exec \"/nix/store/x-neovim-unwrapped/bin/nvim\"  --cmd \"lua vim.g.loaded_node_provider=0;vim.g.x=1\" \"$@\"\n", "/nix/store/x-neovim-unwrapped/bin/nvim"},
		"rustc": {"extraBefore=(--sysroot x)\nfor arg; do case \"$arg\" in --sysroot) y=1;; esac; done\nexec /nix/store/x-rustc/bin/rustc \"${extraBefore[@]}\" \"$@\" \"${extraAfter[@]}\"\n", "/nix/store/x-rustc/bin/rustc"},
		"run":   {"if [[ -z \"$X\" ]]; then\n  export X=1\nfi\nexec '" + s + "' \"$@\"\n", s},
	} {
		got, why := makeWrapperTarget("#! /nix/store/b-bash/bin/bash -e\n" + tc.body)
		if got != tc.want || why != "" {
			t.Errorf("%s: %q (%s), want %q", name, got, why, tc.want)
		}
	}
	for name, body := range map[string]string{
		"fi last":       "if x; then\n exec " + s + "\nfi\n",
		"continued":     "true && \\\nexec " + s + "\n",
		"open quote":    "X='\nexec " + s + "\n",
		"backquote":     "X=`id`\nexec " + s + "\n",
		"escaped exec":  "\\exec true\nexec " + s + "\n",
		"eval":          "eval \"$X\"\nexec " + s + "\n",
		"operator":      "exec " + s + " || true\n",
		"variable":      "exec $X\n",
		"inside block":  "{\nexec " + s + "\n",
		"no exec":       "echo " + s + "\n",
		"subshell exec": "(exec true)\nexec " + s + "\n",
	} {
		if got, why := makeWrapperTarget("#! /nix/store/b-bash/bin/bash -e\n" + body); why == "" {
			t.Errorf("%s: accepted, target %q", name, got)
		}
	}
}

// TestWrapperClaudeCodeAsTheCommand is the shape measured with a real Claude Code session on NixOS 26.11 in December
// 2026: nixpkgs' claude is a makeWrapper bash script whose last line execs .claude-wrapped, the contract's command is
// claude and exec.allow names claude and bash. Before, the run ended with exit status 126 and the contract had to name
// the store path; now .claude-wrapped is derived from the entry claude as an exact path (its ugrep and bfs run as that
// same file by another argv[0], which the exact path covers).
func TestWrapperClaudeCodeAsTheCommand(t *testing.T) {
	h := newNixHost(t)
	target := h.file("30px1mwcrnmkrvfwlbclvwap3309j4b7-claude-code-2.1.331/bin/.claude-wrapped", string(elf64("", 2)))
	h.link("claude", h.makeWrapper("30px1mwcrnmkrvfwlbclvwap3309j4b7-claude-code-2.1.331", "claude",
		"export DISABLE_AUTOUPDATER='1'\nexport DISABLE_INSTALLATION_CHECKS='1'\nunset DEV\nexec -a \"$0\" \""+target+"\"  \"$@\" \n"))
	rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [claude, -p]\nexec:\n  allow: [claude, bash]\n")
	r, ok := derivedRule(rt, target)
	if !ok || r.Derived == nil || r.Derived.Entry != "claude" || r.Derived.Level != DerivedMakeWrapper || r.ByName || r.RuleName() != "exec[claude]" {
		t.Fatalf(".claude-wrapped: %+v (found %v)\n%s", r, ok, render(ds))
	}
	if w := wrapperFindings(ds, false); w != "" {
		t.Errorf("warnings %q", w)
	}
}

// TestWrapperTwoBashBuildsAreOneKind: measured on NixOS 26.11 in December 2026, the wrappers' #! names the plain build
// bash-5.3p20, while the name bash resolves to bash-interactive on a login PATH and in nix-shell, and to that same
// bash-5.3p20 inside a flake dev shell, whose PATH folders are store folders. Both are one kind, shell, so
// [gh, bash] gives the same rules in both: the launch-time check of gh's #! finds an exact rule for the build bash, and
// the run-time exec of .gh-wrapped finds the derived target. Before, the first refused at launch (exit 125) and the
// second at the exec of .gh-wrapped (exit 126).
func TestWrapperTwoBashBuildsAreOneKind(t *testing.T) {
	for _, shell := range []string{"login PATH (bash is bash-interactive)", "flake dev shell (PATH is store folders)"} {
		t.Run(shell, func(t *testing.T) {
			h := newNixHost(t)
			script, target := h.gh()
			path := h.usr + ":" + h.sys + ":" + h.f.bin
			if strings.HasPrefix(shell, "login") {
				interactive := h.file("8a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p-bash-interactive-5.3p20/bin/bash", string(elf64("", 2)))
				if err := os.Remove(filepath.Join(h.sys, "bash")); err != nil {
					t.Fatal(err)
				}
				h.link("bash", interactive)
			} else {
				// A dev shell puts each package's bin folder on PATH, ahead of the user's own folders.
				path = filepath.Dir(script) + ":" + filepath.Dir(h.bash) + ":" + h.usr + ":" + h.f.bin
			}
			rt, ds := h.f.compile(h.f.load(contractAllow("gh", "bash")), WithPATH(path))
			if HasErrors(ds) {
				t.Fatal(render(ds))
			}
			interp := slices.ContainsFunc(rt.Exec, func(r ExecRule) bool { return !r.IsDir && (r.Path == h.bash || r.Resolved == h.bash) })
			if !interp {
				t.Errorf("no exact rule for the build bash %s: the launch-time #! check refuses gh", h.bash)
			}
			if r, ok := derivedRule(rt, target); !ok || r.Derived == nil || r.Derived.Entry != "gh" {
				t.Errorf("no derived rule for %s: the run-time exec of the target is refused\n%s", target, render(ds))
			}
			for _, d := range ds {
				if d.Code == CodeInterpreter || d.Code == CodeWrapper && !d.Informational() {
					t.Errorf("finding %s: %s", d.Code, d.Message)
				}
			}
		})
	}
}

// scriptIn writes a script in a store build's bin folder whose #! is interp, and names it on the system profile.
func (h *nixHost) scriptIn(build, name, interp, body string) string {
	h.f.t.Helper()
	p := h.file(build+"/bin/"+name, "#!"+interp+"\n"+body)
	h.link(name, p)
	return p
}

// TestWrapperInterpreterOfUnknownKind (F1 of the review of ADR 0174 D3): a #! interpreter is an interpreter whatever
// its name. One whose kind Tego does not know (nu) is never derived and is named in a warning; one of a known kind
// (tclsh8.6, python3.14t) only beside an exec.allow name of that kind.
func TestWrapperInterpreterOfUnknownKind(t *testing.T) {
	h := newNixHost(t)
	nu := h.file("aaaa1111aaaa1111aaaa1111aaaa1111-nushell-0.99/bin/nu", string(elf64("", 2)))
	tcl := h.file("bbbb1111bbbb1111bbbb1111bbbb1111-tcl-8.6.16/bin/tclsh8.6", string(elf64("", 2)))
	pyt := h.file("cccc1111cccc1111cccc1111cccc1111-python3-freethreading-3.14.10/bin/python3.14t", string(elf64("", 2)))
	h.scriptIn("dddd1111dddd1111dddd1111dddd1111-foo", "foo", nu, "print hi\n")
	h.scriptIn("eeee1111eeee1111eeee1111eeee1111-bar", "bar", tcl, "puts hi\n")
	h.scriptIn("ffff1111ffff1111ffff1111ffff1111-baz", "baz", pyt, "print(1)\n")
	h.link("tclsh", tcl)
	h.link("python3", h.py)
	for _, tc := range []struct {
		allow  []string
		interp string
		want   bool
		warn   string
	}{
		{[]string{"foo"}, nu, false, "whose kind Tego does not know"},
		{[]string{"bar"}, tcl, false, "a general tcl program"},
		{[]string{"tclsh", "bar"}, tcl, true, ""},
		{[]string{"baz"}, pyt, false, "a general python program"},
		{[]string{"python3", "baz"}, pyt, true, ""},
	} {
		rt, ds := h.compile(t, contractAllow(tc.allow...))
		granted := slices.ContainsFunc(rt.Exec, func(r ExecRule) bool { return r.Path == tc.interp || r.Resolved == tc.interp })
		if granted != tc.want {
			t.Errorf("%v: %s granted %v, want %v\n%s", tc.allow, tc.interp, granted, tc.want, render(ds))
		}
		if w := wrapperFindings(ds, false); tc.warn != "" && !strings.Contains(w, tc.warn) {
			t.Errorf("%v: warnings %q, want %q", tc.allow, w, tc.warn)
		}
	}
}

// TestWrapperDerivedPathIsCleanAndInTheStore (F2): a #! that leaves the store by .. and a target under a store folder
// that is a link out of the store are not derived, each with a warning; a link inside the store is followed to the
// file it reaches, which the rule names (nixpkgs' nodejs names its node as a link into nodejs-slim).
func TestWrapperDerivedPathIsCleanAndInTheStore(t *testing.T) {
	h := newNixHost(t)
	outside := filepath.Join(h.f.root, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	h.f.file(filepath.Join(outside, ".t-wrapped"), string(elf64("", 2)), 0o555)
	h.f.file(filepath.Join(outside, "x"), string(elf64("", 2)), 0o555)
	out := filepath.Join(h.store, "1111aaaa1111aaaa1111aaaa1111aaaa-out")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(out, "bin")); err != nil {
		t.Fatal(err)
	}
	h.scriptIn("2222aaaa2222aaaa2222aaaa2222aaaa-up", "up", h.store+"/../../outside/x", "x\n")
	h.link("t", h.makeWrapper("3333aaaa3333aaaa3333aaaa3333aaaa-t", "t", "exec "+filepath.Join(out, "bin", ".t-wrapped")+" \"$@\"\n"))
	for name, bad := range map[string]string{"up": filepath.Join(outside, "x"), "t": filepath.Join(outside, ".t-wrapped")} {
		rt, ds := h.compile(t, contractAllow("bash", name))
		if slices.ContainsFunc(rt.Exec, func(r ExecRule) bool { return r.Path == bad || r.Resolved == bad }) {
			t.Errorf("%s: %s outside the store was granted\n%s", name, bad, render(ds))
		}
		if w := wrapperFindings(ds, false); !strings.Contains(w, "not followed") {
			t.Errorf("%s: warnings %q", name, w)
		}
	}
	slim := h.file("4444aaaa4444aaaa4444aaaa4444aaaa-nodejs-slim-24/bin/node", string(elf64("", 2)))
	full := filepath.Join(h.store, "5555aaaa5555aaaa5555aaaa5555aaaa-nodejs-24", "bin")
	if err := os.MkdirAll(full, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(slim, filepath.Join(full, "node")); err != nil {
		t.Fatal(err)
	}
	h.scriptIn("6666aaaa6666aaaa6666aaaa6666aaaa-yarn", "yarn", filepath.Join(full, "node"), "require('x')\n")
	rt, ds := h.compile(t, contractAllow("node", "yarn"))
	if r, ok := derivedRule(rt, slim); !ok || r.Derived == nil {
		t.Errorf("a #! naming a link inside the store: the file it reaches is not derived\n%s", render(ds))
	}
}

// TestWrapperFileModes (F3 and the derived file's own bits): a wrapper or a derived file that is group-writable or
// set-id is not followed; a PATH folder that is group-writable, a sticky group-writable folder that is not the store
// itself, and a relative or empty PATH entry (the user's own folder) are not followed either.
func TestWrapperFileModes(t *testing.T) {
	cases := []struct {
		name string
		set  func(h *nixHost, script, target string) string // returns the PATH to compile with, "" for the default
		warn string
	}{
		{"wrapper group-writable", func(h *nixHost, script, _ string) string {
			h.over[script] = func(st *syscall.Stat_t) { st.Mode |= 0o020 }
			return ""
		}, "writable by its group or others"},
		{"target set-id", func(h *nixHost, _, target string) string {
			h.over[target] = func(st *syscall.Stat_t) { st.Mode |= syscall.S_ISUID }
			return ""
		}, "has a set-id bit"},
		{"target group-writable", func(h *nixHost, _, target string) string {
			h.over[target] = func(st *syscall.Stat_t) { st.Mode |= 0o020 }
			return ""
		}, "writable by its group or others"},
		{"PATH folder group-writable", func(h *nixHost, _, _ string) string {
			h.over[h.sys] = func(st *syscall.Stat_t) { st.Mode |= 0o020 }
			return ""
		}, "writable by its group or others"},
		{"a sticky folder that is not the store", func(h *nixHost, script, _ string) string {
			look := filepath.Join(h.f.root, "nix", "storeX")
			if err := os.MkdirAll(look, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(script, filepath.Join(look, "gh")); err != nil {
				t.Fatal(err)
			}
			h.over[look] = func(st *syscall.Stat_t) { st.Mode |= 0o1775 }
			return look + ":" + h.sys + ":" + h.f.bin
		}, "writable by its group or others"},
		{"a relative PATH entry in the user's project", func(h *nixHost, script, _ string) string {
			rel := filepath.Join(h.f.project, "rel")
			if err := os.MkdirAll(rel, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(script, filepath.Join(rel, "gh")); err != nil {
				t.Fatal(err)
			}
			h.over[h.f.project] = func(st *syscall.Stat_t) { st.Uid = 1000 }
			return "rel:" + h.sys + ":" + h.f.bin
		}, "is not owned by root"},
		{"an empty PATH entry (the working folder)", func(h *nixHost, script, _ string) string {
			if err := os.Symlink(script, filepath.Join(h.f.project, "gh")); err != nil {
				t.Fatal(err)
			}
			h.over[h.f.project] = func(st *syscall.Stat_t) { st.Uid = 1000 }
			return ":" + h.sys + ":" + h.f.bin
		}, "is not owned by root"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newNixHost(t)
			script, target := h.gh()
			path := tc.set(h, script, target)
			if path == "" {
				path = h.usr + ":" + h.sys + ":" + h.f.bin
			}
			rt, ds := h.f.compile(h.f.load(contractAllow("bash", "gh")), WithPATH(path))
			if _, ok := derivedRule(rt, target); ok {
				t.Fatalf("%s derived\n%s", target, render(ds))
			}
			if w := wrapperFindings(ds, false); !strings.Contains(w, tc.warn) {
				t.Errorf("warnings %q, want %q", w, tc.warn)
			}
		})
	}
}

// TestWrapperKindsAcrossNames: [sh, gh] derives what [bash, gh] does (one shell kind); [deno, npm] does not derive a
// node, since each runtime is its own kind.
func TestWrapperKindsAcrossNames(t *testing.T) {
	h := newNixHost(t)
	_, target := h.gh()
	h.link("sh", h.file("7777aaaa7777aaaa7777aaaa7777aaaa-dash-0.5/bin/dash", string(elf64("", 2))))
	rt, ds := h.compile(t, contractAllow("sh", "gh"))
	if _, ok := derivedRule(rt, target); !ok {
		t.Errorf("[sh, gh]: .gh-wrapped not derived\n%s", render(ds))
	}
	if r, ok := derivedRule(rt, h.bash); !ok || r.Derived == nil {
		t.Errorf("[sh, gh]: the build's bash not derived\n%s", render(ds))
	}
	h.link("deno", h.file("8888aaaa8888aaaa8888aaaa8888aaaa-deno-2/bin/deno", string(elf64("", 2))))
	other := h.file("9999aaaa9999aaaa9999aaaa9999aaaa-nodejs-24/bin/node", string(elf64("", 2)))
	h.scriptIn("0000bbbb0000bbbb0000bbbb0000bbbb-npm", "npm", other, "require('npm')\n")
	rt, ds = h.compile(t, contractAllow("deno", "npm"))
	if _, ok := derivedRule(rt, other); ok {
		t.Errorf("[deno, npm] derived a node\n%s", render(ds))
	}
	if w := wrapperFindings(ds, false); !strings.Contains(w, "add node to exec.allow") {
		t.Errorf("[deno, npm]: warnings %q", w)
	}
}

// TestWrapperDepthAndCycles (F8): a chain three files deep keeps the files it can keep and derives no script past the
// limit; a wrapper that names itself and two wrappers that name each other end, deriving nothing new.
func TestWrapperDepthAndCycles(t *testing.T) {
	h := newNixHost(t)
	build := "1212aaaa1212aaaa1212aaaa1212aaaa-deep"
	fourth := h.file(build+"/bin/...a-wrapped-wrapped-wrapped", "#!"+h.bash+"\nexec "+h.store+"/x\n")
	third := h.file(build+"/bin/..a-wrapped-wrapped", "#! "+h.bash+" -e\nexec \""+fourth+"\" \"$@\"\n")
	second := h.file(build+"/bin/.a-wrapped", string(elf64("", 2))+"\n\nmakeCWrapper '"+third+"' \\\n\x00")
	h.link("a", h.makeWrapper(build, "a", "exec -a \"$0\" \""+second+"\" \"$@\"\n"))
	rt, ds := h.compile(t, contractAllow("bash", "a"))
	for _, p := range []string{second, third} {
		if _, ok := derivedRule(rt, p); !ok {
			t.Errorf("%s not derived\n%s", p, render(ds))
		}
	}
	if _, ok := derivedRule(rt, fourth); ok {
		t.Errorf("a script past the depth limit was derived: %s", fourth)
	}
	if w := wrapperFindings(ds, false); !strings.Contains(w, "files below the entry") {
		t.Errorf("warnings %q", w)
	}
	self := filepath.Join(h.store, "1313aaaa1313aaaa1313aaaa1313aaaa-self", "bin", "self")
	h.link("self", h.makeWrapper("1313aaaa1313aaaa1313aaaa1313aaaa-self", "self", "exec "+self+"\n"))
	cyc := filepath.Join(h.store, "1414aaaa1414aaaa1414aaaa1414aaaa-cyc", "bin")
	h.file("1414aaaa1414aaaa1414aaaa1414aaaa-cyc/bin/.cyc-wrapped", "#! "+h.bash+"\nexec "+filepath.Join(cyc, "cyc")+"\n")
	h.link("cyc", h.makeWrapper("1414aaaa1414aaaa1414aaaa1414aaaa-cyc", "cyc", "exec "+filepath.Join(cyc, ".cyc-wrapped")+"\n"))
	for _, name := range []string{"self", "cyc"} {
		rt, ds := h.compile(t, contractAllow("bash", name))
		if HasErrors(ds) {
			t.Fatalf("%s: %s", name, render(ds))
		}
		for _, r := range rt.Exec {
			if r.Derived != nil && strings.Contains(r.Path, "-"+name+"/") && filepath.Base(r.Path) == name {
				t.Errorf("%s: the entry's own file derived again: %+v", name, r)
			}
		}
	}
}

// TestShellLexerRefusesSplitAndEscapedWords (F4): an exec spelt across a backslash-newline or in $'...' escapes is not
// read as one target; a command named by a variable is not counted, on purpose (shellLexer: it fails closed), so the
// last line's target is the one derived and the other program is refused when it runs.
func TestShellLexerRefusesSplitAndEscapedWords(t *testing.T) {
	prev := wrapperStore
	t.Cleanup(func() { wrapperStore = prev })
	wrapperStore = "/nix/store"
	const a, b = "/nix/store/a-t/bin/.t-wrapped", "/nix/store/b-t/bin/.t-wrapped"
	for name, body := range map[string]string{
		"continued": "ex\\\nec " + a + "\nexec " + b + "\n",
		"ansi-c":    "$'\\145xec' " + a + "\nexec " + b + "\n",
	} {
		if got, why := makeWrapperTarget("#! /nix/store/x-bash/bin/bash\n" + body); why == "" {
			t.Errorf("%s: accepted, target %q", name, got)
		}
	}
	if got, why := makeWrapperTarget("#! /nix/store/x-bash/bin/bash\ne=exec\n$e " + a + "\nexec " + b + "\n"); why != "" || got != b {
		t.Errorf("a command named by a variable: %q (%s), want the last line's %q (fails closed)", got, why, b)
	}
}

// TestWrapperDeniedInterpreterNamesTheDeny (round nine on NixOS 26.11): exec.deny [bash] beside [bash, gh] rightly keeps
// the wrapper's bash out, and the run cannot start gh; the finding names the deny, not a missing entry (and where the
// table can land at the first two tiers, the [interpreter] finding names it too: checkInterpreters, denyOf).
func TestWrapperDeniedInterpreterNamesTheDeny(t *testing.T) {
	h := newNixHost(t)
	_, target := h.gh()
	interactive := h.file("8a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p-bash-interactive-5.3p20/bin/bash", string(elf64("", 2)))
	if err := os.Remove(filepath.Join(h.sys, "bash")); err != nil {
		t.Fatal(err)
	}
	h.link("bash", interactive)
	rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, gh]\n  deny: [bash]\n")
	if _, ok := derivedRule(rt, target); ok {
		t.Fatal("a target was derived without its interpreter")
	}
	if w := wrapperFindings(ds, false); !strings.Contains(w, `exec.deny "bash" refuses it`) {
		t.Errorf("warnings %q, want the deny named", w)
	}
	b := &execBuilder{k: &compiler{c: &Contract{Exec: &ExecSection{Deny: []string{"bash"}}}}}
	if got := b.denyOf(h.bash); got != "bash" {
		t.Errorf("denyOf(%s) = %q, want the deny that names its kind", h.bash, got)
	}
}

// TestStoreDenyReadWarned (round nine on NixOS 26.11): a deny_read entry that resolves into the store, directly or
// through a link (home-manager's ~/.aws), is warned at check, before the run's exit 125.
func TestStoreDenyReadWarned(t *testing.T) {
	h := newNixHost(t)
	aws := filepath.Join(h.store, "1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a-hm-files", ".aws")
	if err := os.MkdirAll(aws, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(h.f.project, "aws-link")
	if err := os.Symlink(aws, link); err != nil {
		t.Fatal(err)
	}
	for _, entry := range []string{filepath.Join(h.store, ".links") + "/", link + "/"} {
		if err := os.MkdirAll(filepath.Join(h.store, ".links"), 0o755); err != nil {
			t.Fatal(err)
		}
		_, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nfs:\n  deny_read: [\""+entry+"\"]\n")
		if !slices.ContainsFunc(ds, func(d Diagnostic) bool { return d.Code == CodeStoreDenyRead }) {
			t.Errorf("%s: no [store-deny-read] warning\n%s", entry, render(ds))
		}
	}
	_, ds := h.compile(t, contractAllow("bash"))
	if slices.ContainsFunc(ds, func(d Diagnostic) bool { return d.Code == CodeStoreDenyRead }) {
		t.Errorf("a contract with no deny_read into the store was warned\n%s", render(ds))
	}
}

// One finding per deny_read row that resolves into the store (round eleven): two builders had each written one, with
// advice that pulled apart. A file says what the row does and does not protect; a folder says the run will be refused on an
// optimised store. Both carry the one code.
func TestStoreDenyReadOneFindingPerRow(t *testing.T) {
	h := newNixHost(t)
	file := h.file("1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a-secret/token", "x")
	dir := filepath.Join(h.store, "2d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a-hm-files", ".aws")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ entry, want, notWant string }{
		{file, "is a file in", "is refused at its start"},
		{dir + "/", "is a folder in", "stops this run from opening that one name"},
	} {
		_, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nfs:\n  deny_read: [\""+tc.entry+"\"]\n")
		var got []Diagnostic
		for _, d := range ds {
			if d.Code == CodeStoreDenyRead {
				got = append(got, d)
			}
		}
		if len(got) != 1 || !strings.Contains(got[0].Message, tc.want) || strings.Contains(got[0].Message, tc.notWant) {
			t.Errorf("%s: want one [store-deny-read] saying %q, got:\n%s", tc.entry, tc.want, render(ds))
		}
		if strings.Contains(render(ds), "[store-readable]") {
			t.Errorf("%s: the retired second code is still printed:\n%s", tc.entry, render(ds))
		}
	}
}

// Round eleven, B7 (iv): a wrapper whose last line hides its exec behind a backslash-newline got "form is not recognised"
// and, beside it, a note that the file is a store wrapper whose bash is allowed too. One file, one verdict: the one warning
// says what is not followed and that the script's own interpreter stays allowed; no note says the wrapper was followed.
func TestWrapperNotFollowedHasNoNoteSayingItWas(t *testing.T) {
	h := newNixHost(t)
	plainBash := h.file("9999aaaa9999aaaa9999aaaa9999aaaa-bash-5.3p20/bin/bash", string(elf64("w", 2)))
	tool := h.file("cccc0000cccc0000cccc0000cccc0000-w4/bin/.w4-wrapped", string(elf64("", 2)))
	h.scriptIn("dddd0000dddd0000dddd0000dddd0000-w4", "w4", plainBash, "  "+tool+" \\\n  \"$@\"\n")
	rt, ds := h.compile(t, contractAllow("bash", "w4"))
	if r, ok := derivedRule(rt, tool); ok && r.Derived != nil {
		t.Errorf("the hidden exec was followed to %s", tool)
	}
	warnings := wrapperFindings(ds, false)
	if !strings.Contains(warnings, "form is not recognised") || !strings.Contains(warnings, plainBash+" stays allowed") {
		t.Errorf("the one warning does not say what is not followed and what stays allowed:\n%s", warnings)
	}
	if note := wrapperFindings(ds, true); strings.Contains(note, "allowed too") {
		t.Errorf("a note says an unfollowed wrapper was allowed:\n%s", note)
	}
}

// Round eleven, B7 (ii): a wrapper whose #! is a store link, out of the store, to the system's bash was not followed with no
// word at rules check and ended 126 at the run. It has its warning now.
func TestWrapperShebangThroughALinkToAShellIsWarned(t *testing.T) {
	h := newNixHost(t)
	tool := h.file("cccc0000cccc0000cccc0000cccc0000-w2/bin/.w2-wrapped", string(elf64("", 2)))
	myint := filepath.Join(h.store, "eeee0000eeee0000eeee0000eeee0000-myint", "bin", "myint")
	if err := os.MkdirAll(filepath.Dir(myint), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(h.sys, "bash"), myint); err != nil {
		t.Fatal(err)
	}
	h.link("w2", h.makeWrapperWith(myint, "dddd0000dddd0000dddd0000dddd0000-w2", "w2", "exec -a \"$0\" \""+tool+"\" \"$@\"\n"))
	rt, ds := h.compile(t, contractAllow("bash", "w2"))
	if r, ok := derivedRule(rt, tool); ok && r.Derived != nil {
		t.Errorf("the target was followed: %s", tool)
	}
	if w := wrapperFindings(ds, false); !strings.Contains(w, "is a link to the shell") || !strings.Contains(w, "not followed") {
		t.Errorf("no warning for the unfollowed wrapper:\n%s", render(ds))
	}
}

// makeWrapperWith is makeWrapper with the #! interpreter given.
func (h *nixHost) makeWrapperWith(interp, build, name, body string) string {
	h.f.t.Helper()
	return h.file(build+"/bin/"+name, "#! "+interp+" -e\n"+body)
}

// TestWrapperDenyOfAnotherShellLeavesBash (round fourteen on NixOS 26.11): exec.deny [dash], a name no file of the
// wrapper's bash has, beside exec.allow [bash, gh] refused the run at its start ("script interpreter is not granted"):
// a deny of any shell removed the derived bash. A kind is not a name: the build's bash is derived, as without the deny.
func TestWrapperDenyOfAnotherShellLeavesBash(t *testing.T) {
	h := newNixHost(t)
	interactive := h.file("8a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p-bash-interactive-5.3p20/bin/bash", string(elf64("", 2)))
	if err := os.Remove(filepath.Join(h.sys, "bash")); err != nil {
		t.Fatal(err)
	}
	h.link("bash", interactive)
	_, target := h.gh()
	rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, gh]\n  deny: [dash]\n")
	if _, ok := derivedRule(rt, h.bash); !ok {
		t.Fatalf("exec.deny [dash] removed the wrapper's bash:\n%s", render(ds))
	}
	if _, ok := derivedRule(rt, target); !ok {
		t.Fatalf("exec.deny [dash] removed .gh-wrapped:\n%s", render(ds))
	}
}

// TestWrapperDenyAndAskByAnyName is the review's condition 2 applied to D3: a derived file is not granted when an
// exec.deny or exec.ask entry names it by any name it has in its folder (a symlink to it, a hard link of it, the name it
// was reached by) or names a command that resolves to its inode on the run's PATH.
func TestWrapperDenyAndAskByAnyName(t *testing.T) {
	for name, tc := range map[string]struct {
		setup func(h *nixHost, target string)
		lists string
		want  string
	}{
		"deny by a symlink in its folder": {
			setup: func(h *nixHost, target string) {
				mustSymlink(t, ".gh-wrapped", filepath.Join(filepath.Dir(target), "hub"))
			},
			lists: "  deny: [hub]\n", want: `exec.deny "hub" refuses it`},
		"deny by a hard link in its folder": {
			setup: func(h *nixHost, target string) { mustLink(t, target, filepath.Join(filepath.Dir(target), "ghx")) },
			lists: "  deny: [ghx]\n", want: `exec.deny "ghx" refuses it`},
		"ask by a symlink in its folder": {
			setup: func(h *nixHost, target string) {
				mustSymlink(t, ".gh-wrapped", filepath.Join(filepath.Dir(target), "hub"))
			},
			lists: "  ask: [hub]\n", want: `exec.ask "hub" asks for it`},
		"deny by a PATH name that resolves to its inode": {
			setup: func(h *nixHost, target string) { h.link("ghreal", target) },
			lists: "  deny: [ghreal]\n", want: `exec.deny "ghreal" refuses it`},
		"ask by a worded entry of a link name": {
			setup: func(h *nixHost, target string) {
				mustSymlink(t, ".gh-wrapped", filepath.Join(filepath.Dir(target), "hub"))
			},
			lists: "  ask: [\"hub pr merge\"]\n", want: `exec.ask "hub pr merge" asks for it`},
	} {
		t.Run(name, func(t *testing.T) {
			h := newNixHost(t)
			_, target := h.gh()
			tc.setup(h, target)
			rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, gh]\n"+tc.lists)
			if _, ok := derivedRule(rt, target); ok {
				t.Fatalf("derived though an entry speaks for it:\n%s", render(ds))
			}
			if w := wrapperFindings(ds, false); !strings.Contains(w, tc.want) {
				t.Errorf("warnings %q, want %q", w, tc.want)
			}
		})
	}
}

func mustSymlink(t *testing.T, target, at string) {
	t.Helper()
	if err := os.Symlink(target, at); err != nil {
		t.Fatal(err)
	}
}

func mustLink(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Link(from, to); err != nil {
		t.Fatal(err)
	}
}

// TestResolveExecNameIsCompilesSearch: the first directory that holds a regular executable of the name wins, a directory
// that is empty or relative is skipped, and a name with a slash resolves nowhere.
func TestResolveExecNameIsCompilesSearch(t *testing.T) {
	a, b, c := t.TempDir(), t.TempDir(), t.TempDir()
	write := func(dir, name string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(a, "tool", 0o644) // not executable
	write(b, "tool", 0o755)
	write(c, "tool", 0o755)
	if got, ok := ResolveExecName("tool", []string{a, b, c}); !ok || got != filepath.Join(b, "tool") {
		t.Errorf("got %q %v, want the executable of the second directory", got, ok)
	}
	t.Chdir(c)
	if got, ok := ResolveExecName("tool", []string{b, ""}); !ok || got != filepath.Join(b, "tool") {
		t.Errorf("a hit before an empty element: %q %v", got, ok)
	}
	for name, dirs := range map[string][]string{"an empty element": {""}, "a relative element": {"."}, "an empty element before the hit": {"", b}, "a relative element before the hit": {"rel", b}, "a name with a slash": nil} {
		n := "tool"
		if name == "a name with a slash" {
			n, dirs = "./tool", []string{c}
		}
		if got, ok := ResolveExecName(n, dirs); ok {
			t.Errorf("%s: resolved to %q", name, got)
		}
	}
	if ExecKind("bash") != "shell" || ExecKind(".node-wrapped") != "node" || ExecKind("gcc") != "" {
		t.Errorf("kinds: %q %q %q", ExecKind("bash"), ExecKind(".node-wrapped"), ExecKind("gcc"))
	}
}
