// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks

package cli

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/attention-span-ai/tego/internal/check/learn"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/testutil/ledgertest"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// These tests give learn's own compile check the wrapper chains the real compile reads: a store folder of the test's own
// (agent.SetWrapperSeamsForTest) holding the two bash files a NixOS machine has (the interactive bash the profile's `bash`
// leads to, and the plain bash the wrappers' #! lines name: docs/user/nixos.md), a makeWrapper script for gh as nixpkgs
// writes it, and the wrapped file. Ownership of root is stood in, for the compile and for learn's own "a folder you own" check
// (learn.SetLstatForTest), since a test cannot make root's files; the home folder keeps its real owner. They prove learn
// against the compile as read here. What a NixOS system does is shown only by running on one (docs/user/learn.md says which
// commands).

// elfStatic is a minimal static ELF64 image: enough for the compile to take the file for a program.
func elfStatic() []byte {
	le := binary.LittleEndian
	hdr := make([]byte, 64)
	copy(hdr, "\x7fELF")
	hdr[4], hdr[5], hdr[6] = 2, 1, 1
	le.PutUint16(hdr[16:], 2)
	le.PutUint16(hdr[18:], 0x3e)
	le.PutUint32(hdr[20:], 1)
	le.PutUint64(hdr[32:], 64)
	le.PutUint16(hdr[52:], 64)
	le.PutUint16(hdr[54:], 56)
	le.PutUint16(hdr[56:], 2)
	body := append([]byte{}, hdr...)
	for i := 0; i < 2; i++ {
		ph := make([]byte, 56)
		le.PutUint32(ph[0:], 1) // PT_LOAD
		body = append(body, ph...)
	}
	return body
}

// nixLearnHost is a NixOS-shaped folder tree: a store, a system profile's bin folder of links into it, and a folder the
// user owns (shadow).
type nixLearnHost struct {
	t                *testing.T
	root, store, sys string
	shadow           string
	plainBash        string // the bash the wrappers' #! lines name
	profileBash      string // the bash the profile's `bash` leads to: another file
	sysBash          string // the profile's name for it
	ghScript         string
	ghWrapped        string
	sysGh            string
	projectDir       string
}

func newNixLearnHost(t *testing.T) *nixLearnHost {
	t.Helper()
	t.Setenv("HOME", resolvedTemp(t))
	fixedEnviron(t)
	root := resolvedTemp(t)
	h := &nixLearnHost{t: t, root: root, store: filepath.Join(root, "nix", "store"), sys: filepath.Join(root, "sw", "bin"),
		shadow: filepath.Join(root, "home", "me", "bin"), projectDir: filepath.Join(root, "home", "me", "project")}
	for _, d := range []string{h.store, h.sys, h.shadow, h.projectDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	home := filepath.Join(root, "home")
	// rootOwned is whether the fixture stands p in as root's: the tree and the folders above it, but not the home folder.
	rootOwned := func(p string) bool {
		inTree := p == root || strings.HasPrefix(p, root+"/") || strings.HasPrefix(root, p+"/") || p == "/"
		return inTree && p != home && !strings.HasPrefix(p, home+"/")
	}
	t.Cleanup(agent.SetWrapperSeamsForTest(h.store, func(p string, st *syscall.Stat_t) error {
		if err := syscall.Lstat(p, st); err != nil {
			return err
		}
		if rootOwned(p) {
			st.Uid = 0
			if st.Mode&syscall.S_IFMT != syscall.S_IFLNK {
				st.Mode &^= 0o022
			}
			if p == h.store {
				st.Mode |= 0o1775
			}
		}
		return nil
	}))
	t.Cleanup(learn.SetLstatForTest(func(p string) (os.FileInfo, error) {
		fi, err := os.Lstat(p)
		if err != nil || !rootOwned(p) {
			return fi, err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return fi, nil
		}
		cp := *st
		cp.Uid = 0
		mode := fi.Mode()
		if mode&os.ModeSymlink == 0 {
			mode &^= 0o022
		}
		return rootInfo{FileInfo: fi, mode: mode, st: &cp}, nil
	}))
	t.Cleanup(learn.SetRootProfileDirsForTest(h.sys))
	h.plainBash = h.storeFile("0pyz2yqh3dicxn8sgiqgbvp052rxm42h-bash-5.3p20/bin/bash", string(elfStatic()))
	h.profileBash = h.storeFile("8a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p-bash-interactive-5.3p20/bin/bash", string(elfStatic()))
	h.link("bash", h.profileBash)
	h.sysBash = filepath.Join(h.sys, "bash")
	return h
}

// rootInfo is a file's info with the owner and mode the fixture stands in.
type rootInfo struct {
	os.FileInfo
	mode os.FileMode
	st   *syscall.Stat_t
}

func (r rootInfo) Mode() os.FileMode { return r.mode }
func (r rootInfo) Sys() any          { return r.st }

func (h *nixLearnHost) storeFile(rel, content string) string {
	h.t.Helper()
	p := filepath.Join(h.store, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o555); err != nil {
		h.t.Fatal(err)
	}
	return p
}

func (h *nixLearnHost) link(name, target string) {
	h.t.Helper()
	if err := os.Symlink(target, filepath.Join(h.sys, name)); err != nil {
		h.t.Fatal(err)
	}
}

// gh is the measured gh wrapper: a script of the plain bash that ends by running .gh-wrapped under its own name.
func (h *nixLearnHost) gh() {
	h.t.Helper()
	h.ghWrapped = h.storeFile("nkflbpqryrj4x4pwsns5lcb1cwf15rsx-gh-2.106.1/bin/.gh-wrapped", string(elfStatic()))
	h.ghScript = h.storeFile("nkflbpqryrj4x4pwsns5lcb1cwf15rsx-gh-2.106.1/bin/gh",
		"#! "+h.plainBash+" -e\nPATH=${PATH:+':'$PATH':'}\nexport PATH\nexec -a \"$0\" \""+h.ghWrapped+"\"  \"$@\" \n")
	h.link("gh", h.ghScript)
	h.sysGh = filepath.Join(h.sys, "gh")
}

// ranExec is a program the run started, as the record lists it.
type ranExec struct{ path, argv0 string }

// learned writes a run of revision 43 of command that started first and then others, on the PATH dirs, learns it and returns
// the proposal's text.
func (h *nixLearnHost) learned(dirs, command []string, first ranExec, others ...ranExec) string {
	h.t.Helper()
	root := gcRoot(h.t)
	id := learnWriteRunStarting(h.t, root, dirs, command, first.path, first.argv0, func(w *ledger.Writer) {
		for i, o := range others {
			e := ledgertest.Event(h.t, record.KindExec, record.ExecPayload{Path: o.path, Argv: []string{o.argv0}, ExecID: "r/" + strconv.Itoa(100+i) + "/1"}, func(e *record.Event) {
				e.Source, e.Rule, e.Verdict, e.Authority, e.Attr = record.SourceSeccomp, "unmatched", record.VerdictObserved, record.AuthorityRule, record.Unattributed()
			})
			if err := w.Append(e); err != nil {
				h.t.Fatal(err)
			}
		}
	})
	h.t.Chdir(h.projectDir)
	code, out, errs := run(h.t, "learn", id)
	if code != identity.ExitOK {
		h.t.Fatalf("learn: exit %d (stderr %q)\n%s", code, errs, out)
	}
	return out
}

// execSection is the lines of the proposal's exec.allow list.
func execSection(out string) string {
	_, rest, _ := strings.Cut(out, "\nexec:")
	section, _, _ := strings.Cut(rest, "\n\n")
	return section
}

// entry is the line of the exec section for the entry value, "" for none.
func entryLine(out, value string) string {
	lines := strings.Split(execSection(out), "\n")
	for i, l := range lines {
		if strings.Contains(l, "- "+strconv.Quote(value)+" ") {
			// the comment of a long note goes on in lines of its own that begin "      # "
			for _, more := range lines[i+1:] {
				rest, ok := strings.CutPrefix(more, "      # ")
				if !ok {
					break
				}
				l += " " + rest
			}
			return l
		}
	}
	return ""
}

// compiled is the rule table of the proposal compiled as tego run does, on the PATH dirs.
func (h *nixLearnHost) compiled(proposal string, dirs []string) *agent.RuleTable {
	h.t.Helper()
	path := filepath.Join(resolvedTemp(h.t), "learned.yaml")
	if err := os.WriteFile(path, []byte(proposal), 0o600); err != nil {
		h.t.Fatal(err)
	}
	c, ds, err := agent.Load(path, nil)
	if err != nil || len(ds) > 0 {
		h.t.Fatalf("load: %v %v", err, ds)
	}
	m, err := (&machineOnce{}).load()
	if err != nil {
		h.t.Fatal(err)
	}
	rt, _, err := agent.Compile(c, m, append(learnCompileOptions(h.t.Context(), m), agent.Offline(), agent.DeferMissingPrograms(), agent.DeferMissingPaths(),
		agent.WithPATH(strings.Join(dirs, ":")), agent.WithCwd(h.projectDir))...)
	if err != nil {
		h.t.Fatalf("compile: %v", err)
	}
	return rt
}

// admitsAll fails for each file that no allowing rule of the compiled proposal is for: the files the run started, the
// command's own among them, and the interpreters of the scripts it started.
func (h *nixLearnHost) admitsAll(proposal string, dirs []string, files ...string) {
	h.t.Helper()
	rt := h.compiled(proposal, dirs)
	for _, f := range files {
		ok := false
		for _, r := range rt.Exec {
			if (r.Verdict == agent.VerdictAllow || r.Verdict == "") && (r.Path == f || r.Resolved == f) {
				ok = true
			}
		}
		if !ok {
			h.t.Errorf("the compiled proposal does not admit %s:\n%s", f, proposal)
		}
	}
}

// noStorePath fails when the exec section writes a path in the store.
func (h *nixLearnHost) noStorePath(out string) {
	h.t.Helper()
	if strings.Contains(execSection(out), h.store) {
		h.t.Errorf("a store path is written:\n%s", out)
	}
}

// TestLearnWritesNamesForADirectlyStartedWrapper (ADR 0174 D15, NixOS round 24 case 1): `tego watch -- gh --version`, where gh
// is a store wrapper of the plain bash that runs .gh-wrapped. The record lists the wrapper (the command, admitted on its own)
// and the wrapped file, started under the wrapper's name. Expected: the names gh and bash (the shell kind, which is what lets
// the compile derive the wrappers' bash, another file than the profile's, and .gh-wrapped), with the wider note on bash, no
// store path, no "folder you own" note (the store and the profile are root's), and a compiled proposal that admits the
// command, the wrapped file and the wrappers' bash. A guest should show the same; a bash store path in its place would mean the
// kind did not admit the wrappers' bash there.
func TestLearnWritesNamesForADirectlyStartedWrapper(t *testing.T) {
	h := newNixLearnHost(t)
	h.gh()
	dirs := []string{h.sys}
	out := h.learned(dirs, []string{"gh", "--version"}, ranExec{h.ghScript, "gh"}, ranExec{h.ghWrapped, h.sysGh})
	if !strings.Contains(out, `command: ["gh", "--version"]`) {
		t.Errorf("the learned command is not the run's:\n%s", out)
	}
	h.noStorePath(out)
	gh, bash := entryLine(out, "gh"), entryLine(out, "bash")
	if gh == "" || bash == "" {
		t.Fatalf("want the names gh and bash:\n%s", out)
	}
	if strings.Contains(gh, "folder you own") || strings.Contains(bash, "folder you own") {
		t.Errorf("a root-owned chain is noted as yours:\n%s", out)
	}
	if !strings.Contains(gh, "the command itself is a wrapper") || !strings.Contains(bash, "wider than the one file the run used") {
		t.Errorf("notes as printed:\n%s", out)
	}
	h.admitsAll(out, dirs, h.ghScript, h.ghWrapped, h.plainBash)
}

// TestLearnWritesNamesForAWrapperStartedThroughAShell: `tego watch -- bash -c 'gh --version'`. Expected: gh and bash by name,
// no store path (the same reasons), and a compiled proposal that admits the command (the profile's bash), the wrapper, the
// wrapped file and the wrappers' bash.
func TestLearnWritesNamesForAWrapperStartedThroughAShell(t *testing.T) {
	h := newNixLearnHost(t)
	h.gh()
	dirs := []string{h.sys}
	out := h.learned(dirs, []string{"bash", "-c", "gh --version"}, ranExec{h.sysBash, "bash"}, ranExec{h.ghScript, "gh"}, ranExec{h.ghWrapped, h.sysGh})
	if !strings.Contains(out, `command: ["bash", "-c", "gh --version"]`) {
		t.Errorf("the learned command is not the run's:\n%s", out)
	}
	h.noStorePath(out)
	gh, bash := entryLine(out, "gh"), entryLine(out, "bash")
	if gh == "" || bash == "" || strings.Contains(gh, "folder you own") || !strings.Contains(gh, "a name that reaches the file the run started") {
		t.Errorf("want gh and bash by name, with gh's note as printed:\n%s", out)
	}
	h.admitsAll(out, dirs, h.sysBash, h.ghScript, h.ghWrapped, h.plainBash)
}

// shadowGcc is the shadow case of round 24: a script named gcc in a folder the user owns, first on the PATH, that runs the
// system's gcc, a store wrapper of the plain bash that the compile does not follow (an if/fi script, as nixpkgs' cc-wrapper)
// and that runs the real gcc.
func (h *nixLearnHost) shadowGcc() (shadow, wrapper, real string) {
	h.t.Helper()
	real = h.storeFile("vcl03wprz13z197xl5bjsyi575bglqxg-gcc-16.2.0/bin/gcc", string(elfStatic()))
	wrapper = h.storeFile("q1w2e3r4t5y6u7i8o9p0a1s2d3f4g5h6-gcc-wrapper-16.2.0/bin/gcc", "#! "+h.plainBash+" -e\nif [ -n \"$X\" ]; then\n  exec "+real+" \"$@\"\nfi\n")
	h.link("gcc", wrapper)
	shadow = filepath.Join(h.shadow, "gcc")
	if err := os.WriteFile(shadow, []byte("#!"+h.sysBash+"\nexec "+filepath.Join(h.sys, "gcc")+" \"$@\"\n"), 0o755); err != nil {
		h.t.Fatal(err)
	}
	return shadow, wrapper, real
}

// TestLearnKeepsPathsForAShadowedNameAndSaysWhy (round 24 case 4): `tego watch -- gcc --version` with a script named gcc in a
// folder the user owns first on the PATH, which runs the system's gcc. The name gcc reaches the script, not the files the script
// started, so a name for them would admit the script and not them. Expected: no entry gcc and no bash kind (it would be wider
// than the plain bash the wrapper needs); paths for the gcc wrapper, the real gcc and the wrapper's plain bash, the first two
// saying why a name was not used; the command (the script) and its profile bash admitted by the command's own grant. A guest
// should show the same paths, with the profile's gcc as the root profile path where one reaches it.
func TestLearnKeepsPathsForAShadowedNameAndSaysWhy(t *testing.T) {
	h := newNixLearnHost(t)
	shadow, wrapper, real := h.shadowGcc()
	dirs := []string{h.shadow, h.sys}
	sysGcc := filepath.Join(h.sys, "gcc")
	out := h.learned(dirs, []string{"gcc", "--version"}, ranExec{shadow, "gcc"}, ranExec{sysGcc, sysGcc}, ranExec{real, "gcc"})
	if !strings.Contains(out, `command: ["gcc", "--version"]`) {
		t.Errorf("the learned command is not the run's:\n%s", out)
	}
	if entryLine(out, "gcc") != "" || entryLine(out, "bash") != "" {
		t.Errorf("a name would admit the script or a wider bash than ran:\n%s", out)
	}
	for _, p := range []string{sysGcc, real} {
		line := entryLine(out, p)
		if line == "" || !strings.Contains(line, "the name `gcc` reaches "+shadow) || !strings.Contains(line, "in a folder you own") {
			t.Errorf("%s: want its path and the reason the name was not used:\n%s", p, out)
		}
	}
	if entryLine(out, h.plainBash) == "" {
		t.Errorf("the wrapper's bash is not written by its path:\n%s", out)
	}
	_ = wrapper
	h.admitsAll(out, dirs, shadow, wrapper, real, h.plainBash, h.sysBash)
}
