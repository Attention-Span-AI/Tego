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

// The store directories of round fourteen's NixOS 26.11 guest (ev14/20-p2.txt).
const (
	gccWrapperPkg = "2kc8y3acq22x2s36q52haxkagvvkj8ag-gcc-wrapper-16.2.0"
	gccPkg        = "vcl03wprz13z197xl5bjsyi575bglqxg-gcc-16.2.0"
	ldWrapperPkg  = "gh235l7qzslq8lbmmldf1x7s90lvkqdh-binutils-wrapper-2.46"
	binutilsPkg   = "s416crz0daqjbma8bmcb0rwadzvdq0vk-binutils-2.46"
	goPkg         = "92zssd8lndv5r3p3yils8iyl19wy51vy-go-1.27.4"
	rustcWrapPkg  = "7ab7f0igrr7w2qj5j1kgfcql2xmzkrxg-rustc-wrapper-1.99.1"
	rustcPkg      = "hcmgmryrfi3v619wgr7kcydxc3nvlnr0-rustc-1.99.1"
	libexecGcc    = "libexec/gcc/x86_64-unknown-linux-gnu/16.2.0/"
)

// gccToolchain makes gcc as NixOS 26.11 has it: the cc-wrapper's bin/gcc (a bash script whose form D3 does not follow)
// on the system profile, its nix-support/orig-cc naming the unwrapped gcc, whose bin/ and libexec/ hold the programs
// the measured list names (a few of them), with bin/c++ a link to g++ and libexec's liblto_plugin.so executable.
func gccToolchain(t *testing.T, h *nixHost) (cc1, collect2 string) {
	t.Helper()
	wrapper := h.file(gccWrapperPkg+"/bin/gcc", "#! "+h.bash+" -e\nshopt -s nullglob\nif true; then\n  exec /x \"$@\"\nfi\n")
	h.link("gcc", wrapper)
	h.file(gccWrapperPkg+"/nix-support/orig-cc", filepath.Join(h.store, gccPkg)+"\n")
	for _, n := range []string{"bin/gcc", "bin/g++", "bin/cpp", "bin/lto-dump", "bin/gcov", libexecGcc + "cc1", libexecGcc + "collect2", libexecGcc + "lto-wrapper", libexecGcc + "liblto_plugin.so"} {
		h.file(gccPkg+"/"+n, string(elf64("", 2)))
	}
	mustSymlink(t, "g++", filepath.Join(h.store, gccPkg, "bin", "c++"))
	return filepath.Join(h.store, gccPkg, libexecGcc+"cc1"), filepath.Join(h.store, gccPkg, libexecGcc+"collect2")
}

// compileAny compiles c on the host's PATH and returns the table (nil on an error) and every finding.
func (h *nixHost) compileAny(c string, extra ...CompileOption) (*RuleTable, []Diagnostic) {
	h.f.t.Helper()
	rt, ds, _ := Compile(h.f.load(c), h.f.machine, h.f.opts(append([]CompileOption{WithPATH(h.usr + ":" + h.sys + ":" + h.f.bin)}, extra...)...)...)
	return rt, ds
}

func packageRule(rt *RuleTable, p string) (ExecRule, bool) {
	i := slices.IndexFunc(rt.Exec, func(r ExecRule) bool { return r.Path == p && r.Derived != nil && r.Derived.Level == LevelPackage })
	if i < 0 {
		return ExecRule{}, false
	}
	return rt.Exec[i], true
}

func hasPkgCode(ds []Diagnostic, code string, want string) bool {
	return slices.ContainsFunc(ds, func(d Diagnostic) bool { return d.Code == code && strings.Contains(d.Message, want) })
}

// TestPackageFollowsOrigCc: package:gcc grants the programs of the package the wrapper's nix-support/orig-cc names, as
// exact rules named exec[package:gcc] (conditions 1, 5, 6), never the .so with an execute bit, and the note says so.
func TestPackageFollowsOrigCc(t *testing.T) {
	h := newNixHost(t)
	cc1, collect2 := gccToolchain(t, h)
	rt, ds := h.compile(t, contractAllow("bash", "gcc", "package:gcc"))
	for _, p := range []string{cc1, collect2, filepath.Join(h.store, gccPkg, "bin/g++"), filepath.Join(h.store, gccPkg, "bin/lto-dump")} {
		r, ok := packageRule(rt, p)
		if !ok || r.ByName || r.RuleName() != "exec[package:gcc]" {
			t.Fatalf("%s: %+v (found %v)\n%s", p, r, ok, render(ds))
		}
	}
	if _, ok := derivedRule(rt, filepath.Join(h.store, gccPkg, libexecGcc+"liblto_plugin.so")); ok {
		t.Error("a .so file was granted as a program")
	}
	if len(rt.Packages) != 1 || rt.Packages[0].Packages[0].Via != "orig-cc" || rt.Packages[0].Packages[0].Dir != filepath.Join(h.store, gccPkg) {
		t.Errorf("packages %+v", rt.Packages)
	}
	if !hasPkgCode(ds, CodePackage, "nix-support/orig-cc") || !hasPkgCode(ds, CodePackage, "programs allowed") {
		t.Errorf("no note:\n%s", render(ds))
	}
}

// TestPackageRefusesNonToolchain is condition 1: a package with no orig-cc, orig-bintools, share/go/pkg/tool or rustc's
// lib/rustlib is a compile error, and nothing is granted.
func TestPackageRefusesNonToolchain(t *testing.T) {
	for _, name := range []string{"git", "python3", "coreutils"} {
		h := newNixHost(t)
		f := h.file("aaaa2222aaaa2222aaaa2222aaaa2222-"+name+"/bin/"+name, string(elf64("", 2)))
		h.link(name, f)
		rt, ds := h.compileAny(contractAllow("bash", "package:"+name))
		if !HasErrors(ds) || !hasPkgCode(ds, CodePackageNotToolchain, "names a compiler toolchain") {
			t.Errorf("%s: no package-not-toolchain error:\n%s", name, render(ds))
		}
		if rt != nil && slices.ContainsFunc(rt.Exec, func(r ExecRule) bool { return r.Derived != nil && r.Derived.Level == LevelPackage }) {
			t.Errorf("%s: granted files", name)
		}
	}
}

// TestPackageDenyByLinkName is condition 2's any-name rule: a toolchain file reached by a link named rm, or with a hard
// link named rm in its folder, is not granted under exec.deny [rm].
func TestPackageDenyByLinkName(t *testing.T) {
	for _, hard := range []bool{false, true} {
		h := newNixHost(t)
		gccToolchain(t, h)
		multi := h.file(gccPkg+"/bin/gcc-multi", string(elf64("", 2)))
		at := filepath.Join(filepath.Dir(multi), "rm")
		if hard {
			mustLink(t, multi, at)
		} else {
			mustSymlink(t, "gcc-multi", at)
		}
		rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, gcc, \"package:gcc\"]\n  deny: [rm]\n")
		for _, p := range []string{multi, at} {
			if _, ok := packageRule(rt, p); ok {
				t.Errorf("hard %v: %s granted under exec.deny [rm]:\n%s", hard, p, render(ds))
			}
		}
		if !hasPkgCode(ds, CodePackage, `exec.deny "rm" refuses it`) {
			t.Errorf("hard %v: the note does not say why:\n%s", hard, render(ds))
		}
	}
}

// TestPackageAskByNameNotBypassed: an ask entry keeps its file out of the grant, so no exact rule admits it before the
// ask is read; its name stays the ask's at every tier (the image is then granted by no rule at all).
func TestPackageAskByNameNotBypassed(t *testing.T) {
	h := newNixHost(t)
	gccToolchain(t, h)
	rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, gcc, \"package:gcc\"]\n  ask: [lto-dump]\n")
	lto := filepath.Join(h.store, gccPkg, "bin/lto-dump")
	if slices.ContainsFunc(rt.Exec, func(r ExecRule) bool { return r.Path == lto }) {
		t.Fatalf("lto-dump has a rule under exec.ask [lto-dump]:\n%s", render(ds))
	}
	if !slices.ContainsFunc(rt.Packages[0].NotGranted, func(r PackageRefusal) bool { return r.Path == lto && strings.Contains(r.Why, "exec.ask") }) {
		t.Errorf("not granted %+v", rt.Packages[0].NotGranted)
	}
}

// TestPackageRowToolNotGranted: a toolchain package holding bin/git and git-* helpers grants none of them while an
// exec.allow command pattern constrains git (condition 2's command-pattern rule).
func TestPackageRowToolNotGranted(t *testing.T) {
	h := newNixHost(t)
	gccToolchain(t, h)
	for _, n := range []string{"git", "git-shell", "git-upload-pack"} {
		h.file(gccPkg+"/bin/"+n, string(elf64("", 2)))
	}
	h.link("git", filepath.Join(h.store, gccPkg, "bin", "git"))
	core := h.file(gccPkg+"/libexec/git-core/scalar", string(elf64("", 2)))
	rt, ds := h.compile(t, contractAllow("bash", "gcc", "\"git status\"", "package:gcc"))
	for _, n := range []string{"git", "git-shell", "git-upload-pack"} {
		if _, ok := packageRule(rt, filepath.Join(h.store, gccPkg, "bin", n)); ok {
			t.Errorf("%s granted beside a git command pattern:\n%s", n, render(ds))
		}
	}
	if _, ok := packageRule(rt, core); ok {
		t.Errorf("a file in git's helper folder granted beside a git command pattern:\n%s", render(ds))
	}
}

// TestPackageHandoffMustBeOneCleanLine is condition 3: each malformed hand-off is not followed, with one warning, and
// nothing is granted; a hand-off naming a store path that is a link (to a root-owned folder) is refused too.
func TestPackageHandoffMustBeOneCleanLine(t *testing.T) {
	for name, content := range map[string]func(h *nixHost) string{
		"two lines": func(h *nixHost) string {
			return filepath.Join(h.store, gccPkg) + "\n" + filepath.Join(h.store, gccPkg) + "\n"
		},
		"relative":         func(*nixHost) string { return gccPkg + "\n" },
		"dot-dot":          func(h *nixHost) string { return h.store + "/x/../" + gccPkg + "\n" },
		"a component more": func(h *nixHost) string { return filepath.Join(h.store, gccPkg, "bin") + "\n" },
		"not a store name": func(h *nixHost) string { return filepath.Join(h.store, "gcc-16.2.0") + "\n" },
		"five KiB":         func(h *nixHost) string { return filepath.Join(h.store, gccPkg) + "\n" + strings.Repeat("#", 5<<10) },
		"its own package":  func(h *nixHost) string { return filepath.Join(h.store, gccWrapperPkg) + "\n" },
		"a store link":     func(h *nixHost) string { return filepath.Join(h.store, "zzzz3333zzzz3333zzzz3333zzzz3333-link") + "\n" },
	} {
		t.Run(name, func(t *testing.T) {
			h := newNixHost(t)
			gccToolchain(t, h)
			mustSymlink(t, filepath.Join(h.store, gccPkg), filepath.Join(h.store, "zzzz3333zzzz3333zzzz3333zzzz3333-link"))
			hf := filepath.Join(h.store, gccWrapperPkg, "nix-support", "orig-cc")
			if err := os.Chmod(hf, 0o644); err != nil {
				t.Fatal(err)
			}
			h.f.file(hf, content(h), 0o444)
			rt, ds := h.compile(t, contractAllow("bash", "gcc", "package:gcc"))
			if slices.ContainsFunc(rt.Exec, func(r ExecRule) bool { return r.Derived != nil && r.Derived.Level == LevelPackage }) {
				t.Fatalf("granted through a malformed hand-off:\n%s", render(ds))
			}
			if !hasPkgCode(ds, CodePackage, "is not followed") {
				t.Errorf("no warning:\n%s", render(ds))
			}
		})
	}
	t.Run("group-writable hand-off file", func(t *testing.T) {
		h := newNixHost(t)
		gccToolchain(t, h)
		hf := filepath.Join(h.store, gccWrapperPkg, "nix-support", "orig-cc")
		h.over[hf] = func(st *syscall.Stat_t) { st.Mode |= 0o020 }
		rt, _ := h.compile(t, contractAllow("bash", "gcc", "package:gcc"))
		if len(rt.Packages) != 0 {
			t.Error("followed a group-writable hand-off")
		}
	})
}

// TestPackageLinkOutsideRefusedByRealPath is condition 4: a bin/ link whose text starts with the package's path but
// whose real path leaves it is not followed.
func TestPackageLinkOutsideRefusedByRealPath(t *testing.T) {
	h := newNixHost(t)
	gccToolchain(t, h)
	other := h.file("bbbb4444bbbb4444bbbb4444bbbb4444-other/bin/tool", string(elf64("", 2)))
	mustSymlink(t, filepath.Join(h.store, gccPkg)+"/../bbbb4444bbbb4444bbbb4444bbbb4444-other/bin/tool", filepath.Join(h.store, gccPkg, "bin", "tool"))
	rt, ds := h.compile(t, contractAllow("bash", "gcc", "package:gcc"))
	if slices.ContainsFunc(rt.Exec, func(r ExecRule) bool { return r.Path == other }) {
		t.Fatalf("a link out of the package was followed:\n%s", render(ds))
	}
}

// TestPackageKindAllNames: a file reached as bin/cc is gated as a Python when its folder names it python3.14 too.
func TestPackageKindAllNames(t *testing.T) {
	h := newNixHost(t)
	gccToolchain(t, h)
	cc := h.file(gccPkg+"/bin/cc", string(elf64("", 2)))
	mustSymlink(t, "cc", filepath.Join(filepath.Dir(cc), "python3.14"))
	rt, _ := h.compile(t, contractAllow("bash", "gcc", "package:gcc"))
	if _, ok := packageRule(rt, cc); ok {
		t.Error("a file named python3.14 too was granted with no Python named")
	}
	h.link("python3", h.py)
	rt, _ = h.compile(t, contractAllow("bash", "python3", "gcc", "package:gcc"))
	if _, ok := packageRule(rt, cc); !ok {
		t.Error("with python3 named, the file is not granted")
	}
}

// TestPackageTier3CountByPath is condition 7: the plane's exec rows are counted per path (two hard links of one inode
// are two rows) and a table past the bound is a compile error naming the count, at a tier that holds the rows.
func TestPackageTier3CountByPath(t *testing.T) {
	h := newNixHost(t)
	gccToolchain(t, h)
	ld := h.file(gccPkg+"/bin/ld.bfd", string(elf64("", 2)))
	mustLink(t, ld, filepath.Join(filepath.Dir(ld), "ld"))
	rt, _ := h.compile(t, contractAllow("bash", "gcc", "package:gcc"))
	n := 0
	for _, r := range rt.Exec {
		if r.Path == ld || r.Path == filepath.Join(filepath.Dir(ld), "ld") {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d rules for two names of one inode, want 2", n)
	}
	prev := planeExecRowsMax
	t.Cleanup(func() { planeExecRowsMax = prev })
	planeExecRowsMax = len(rt.Exec) - 1
	_, ds := h.compileAny(contractAllow("bash", "gcc", "package:gcc") + "tier: bpflsm\n")
	if !hasPkgCode(ds, CodePackageTooLarge, "exec rows") {
		t.Errorf("no row-count error:\n%s", render(ds))
	}
}

// TestPackageFDBudget is condition 7's descriptor estimate: under a hard limit of 80 the table is refused at compile,
// naming the estimate and both limits.
func TestPackageFDBudget(t *testing.T) {
	h := newNixHost(t)
	gccToolchain(t, h)
	prev := packageRlimit
	t.Cleanup(func() { packageRlimit = prev })
	packageRlimit = func() (uint64, uint64, error) { return 80, 80, nil }
	_, ds := h.compileAny(contractAllow("bash", "gcc", "package:gcc"))
	if !hasPkgCode(ds, CodePackageTooLarge, "descriptors at tier landlock") || !hasPkgCode(ds, CodePackageTooLarge, "soft 80, hard 80") {
		t.Errorf("no descriptor error:\n%s", render(ds))
	}
}

// TestPackageRecordDigest is condition 8: the entry's digest is the SHA-256 of the sorted granted paths, which are the
// table's package rules exactly.
func TestPackageRecordDigest(t *testing.T) {
	h := newNixHost(t)
	gccToolchain(t, h)
	rt, _ := h.compile(t, contractAllow("bash", "gcc", "package:gcc"))
	var paths []string
	for _, r := range rt.Exec {
		if r.Derived != nil && r.Derived.Entry == "package:gcc" {
			paths = append(paths, r.Path)
		}
	}
	slices.Sort(paths)
	g := rt.Packages[0]
	if !slices.Equal(g.Files, paths) || g.FilesSHA256 != FilesDigest(paths) || len(g.FilesSHA256) != 64 {
		t.Errorf("grant %+v, want the table's paths %v", g, paths)
	}
}

// TestPackageGoAndRustc: Go's package is its own (share/go/pkg/tool), and rustc's is the wrapper's target's (lib/rustlib),
// whose lib/ is not read; rust-gdb, a script whose #! no rule grants, is left out so the run never stops at its start.
func TestPackageGoAndRustc(t *testing.T) {
	h := newNixHost(t)
	goBin := h.file(goPkg+"/share/go/bin/go", string(elf64("", 2)))
	if err := os.MkdirAll(filepath.Join(h.store, goPkg, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, "../share/go/bin/go", filepath.Join(h.store, goPkg, "bin", "go"))
	h.link("go", filepath.Join(h.store, goPkg, "bin", "go"))
	compile := h.file(goPkg+"/share/go/pkg/tool/linux_amd64/compile", string(elf64("", 2)))
	srcExe := h.file(goPkg+"/share/go/src/cmd/testdata/a.out", string(elf64("", 2)))
	rt, ds := h.compile(t, contractAllow("go", "package:go"))
	if _, ok := packageRule(rt, compile); !ok {
		t.Fatalf("go's compile not granted:\n%s", render(ds))
	}
	if slices.ContainsFunc(rt.Exec, func(r ExecRule) bool { return r.Path == srcExe }) {
		t.Error("a file outside the helper folders was granted")
	}
	_ = goBin

	h = newNixHost(t)
	real := h.file(rustcPkg+"/bin/rustc", string(elf64("", 2)))
	h.file(rustcPkg+"/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-objcopy", string(elf64("", 2)))
	gdb := h.file(rustcPkg+"/bin/rust-gdb", "#!/nix/store/none/bin/sh\nexec gdb\n")
	srv := h.file(rustcPkg+"/libexec/rust-analyzer-proc-macro-srv", string(elf64("", 2)))
	h.link("rustc", h.makeWrapper(rustcWrapPkg, "rustc", "exec \""+real+"\" \"$@\"\n"))
	rt, ds = h.compile(t, contractAllow("bash", "rustc", "package:rustc"))
	if _, ok := packageRule(rt, srv); !ok || len(rt.Packages) != 1 || rt.Packages[0].Packages[0].Via != "wrapper target" {
		t.Fatalf("rustc's package not read: %+v\n%s", rt.Packages, render(ds))
	}
	for _, p := range []string{gdb, filepath.Join(h.store, rustcPkg, "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-objcopy")} {
		if slices.ContainsFunc(rt.Exec, func(r ExecRule) bool { return r.Path == p }) {
			t.Errorf("%s granted", p)
		}
	}
}

// TestPackageGrantsNothingOffTheStore: a name reached through the user's own profile, a name outside the store, and a
// name that is not on PATH each warn and grant nothing; the contract still compiles.
func TestPackageGrantsNothingOffTheStore(t *testing.T) {
	h := newNixHost(t)
	cc1, _ := gccToolchain(t, h)
	if err := os.Symlink(filepath.Join(h.store, gccWrapperPkg, "bin", "gcc"), filepath.Join(h.usr, "gcc")); err != nil {
		t.Fatal(err)
	}
	rt, ds := h.compile(t, contractAllow("bash", "package:gcc"))
	if _, ok := packageRule(rt, cc1); ok || !hasPkgCode(ds, CodePackage, "is not owned by root") {
		t.Errorf("a user profile's name was followed:\n%s", render(ds))
	}
	h = newNixHost(t)
	h.f.file(filepath.Join(h.f.bin, "cc"), string(elf64("", 2)), 0o755)
	_, ds = h.compile(t, contractAllow("bash", "package:cc"))
	if !hasPkgCode(ds, CodePackage, "which is not in") {
		t.Errorf("a name outside the store:\n%s", render(ds))
	}
	_, ds = h.compileAny(contractAllow("bash", "package:nosuch"))
	if !HasErrors(ds) || !hasPkgCode(ds, CodeExecNotOnPath, "is not on the run's PATH, so this entry can grant nothing") {
		t.Errorf("a name not on PATH must be an error:\n%s", render(ds))
	}
}

// TestPackageNotOnPathDefers: package:gcc with no gcc on PATH is the exec-not-on-path error at run and check, and under
// DeferMissingPrograms (import, setup's rules step, rules edit) a warning that grants nothing, as for a bare name, so a
// contract can be saved on a machine that lacks the toolchain.
func TestPackageNotOnPathDefers(t *testing.T) {
	h := newNixHost(t)
	_, ds := h.compileAny(contractAllow("bash", "package:gcc"))
	if !HasErrors(ds) || !hasPkgCode(ds, CodeExecNotOnPath, "package:gcc") {
		t.Errorf("without the option, package:gcc with no gcc must be an exec-not-on-path error:\n%s", render(ds))
	}
	rt, ds := h.compileAny(contractAllow("bash", "package:gcc"), DeferMissingPrograms())
	if HasErrors(ds) || !hasPkgCode(ds, CodeExecNotOnPath, "package:gcc") || rt == nil || len(rt.Packages) != 0 {
		t.Errorf("under DeferMissingPrograms, package:gcc with no gcc: rules %v\n%s", rt != nil && len(rt.Packages) != 0, render(ds))
	}
	for _, d := range ds {
		if d.Code == CodeExecNotOnPath && d.Severity != SeverityWarning {
			t.Errorf("under DeferMissingPrograms the entry is a warning: %+v", d)
		}
	}
}

// TestPackageEntryForms: package: in exec.deny or exec.ask, or with a path or a space, is refused at load; a program
// literally named package:gcc on PATH makes the entry an error.
func TestPackageEntryForms(t *testing.T) {
	h := newNixHost(t)
	for _, c := range []string{
		"version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash]\n  deny: [\"package:gcc\"]\n",
		"version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash]\n  ask: [\"package:gcc\"]\n",
		contractAllow("bash", "\"package:a/b\""),
		contractAllow("bash", "\"package:\""),
	} {
		p := filepath.Join(h.f.project, "agent.yaml")
		h.f.file(p, c, 0o644)
		if _, ds, err := Load(p, h.f.profiles()); err == nil || !HasErrors(ds) {
			t.Errorf("accepted at load:\n%s", c)
		}
	}
	h.f.file(filepath.Join(h.f.bin, "package:gcc"), string(elf64("", 2)), 0o755)
	if _, ds := h.compileAny(contractAllow("bash", "package:gcc")); !hasPkgCode(ds, CodeExecRule, "a program of that very name") {
		t.Errorf("no collision error:\n%s", render(ds))
	}
}

// TestDevShellWritableWithoutPackage is condition 9: a write entry at the project's flake.nix warns, with no package:
// entry at all.
func TestDevShellWritableWithoutPackage(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.file(filepath.Join(f.project, "flake.nix"), "{}", 0o644)
	rt, ds := f.compile(f.load("version: 0\nname: w\ncommand: [python]\nfs:\n  write: [\"./flake.nix\"]\n"))
	if !hasPkgCode(ds, CodeDevShellWritable, "flake.nix") {
		t.Errorf("no dev-shell-writable warning:\n%s", render(ds))
	}
	// The table says the warning fired, so the run's closing lines can say when their record cannot tell whether it did.
	if rt == nil || !rt.DevShellWritable {
		t.Errorf("the table does not say the contract can write a dev shell's files")
	}
	// The warning says what a run's start line and closing lines do and do not say (ADR 0174 D20).
	if !hasPkgCode(ds, CodeDevShellWritable, "a run's start line says when a name now leads to another program, or is now found in a folder of yours, than in the last run here, and the run's closing lines say when it changed one of these files (or that they cannot say); neither asks, and neither sees a file that changed inside your own folders") {
		t.Errorf("the warning lacks the clause about the start line:\n%s", render(ds))
	}
	rt, ds = f.compile(f.load(writeSection(filepath.Join(f.project, "out"))))
	if hasPkgCode(ds, CodeDevShellWritable, "flake.nix") || rt == nil || rt.DevShellWritable {
		t.Errorf("a write entry beside flake.nix warned:\n%s", render(ds))
	}
}

// TestPackageClangRefused is the coordinator's decision on the review's finding 2: a wrapper whose orig-cc names a
// package that is not gcc (clang's unwrapped package, holding clang-repl) is a compile error that names clang as not
// covered yet, and nothing of it is granted.
func TestPackageClangRefused(t *testing.T) {
	h := newNixHost(t)
	const wrap, unwrapped = "2lpivvfc9izw43sgwivn6kxjail5c560-clang-wrapper-21.1.8", "ndp71ywqxxlfa053g6858gwqlclcxpv9-clang-21.1.8"
	h.link("clang", h.file(wrap+"/bin/clang", "#! "+h.bash+" -e\nshopt -s nullglob\nif true; then\n  exec /x \"$@\"\nfi\n"))
	h.file(wrap+"/nix-support/orig-cc", filepath.Join(h.store, unwrapped)+"\n")
	for _, n := range []string{"bin/clang-21", "bin/clang-repl", "bin/lli"} {
		h.file(unwrapped+"/"+n, string(elf64("", 2)))
	}
	rt, ds := h.compileAny(contractAllow("bash", "clang", "package:clang"))
	if !HasErrors(ds) || !hasPkgCode(ds, CodePackageNotToolchain, "not a gcc package") || !hasPkgCode(ds, CodePackageNotToolchain, "clang") {
		t.Fatalf("no not-toolchain error naming clang:\n%s", render(ds))
	}
	if rt != nil && slices.ContainsFunc(rt.Exec, func(r ExecRule) bool { return strings.Contains(r.Path, unwrapped) }) {
		t.Error("a file of clang's package was granted")
	}
}

// TestPackageInProcessRunnersNeverGranted: a program that runs code inside its own process (clang-repl, lli, gdb, lldb) is
// never granted by a package: entry, even inside a package that passes, whatever exec.allow names.
func TestPackageInProcessRunnersNeverGranted(t *testing.T) {
	h := newNixHost(t)
	gccToolchain(t, h)
	var runners []string
	for _, n := range []string{"bin/clang-repl", "bin/lli", "bin/lli-21", "bin/gdb", "libexec/lldb-server"} {
		runners = append(runners, h.file(gccPkg+"/"+n, string(elf64("", 2))))
	}
	rt, ds := h.compile(t, contractAllow("bash", "gcc", "package:gcc"))
	for _, p := range runners {
		if _, ok := packageRule(rt, p); ok {
			t.Errorf("%s granted:\n%s", p, render(ds))
		}
	}
	if _, ok := packageRule(rt, filepath.Join(h.store, gccPkg, libexecGcc+"cc1")); !ok {
		t.Error("cc1 is no longer granted beside them")
	}
}

// TestPackageBintoolsMustBeGNU: orig-bintools must name GNU binutils (bin/ld.bfd and bin/as); LLVM's binutils, which
// have neither, are refused.
func TestPackageBintoolsMustBeGNU(t *testing.T) {
	for _, gnu := range []bool{true, false} {
		h := newNixHost(t)
		h.link("ld", h.file(ldWrapperPkg+"/bin/ld", "#! "+h.bash+" -e\nshopt -s nullglob\nif true; then\n  exec /x \"$@\"\nfi\n"))
		h.file(ldWrapperPkg+"/nix-support/orig-bintools", filepath.Join(h.store, binutilsPkg)+"\n")
		names := []string{"bin/ld.lld", "bin/llvm-ar"}
		if gnu {
			names = []string{"bin/ld.bfd", "bin/as", "bin/ar"}
		}
		for _, n := range names {
			h.file(binutilsPkg+"/"+n, string(elf64("", 2)))
		}
		rt, ds := h.compileAny(contractAllow("bash", "ld", "package:ld"))
		if gnu && (HasErrors(ds) || len(rt.Packages) != 1) {
			t.Errorf("GNU binutils refused:\n%s", render(ds))
		}
		if !gnu && !hasPkgCode(ds, CodePackageNotToolchain, "not GNU binutils") {
			t.Errorf("LLVM's binutils accepted:\n%s", render(ds))
		}
	}
}

// TestPackageHardLinkInAnotherFolder is condition 2's every-walked-path rule: bin/a and libexec/x/b are one inode, and
// exec.deny [b], a name on no PATH, keeps a out.
func TestPackageHardLinkInAnotherFolder(t *testing.T) {
	h := newNixHost(t)
	gccToolchain(t, h)
	a := h.file(gccPkg+"/bin/a", string(elf64("", 2)))
	if err := os.MkdirAll(filepath.Join(h.store, gccPkg, "libexec", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustLink(t, a, filepath.Join(h.store, gccPkg, "libexec", "x", "b"))
	rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, gcc, \"package:gcc\"]\n  deny: [b]\n")
	if _, ok := packageRule(rt, a); ok {
		t.Fatalf("bin/a granted though its hard link libexec/x/b is denied:\n%s", render(ds))
	}
}

// TestPackageWalkChecks are the folder walk's own checks: a folder others may write grants nothing beneath it, a
// versioned shared object (.so.1) is never a program, and a folder past the depth limit is not read.
func TestPackageWalkChecks(t *testing.T) {
	h := newNixHost(t)
	gccToolchain(t, h)
	open := h.file(gccPkg+"/libexec/open/tool", string(elf64("", 2)))
	h.over[filepath.Dir(open)] = func(st *syscall.Stat_t) { st.Mode |= 0o002 }
	so := h.file(gccPkg+"/"+libexecGcc+"libcc1.so.0", string(elf64("", 2)))
	deep := "libexec/d"
	for range packageMaxDepth + 1 {
		deep += "/d"
	}
	tooDeep := h.file(gccPkg+"/"+deep+"/tool", string(elf64("", 2)))
	rt, ds := h.compile(t, contractAllow("bash", "gcc", "package:gcc"))
	for _, p := range []string{open, so, tooDeep} {
		if _, ok := packageRule(rt, p); ok {
			t.Errorf("%s granted:\n%s", p, render(ds))
		}
	}
	if !slices.ContainsFunc(rt.Packages[0].NotGranted, func(r PackageRefusal) bool {
		return r.Path == filepath.Dir(open) && strings.Contains(r.Why, "not root's alone")
	}) {
		t.Errorf("the open folder is not named: %+v", rt.Packages[0].NotGranted)
	}
}

// TestDevShellWritableCreatable is the review's finding 3: with only an .envrc in the project (use flake, no flake.nix
// yet), a write entry that covers the place where flake.nix would be warns, naming it as not there yet; a project with no
// dev-shell file and no IN_NIX_SHELL does not warn; IN_NIX_SHELL alone makes the project one.
func TestDevShellWritableCreatable(t *testing.T) {
	f := newFixture(t)
	app := filepath.Join(f.project, "app")
	if err := os.MkdirAll(app, 0o755); err != nil {
		t.Fatal(err)
	}
	prev := devShellEnv
	t.Cleanup(func() { devShellEnv = prev })
	env := ""
	devShellEnv = func(string) string { return env }
	c := "version: 0\nname: w\ncommand: [python]\nfs:\n  write: [\"" + app + "\"]\n"
	_, ds := f.compile(f.load(c), WithCwd(app))
	if hasPkgCode(ds, CodeDevShellWritable, "flake.nix") {
		t.Errorf("a project no dev shell reads warned:\n%s", render(ds))
	}
	f.file(filepath.Join(app, ".envrc"), "use flake\n", 0o644)
	_, ds = f.compile(f.load(c), WithCwd(app))
	if !hasPkgCode(ds, CodeDevShellWritable, filepath.Join(app, "flake.nix")+" (not there yet)") || !hasPkgCode(ds, CodeDevShellWritable, filepath.Join(app, ".envrc")) {
		t.Errorf("no warning naming the flake.nix the agent can create:\n%s", render(ds))
	}
	if hasPkgCode(ds, CodeDevShellWritable, "flake.lock (not there yet)") {
		t.Errorf("a missing flake.lock was named:\n%s", render(ds))
	}
	if err := os.Remove(filepath.Join(app, ".envrc")); err != nil {
		t.Fatal(err)
	}
	env = "impure"
	_, ds = f.compile(f.load(c), WithCwd(app))
	if !hasPkgCode(ds, CodeDevShellWritable, "shell.nix (not there yet)") {
		t.Errorf("IN_NIX_SHELL did not make the project one:\n%s", render(ds))
	}
}

// TestKeptOutFilesAreRecorded: a file a package: or a wrapper grant left out because of a deny entry is in the table's
// ExecKeptOut with that entry's rule, so its refused start is labelled by it (exec.deny[cc1], exec.deny[.gh-wrapped]).
func TestKeptOutFilesAreRecorded(t *testing.T) {
	h := newNixHost(t)
	cc1, _ := gccToolchain(t, h)
	rt, _ := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, gcc, \"package:gcc\"]\n  deny: [cc1]\n")
	if got := rt.KeptOutRule(cc1); got != "exec.deny[cc1]" {
		t.Errorf("cc1 kept out under %q, want exec.deny[cc1]", got)
	}
	rt, _ = h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, gcc, \"package:gcc\"]\n  ask: [lto-dump]\n")
	if got := rt.KeptOutRule(filepath.Join(h.store, gccPkg, "bin/lto-dump")); got != "exec.kept-out-by-ask[lto-dump]" {
		t.Errorf("lto-dump kept out under %q: an ask kept it out, and nothing asks", got)
	}
	h = newNixHost(t)
	_, target := h.gh()
	rt, _ = h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, gh]\n  deny: [.gh-wrapped]\n")
	if got := rt.KeptOutRule(target); got != "exec.deny[.gh-wrapped]" {
		t.Errorf(".gh-wrapped kept out under %q", got)
	}
}

// TestPackageRustcDebuggerLaunchersNeverGranted (round eighteen): package:rustc granted rust-gdb, rust-gdbgui and
// rust-lldb, debugger launchers; they are never granted, by any name, even where their interpreter is; rustdoc is.
func TestPackageRustcDebuggerLaunchersNeverGranted(t *testing.T) {
	h := newNixHost(t)
	real := h.file(rustcPkg+"/bin/rustc", string(elf64("", 2)))
	h.file(rustcPkg+"/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-objcopy", string(elf64("", 2)))
	var launchers []string
	for _, n := range []string{"rust-gdb", "rust-gdbgui", "rust-lldb"} {
		launchers = append(launchers, h.file(rustcPkg+"/bin/"+n, "#!"+h.bash+"\nexec gdb \"$@\"\n"))
	}
	renamed := h.file(rustcPkg+"/bin/debug-helper", string(elf64("", 2)))
	mustSymlink(t, "debug-helper", filepath.Join(filepath.Dir(renamed), "rust-lldb-2"))
	rustdoc := h.file(rustcPkg+"/bin/rustdoc", string(elf64("", 2)))
	h.link("rustc", h.makeWrapper(rustcWrapPkg, "rustc", "exec \""+real+"\" \"$@\"\n"))
	rt, ds := h.compile(t, contractAllow("bash", "rustc", "package:rustc"))
	for _, p := range append(launchers, renamed) {
		if _, ok := packageRule(rt, p); ok {
			t.Errorf("%s granted:\n%s", p, render(ds))
		}
	}
	if _, ok := packageRule(rt, rustdoc); !ok {
		t.Errorf("rustdoc not granted:\n%s", render(ds))
	}
}
