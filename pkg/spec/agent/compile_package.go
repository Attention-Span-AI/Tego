// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/policy/execmatch/rows"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// exec.allow: [package:<name>] names a Nix compiler toolchain's helper programs (ADR 0174 D12). A compiler started
// through its wrapper starts helpers no wrapper names (cc1, collect2, ld, Go's compile, asm and link), each a store path
// that names one build. The entry resolves <name> once, at the start of the run, through D3's root-owned chain to a store
// file, and grants the executable files of a fixed set of folders of one toolchain package, as exact store-file rules,
// under the adversarial review's nine conditions and no wider:
//
//  1. toolchains only: the name's package holds nix-support/orig-cc or nix-support/orig-bintools (and the package that
//     file names is the one granted), or holds share/go/pkg/tool (Go), or D3 follows the name to a target whose package
//     holds lib/rustlib (rustc); anything else is a compile error (package-not-toolchain);
//  2. never a file another exec entry speaks for: an exec.deny or exec.ask entry by any of its names or its inode
//     (execSpeakers), a general interpreter or multi-call kind exec.allow does not name by any of its names, or the tool
//     or a <tool>-* name of a command-pattern tool an exec.allow, exec.deny or exec.ask entry names;
//  3. the orig-* file is a store file of at most 4 KiB holding one line, a store directory's clean path, which is a real
//     directory directly in the store (lstat, no link followed), root's with no group or other write bit, not the
//     name's own package; one hop;
//  4. a link in a helper folder counts only by its real path, which must lie in the granted package;
//  5. the folders are bin/, libexec/ (recursive) and share/go/pkg/tool/ (recursive); no sbin/, no lib/ (rustc's
//     lib/rustlib holds rust-objcopy and proc-macro .so files a build does not start), and no .so file anywhere;
//  6. exact-file rules only (ByName false, Derived.Level "package"), never relabelling a rule that exists;
//  7. limits at compile: at most packageMaxFiles files and packageMaxEntries folder entries per entry, the third tier's
//     exec rows counted per path, and the first tier's descriptors against RLIMIT_NOFILE;
//  8. the record carries, per entry, the count and a SHA-256 of the sorted granted paths (run_start.packages);
//  9. dev-shell-writable warns on every contract whose write or ask entries reach a dev shell's files (devShellWritable).
//
// A script among the files is granted only when a rule already grants its #! interpreter, so a run never stops at its
// start for a file this entry added.

// PackagePrefix is the exec.allow entry form for a toolchain package: package:<name>.
const PackagePrefix = "package:"

// LevelPackage is ExecDerived.Level for a file a package: entry grants.
const LevelPackage = "package"

// The bounds of one package: entry (condition 7).
const (
	packageMaxFiles   = 512
	packageMaxEntries = 8192
	packageMaxDepth   = 8
	packageMaxHandoff = 4 << 10
)

// PlaneExecRowsMax is the third tier's exec rows per run (internal/policy/decide.PlaneExecRowsMax, which a test there
// holds equal): compile counts a table's rows as the plane does, per path, plus one per bare name.
const PlaneExecRowsMax = 1024

// planeExecRowsMax is PlaneExecRowsMax as the check reads it; tests lower it.
var planeExecRowsMax = PlaneExecRowsMax

// packageNameRe is a bare program name.
var packageNameRe = regexp.MustCompile(`^[A-Za-z0-9._+-]+$`)

// storeDirRe is a store directory's name: Nix's 32-character base-32 hash, a dash, and a name.
var storeDirRe = regexp.MustCompile(`^[0-9a-df-np-sv-z]{32}-[A-Za-z0-9+._?=-]+$`)

// PackageEntry is the name of an exec.allow entry written package:<name>; ok false for any other entry.
func PackageEntry(e string) (name string, ok bool) {
	return strings.CutPrefix(e, PackagePrefix)
}

// packageHelperDirs are the folders of a toolchain package whose programs a package: entry grants (condition 5); a
// recursive one is walked beneath too.
var packageHelperDirs = []struct {
	dir       string
	recursive bool
}{{"bin", false}, {"libexec", true}, {"share/go/pkg/tool", true}}

// packageHandoffs are the nix-support files that name the unwrapped toolchain a wrapper package hands off to: written
// by nixpkgs' cc-wrapper (echo $cc > $out/nix-support/orig-cc) and bintools-wrapper (orig-bintools).
var packageHandoffs = []string{"orig-cc", "orig-bintools"}

// Seams: tests stand in the process's descriptor limit and the tiers a table may land on.
var packageRlimit = func() (soft, hard uint64, err error) {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &lim); err != nil {
		return 0, 0, err
	}
	return lim.Cur, lim.Max, nil
}

// PackageGrant is what one package: entry granted (RuleTable.Packages, run_start.packages).
type PackageGrant struct {
	// Entry is the exec.allow entry as written; Name its program name; Resolved the store file the name reached.
	Entry, Name, Resolved string
	// Packages are the store directories whose folders were read, with how each was reached.
	Packages []PackageDir
	// Files are the granted files, sorted; FilesSHA256 the SHA-256 of each followed by a newline, in that order.
	Files       []string
	FilesSHA256 string
	// NotGranted are the files of those folders that were left out, and why.
	NotGranted []PackageRefusal
}

// PackageDir is one store directory a package: entry read: Via is "orig-cc", "orig-bintools", "name" (Go) or
// "wrapper target" (rustc).
type PackageDir struct{ Dir, Via string }

// PackageRefusal is a file a package: entry left out.
type PackageRefusal struct{ Path, Why string }

// FilesDigest is the SHA-256 of files, each followed by a newline, in the order given (sorted by the writer).
func FilesDigest(files []string) string {
	h := sha256.New()
	for _, f := range files {
		h.Write([]byte(f + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// packageWalk is one package: entry's resolution.
type packageWalk struct {
	b       *execBuilder
	entry   string
	pos     Pos
	speak   *execSpeakers
	kinds   map[string]bool
	ruled   map[string]bool // tools a command pattern, deny or ask entry names
	pkg     string          // the granted package directory
	cands   []packageCand   // the files the folder walk found, decided after it
	visited int
	grant   PackageGrant
	tooBig  string
	// reached is the name the package's folder gives each file it grants, which the file is started under.
	reached map[string]string
}

// followPackages is ADR 0174 D12 for every package: entry of an allow-list contract. It runs after followWrappers, whose
// derived target names rustc's unwrapped package.
func (b *execBuilder) followPackages() {
	k := b.k
	if k.c.Exec == nil || k.c.Exec.DenyList() || k.c.Exec.Allow == nil {
		return
	}
	var dirs []string
	if k.rt.PATH != "" {
		dirs = strings.Split(k.rt.PATH, ":")
	}
	kinds := map[string]bool{}
	ruled := map[string]bool{}
	for _, e := range k.c.Exec.Allow {
		if _, pkg := PackageEntry(e); pkg {
			continue
		}
		if w := strings.TrimSpace(e); w != "" && !strings.ContainsAny(w, "/ \t") {
			if kind := wrapperKind(w); kind != "" {
				kinds[kind] = true
			}
		}
		if p, err := execmatch.Parse(e, execmatch.ListAllow, rows.Builtin()); err == nil && !p.Bare {
			ruled[p.Tool] = true
		}
	}
	for _, list := range []struct {
		entries []string
		kind    execmatch.List
	}{{k.c.Exec.Deny, execmatch.ListDeny}, {k.c.Exec.Ask, execmatch.ListAsk}} {
		for _, e := range list.entries {
			if p, err := execmatch.Parse(e, list.kind, rows.Builtin()); err == nil {
				ruled[p.Tool] = true
			}
		}
	}
	speak := b.speakers(dirs)
	seen := false
	for i, e := range k.c.Exec.Allow {
		name, ok := PackageEntry(e)
		if !ok {
			continue
		}
		seen = true
		w := &packageWalk{b: b, entry: e, pos: k.pos("exec.allow." + strconv.Itoa(i)), speak: speak, kinds: kinds, ruled: ruled}
		w.grant = PackageGrant{Entry: e, Name: name}
		if !w.resolve(name, dirs) {
			continue
		}
		w.walkPackage()
		if w.tooBig != "" {
			k.ds.errorf(w.pos, CodePackageTooLarge, "exec.allow %q: %s, past the bound of %d files and %d folder entries for one entry", e, w.tooBig, packageMaxFiles, packageMaxEntries).
				fix("name the programs the build needs by hand instead of %q", e)
			continue
		}
		slices.Sort(w.grant.Files)
		w.grant.FilesSHA256 = FilesDigest(w.grant.Files)
		for _, f := range w.grant.Files {
			b.addDerived(e, derivedFile{path: f, level: LevelPackage, chain: []string{w.grant.Resolved, w.pkg, f}, started: w.reached[f]}, w.pos)
		}
		k.rt.Packages = append(k.rt.Packages, w.grant)
		k.ds.warnf(w.pos, CodePackage, "%s", w.note()).plainNote()
	}
	if seen {
		b.packageBudgets()
	}
}

// resolve is the entry's steps 1 to 3: the name's store file through root's chain, the package that holds it, the
// toolchain test and the one hand-off. false when the entry grants nothing (a warning, or the not-toolchain error).
func (w *packageWalk) resolve(name string, dirs []string) bool {
	k := w.b.k
	if !packageNameRe.MatchString(name) {
		k.ds.errorf(w.pos, CodePackageNotToolchain, "exec.allow %q: %q is not a program name", w.entry, name).
			fix("write package:<name> with the name of a compiler on PATH, such as package:gcc")
		return false
	}
	if at, ok := w.b.searchPath(w.entry, dirs); ok {
		k.ds.errorf(w.pos, CodeExecRule, "exec.allow %q: a program of that very name, %s, is on the run's PATH, so the entry's meaning is not clear", w.entry, at).
			fix("rename that program, or take it off PATH")
		return false
	}
	at, ok := w.b.searchPath(name, dirs)
	if !ok {
		// An error at run and at check, as a bare name not on PATH is (a silent pass let package:clang with no clang
		// installed look like a working contract), and a warning under DeferMissingPrograms, as for a bare name.
		report := k.ds.errorf
		if k.o.deferMissing {
			report = k.ds.warnf // import, setup's rules step, rules edit: saved before the toolchain is installed (DeferMissingPrograms)
		}
		report(w.pos, CodeExecNotOnPath, "exec.allow %q: %s is not on the run's PATH, so this entry can grant nothing", w.entry, name).
			fix("install the toolchain, start the run from the dev shell that has it, or remove the entry")
		return false
	}
	ww := &wrapperWalk{b: w.b, entry: w.entry, pos: w.pos}
	file, why := ww.rootChain(at)
	if file == "" || !UnderStore(wrapperStore, file) {
		if why != "" {
			k.ds.warnf(w.pos, CodePackage, "exec.allow %q: %s resolves to %s through %s, which is not followed (%s), so this entry grants nothing", w.entry, name, k.place(at), at, why).
				fix("install it the declarative way (environment.systemPackages or users.users.<name>.packages) which is where root decides what a name leads to while the agent cannot write the configuration's folder ([nixos-config-writable]); a dev shell works too, but its project's files choose which programs its names lead to, so keep them out of the agent's write entries ([dev-shell-writable]); a program from your own profile is not followed, since you, and so the agent, can change where its name leads")
			return false
		}
		k.ds.warnf(w.pos, CodePackage, "exec.allow %q names a Nix store package; %s resolves to %s, which is not in %s, so this entry grants nothing", w.entry, name, file, wrapperStore).
			fix("on this system name the helper folder instead (/usr/libexec/gcc/ for gcc)")
		return false
	}
	if why := storeFile(file); why != "" {
		k.ds.warnf(w.pos, CodePackage, "exec.allow %q: %s resolves to %s, which is not followed: %s", w.entry, name, file, why).
			fix("name the programs the build needs by hand")
		return false
	}
	w.grant.Resolved = file
	p0 := storePackage(file)
	for _, h := range packageHandoffs {
		hf := filepath.Join(p0, "nix-support", h)
		var st syscall.Stat_t
		if wrapperLstat(hf, &st) != nil {
			continue
		}
		target, why := handoffTarget(hf, p0)
		if why != "" {
			k.ds.warnf(w.pos, CodePackage, "exec.allow %q: %s, which names the toolchain %s hands off to, is not followed: %s; this entry grants nothing", w.entry, hf, name, why).
				fix("name the programs the build needs by hand")
			return false
		}
		if why := handoffIs(h, target); why != "" {
			k.ds.errorf(w.pos, CodePackageNotToolchain, "exec.allow %q: %s hands off through %s to %s, %s; package: covers the toolchains measured in a real build "+
				"(gcc, GNU binutils, Go, rustc): clang and any other compiler are not covered yet (ADR 0174 D12)", w.entry, name, hf, target, why).
				fix("name the programs the build needs by hand")
			return false
		}
		w.pkg = target
		w.grant.Packages = []PackageDir{{Dir: target, Via: h}}
		return true
	}
	if packageHolds(p0, "share/go/pkg/tool") {
		w.pkg = p0
		w.grant.Packages = []PackageDir{{Dir: p0, Via: "name"}}
		return true
	}
	for _, r := range w.b.rules {
		if r.Derived == nil || r.Derived.Entry != name || r.Derived.Level == DerivedInterpreter {
			continue
		}
		if pt := storePackage(r.Path); pt != "" && packageHolds(pt, "lib/rustlib") {
			w.pkg = pt
			w.grant.Packages = []PackageDir{{Dir: pt, Via: "wrapper target"}}
			return true
		}
	}
	k.ds.errorf(w.pos, CodePackageNotToolchain, "exec.allow %q: package: names a compiler toolchain (a package holding nix-support/orig-cc or orig-bintools, Go's share/go/pkg/tool, "+
		"or rustc's lib/rustlib reached through its wrapper), and %s's package %s is none", w.entry, name, p0).
		fix("for %s write the bare name: its wrapper is followed (ADR 0174 D3); for rustc, write rustc in exec.allow too, beside the shell its wrapper needs", name)
	return false
}

// storePackage is the store directory p lies in: the store and its first component; "" when p is not beneath it.
func storePackage(p string) string {
	if !UnderStore(wrapperStore, p) {
		return ""
	}
	first, _, _ := strings.Cut(strings.TrimPrefix(p, wrapperStore+"/"), "/")
	return wrapperStore + "/" + first
}

// packageHolds reports whether pkg holds the folder rel as a real folder, read without following a link.
func packageHolds(pkg, rel string) bool {
	cur := pkg
	for _, c := range strings.Split(rel, "/") {
		cur = filepath.Join(cur, c)
		var st syscall.Stat_t
		if wrapperLstat(cur, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			return false
		}
	}
	return true
}

// handoffTarget reads the hand-off file hf of package p0 under condition 3 and returns the package it names, else why
// not.
func handoffTarget(hf, p0 string) (string, string) {
	if why := storeFile(hf); why != "" {
		return "", why
	}
	b, err := readSmallErr(hf, packageMaxHandoff, false)
	if err != nil {
		return "", "it is larger than 4 KiB or cannot be read"
	}
	text := strings.TrimSuffix(string(b), "\n")
	if text == "" || strings.ContainsAny(text, "\n\r") {
		return "", "it does not hold exactly one line"
	}
	if !strings.HasPrefix(text, wrapperStore+"/") || !storeDirRe.MatchString(strings.TrimPrefix(text, wrapperStore+"/")) || path.Clean(text) != text {
		return "", fmt.Sprintf("%q is not a store directory's clean path", text)
	}
	if text == p0 {
		return "", "it names its own package"
	}
	var st syscall.Stat_t
	switch err := wrapperLstat(text, &st); {
	case err != nil:
		return "", text + " cannot be examined"
	case st.Mode&syscall.S_IFMT != syscall.S_IFDIR:
		return "", text + " is not a real directory (a store path that is a link is not followed)"
	case st.Uid != 0:
		return "", text + " is not owned by root"
	case st.Mode&0o022 != 0:
		return "", text + " is writable by its group or others"
	}
	return text, ""
}

// handoffIs is the allow-list of what a hand-off's package is (the coordinator's decision of 2026-12-09, after the code
// review's finding that clang's unwrapped package holds clang-repl, which runs compiled code inside its own process):
// orig-cc must name a gcc package, holding the folder libexec/gcc/ and the regular file bin/gcc, and orig-bintools GNU
// binutils, holding the regular files bin/ld.bfd and bin/as. It decides by content, not by the store directory's name:
// both are chosen by whoever wrote the package (root's configuration or a flake's author), but the content is what the
// entry grants, and libexec/gcc/ and ld.bfd are what gcc and GNU binutils are made of (clang's package has neither, and
// LLVM's binutils have no ld.bfd). A package that passes still never grants a program that runs code in its own process
// (inProcessRunner). "" when the package is one of them.
func handoffIs(h, pkg string) string {
	regular := func(rel string) bool {
		var st syscall.Stat_t
		return wrapperLstat(filepath.Join(pkg, rel), &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFREG
	}
	switch h {
	case "orig-cc":
		if packageHolds(pkg, "libexec/gcc") && regular("bin/gcc") {
			return ""
		}
		return "which is not a gcc package (it holds no libexec/gcc/ folder and bin/gcc file)"
	case "orig-bintools":
		if regular("bin/ld.bfd") && regular("bin/as") {
			return ""
		}
		return "which is not GNU binutils (it holds no bin/ld.bfd and bin/as files)"
	}
	return "which is no toolchain package Tego knows"
}

// inProcessRunner matches the names of programs that run code inside their own process, with no program start for what
// they run, or that start a debugger: an interpreter or JIT (clang-repl, LLVM's lli), a debugger (gdb, lldb), and rustc's
// debugger launchers (rust-gdb, rust-gdbgui, rust-lldb: #! scripts round eighteen found granted through package:rustc).
// A package: entry never grants one, whatever exec.allow names, judged by every name the file has: the agent can start
// it directly, by name or by path, and a debugger launcher has no place in a build's grant.
var inProcessRunner = regexp.MustCompile(`^(clang-repl|lli|(rust-)?(gdb|gdbgui|lldb)|gdbserver|lldb-server)([-0-9.]*)?$`)

// packageCand is one file a folder walk found: its real path and the path it was reached by.
type packageCand struct{ real, reached string }

// walkPackage reads the granted package's helper folders (conditions 4 and 5), then decides each file (2 and 6) by every
// name it has anywhere in those folders: a second pass by device and inode over what the walk saw, so a hard link in
// another folder (bin/a and libexec/x/b) is one of its names (condition 2).
func (w *packageWalk) walkPackage() {
	for _, h := range packageHelperDirs {
		if w.tooBig != "" {
			return
		}
		d := filepath.Join(w.pkg, h.dir)
		if !packageHolds(w.pkg, h.dir) {
			continue
		}
		w.walkDir(d, h.recursive, 0)
	}
	if w.tooBig != "" {
		return
	}
	byInode := map[[2]uint64][]string{}
	for _, c := range w.cands {
		var st syscall.Stat_t
		if wrapperLstat(c.real, &st) != nil {
			continue
		}
		id := [2]uint64{uint64(st.Dev), st.Ino} //nolint:unconvert // Dev is not uint64 everywhere
		for _, n := range []string{filepath.Base(c.real), filepath.Base(c.reached)} {
			if !slices.Contains(byInode[id], n) {
				byInode[id] = append(byInode[id], n)
			}
		}
	}
	for _, c := range w.cands {
		var st syscall.Stat_t
		var also []string
		if wrapperLstat(c.real, &st) == nil {
			also = byInode[[2]uint64{uint64(st.Dev), st.Ino}] //nolint:unconvert // as above
		}
		w.decide(c.real, c.reached, also)
		if w.tooBig != "" {
			return
		}
	}
}

// walkDir reads one folder: it must be root's with no group or other write bit; each entry is decided, and a folder
// beneath a recursive one is read in turn.
func (w *packageWalk) walkDir(d string, recursive bool, depth int) {
	var st syscall.Stat_t
	if wrapperLstat(d, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR || st.Uid != 0 || st.Mode&0o022 != 0 {
		w.refuse(d, "the folder is not root's alone")
		return
	}
	f, err := os.Open(d)
	if err != nil {
		w.refuse(d, "the folder cannot be read")
		return
	}
	ents, err := f.ReadDir(packageMaxEntries + 1)
	_ = f.Close() // read-only: a close error loses nothing
	if err != nil && !errors.Is(err, os.ErrNotExist) && len(ents) == 0 {
		w.refuse(d, "the folder cannot be read")
		return
	}
	slices.SortFunc(ents, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	for _, e := range ents {
		w.visited++
		if w.visited > packageMaxEntries {
			w.tooBig = fmt.Sprintf("%s holds more than %d folder entries", w.pkg, packageMaxEntries)
			return
		}
		p := filepath.Join(d, e.Name())
		switch {
		case e.IsDir():
			if recursive && depth < packageMaxDepth {
				w.walkDir(p, true, depth+1)
			}
		case e.Type()&os.ModeSymlink != 0:
			ww := &wrapperWalk{b: w.b, entry: w.entry, pos: w.pos}
			real, why := ww.rootChain(p)
			if why != "" || real == "" || !strings.HasPrefix(real, w.pkg+"/") {
				// Condition 4: a link counts only by its real path, which must lie in the package.
				w.refuse(p, "a link whose real path is not in "+w.pkg)
				continue
			}
			w.cands = append(w.cands, packageCand{real, p})
		case e.Type().IsRegular():
			w.cands = append(w.cands, packageCand{p, p})
		}
		if w.tooBig != "" {
			return
		}
	}
}

// decide grants the file real, reached as reached, or says why not (conditions 2, 5 and 6); also are the names the file
// has elsewhere in the package's folders.
func (w *packageWalk) decide(real, reached string, also []string) {
	var st syscall.Stat_t
	if wrapperLstat(real, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Mode&0o111 == 0 {
		return // not a program: nothing to grant, nothing to say
	}
	base := filepath.Base(real)
	if strings.HasSuffix(base, ".so") || strings.Contains(base, ".so.") {
		w.refuse(real, "a shared object, not a program")
		return
	}
	if slices.Contains(w.grant.Files, real) || slices.ContainsFunc(w.grant.NotGranted, func(r PackageRefusal) bool { return r.Path == real }) {
		return
	}
	if why := storeFile(real); why != "" {
		w.refuse(real, why)
		return
	}
	if e := w.speak.speakFor(real, reached, also...); e != "" {
		w.b.keepOut(real, e)
		w.refuse(real, strings.TrimSuffix(w.b.speakVerb(e), ", which a derived rule would skip"))
		return
	}
	names, _ := fileNames(real, reached, w.b.k.place)
	for _, n := range also {
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	for _, n := range names {
		if inProcessRunner.MatchString(wrappedName(n)) {
			w.refuse(real, "it runs code inside its own process ("+n+"), which no exec rule would see")
			return
		}
	}
	for _, n := range names {
		if kind := wrapperKind(n); kind != "" && !w.kinds[kind] {
			w.refuse(real, "a general "+kind+" program by its name "+n+", which exec.allow does not name a program of")
			return
		}
		t := toolOf(n)
		for ruled := range w.ruled {
			if t == ruled || strings.HasPrefix(n, ruled+"-") {
				w.refuse(real, "the command rules of "+ruled+" speak for it")
				return
			}
		}
	}
	for ruled := range w.ruled {
		// A file in a ruled tool's helper folder (git's libexec/git-core) is its helper, whatever its name.
		if r := rows.Builtin().Lookup(ruled); r != nil {
			for _, hd := range r.HelperDirs {
				if strings.Contains(real, "/"+filepath.Base(hd)+"/") || strings.Contains(reached, "/"+filepath.Base(hd)+"/") {
					w.refuse(real, "it lies in "+filepath.Base(hd)+", the helper folder of "+ruled+", whose command rules speak for it")
					return
				}
			}
		}
	}
	// The file starts under the name the package's folder gives it (ADR 0174 D18: GNU's one coreutils file starts
	// only under the names its grants spell), also where another rule grants it already.
	w.b.noteStarted(real, filepath.Base(reached))
	if w.reached == nil {
		w.reached = map[string]string{}
	}
	if _, ok := w.reached[real]; !ok {
		w.reached[real] = filepath.Base(reached)
	}
	if w.b.coversFile(real) {
		return // condition 6: a rule that exists keeps its own name
	}
	if _, err := ReadInterp(real); errors.Is(err, ErrNotELF) {
		if interp, _, ok, err := ReadShebang(real); err != nil || !ok || !w.b.coversFile(interp) {
			w.refuse(real, "a script whose #! interpreter no rule grants")
			return
		}
	}
	if len(w.grant.Files) >= packageMaxFiles {
		w.tooBig = fmt.Sprintf("%s holds more than %d programs", w.pkg, packageMaxFiles)
		return
	}
	w.grant.Files = append(w.grant.Files, real)
}

// refuse records a file left out.
func (w *packageWalk) refuse(p, why string) {
	w.grant.NotGranted = append(w.grant.NotGranted, PackageRefusal{Path: p, Why: why})
}

// packageNoteNames is how many granted programs the note names before it says how many more.
const packageNoteNames = 12

// note is the rules check note for the entry: where the name led, the package, the count and the first names, and
// what was left out.
func (w *packageWalk) note() string {
	g := w.grant
	var shown []string
	for _, f := range g.Files {
		if len(shown) == packageNoteNames {
			break
		}
		shown = append(shown, strings.TrimPrefix(f, w.pkg+"/"))
	}
	more := ""
	if n := len(g.Files) - len(shown); n > 0 {
		more = fmt.Sprintf(" and %d more", n)
	}
	via := g.Packages[0].Via
	if via == "orig-cc" || via == "orig-bintools" {
		via = "nix-support/" + via
	}
	s := fmt.Sprintf("exec.allow %q: %s resolves to %s; package %s (%s); %d programs allowed: %s%s", w.entry, g.Name, g.Resolved, w.pkg, via,
		len(g.Files), strings.Join(shown, ", "), more)
	if len(g.NotGranted) > 0 {
		var left []string
		for _, r := range g.NotGranted {
			if len(left) == packageNoteNames {
				left = append(left, fmt.Sprintf("and %d more", len(g.NotGranted)-packageNoteNames))
				break
			}
			left = append(left, strings.TrimPrefix(r.Path, w.pkg+"/")+" ("+r.Why+")")
		}
		s += "; not granted: " + strings.Join(left, ", ")
	}
	return s
}

// packageBudgets is condition 7's limits, once every exec rule exists: the third tier's exec rows, counted as the plane
// counts them (one per distinct exact path, one per bare name), where the table may land there, and the first tier's
// held descriptors (each exact rule and each distinct loader, beside the fs rules) against RLIMIT_NOFILE.
func (b *execBuilder) packageBudgets() {
	k := b.k
	paths := map[string]bool{}
	names := map[string]bool{}
	loaders := map[string]bool{}
	pkgFiles := 0
	for _, r := range b.rules {
		if r.IsDir {
			continue
		}
		paths[r.Path] = true
		if r.ByName && r.Basename != "" {
			names[r.Basename] = true
		}
		if r.Interp != "" {
			loaders[r.Interp] = true
		}
		if r.Derived != nil && r.Derived.Level == LevelPackage {
			pkgFiles++
		}
	}
	at := k.pos("exec.allow")
	if rowsN := len(paths) + len(names); rowsN > planeExecRowsMax && (k.mayLand(backend.TierCgroup) || k.mayLand(backend.TierBPFLSM)) {
		k.ds.errorf(at, CodePackageTooLarge, "exec: the table holds %d exec rows (%d paths and %d names; %d of the paths from package: entries), more than the %d the cgroup and bpflsm tiers hold",
			rowsN, len(paths), len(names), pkgFiles, planeExecRowsMax).
			fix("remove a package: entry, or %d programs, or pin the run to tier landlock", rowsN-planeExecRowsMax)
	}
	soft, hard, err := packageRlimit()
	if err != nil {
		return
	}
	need := len(paths) + len(loaders) + len(k.rt.FS)
	limit := min(max(soft, hard-1), uint64(1)<<30) // the run raises its soft limit to one under the hard (ReadFDBudget)
	reserve := min(max(limit/16, 64), 256)         // landlock.fdReserveFor
	if limit > reserve && uint64(need) > limit-reserve {
		k.ds.errorf(at, CodePackageTooLarge, "exec: the run would hold about %d descriptors at tier landlock (%d exec paths, %d loaders, %d fs rules; %d paths from package: entries), more than the open-file limit allows (soft %d, hard %d, less a reserve of %d)",
			need, len(paths), len(loaders), len(k.rt.FS), pkgFiles, soft, hard, reserve).
			fix("raise the hard limit (ulimit -Hn, LimitNOFILE=), or remove a package: entry or %d programs", uint64(need)-(limit-reserve))
	}
}

// devShellFiles are the files a dev shell is made from: an edit to one runs in the person's next shell, outside Tego
// (nix-direnv re-reads flake.nix and flake.lock at the next prompt; a changed .envrc asks for direnv allow). flake.lock is
// warned only where it exists: alone it starts nothing.
var devShellFiles = []string{"flake.nix", "flake.lock", "shell.nix", "default.nix", ".envrc", "devenv.nix"}

// devShellEnv reads the launcher's environment for IN_NIX_SHELL; tests stand in their own.
var devShellEnv = os.Getenv

// devShellWritable is condition 9, widened by the code review's finding 3: one warning for a contract whose write or ask
// entries reach a place where a dev shell's file is or would be, in a folder a Nix dev shell is made from: the working
// directory or a folder above it up to the repository's root (the folder holding .git; the working directory alone when
// there is none) that holds one of those files, or any of them when the run was started inside a Nix shell
// (IN_NIX_SHELL set). The
// agent can then create the file that runs at the person's next prompt (a flake.nix beside an .envrc saying use flake),
// not only edit one. With or without a package: entry.
func (k *compiler) devShellWritable() {
	if k.c.FS == nil || len(k.c.FS.Write)+len(k.c.FS.Ask) == 0 {
		return
	}
	cwd := k.o.cwd
	if cwd == "" {
		return
	}
	var reach []string
	for _, list := range [][]string{k.c.FS.Write, k.c.FS.Ask} {
		for _, raw := range list {
			reach = append(reach, k.resolve(k.abs(raw)))
		}
	}
	dirs := []string{cwd}
	for d := cwd; ; d = filepath.Dir(d) {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			dirs = nil
			for e := cwd; ; e = filepath.Dir(e) {
				dirs = append(dirs, e)
				if e == d {
					break
				}
			}
			break
		}
		if d == filepath.Dir(d) {
			break
		}
	}
	inShell := devShellEnv("IN_NIX_SHELL") != ""
	type place struct {
		path   string
		exists bool
	}
	var places []place
	for _, d := range dirs {
		var here []place
		shellDir := inShell
		for _, n := range devShellFiles {
			p := filepath.Join(d, n)
			_, err := os.Lstat(p)
			here = append(here, place{p, err == nil})
			shellDir = shellDir || err == nil
		}
		// A folder a dev shell is made from: it holds one of the files (an .envrc saying use flake, a shell.nix), or the
		// run was started inside a Nix shell, whose folder is one of these. A file the agent creates in another folder
		// runs nowhere until a person enters that folder's shell on purpose.
		if shellDir {
			places = append(places, here...)
		}
	}
	var hit []string
	for _, pl := range places {
		if !pl.exists && filepath.Base(pl.path) == "flake.lock" {
			continue
		}
		real := k.resolve(pl.path)
		if !slices.ContainsFunc(reach, func(r string) bool {
			return r != "" && (isAncestorOrSelf(r, pl.path) || real != "" && isAncestorOrSelf(r, real))
		}) {
			continue
		}
		if pl.exists {
			hit = append(hit, pl.path)
		} else {
			hit = append(hit, pl.path+" (not there yet)")
		}
	}
	if len(hit) == 0 {
		return
	}
	k.rt.DevShellWritable = true
	k.ds.warnf(k.pos("fs.write"), CodeDevShellWritable, "the agent can write or create %s in a project a Nix dev shell reads: what it puts there runs in your next shell outside Tego "+
		"(nix-direnv re-reads flake.nix at your next prompt), and chooses which programs the next run's names and package: entries lead to; "+
		"a run's start line says when a name now leads to another program, or is now found in a folder of yours, than in the last run here, and the run's closing lines say when it changed one of these files (or that they cannot say); neither asks, and neither sees a file that changed inside your own folders", strings.Join(hit, ", ")).
		fix("keep these places out of fs.write and fs.ask (name the folders the agent needs below the project instead), or start runs from a shell made before the agent ran and read those files before you enter the dev shell again; to make one name always mean the system's program, write its path under /run/current-system/sw/bin/ in exec.allow instead of the bare name")
}
