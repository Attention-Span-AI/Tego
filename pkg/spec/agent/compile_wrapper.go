// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"bytes"
	"errors"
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
)

// Wrapped programs on NixOS (ADR 0174 D3). Most programs a NixOS user names are wrappers: a short shell script
// (nixpkgs' makeWrapper) whose last line execs the real program, or a small compiled one (makeBinaryWrapper) whose
// generator line `makeCWrapper '<target>'` it carries as a string, or a script whose #! names an interpreter of
// another build. An exec.allow entry written as a name admitted only the wrapper, so the run was refused at its
// interpreter or its target: each fix was a /nix/store/<hash> path that the next update changes.
//
// For an exec.allow entry written as a bare name, compile follows the file it resolves to, at most three levels, and
// grants what it finds as exact store paths derived from that entry, under five conditions, no wider:
//  1. every directory and symlink from / to the file is owned by root with no group or other write bit (the sticky
//     store directory excepted): a name reached through ~/.nix-profile or anything the user owns is not followed;
//  2. what is derived is an exact file (ByName false, never a tier-3 name row), and an exec.deny or exec.ask entry that
//     speaks for it by any of its names or its inode keeps it out (execSpeakers);
//  3. a derived general interpreter or multi-call program (wrapperKinds) is granted only when exec.allow already
//     names a program of the same kind by name; the grant is the interpreter itself, which the agent can then start
//     directly with any script;
//  4. strict forms only: a shell script whose one top-level exec is on its last line with a literal store path, a
//     compiled wrapper with exactly one makeCWrapper string, and a target whose name, without a leading dot and a
//     trailing -wrapped, is the wrapper's own, or a target that is a general interpreter (not env, not a multi-call
//     program), derived as a #! interpreter is under condition 3;
//  5. each derived rule carries its entry and chain (ExecRule.Derived): compile prints it as a note, the rule table and
//     run_start list it, and an exec it admits is recorded under the entry's rule, exec[<name>].
//
// Anything else is not followed and is named in a warning with what to add by hand. A program a wrapper starts later
// by name through a PATH it prefixes (aws and uname) is not derived: the contract names it.

// Levels of a derived rule (ExecDerived.Level).
const (
	DerivedInterpreter  = "interpreter"
	DerivedMakeWrapper  = "makeWrapper target"
	DerivedMakeCWrapper = "makeCWrapper target"
)

// ExecSourceDerived is the source of a rule derived from a wrapper: derived:<entry>.
const ExecSourceDerived = "derived"

// DerivedInterpreterSuffix follows the entry's rule in the name of a rule derived as an interpreter a wrapper starts, by
// its #! or its exec: exec[gh].interpreter (ExecRule.RuleName).
const DerivedInterpreterSuffix = ".interpreter"

// ExecDerived says how a rule was derived from a store wrapper (ADR 0174 D3).
type ExecDerived struct {
	// Entry is the exec.allow name whose wrapper led to the file.
	Entry string
	// Level is DerivedInterpreter, DerivedMakeWrapper or DerivedMakeCWrapper.
	Level string
	// Chain is every file from the entry's resolved file to this one, in order.
	Chain []string
}

// maxWrapperDepth bounds how many files deep compile follows one entry.
const maxWrapperDepth = 3

// maxWrapperScript bounds the script compile parses; makeWrapper's are a few hundred bytes.
const maxWrapperScript = 64 << 10

// maxCWrapper bounds the compiled file compile reads for a makeCWrapper string; makeBinaryWrapper's are tens of KiB.
// A larger ELF is taken as a program, never read whole: an ELF entry's rules stay exactly as they were.
const maxCWrapper = 1 << 20

// cWrapperMarker starts the generator line a makeBinaryWrapper program carries; its target follows, up to a quote.
const cWrapperMarker = "makeCWrapper '"

// Seams: tests point the store at a directory of their own and stand in root-owned files, which they cannot make.
var (
	wrapperStore = NixStore
	wrapperLstat = syscall.Lstat
)

// wrapperKinds maps a program's name to its kind when it is a general interpreter or a multi-call program (condition
// 3). An exec TARGET whose name is absent here is a program, derived without an entry of its kind (its name is the
// wrapper's own, by the name rule); one of another name is derived only as an interpreter of this table
// (interpreterTargetKind). A #! INTERPRETER is an interpreter by definition: one whose name is absent here is
// never derived (derive), so the table only ever widens what a contract can be given by naming a kind. Each runtime is
// its own kind: bun and deno do not enable node, nor node them.
//
// operand marks the kinds that run their first operand as the script whatever it is: a file with no extension and no
// #!, a folder (python's __main__.py, node's package.json) or an archive. bun and deno take a subcommand there, awk a
// program text, env and a multi-call program the name of another program.
var wrapperKinds = []struct {
	kind    string
	re      *regexp.Regexp
	operand bool
}{
	{"shell", regexp.MustCompile(`^(sh|bash|dash|zsh|ksh|ksh93|mksh|ash|fish|tcsh|csh)$`), true},
	{"python", regexp.MustCompile(`^(python|pypy)[0-9.]*t?$`), true},
	{"node", regexp.MustCompile(`^(node|nodejs)$`), true},
	{"bun", regexp.MustCompile(`^bun$`), false},
	{"deno", regexp.MustCompile(`^deno$`), false},
	{"perl", regexp.MustCompile(`^perl[0-9.]*$`), true},
	{"ruby", regexp.MustCompile(`^ruby[0-9.]*$`), true},
	{"php", regexp.MustCompile(`^php[0-9.]*$`), true},
	{"lua", regexp.MustCompile(`^(lua[0-9.]*|luajit)$`), true},
	{"tcl", regexp.MustCompile(`^(tclsh|wish|expect)[0-9.]*$`), true},
	{"guile", regexp.MustCompile(`^guile[0-9.]*$`), true},
	{"awk", regexp.MustCompile(`^(awk|gawk|mawk|nawk)$`), false},
	{"env", regexp.MustCompile(`^env$`), false},
	// busybox and toybox by prefix, as multicallDispatcher reads them (busybox.static is busybox).
	{"multicall", regexp.MustCompile(`^(coreutils$|busybox|toybox)`), false},
}

// commandKind is the kind of the program a relayed server's command, or an exec, names, and whether that kind runs its
// first operand as the script (wrapperKinds). A version a distribution puts after the name with a dash (node-20,
// python-3.12) is dropped where the name itself is of no kind: a kind here only recognises a program, and never grants
// one as wrapperKind's does.
func commandKind(name string) (kind string, operand bool) {
	if kind = wrapperKind(name); kind == "" {
		kind = wrapperKind(strings.TrimRight(name, "-.0123456789"))
	}
	for _, k := range wrapperKinds {
		if k.kind == kind {
			return kind, k.operand
		}
	}
	return "", false
}

// wrapperKind is name's kind ("" for a program), name taken without a leading dot and a trailing -wrapped.
func wrapperKind(name string) string {
	name = wrappedName(name)
	for _, k := range wrapperKinds {
		if k.re.MatchString(name) {
			return k.kind
		}
	}
	return ""
}

// wrappedName is a wrapper target's file name as its wrapper's: without a leading dot and a trailing -wrapped.
func wrappedName(name string) string {
	return strings.TrimSuffix(strings.TrimPrefix(name, "."), "-wrapped")
}

// derivedFile is one file a wrapper led to.
type derivedFile struct {
	path, level string
	chain       []string
	// started is the name the file is started under (the last element of the path the #! line or the wrapper spells),
	// "" for the file's own.
	started string
}

// wrapperWalk is one exec.allow entry's following.
type wrapperWalk struct {
	b     *execBuilder
	entry string
	pos   Pos
	// kinds are the kinds exec.allow names by name; denyNames the bare names exec.deny names, denyPaths its paths.
	kinds map[string]bool
	// speak are the exec.deny and exec.ask entries a derived file is compared with, by every name and its inode.
	speak  *execSpeakers
	found  []derivedFile
	warned bool
	// source names the entry's list in a finding: exec.allow, or live.fence.exec for a fence entry's walk, whose
	// derived files are the entry's images.
	source string
	fence  bool
	// said are the derived files a warning of this walk already names as allowed, so the note that lists what was derived
	// leaves them out: one file, one verdict (a wrapper that is not followed has no note saying it was).
	said map[string]bool
}

// followWrappers is ADR 0174 D3 for every bare-name exec.allow entry of an allow-list contract.
func (b *execBuilder) followWrappers() {
	k := b.k
	if k.c.Exec == nil || k.c.Exec.DenyList() || k.c.Exec.Allow == nil {
		return
	}
	var dirs []string
	if k.rt.PATH != "" {
		dirs = strings.Split(k.rt.PATH, ":")
	}
	kinds := b.contractKinds()
	speak := b.speakers(dirs)
	for i, e := range k.c.Exec.Allow {
		if _, pkg := PackageEntry(e); pkg || e == "" || strings.ContainsAny(e, "/ \t") || execmatch.IsPattern(e) {
			continue // a path is the author's file; a worded entry constrains its tool's argv, which is not followed
		}
		at, ok := b.searchPath(e, dirs)
		if !ok {
			continue
		}
		w := &wrapperWalk{b: b, entry: e, pos: k.pos("exec.allow." + strconv.Itoa(i)), kinds: kinds, speak: speak}
		file, why := w.rootChain(at)
		if file == "" || !UnderStore(wrapperStore, file) {
			if why != "" && UnderStore(wrapperStore, k.place(at)) {
				w.warn("%q resolves to %s through %s, which is not followed: %s", e, k.place(at), at, why).
					fix("install it the declarative way (users.users.<name>.packages or environment.systemPackages in the NixOS " +
						"configuration), which is where root decides what a name leads to while the agent cannot write the configuration's folder ([nixos-config-writable]); a dev shell (nix-shell, nix develop, direnv) works too, but " +
						"its project's files choose which programs its names lead to, so keep them out of the agent's write entries " +
						"([dev-shell-writable]); a program from your own profile (nix profile install, nix-env) is not followed, since you, " +
						"and so the agent, can change where its name leads")
			}
			continue
		}
		if why := storeFile(file); why != "" {
			w.warn("exec.allow %q resolves to %s, which is not followed: %s", e, file, why).
				fix("add the programs it starts to exec.allow by hand")
			continue
		}
		w.followDerived(file, []string{file}, 0)
		for _, d := range w.found {
			b.addDerived(e, d, w.pos)
		}
		if lines := w.foundLines(); len(lines) > 0 {
			// A note, not a finding: it says what compile derived and asks nothing. `tego run` shows it with -v, and every
			// writer prints it as "note:" (Diagnostic.Class); its severity stays a warning's.
			k.ds.warnf(w.pos, CodeWrapper, "exec.allow %q resolves to the store wrapper %s, so these files are allowed too, as derived from %q: %s",
				e, file, e, strings.Join(lines, ", ")).plainNote()
		}
	}
}

// foundLines are the derived files with their levels, as the walk's note lists them: each once, since two wrappers in a
// row start the same bash, and none that a warning of the walk already names as allowed.
func (w *wrapperWalk) foundLines() []string {
	var lines []string
	for _, d := range w.found {
		if line := d.path + " (" + d.level + ")"; !w.said[d.path] && !slices.Contains(lines, line) {
			lines = append(lines, line)
		}
	}
	return lines
}

// addDerived adds d as an exact-file rule derived from entry. A file a rule already grants keeps that rule as it is:
// a rule the contract wrote (its command, an MCP server, an entry) is never relabelled exec[<entry>], and its lines
// keep the rule that admitted them. It reports whether it added a rule.
func (b *execBuilder) addDerived(entry string, d derivedFile, pos Pos) bool {
	if b.coversFile(d.path) {
		if d.started != "" {
			b.noteStarted(d.path, d.started)
		}
		return false
	}
	n := len(b.rules)
	b.addAs(d.path, ExecSourceDerived+":"+entry, pos, false, d.started)
	if len(b.rules) == n {
		return false
	}
	b.rules[n].Derived = &ExecDerived{Entry: entry, Level: d.level, Chain: slices.Clone(d.chain)}
	return true
}

// src is the list the walk's entry belongs to, as a finding names it.
func (w *wrapperWalk) src() string {
	if w.source == "" {
		return ExecSourceAllow
	}
	return w.source
}

// warn adds a wrapper warning at the entry's line.
func (w *wrapperWalk) warn(format string, args ...any) *Diagnostic {
	w.warned = true
	return w.b.k.ds.warnf(w.pos, CodeWrapper, format, args...)
}

// rootChain resolves p by hand, component by component from /, and returns the file it reaches when every directory
// and symlink on the way is owned by root with no group or other write bit (condition 1); the store directory may be
// group-writable when it is root's and sticky, as NixOS makes it (root:nixbld 1775). why says what failed.
func (w *wrapperWalk) rootChain(p string) (file, why string) {
	cur := "/"
	rest := strings.Split(strings.TrimPrefix(path.Clean(p), "/"), "/")
	for hops := 0; len(rest) > 0; {
		name := rest[0]
		rest = rest[1:]
		if name == "" || name == "." {
			continue
		}
		if name == ".." {
			cur = path.Dir(cur)
			continue
		}
		next := path.Join(cur, name)
		var st syscall.Stat_t
		if err := wrapperLstat(next, &st); err != nil {
			return "", next + " cannot be examined"
		}
		if st.Uid != 0 {
			return "", next + " is not owned by root"
		}
		switch st.Mode & syscall.S_IFMT {
		case syscall.S_IFLNK:
			hops++
			if hops > 40 {
				return "", "too many symbolic links"
			}
			target, err := os.Readlink(next)
			if err != nil {
				return "", next + " cannot be read"
			}
			if path.IsAbs(target) {
				cur = "/"
			}
			rest = append(strings.Split(strings.TrimPrefix(target, "/"), "/"), rest...)
			continue
		case syscall.S_IFDIR:
			if st.Mode&0o022 != 0 && !(next == wrapperStore && st.Mode&syscall.S_ISVTX != 0) {
				return "", next + " is writable by its group or others"
			}
		default:
			if len(rest) > 0 {
				return "", next + " is not a directory"
			}
		}
		cur = next
	}
	return cur, ""
}

// storeFile checks a file compile would derive, or a wrapper it reads: a regular file in the store, named by a clean
// path, owned by root, with no group or other write bit, no set-id bit and no file capabilities. "" when it
// qualifies.
func storeFile(p string) string {
	if !UnderStore(wrapperStore, p) || path.Clean(p) != p {
		return p + " is not a clean path in " + wrapperStore
	}
	var st syscall.Stat_t
	if err := wrapperLstat(p, &st); err != nil {
		return p + " cannot be examined"
	}
	switch {
	case st.Mode&syscall.S_IFMT != syscall.S_IFREG:
		return p + " is not a regular file"
	case st.Uid != 0:
		return p + " is not owned by root"
	case st.Mode&0o022 != 0:
		return p + " is writable by its group or others"
	case st.Mode&(syscall.S_ISUID|syscall.S_ISGID) != 0:
		return p + " has a set-id bit"
	case hasFileCaps(p):
		return p + " has file capabilities"
	}
	return ""
}

// hasFileCaps reports whether p carries a security.capability attribute; Nix strips attributes from store files, so a
// store file with one was not put there by Nix. An attribute that cannot be read is no capability: ENODATA is the
// common answer, and the run's no_new_privs keeps an exec from gaining a capability anyway.
func hasFileCaps(p string) bool {
	n, err := unix.Lgetxattr(p, "security.capability", nil)
	return err == nil && n > 0
}

// storeReal follows d, a path a wrapper names (its #! or its target), component by component as condition 1 asks of
// an entry, and returns the file it reaches: d must be a clean literal path in the store, every directory and link on
// the way must be root's with no group or other write bit (the store directory excepted), and the file reached must be
// a store file (storeFile). A link inside the store is followed (nixpkgs' full nodejs names its node as a link into
// nodejs-slim), and the rule is made for the file it reaches, so the exact path a rule holds is always a real file;
// a link out of the store is refused. why says what failed.
func (w *wrapperWalk) storeReal(d string) (real, why string) {
	if !literalStorePath(d) {
		return "", d + " is not a clean literal path in " + wrapperStore
	}
	real, why = w.rootChain(d)
	if why != "" {
		return "", why
	}
	if why := storeFile(real); why != "" {
		return "", why
	}
	return real, ""
}

// compiled follows a makeBinaryWrapper ELF: exactly one makeCWrapper string, at the start of a line of the docstring
// makeBinaryWrapper embeds (the line `strings` shows), with a literal store target.
// Any other ELF is a program: nothing is read beyond maxCWrapper and nothing is derived.
func (w *wrapperWalk) compiled(file string, chain []string, depth int) {
	b, err := readSmallErr(file, maxCWrapper, false)
	if err != nil {
		return
	}
	n := bytes.Count(b, []byte(cWrapperMarker))
	if n == 0 {
		return
	}
	at := bytes.Index(b, []byte(cWrapperMarker))
	if n > 1 || (at > 0 && b[at-1] != 0 && b[at-1] != '\n') {
		w.warn("%s %q resolves to %s, a compiled wrapper whose form is not recognised (%d makeCWrapper strings); it is not followed", w.src(), w.entry, file, n).
			fix("add the program it starts to exec.allow by hand")
		return
	}
	rest := b[at+len(cWrapperMarker):]
	end := bytes.IndexByte(rest, '\'')
	if end < 0 {
		w.warn("%s %q resolves to %s, a compiled wrapper whose makeCWrapper string has no closing quote; it is not followed", w.src(), w.entry, file).
			fix("add the program it starts to exec.allow by hand")
		return
	}
	w.target(file, string(rest[:end]), DerivedMakeCWrapper, chain, depth)
}

// target derives a wrapper's target t (condition 4's name rule or an interpreter of a named kind, condition 1's file
// checks), then follows it.
func (w *wrapperWalk) target(wrapper, t, level string, chain []string, depth int) {
	if !literalStorePath(t) {
		w.warn("%s %q resolves to %s, whose target %q is not a literal store path; it is not followed", w.src(), w.entry, wrapper, t).
			fix("add the program it starts to exec.allow by hand")
		return
	}
	if wrappedName(filepath.Base(t)) == filepath.Base(wrapper) {
		w.derive(t, level, chain, depth)
		return
	}
	if kind := interpreterTargetKind(t); kind != "" {
		// nixpkgs' .pi-wrapped execs its node with a script: the same grant as a #! interpreter's. The file it reaches must
		// carry a name of that kind too, so a link cannot pass another program off as one.
		if real, why := w.storeReal(t); why == "" && wrapperKind(filepath.Base(real)) != kind {
			w.warn("%s %q resolves to %s, whose target %s leads to %s, which is not a %s program; it is not followed", w.src(), w.entry, wrapper, t, real, kind).
				fix("add %s to exec.allow by hand if the agent needs it (it names one build)", real)
			return
		}
		w.derive(t, DerivedInterpreter, chain, depth)
		return
	}
	w.warn("%s %q resolves to %s, whose target %s is not named as the wrapper is; it is not followed", w.src(), w.entry, wrapper, t).
		fix("add %s to exec.allow by hand if the agent needs it (it names one build)", t)
}

// interpreterTargetKind is the kind of a wrapper's exec target t when t is a general interpreter: a kind of
// wrapperKinds other than env and the multi-call programs, which are never derived as an exec target of another name.
// "" otherwise.
func interpreterTargetKind(t string) string {
	switch kind := wrapperKind(filepath.Base(t)); kind {
	case "", "env", "multicall":
		return ""
	default:
		return kind
	}
}

// literalStorePath is a clean absolute path beneath the store with no shell expansion in it.
func literalStorePath(p string) bool {
	return UnderStore(wrapperStore, p) && path.Clean(p) == p && !strings.ContainsAny(p, "$`\\'\"\x00\n") &&
		!strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// derive grants d at level when it qualifies (conditions 1 to 3), then follows it one level deeper. The rule is made
// for the file d reaches (storeReal).
func (w *wrapperWalk) derive(d, level string, chain []string, depth int) bool {
	from := chain[len(chain)-1]
	real, why := w.storeReal(d)
	if why != "" {
		w.warn("%s %q: %s, which %s starts, is not followed: %s", w.src(), w.entry, d, from, why).
			fix("add the program it starts to exec.allow by hand if the agent needs it (a store path names one build)")
		return false
	}
	if e := w.speak.speakFor(real, d); e != "" {
		w.b.keepOut(real, e)
		w.warn("%s %q: %s, which %s starts, is not derived: %s", w.src(), w.entry, real, from, w.b.speakVerb(e)).
			fix("the deny or ask wins; take %q out of its list only if the agent needs %s", e, real)
		return false
	}
	kind := wrapperKind(filepath.Base(d))
	if kind == "" {
		kind = wrapperKind(filepath.Base(real))
	}
	switch {
	case kind == "" && level == DerivedInterpreter:
		// A #! names an interpreter, whatever its name: one Tego does not know the kind of is never granted, since no
		// exec.allow name could say the author meant to give it (F1 of the review of ADR 0174 D3).
		w.warn("%s %q: %s starts %s as its #! interpreter, whose kind Tego does not know; it is not derived", w.src(), w.entry, from, real).
			fix("add %s to exec.allow by hand if the agent may run it (the grant is the interpreter itself, which the agent can start directly with any script)", real)
		return false
	case kind != "" && !w.kinds[kind]:
		if w.b.allowsWhole(real) {
			// exec.allow holds this very file by its path: the wrapper starts it under the author's own rule, and a name of
			// the kind would only widen the list. A path entry is not followed.
			return true
		}
		w.warn("%s %q: %s starts %s, a general %s program, which is granted only beside an exec.allow name of that kind; it is not derived",
			w.src(), w.entry, from, real, kind).
			fix("%s, or leave %q out", w.b.kindAdvice(kind, real), w.entry)
		return false
	}
	next := append(slices.Clone(chain), real)
	_, err := ReadInterp(real)
	script := errors.Is(err, ErrNotELF)
	if depth+1 >= maxWrapperDepth {
		if script {
			// A script at the depth limit would be kept without its interpreter, and the run would then fail at Prepare:
			// nothing is derived for this branch.
			w.warn("%s %q: %s, which %s starts, is a script %d files below the entry; it is not derived", w.src(), w.entry, real, from, maxWrapperDepth).
				fix("add the programs it starts to exec.allow by hand")
			return false
		}
		w.found = append(w.found, derivedFile{path: real, level: level, chain: next, started: filepath.Base(d)})
		return true
	}
	// A derived script needs its own interpreter: derive both or neither, so a run is never refused at Prepare for a
	// derived file whose #! no rule grants.
	keep := len(w.found)
	w.found = append(w.found, derivedFile{path: real, level: level, chain: next, started: filepath.Base(d)})
	if !w.followDerived(real, next, depth+1) {
		w.found = w.found[:keep]
		return false
	}
	return true
}

// followDerived classifies a file depth levels below the entry and derives what it starts; false when it is a
// script whose interpreter cannot be derived.
func (w *wrapperWalk) followDerived(d string, chain []string, depth int) bool {
	_, err := ReadInterp(d)
	switch {
	case err == nil:
		w.compiled(d, chain, depth)
		return true
	case errors.Is(err, ErrNotELF):
		return w.script(d, chain, depth)
	}
	return true
}

// kindExample is the name a warning suggests for kind, itself a name of that kind.
func kindExample(kind string) string {
	switch kind {
	case "shell":
		return "bash"
	case "python":
		return "python3"
	case "tcl":
		return "tclsh"
	case "multicall":
		return "coreutils"
	}
	return kind
}

// kindAdvice is what a warning says to do so that a wrapper can start real, an interpreter of a kind exec.allow does not
// name: add the kind's name. A bare name that is not on the run's PATH stops the run at its start, so there it is the
// file's path, or a program to install. The path is left out where it would not be enough: the file starts another one,
// or an entry with words constrains its tool, which only a name lifts.
func (b *execBuilder) kindAdvice(kind, real string) string {
	name := kindExample(kind)
	const grant = "(the grant is the program itself: the agent can start it directly)"
	if _, ok := b.k.findOnPATH(name); ok {
		return "add " + name + " to exec.allow " + grant
	}
	install := "install a " + name + " that is on the run's PATH and write " + name + " in exec.allow " + grant
	missing := "no " + name + " is on the run's PATH, so exec.allow cannot name it: "
	if startsAnother(real) || b.wordsConstrain(real) {
		return missing + install
	}
	return missing + "add " + real + " to exec.allow (it names one build, which the agent can start directly), or " + install
}

// startsAnother reports whether the program file p starts another file that needs a rule of its own: a script, or a
// compiled wrapper.
func startsAnother(p string) bool {
	if _, err := ReadInterp(p); err != nil {
		return errors.Is(err, ErrNotELF)
	}
	b, err := readSmallErr(p, maxCWrapper, false)
	return err == nil && bytes.Contains(b, []byte(cWrapperMarker))
}

// script follows a #! file: its interpreter (level i), and for a shell script of makeWrapper's form its target
// (level ii). false when its interpreter cannot be derived.
func (w *wrapperWalk) script(file string, chain []string, depth int) bool {
	interp, arg, ok, err := ReadShebang(file)
	if err != nil || !ok {
		return true
	}
	before := len(w.found)
	if filepath.Base(interp) == "env" {
		w.warn("%s %q: %s starts its program through env %s, which is not followed", w.src(), w.entry, file, arg).
			fix("add env and %s to exec.allow by name", arg)
		return false
	}
	if !w.b.coversFile(interp) && !w.derive(interp, DerivedInterpreter, chain, depth) {
		return false
	}
	if wrapperKind(filepath.Base(interp)) != "shell" {
		// A #! that names a shell by a link of another name (a store link out of the store to the system's bash) is no
		// shell by name, so the script's last line is not read. Say so: a wrapper that is not followed has its warning.
		if real := w.b.k.place(interp); real != "" && real != interp && wrapperKind(filepath.Base(real)) == "shell" {
			w.warn("%s %q resolves to %s, a script whose #! %s is a link to the shell %s under another name; what the script starts is not followed", w.src(), w.entry, file, interp, real).
				fix("add the program it starts to exec.allow by hand")
		}
		return true
	}
	body, err := readSmallErr(file, maxWrapperScript, false)
	if err != nil {
		w.warn("%s %q resolves to %s, a script too large to be a makeWrapper wrapper; its target is not followed", w.src(), w.entry, file).
			fix("add the program it starts to exec.allow by hand")
		return true
	}
	t, why := makeWrapperTarget(string(body))
	if why != "" {
		// The script's own interpreter was derived before its last line was read, since a script cannot start without one.
		// Say it here, in the one warning, and keep it out of the derived-files note: a wrapper that is not followed has no
		// note saying something of it was allowed.
		kept := ""
		for _, d := range w.found[before:] {
			if d.level == DerivedInterpreter {
				kept += " " + d.path
				if w.said == nil {
					w.said = map[string]bool{}
				}
				w.said[d.path] = true
			}
		}
		if kept != "" {
			kept = "; its #! interpreter" + kept + " stays allowed, since the script cannot start without it"
		}
		w.warn("%s %q resolves to %s, a shell script whose form is not recognised (%s); what it starts is not followed%s", w.src(), w.entry, file, why, kept).
			fix("add the program it starts to exec.allow by hand")
		return true
	}
	w.target(file, t, DerivedMakeWrapper, chain, depth)
	return true
}

// coversFile reports whether a file rule already grants the file p is, by its path or where its path resolves to.
func (b *execBuilder) coversFile(p string) bool {
	if _, ok := b.byPath[p]; ok {
		return true
	}
	real := b.k.place(p)
	return real != "" && slices.ContainsFunc(b.rules, func(r ExecRule) bool { return !r.IsDir && b.k.place(r.Path) == real })
}

// allowsWhole reports whether a file rule grants the file real with any arguments: coversFile, unless an exec.allow
// entry with words constrains its tool, which a path entry beside it does not lift and an implicit grant does
// (execmatch.NewIndex). A wrapper starts it with arguments of its own, which such an entry refuses.
func (b *execBuilder) allowsWhole(real string) bool {
	return b.coversFile(real) && !b.wordsConstrain(real)
}

// wordsConstrain reports whether an exec.allow entry with words constrains the tool of the file real, with no implicit
// grant that lifts it.
func (b *execBuilder) wordsConstrain(real string) bool {
	tool := toolOf(filepath.Base(real))
	if _, lifted := implicitGrants(&RuleTable{Exec: b.rules}, b.k.c)[tool]; lifted {
		return false
	}
	return slices.ContainsFunc(b.k.c.Exec.Allow, func(e string) bool {
		p, err := execmatch.Parse(e, execmatch.ListAllow, rows.Builtin())
		return err == nil && !p.Bare && p.Tool == tool
	})
}

// shellReserved are the words a makeWrapper script never uses and that could make its last exec not the one that
// runs: another exec, an eval, a source, a function or alias that could stand in for exec, a trap.
var shellReserved = map[string]bool{"exec": true, "eval": true, "source": true, ".": true, "alias": true, "enable": true,
	"function": true, "trap": true, "builtin": true, "command": true, "shopt": true}

// makeWrapperTarget reads a makeWrapper script (condition 4): its last non-blank line, at column 0 and outside every
// quote, block and continuation, is `exec [-a WORD] TARGET ...`, it is the script's only exec, and TARGET is a literal
// path, quoted or not. why says what does not match.
func makeWrapperTarget(script string) (target, why string) {
	lines := strings.Split(strings.TrimRight(script, "\n \t"), "\n")
	if len(lines) < 2 || !strings.HasPrefix(lines[0], "#!") {
		return "", "no #! line and body"
	}
	last := len(lines) - 1
	lx := shellLexer{}
	for i := 1; i < last; i++ {
		if why := lx.line(lines[i]); why != "" {
			return "", why
		}
	}
	if lx.quote != 0 || lx.cont {
		return "", "the last line continues an earlier one"
	}
	if len(lx.open) != 0 {
		return "", "the last line is inside a block"
	}
	if lx.execs != 0 {
		return "", "more than one exec"
	}
	if !strings.HasPrefix(lines[last], "exec ") {
		return "", "the last line is not an exec at the top level"
	}
	words, raw, ok := shellWords(lines[last])
	if !ok {
		return "", "the exec line holds a shell operator or an open quote"
	}
	i := 1
	if i < len(words) && words[i] == "-a" {
		i += 2
	}
	if i >= len(words) {
		return "", "the exec line names no program"
	}
	if strings.ContainsAny(raw[i], "$`\\") {
		return "", "the exec line's program is not a literal path"
	}
	return words[i], ""
}

// shellLexer reads a script line by line for makeWrapperTarget: the quote it is in, whether the line continues, the
// blocks open (a stack of their opening words), and how many exec words it saw. Any word, quoted or escaped in part,
// is read as the shell reads it for these questions: `'ex'ec` and `\exec` are exec. A backslash-newline and `$'...'`
// quoting are refused. A command named by a variable (`e=exec; $e /nix/store/...`) is not counted, on purpose: it fails
// closed. The last line's target is then derived while the shell runs the other program, which no rule grants and the
// run refuses at its exec; what is derived is what that last line names under condition 4: a file named as the wrapper,
// or an interpreter of a kind exec.allow names.
type shellLexer struct {
	quote byte
	cont  bool
	open  []string
	execs int
}

// blockClose maps a word that closes a block to the word that opened it.
var blockClose = map[string]string{"fi": "if", "esac": "case", "done": "do", "}": "{"}

// line reads one line; why says what makes the script unrecognised.
func (lx *shellLexer) line(s string) string {
	lx.cont = false
	word := []byte{}
	quoted := false
	flush := func() string {
		if len(word) == 0 && !quoted {
			return ""
		}
		w := string(word)
		word, quoted = word[:0], false
		switch w {
		case "if", "case", "{":
			lx.open = append(lx.open, w)
		case "for", "while", "until", "select":
			lx.open = append(lx.open, "do")
		case "fi", "esac", "done", "}":
			if len(lx.open) == 0 || lx.open[len(lx.open)-1] != blockClose[w] {
				return "a block closes that never opened"
			}
			lx.open = lx.open[:len(lx.open)-1]
		}
		if w == "exec" {
			lx.execs++
		} else if shellReserved[w] {
			return "it uses " + w
		}
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch lx.quote {
		case '\'':
			if c == '\'' {
				lx.quote = 0
			} else {
				word = append(word, c)
			}
			continue
		case '"':
			switch {
			case c == '\\' && i+1 < len(s):
				i++
				word = append(word, s[i])
			case c == '"':
				lx.quote = 0
			case c == '`':
				return "it holds a command substitution in backquotes"
			default:
				word = append(word, c)
			}
			continue
		}
		switch c {
		case '\\':
			if i == len(s)-1 {
				// A backslash-newline joins this word to the next line's first, so an exec could be spelt across
				// the two (ex\ + ec ...) where no line holds the word: refused (F4 of the review of ADR 0174 D3).
				return "a line continues on the next with a backslash"
			}
			i++
			word, quoted = append(word, s[i]), true
		case '\'', '"':
			lx.quote, quoted = c, true
		case '$':
			if i+1 < len(s) && s[i+1] == '\'' {
				return "it uses $'...' quoting, which can spell a word in escapes"
			}
			word = append(word, c)
		case '#':
			if len(word) == 0 && !quoted {
				return ""
			}
			word = append(word, c)
		case '<':
			if i+1 < len(s) && s[i+1] == '<' {
				return "it holds a here-document"
			}
			if why := flush(); why != "" {
				return why
			}
		case ' ', '\t', ';', '&', '|', '>':
			if why := flush(); why != "" {
				return why
			}
		case '(':
			if why := flush(); why != "" {
				return why
			}
			lx.open = append(lx.open, "(")
		case ')':
			if why := flush(); why != "" {
				return why
			}
			switch {
			case len(lx.open) > 0 && lx.open[len(lx.open)-1] == "(":
				lx.open = lx.open[:len(lx.open)-1]
			case len(lx.open) > 0 && lx.open[len(lx.open)-1] == "case":
				// a case arm's pattern ends here
			default:
				return "a block closes that never opened"
			}
		case '`':
			return "it holds a command substitution in backquotes"
		default:
			word = append(word, c)
		}
	}
	if lx.quote != 0 {
		return "a quote spans lines"
	}
	if why := flush(); why != "" {
		return why
	}
	t := strings.TrimRight(s, " \t")
	if strings.HasSuffix(t, "&&") || strings.HasSuffix(t, "||") || strings.HasSuffix(t, "|") {
		lx.cont = true
	}
	return ""
}

// shellWords splits one line into words as the shell would without expanding anything: words are unquoted, raw keeps
// each as written. ok is false for an unterminated quote or any unquoted operator.
func shellWords(s string) (words, raw []string, ok bool) {
	var w, r []byte
	in := false
	var quote byte
	end := func() {
		if in {
			words, raw = append(words, string(w)), append(raw, string(r))
		}
		w, r, in = w[:0], r[:0], false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			r = append(r, c)
			switch {
			case c == quote:
				quote = 0
			case quote == '"' && c == '\\' && i+1 < len(s):
				i++
				r = append(r, s[i])
				w = append(w, s[i])
			default:
				w = append(w, c)
			}
			continue
		}
		switch c {
		case ' ', '\t':
			end()
		case '\'', '"':
			quote, in = c, true
			r = append(r, c)
		case ';', '&', '|', '<', '>', '(', ')', '`', '#':
			if c == '#' && in {
				w, r = append(w, c), append(r, c)
				continue
			}
			return nil, nil, false
		case '\\':
			if i+1 >= len(s) {
				return nil, nil, false
			}
			i++
			w, r, in = append(w, s[i]), append(r, c, s[i]), true
		default:
			w, r, in = append(w, c), append(r, c), true
		}
	}
	if quote != 0 {
		return nil, nil, false
	}
	end()
	return words, raw, true
}

// denyOf is the exec.deny or exec.ask entry that speaks for interp, a #! interpreter, by any of its names or its inode
// (execSpeakers), "" when none: compile's [interpreter] warning names the entry that keeps a script's interpreter out
// (ADR 0174 D3), where it would otherwise only say no entry covers it.
func (b *execBuilder) denyOf(interp string) string {
	if b.contract().Exec == nil {
		return ""
	}
	var dirs []string
	if b.k.rt != nil && b.k.rt.PATH != "" {
		dirs = strings.Split(b.k.rt.PATH, ":")
	}
	real := b.k.place(interp)
	if real == "" {
		real = interp
	}
	return b.speakers(dirs).speakFor(real, interp)
}
