// SPDX-License-Identifier: AGPL-3.0-only

package learn

import (
	"bytes"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// ExecAdmission is what compiling a contract whose exec.allow is a list of entries says: which files the compiled table
// lets a run start, and how many files a package: entry granted.
type ExecAdmission interface {
	// Admits reports whether the compiled table has a rule for file (its path, or the file it resolves to).
	Admits(file string) bool
	// AdmitsAs reports whether the compiled table starts file under argv0: a core tools file the table holds to some
	// names (GNU's, ADR 0174 D18; the Rust one, D23) starts only as those; any other file Admits admits under any name.
	AdmitsAs(file, argv0 string) bool
	// RefusesScript reports whether the compiled table refuses to start the script file under its own name, whatever
	// entry grants it: its #! interpreter is a core tools file the table holds to names, and that file may take the tool
	// to run from the script's name (ADR 0174 D23). as is the name the refusal carries, exec.args[<as>].
	RefusesScript(file string) (line agent.CoreScript, as string, refused bool)
	// PackageFiles is how many files the package: entry named granted, 0 for an entry that is not one or granted none.
	PackageFiles(entry string) int
}

// The roots of a NixOS profile whose names an update keeps: a program reached through one is written by that path when no
// name reaches it, since the path survives the update that replaces the store path under it.
var rootProfileDirs = []string{"/run/current-system/sw/bin", "/nix/var/nix/profiles/default/bin"}

// nameBinds is what every name entry admits, said at every tier (ADR 0174 D15; the reading of the tiers is in the ADR): a
// bare name binds to the files the PATH finds for it each time a run starts, and the Landlock ruleset every tier installs
// grants EXECUTE by those files, which also bounds the root tier's by-name row, so a file of that name the agent writes cannot
// start. It can be more than the one file this run started; the path names that file alone.
const nameBinds = "it binds to the files the PATH finds for this name each time a run starts, at every tier (Landlock's execute grant is by file, so a file of that name the agent writes cannot start, at the third tier too), which can be more than the one file this run started: write that file's path instead to admit it alone"

// maxPackageTries bounds how many names learn offers to the compiler as package: entries.
const maxPackageTries = 16

// execNamesWhy says why the programs of a record are written by path, "" when names were proposed or learn was given
// no way to check them (Options.Admission nil: the dashboard's and a library caller's proposal, which keep paths).
func (l *Learner) execNamesWhy() (dirs []string, why string, ok bool) {
	if l.opts.Admission == nil {
		return nil, "", false
	}
	s := l.start
	switch {
	case s.RecordMinor < record.MinorAskResolverPath || (len(s.ExecPath) == 0 && !s.ExecPathOmitted):
		return nil, "this run's record does not say which PATH its programs were found on (a record of before revision 43, or a run with no PATH), so no name could be checked against it: every program is written by its path", false
	case s.ExecPathOmitted:
		return nil, "this run's PATH was too long for its record, so no name could be checked against it: every program is written by its path", false
	}
	return slices.Clone(s.ExecPath), "", true
}

// admit is Options.Admission with the PATH the run recorded.
func (l *Learner) admit(entries []string) (ExecAdmission, error) {
	return l.opts.Admission(entries, l.start.ExecPath, l.start.Cwd)
}

func (l *Learner) resolveName(name string, dirs []string) (string, bool) {
	if l.opts.ResolveName != nil {
		return l.opts.ResolveName(name, dirs)
	}
	return agent.ResolveExecName(name, dirs)
}

func (l *Learner) sameFile(a, b string) bool {
	if l.opts.SameFile != nil {
		return l.opts.SameFile(a, b)
	}
	fa, err := os.Stat(a)
	if err != nil {
		return false
	}
	fb, err := os.Stat(b)
	return err == nil && os.SameFile(fa, fb)
}

func (l *Learner) userChain(file string) string {
	if l.opts.UserChain != nil {
		return l.opts.UserChain(file)
	}
	return userControlled(file)
}

// lstat is how userControlled reads a file's owner and mode: the real one, except in a test build (SetLstatForTest).
var lstat = os.Lstat

// userControlled is the first place on the way to file that a user, and so the agent that runs as one, can change: a
// directory or link owned by anyone but root, or one that a group or others may write (the sticky store directory
// excepted). "" when every directory and link, each followed, is root's or the file cannot be read. It is the test of
// D3's condition 1 (compile follows a wrapper only along such a chain), read here so a name found in ~/.nix-profile says so.
func userControlled(file string) string {
	for depth, cur := 0, filepath.Clean(file); depth < 8; depth++ {
		resolved, relink := "/", ""
		for _, comp := range strings.Split(strings.TrimPrefix(cur, "/"), "/") {
			if comp == "" {
				continue
			}
			next := filepath.Join(resolved, comp)
			fi, err := lstat(next)
			if err != nil {
				return ""
			}
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				// A link's own mode is always 0777 and says nothing: only its owner counts.
				sticky, link := fi.Mode()&os.ModeSticky != 0, fi.Mode()&os.ModeSymlink != 0
				if st.Uid != 0 || (fi.Mode().Perm()&0o022 != 0 && !sticky && !link) {
					return next
				}
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				to, err := os.Readlink(next)
				if err != nil {
					return ""
				}
				if !path.IsAbs(to) {
					to = filepath.Join(resolved, to)
				}
				rest := strings.TrimPrefix(cur, next)
				relink = filepath.Join(to, rest)
				break
			}
			resolved = next
		}
		if relink == "" {
			return ""
		}
		cur = relink
	}
	return ""
}

// nameCandidates are the names learn tries for the program P the run started as argv0, in order: argv0 when it holds no
// slash, the name of P's file without a leading dot and a trailing -wrapped (a wrapper's target is named after its tool),
// then the file's own name.
func nameCandidates(argv0, p string) []string {
	var out []string
	add := func(n string) {
		if n != "" && n != "." && plain(n) && !strings.Contains(n, "/") && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	if argv0 != "" && !strings.Contains(argv0, "/") {
		add(argv0)
	}
	add(wrapped(path.Base(p)))
	add(path.Base(p))
	return out
}

// wrapped is a wrapper target's file name as its wrapper's: without a leading dot and a trailing -wrapped.
func wrapped(name string) string {
	return strings.TrimSuffix(strings.TrimPrefix(name, "."), "-wrapped")
}

// ruleEntry is the exec.allow entry the line's rule says admitted the program: exec[N], exec[N].interpreter or
// exec[package:N] with N a bare name, "" for any other rule (a path entry, an unmatched start, a worded entry).
func ruleEntry(rule string) string {
	inner, ok := strings.CutPrefix(rule, "exec[")
	if !ok {
		return ""
	}
	inner, ok = strings.CutSuffix(strings.TrimSuffix(inner, agent.DerivedInterpreterSuffix), "]")
	if !ok {
		return ""
	}
	name := strings.TrimPrefix(inner, "package:")
	if name == "" || strings.ContainsAny(name, "/ \t") || !plain(name) {
		return ""
	}
	return inner
}

// shadowedBy is what a name the run used reaches on the recorded PATH when that is not the file the run started under it.
type shadowedBy struct{ name, file string }

// say is the note of a program written by its path because its own name reaches another file first: a name written for it
// would admit that file, and not this one, so no name can be shown to reach what ran.
func (s shadowedBy) say(l *Learner) string {
	other := "another file"
	if l.execs[s.file] != nil {
		other = s.file + " (which the run started too)"
	}
	owned := ""
	if at := l.userChain(s.file); at != "" {
		owned = ", in a folder you own"
	}
	return "written by its path because the name `" + s.name + "` reaches " + other + owned + " on the PATH the run recorded, not this file: " +
		"an entry `" + s.name + "` would admit that file, and this one only by its path"
}

// interpreterKinds are the kind names (agent.ExecKind) of the interpreters the #! line of file names, that the PATH finds and
// no entry has yet.
func (l *Learner) interpreterKinds(file string, dirs []string, have map[string]*execEntry) []string {
	var out []string
	for _, i := range l.shebangFiles(file, dirs) {
		k := path.Base(i)
		if agent.ExecKind(k) == "" || have[k] != nil || slices.Contains(out, k) {
			continue
		}
		if _, ok := l.resolveName(k, dirs); ok {
			out = append(out, k)
		}
	}
	return out
}

// kindNote is the note of a kind name: an interpreter's name added so that the compile grants the interpreter of a wrapper script.
func kindNote(k string) string {
	return fmt.Sprintf("added because a program the run started is a %s script's interpreter: it lets the agent start %s with any script (ADR 0174 D3). It is wider than the one file the run used: the login %s, the build's %s through the wrapper and any other %s the PATH finds (Landlock's execute grant is by file, so a %s the agent writes cannot start)", agent.ExecKind(k), k, k, k, k, k)
}

// userOwnedNote is what a name found through a place its user owns says, first in its note: whoever can write that place
// decides what the name is, which is the agent too, so the name pins nothing.
func userOwnedNote(name, at string) string {
	return "NOTE: this name is reached through " + at + ", a folder you own: anyone who can write that folder (you, and so the agent) decides what `" +
		name + "` is, so the name does not pin the file the run started; write the path to pin it"
}

// shebangFiles are the files the #! line of file names: its interpreter, and for /usr/bin/env the program env is asked for,
// found on dirs. None for a file that is not a script. Options.Shebang stands in for the file system.
func (l *Learner) shebangFiles(file string, dirs []string) []string {
	var line string
	if l.opts.Shebang != nil {
		line = l.opts.Shebang(file)
	} else {
		line = readShebang(file)
	}
	f := strings.Fields(strings.TrimPrefix(line, "#!"))
	if line == "" || len(f) == 0 || !path.IsAbs(f[0]) {
		return nil
	}
	out := []string{f[0]}
	if path.Base(f[0]) == "env" && len(f) > 1 && !strings.HasPrefix(f[1], "-") {
		if p, ok := l.resolveName(f[1], dirs); ok {
			out = append(out, p)
		}
	}
	return out
}

// readShebang is the first line of file when it starts with #!, at most 256 bytes, else "".
func readShebang(file string) string {
	f, err := os.Open(file)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	b := make([]byte, 256)
	n, _ := f.Read(b)
	b = b[:n]
	if !bytes.HasPrefix(b, []byte("#!")) {
		return ""
	}
	line, _, _ := bytes.Cut(b, []byte("\n"))
	return string(line)
}

// execEntry is one entry of the proposal's exec.allow, and the programs of the record it was written for.
type execEntry struct {
	value string
	class int // 0 a name, 1 a package: entry, 2 a path
	note  string
	files []string
}

// execNames writes the programs of the run as exec.allow entries that name the very file where a name does, and checks
// its own proposal (ADR 0174 D15): in order, the entry that admitted a program in the run, a bare name that resolves on
// the run's recorded PATH to the file started, the kind name a wrapper's interpreter needs (its own item, with a note
// that it is wider), a package: entry for the helpers of a toolchain, a root profile path, and last the store path.
// Learn then compiles the proposal (Options.Admission), and any file it does not admit is added back by its path, so a
// learned contract admits what the run did. A script the core tools' name rule refuses under its own name is not
// proposed, since no entry starts it: it is listed with its reason and what does start it.
func (l *Learner) execNames(progs, dirs []string) ([]Item, string, []Excluded) {
	started := progs
	progs = slices.Clone(progs)
	byFile := func(entries []*execEntry) []Item {
		sort.SliceStable(entries, func(i, j int) bool {
			if entries[i].class != entries[j].class {
				return entries[i].class < entries[j].class
			}
			return entries[i].value < entries[j].value
		})
		items := make([]Item, 0, len(entries))
		for _, e := range entries {
			n := 0
			for _, f := range e.files {
				if st := l.execs[f]; st != nil { // an interpreter the run never started by itself has no count
					n += st.n
				}
			}
			items = append(items, Item{Value: e.value, Count: n, Note: e.note})
		}
		return items
	}
	paths := func(why string) ([]Item, string, []Excluded) {
		var es []*execEntry
		for _, p := range progs {
			es = append(es, &execEntry{value: path.Clean(p), class: 2, files: []string{p}})
		}
		return byFile(es), why, nil
	}
	fail := func(err error) ([]Item, string, []Excluded) {
		return paths("tego could not compile the names it would have proposed (" + err.Error() + "), so every program is written by its path")
	}

	// 1 and 2: the entry that admitted a program, else a name that reaches the very file.
	var entries []*execEntry
	entryOf := map[string]*execEntry{}
	covered := map[string]bool{}
	shadowed := map[string]shadowedBy{} // a program no name reaches, though a name of it is on the PATH: what that name reaches instead
	take := func(value string, class int, note, file string) {
		e := entryOf[value]
		if e == nil {
			e = &execEntry{value: value, class: class, note: note}
			entryOf[value] = e
			entries = append(entries, e)
		}
		e.files = append(e.files, file)
		covered[file] = true
	}
	// GNU's one coreutils file runs the program its argv[0] names (ADR 0174 D18): each name it was started under that
	// is a program of the file and reaches it on the recorded PATH is an entry of its own, never the file's path, which
	// would admit every program it holds. coreutils itself (a name that keeps the file whole) and a name that is no
	// program (lt-rm, ls/, none) are no entry, and the start is listed as left out below.
	//
	// The Rust core tools' file is read the same way (ADR 0174 D23): each start is the tool its name picks (uutils-ls is
	// ls), which is the entry when that tool's own name reaches the file; a name that picks none is left out.
	core := map[string]bool{}
	for _, p := range progs {
		if _, _, ok := agent.IsCoreFile(p); ok {
			core[p] = true
		}
	}
	for _, p := range progs {
		st := l.execs[p]
		if core[p] {
			for _, a := range st.argv0s {
				_, n, _ := agent.CoreToolAt(p, a)
				if n == "" {
					continue
				}
				if f, ok := l.resolveName(n, dirs); ok && l.sameFile(f, p) {
					take(n, 0, "a core tool the run started by this name, a name that reaches its file on the PATH it recorded; "+nameBinds, p)
				}
			}
			continue
		}
		if v := ruleEntry(st.rule); v != "" {
			class := 0
			if strings.HasPrefix(v, "package:") {
				class = 1
			}
			take(v, class, "the entry that admitted it in that run; "+nameBinds, p)
			continue
		}
		for _, n := range nameCandidates(st.argv0, p) {
			f, ok := l.resolveName(n, dirs)
			if ok && !l.sameFile(f, p) {
				if _, seen := shadowed[p]; !seen {
					shadowed[p] = shadowedBy{name: n, file: f}
				}
			}
			if !ok || !l.sameFile(f, p) {
				continue
			}
			note := "a name that reaches the file the run started on the PATH it recorded; " + nameBinds
			if at := l.userChain(f); at != "" {
				note = userOwnedNote(n, at) + "; " + note
			}
			take(n, 0, note, p)
			break
		}
	}
	// The interpreter of a script the proposal starts (or follows) is a file the run needs too, though no exec line names it:
	// the kernel opens it on the script's behalf, and the run stops at "script interpreter is not granted" without a rule for it.
	addInterps := func(files ...string) {
		for _, f := range files {
			for _, i := range l.shebangFiles(f, dirs) {
				if !slices.Contains(progs, i) && l.executable(i) {
					progs = append(progs, i)
				}
			}
		}
	}
	addInterps(slices.Clone(progs)...)
	for _, e := range entries {
		if e.class == 0 && !strings.Contains(e.value, "/") {
			if f, ok := l.resolveName(e.value, dirs); ok {
				addInterps(f)
			}
		}
	}
	list := func() []string {
		out := make([]string, 0, len(entries))
		for _, e := range entries {
			out = append(out, e.value)
		}
		return out
	}
	adm, err := l.admit(list())
	if err != nil {
		return fail(err)
	}
	// admits is whether a starts p under every name the run started it under.
	admits := func(a ExecAdmission, p string) bool {
		if !core[p] {
			return a.Admits(p)
		}
		st := l.execs[p]
		if st == nil {
			return a.Admits(p)
		}
		return !slices.ContainsFunc(st.argv0s, func(argv0 string) bool { return !a.AdmitsAs(p, argv0) })
	}
	admitted := func(a ExecAdmission) (n int, rest []string) {
		for _, p := range progs {
			if admits(a, p) {
				n++
			} else {
				rest = append(rest, p)
			}
		}
		return n, rest
	}
	// A program a name's store wrapper starts (a makeWrapper target) is admitted by the name's derived rule.
	var unowned []string
	for _, p := range progs {
		if !covered[p] && !core[p] && adm.Admits(p) {
			// Only the name of that wrapper can have derived it; a file no entry is the wrapper's name of is not credited to
			// another entry, and keeps its own path below.
			if owner := entryOf[wrapped(path.Base(p))]; owner != nil {
				owner.files = append(owner.files, p)
				if !strings.Contains(owner.note, "store wrapper starts") {
					owner.note += "; it also covers the programs its store wrapper starts (ADR 0174 D3)"
				}
				covered[p] = true
			} else {
				unowned = append(unowned, p)
			}
		}
	}
	have, rest := admitted(adm)

	// 2b: the run's own command, when a wrapper that is its own file starts programs: compile follows a wrapper only for an
	// exec.allow name, never for the command, so the command's name is an entry too (the wrapper stays admitted by the
	// command's own grant; the entry is what lets the compile follow it).
	for _, o := range l.ownPrograms() {
		if len(rest) == 0 {
			break
		}
		for _, n := range nameCandidates(l.execs[o].argv0, o) {
			f, ok := l.resolveName(n, dirs)
			if !ok || entryOf[n] != nil || !l.sameFile(f, o) {
				continue
			}
			// The name alone, then the name with the kinds of the interpreters its wrapper's #! line names: the compile follows a
			// wrapper into its target only beside an entry of the interpreter's kind (ADR 0174 D3 condition 3), so a wrapper such as
			// gh whose interpreter is bash derives nothing from its own name alone.
			tries := [][]string{{n}}
			if ks := l.interpreterKinds(f, dirs, entryOf); len(ks) > 0 {
				tries = append(tries, append(slices.Clone(ks), n))
			}
			var picked []string
			for _, t := range tries {
				// What the name adds is counted against the entries before it, the kinds beside it included: a kind that admits a file
				// by itself is 3a's to add, and must not carry a name that admits nothing.
				base := have
				if len(t) > 1 {
					b, err := l.admit(append(list(), t[:len(t)-1]...))
					if err != nil {
						break
					}
					base, _ = admitted(b)
				}
				a, err := l.admit(append(list(), t...))
				if err != nil {
					break
				}
				if c, _ := admitted(a); c > base {
					picked = t
					break
				}
			}
			if picked == nil {
				continue
			}
			// A kind is wider than what ran: keep only those whose removal admits fewer files.
			if full, err := l.admit(append(list(), picked...)); err == nil {
				want, _ := admitted(full)
				for i := 0; i < len(picked)-1; {
					a, err := l.admit(append(list(), slices.Concat(picked[:i], picked[i+1:])...))
					if c, _ := admitted(a); err == nil && c == want {
						picked = slices.Concat(picked[:i], picked[i+1:])
						continue
					}
					i++
				}
			}
			note := "added because the command itself is a wrapper that starts programs the compile follows only for a name in exec.allow; " + nameBinds
			if agent.ExecKind(n) != "" {
				note = kindNote(n)
			}
			if at := l.userChain(f); at != "" {
				note = userOwnedNote(n, at) + "; " + note
			}
			e := &execEntry{value: n, class: 0, note: note}
			entryOf[n] = e
			entries = append(entries, e)
			for _, k := range picked {
				if k != n {
					ke := &execEntry{value: k, class: 0, note: kindNote(k)}
					entryOf[k] = ke
					entries = append(entries, ke)
				}
			}
			addInterps(f)
			var err error
			if adm, err = l.admit(list()); err != nil {
				return fail(err)
			}
			for _, p := range rest {
				if adm.Admits(p) {
					e.files = append(e.files, p)
					covered[p] = true
				}
			}
			have, rest = admitted(adm)
			break
		}
	}

	// 3a: the kind name a wrapper's interpreter needs; GNU's coreutils file is no interpreter, and its name keeps it whole.
	kinds := map[string]bool{}
	for _, p := range rest {
		if k := wrapped(path.Base(p)); !core[p] && agent.ExecKind(k) != "" && entryOf[k] == nil {
			kinds[k] = true
		}
	}
	kindNames := make([]string, 0, len(kinds))
	for k := range kinds {
		kindNames = append(kindNames, k)
	}
	sort.Strings(kindNames)
	for _, k := range kindNames {
		if _, ok := l.resolveName(k, dirs); !ok {
			continue
		}
		a2, err := l.admit(append(list(), k))
		if err != nil {
			continue
		}
		n2, rest2 := admitted(a2)
		if n2 <= have {
			continue
		}
		e := &execEntry{value: k, class: 0, note: kindNote(k)}
		for _, p := range rest {
			if !slices.Contains(rest2, p) {
				e.files = append(e.files, p)
				covered[p] = true
			}
		}
		entryOf[k] = e
		entries = append(entries, e)
		adm, have, rest = a2, n2, rest2
	}

	// 3b: a package: entry for the helpers of a toolchain whose name the run used.
	var named []string
	for _, e := range entries {
		if e.class == 0 && !strings.HasPrefix(e.value, "package:") && agent.ExecKind(e.value) == "" {
			named = append(named, e.value)
		}
	}
	for i, n := range named {
		if len(rest) == 0 || i >= maxPackageTries {
			break
		}
		pe := "package:" + n
		if entryOf[pe] != nil {
			continue
		}
		a2, err := l.admit(append(list(), pe))
		if err != nil {
			continue
		}
		n2, rest2 := admitted(a2)
		if n2 <= have {
			continue
		}
		e := &execEntry{value: pe, class: 1}
		for _, p := range rest {
			if !slices.Contains(rest2, p) {
				e.files = append(e.files, p)
				covered[p] = true
			}
		}
		// The files of the run that the entry alone admits are the ones it was used for; the rest of what it grants is more.
		used := 0
		if only, err := l.admit([]string{pe}); err == nil {
			for _, p := range progs {
				if only.Admits(p) {
					used++
				}
			}
		}
		beyond := a2.PackageFiles(pe) - used
		e.note = fmt.Sprintf("covers the helpers of %s's toolchain the run started; it grants %d file%s beyond the %d the run used (ADR 0174 D12)",
			n, max(beyond, 0), map[bool]string{true: "", false: "s"}[beyond == 1], used)
		entryOf[pe] = e
		entries = append(entries, e)
		adm, have, rest = a2, n2, rest2
	}

	// 4 and 5: a root profile path, else the store path; never for GNU's one coreutils file, whose path admits every
	// program it holds.
	for _, p := range rest {
		switch {
		case core[p]:
		case l.profilePath(p) != "":
			take(l.profilePath(p), 2, "a root profile path: it survives an update, which replaces the store path under it", p)
			if sh, ok := shadowed[p]; ok {
				if e := entryOf[l.profilePath(p)]; e != nil {
					e.note += "; " + sh.say(l)
				}
			}
		default:
			e := &execEntry{value: path.Clean(p), class: 2, files: []string{p}}
			if strings.HasPrefix(p, "/nix/store/") {
				e.note = "names one build; the next update replaces it"
				if len(entries) > 0 {
					e.note += " (no name or package: entry reached it)"
				}
			}
			if sh, ok := shadowed[p]; ok {
				e.note = strings.TrimPrefix(e.note+"; "+sh.say(l), "; ")
			}
			entryOf[e.value] = e
			entries = append(entries, e)
			covered[p] = true
		}
	}

	// A file the compile admits through some wrapper's derived rule that no entry is the wrapper's name of is written by its own
	// path, so that no entry's note speaks for what it does not cover.
	for _, p := range unowned {
		e := &execEntry{value: path.Clean(p), class: 2, files: []string{p},
			note: "admitted by a derived rule of a name above, which this file's name does not say; written by its path so that it is explicit"}
		entryOf[e.value] = e
		entries = append(entries, e)
	}

	// The self-check: the proposal as a whole, compiled once more, admits every program the run started; one it does not
	// is added back by its path.
	final, err := l.admit(list())
	if err != nil {
		return fail(err)
	}
	// A name whose own program the compile does not admit binds somewhere else than where the run's file was (the machine
	// changed, or the recorded folder is the project's): it is dropped, and the program keeps its path below.
	var dropped bool
	for i := 0; i < len(entries); i++ {
		e := entries[i]
		if e.class != 0 || strings.Contains(e.value, "/") || slices.ContainsFunc(e.files, func(f string) bool { return core[f] }) || !slices.ContainsFunc(e.files, func(f string) bool { return !final.Admits(f) }) {
			continue
		}
		entries = slices.Delete(entries, i, i+1)
		i--
		dropped = true
	}
	if dropped {
		if final, err = l.admit(list()); err != nil {
			return fail(err)
		}
	}
	for _, p := range progs {
		if core[p] || final.Admits(p) {
			continue
		}
		e := &execEntry{value: path.Clean(p), class: 2, files: []string{p},
			note: "the names above did not reach it when tego compiled this proposal, so it is written by its path; run tego rules learn again after the next run"}
		entries = append(entries, e)
	}
	// Once more: what the compile still does not admit, by name or by path, is not proposed and is listed with its reason, so that
	// no proposal promises a start it cannot make.
	var left []Excluded
	if again, err := l.admit(list()); err != nil {
		return fail(err)
	} else {
		if refused := l.refusedScripts(again, started); len(refused) > 0 {
			// Proposed once more without them, so that nothing is proposed for their sake alone (their #! interpreter).
			items, why, rest := l.execNames(slices.DeleteFunc(slices.Clone(started), func(p string) bool { return refused[p] != nil }), dirs)
			for _, p := range started {
				if r := refused[p]; r != nil {
					left = append(left, *r)
				}
			}
			return items, why, append(left, rest...)
		}
		own := l.ownPrograms()
		refusedOwn := l.refusedScripts(l.withOwnInterpreters(again, own, list(), dirs), own)
		for _, p := range own {
			if r := refusedOwn[p]; r != nil {
				left = append(left, *r)
			}
		}
		for _, p := range progs {
			if core[p] {
				whose, decision := "GNU's", "D18"
				if kind, _, _ := agent.IsCoreFile(p); kind == agent.CoreKindRust {
					whose, decision = "the Rust", "D23"
				}
				for _, argv0 := range l.execs[p].argv0s {
					if !again.AdmitsAs(p, argv0) {
						left = append(left, Excluded{Section: "exec", What: p + " as " + argv0, Count: l.countOf(p),
							Why: "started as " + argv0 + ", which names no core tool, or none that a name on the recorded PATH reaches; its file is " + whose +
								" core tools as one program file, whose path would admit every program it holds, so it is not written (ADR 0174 " + decision + ")"})
					}
				}
				continue
			}
			if !again.Admits(p) {
				left = append(left, Excluded{Section: "exec", What: p, Count: l.countOf(p),
					Why: "tego compiled this proposal and no rule of it admits this file, by name or by path, so a run under it would stop at it; add what it needs by hand (tego rules check says what)"})
			}
		}
	}
	return byFile(entries), "", left
}

// withOwnInterpreters is the check of a contract whose command is the run's own: the command grants the interpreter its
// #! line names, which the check's stand-in command does not, so a core tools file there is an entry of this check. a is
// the answer when the command is no such script.
func (l *Learner) withOwnInterpreters(a ExecAdmission, own, entries, dirs []string) ExecAdmission {
	held := len(entries)
	for _, p := range own {
		if files := l.shebangFiles(p, dirs); len(files) > 0 {
			if _, _, core := agent.IsCoreFile(files[0]); core && !slices.Contains(entries, files[0]) {
				entries = append(entries, files[0])
			}
		}
	}
	if len(entries) == held {
		return a
	}
	if with, err := l.admit(entries); err == nil {
		return with
	}
	return a
}

// refusedScripts are the files among progs the table of a refuses to start under their own names, as scripts the core
// tools' name rule reads, each as the row that says so.
func (l *Learner) refusedScripts(a ExecAdmission, progs []string) map[string]*Excluded {
	out := map[string]*Excluded{}
	for _, p := range progs {
		line, as, refused := a.RefusesScript(p)
		if !refused {
			continue
		}
		if _, tool, _ := agent.CoreToolAt(line.Real, path.Base(line.Interp)); tool == as {
			continue // the interpreter itself is not granted, which an entry for it mends
		}
		out[p] = &Excluded{Section: "exec", What: p, Count: l.countOf(p),
			Why: "a script whose #! line names " + line.Interp + ", one of the core tools, which are one program file here: that file can take the tool to run from the script's own name, so its start is refused (exec.args[" +
				as + "]) whatever entry grants it (ADR 0174 D23); " + startsScript(line, p)}
	}
	return out
}

// startsScript says what starts the script p in place of its own name: the program its #! line runs, given the script.
func startsScript(line agent.CoreScript, p string) string {
	run := path.Base(line.Interp)
	if run == "env" {
		run = line.Arg
		if run == "" || strings.HasPrefix(run, "-") || strings.ContainsAny(run, " \t=") {
			return "start it through the program its #! line runs, or give it a #! line that names that program's own path"
		}
	}
	return "start it through its interpreter (" + run + " " + p + "), or give it a #! line that names the interpreter's own path"
}

func (l *Learner) countOf(f string) int {
	if st := l.execs[f]; st != nil {
		return st.n
	}
	return 0
}

// profilePath is the root profile path that reaches the very file p, "" for none.
func (l *Learner) profilePath(p string) string {
	for _, dir := range rootProfileDirs {
		c := path.Join(dir, wrapped(path.Base(p)))
		if _, err := os.Lstat(c); err == nil && l.sameFile(c, p) && l.userChain(c) == "" {
			return c
		}
	}
	return ""
}
