// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/policy/execmatch/rows"
)

// A file a compile derives (ADR 0174 D3's wrapper targets and interpreters, D12's package files) is never granted when
// an exec.deny or exec.ask entry speaks for it by any of its names or by its inode (the review of D12 and D16, condition
// 2, applied to D3 too). A deny matches every file of a name at the exec, but a derived rule is an exact path that
// admits its file before any name is read at the first two tiers (matchExec is first match by path), and a store file
// is started under link names the agent picks: with deny [rm], a derived coreutils file is the program rm by its bin/rm
// link, though its own name is coreutils. So every name a file has in its folder counts: the name it was reached by,
// each symlink in its folder (and in the folder it was reached in) that resolves to it, each hard link there (same
// device and inode), its real name, and each without a leading dot and a trailing -wrapped. A name counts by its tool
// (toolOf: python3.14 is the python row's, as python3 is), as the exec matcher keys deny and ask entries. And the file's
// inode is compared with the inode each entry's command resolves to on the run's PATH (interpretation 2's identity).
//
// A kind is not a name: deny [dash] says nothing of a bash, which has no name dash, so it no longer keeps a wrapper's
// bash out (round fourteen measured exec.allow [bash, gh] with exec.deny [dash] refused at its start).

// execSpeakers are the exec.deny and exec.ask entries a derived file is compared with: by the tool each names, by the
// path each names, and by the inode each command resolves to.
type execSpeakers struct {
	tools map[string]string    // tool -> the entry naming it
	paths map[string]string    // resolved path -> the entry naming it
	ids   map[[2]uint64]string // (dev, ino) of the file an entry's command resolves to -> the entry
	// stat is stat(2) for the identities compared (compiler.probeFailed hears a failure that is not the path's own
	// answer: "no identity" would leave a file of an entry's command not spoken for).
	stat  func(string, *unix.Stat_t) error
	place func(string) string // where a link leads (compiler.place), for the names a file has (fileNames)
}

// speakers gathers the run's exec.deny and exec.ask entries, resolved on dirs (the run's PATH).
func (b *execBuilder) speakers(dirs []string) *execSpeakers {
	stat := func(p string, st *unix.Stat_t) error {
		err := walking(func() error { return sysStat(p, st) })
		b.k.probeFailed(b.k.acc.failure("stat", p, err))
		return err
	}
	s := &execSpeakers{tools: map[string]string{}, paths: map[string]string{}, ids: map[[2]uint64]string{}, stat: stat, place: b.k.place}
	c := b.contract()
	if c.Exec == nil {
		return s
	}
	for _, list := range []struct {
		entries []string
		kind    execmatch.List
	}{{c.Exec.Deny, execmatch.ListDeny}, {c.Exec.Ask, execmatch.ListAsk}} {
		for _, e := range list.entries {
			p, err := execmatch.Parse(e, list.kind, rows.Builtin())
			if err != nil || p.Command == "" {
				continue
			}
			at := ""
			if strings.Contains(p.Command, "/") {
				at = b.k.place(b.k.abs(p.Command))
				if at != "" {
					s.paths[at] = e
				}
			} else {
				if _, seen := s.tools[p.Tool]; !seen {
					s.tools[p.Tool] = e
				}
				if _, seen := s.tools[p.Command]; !seen {
					s.tools[p.Command] = e
				}
				if found, ok := b.searchPath(p.Command, dirs); ok {
					at = b.k.place(found)
				}
			}
			var st unix.Stat_t
			if at != "" && s.stat(at, &st) == nil {
				id := [2]uint64{uint64(st.Dev), st.Ino} //nolint:unconvert // Dev is not uint64 everywhere
				if _, seen := s.ids[id]; !seen {
					s.ids[id] = e
				}
			}
		}
	}
	return s
}

// fileNames is every name the file real has where it lies and where it was reached (reached: the path a wrapper or a
// folder named, which may be a link to real): see the file comment. A folder that cannot be listed whole, or holds more
// than maxDirEntries, is reported in ok false, and the caller treats the file as spoken for: its names are unknown.
// place is where a link there leads (compiler.place).
func fileNames(real, reached string, place func(string) string) (names []string, ok bool) {
	add := func(n string) {
		for _, v := range []string{n, wrappedName(n)} {
			if v != "" && !slices.Contains(names, v) {
				names = append(names, v)
			}
		}
	}
	add(filepath.Base(real))
	if reached != "" {
		add(filepath.Base(reached))
	}
	var rst syscall.Stat_t
	if wrapperLstat(real, &rst) != nil {
		return names, false
	}
	dirs := []string{filepath.Dir(real)}
	if reached != "" && filepath.Dir(reached) != dirs[0] {
		dirs = append(dirs, filepath.Dir(reached))
	}
	for _, d := range dirs {
		f, err := os.Open(d)
		if err != nil {
			return names, false
		}
		ents, err := f.ReadDir(maxDirEntries + 1)
		_ = f.Close() // read-only: a close error loses nothing
		if err != nil && len(ents) == 0 || len(ents) > maxDirEntries {
			return names, false
		}
		for _, e := range ents {
			p := filepath.Join(d, e.Name())
			if e.Type()&os.ModeSymlink != 0 {
				if place(p) == real {
					add(e.Name())
				}
				continue
			}
			var st syscall.Stat_t
			if e.Type().IsRegular() && wrapperLstat(p, &st) == nil && st.Dev == rst.Dev && st.Ino == rst.Ino {
				add(e.Name())
			}
		}
	}
	return names, true
}

// speakFor is the exec.deny or exec.ask entry that speaks for the file real, reached as reached, by any of its names
// (also: names it has in other folders a caller walked) or its inode; "" when none does. A file whose names cannot all be read is spoken for by the first entry, when there is
// one: it is not granted while any entry could name it.
func (s *execSpeakers) speakFor(real, reached string, also ...string) string {
	if len(s.tools)+len(s.paths)+len(s.ids) == 0 {
		return ""
	}
	if e, ok := s.paths[real]; ok {
		return e
	}
	var st unix.Stat_t
	if s.stat(real, &st) == nil {
		if e, ok := s.ids[[2]uint64{uint64(st.Dev), st.Ino}]; ok { //nolint:unconvert // Dev is not uint64 everywhere
			return e
		}
	}
	names, ok := fileNames(real, reached, s.place)
	names = append(names, also...)
	for _, n := range names {
		if e, hit := s.tools[n]; hit {
			return e
		}
		if e, hit := s.tools[toolOf(n)]; hit {
			return e
		}
	}
	if !ok {
		keys := make([]string, 0, len(s.tools))
		for k := range s.tools {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		if len(keys) > 0 {
			return s.tools[keys[0]]
		}
	}
	return ""
}

// speakVerb is how a finding says what the entry e does to a derived file: an exec.deny entry refuses it, an exec.ask
// entry asks for it, which a derived exact rule would skip.
func (b *execBuilder) speakVerb(e string) string {
	if c := b.contract(); c.Exec != nil && slices.Contains(c.Exec.Deny, e) {
		return "exec.deny " + strconv.Quote(e) + " refuses it"
	}
	return "exec.ask " + strconv.Quote(e) + " asks for it, which a derived rule would skip"
}

// ExecKeptOut is a file compile left out of a derived or package: grant because an exec.deny or exec.ask entry speaks
// for it (RuleTable.ExecKeptOut): a start of that file, which no rule then grants, is recorded under that entry's rule
// (exec.deny[cc1]), not as unmatched, so the person reading the record sees that their deny did it.
type ExecKeptOut struct {
	// Path is the file's real path; Rule the entry's rule name, exec.deny[<entry>] or exec.kept-out-by-ask[<entry>].
	Path, Rule string
}

// KeptOutByAsk is the rule family of a start refused because an exec.ask entry covers one of the file's names, which kept
// it out of a derived or package: grant: exec.kept-out-by-ask[<entry>]. Not exec.ask[...], which a reader takes as "the
// contract asks you before this program runs": nothing asks here, the start is refused.
const KeptOutByAsk = "exec.kept-out-by-ask"

// keepOut records path as kept out by entry e, once.
func (b *execBuilder) keepOut(path, e string) {
	rule := KeptOutByAsk + "[" + e + "]"
	if c := b.contract(); c.Exec != nil && slices.Contains(c.Exec.Deny, e) {
		rule = "exec.deny[" + e + "]"
	}
	if !slices.ContainsFunc(b.k.rt.ExecKeptOut, func(o ExecKeptOut) bool { return o.Path == path }) {
		b.k.rt.ExecKeptOut = append(b.k.rt.ExecKeptOut, ExecKeptOut{Path: path, Rule: rule})
	}
}

// KeptOutRule is the rule of the deny or ask entry that kept path out of a derived or package: grant, "" when none
// did: the rule a refused start of that file is recorded under in place of unmatched.
func (rt *RuleTable) KeptOutRule(path string) string {
	if rt == nil {
		return ""
	}
	for _, o := range rt.ExecKeptOut {
		if o.Path == path {
			return o.Rule
		}
	}
	return ""
}
