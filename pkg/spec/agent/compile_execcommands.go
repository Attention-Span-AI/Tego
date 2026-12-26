// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/policy/execmatch/rows"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// ExecCommands are a table's compiled exec command rules (ADR 0048 (4)): the patterns indexed by tool, the
// identities of the ruled commands' files, git's autocorrect candidates, the helper images granted, and what compile
// found about each entry. Built once by Compile and never mutated.
type ExecCommands struct {
	// Index decides an exec's facts (execmatch.Index.Decide); the supervisor and compile --test both ask it.
	Index *execmatch.Index
	// Entries are the command patterns in contract order (allow, deny, ask), each with its position and notes.
	Entries []ExecCommandEntry
	// Identities maps the (dev, ino) of a ruled command's resolved file to the first ruled tool that resolves to it.
	Identities map[execmatch.ID]string
	// IdentitiesMore are the other ruled tools whose command resolves to a file Identities names: a file carries every
	// one of them, so the strictest decides (execmatch.IndexOptions.IdentitiesMore).
	IdentitiesMore map[execmatch.ID][]string
	// Uutils are the files recognised, by content and by being root's, as the Rust core tools (uutils): decided by the
	// names a start could run under, not by identity (execmatch.IndexOptions.Uutils).
	Uutils map[execmatch.ID]execmatch.UutilsFile
	// Loaders are the (dev, ino) of the host's dynamic loaders (execLoaders): a hard link to one under another name is
	// a loader to the supervisor, which reads the program it runs (ADR 0048 (3)).
	Loaders map[execmatch.ID]bool
	// Candidates is git's autocorrect candidate set: its exec-path listing and the row's built-ins.
	Candidates *execmatch.Candidates
	// Helpers are the helper images granted for a row with a helper closure (git's exec-path git and its dashed
	// helpers).
	Helpers []string
	// Unconstrained maps a tool an implicit grant names to the grant ("command", "mcp:<name>", "interpreter:<x>",
	// "run command"): it keeps any arguments, whatever allow entries say.
	Unconstrained map[string]string
}

// ExecCommandEntry is one compiled command pattern.
type ExecCommandEntry struct {
	Pattern *execmatch.Pattern
	Pos     Pos
	// Notes print under the entry's line: near-misses it also matches, the closure an allow entry admits and the
	// images it grants, the row's coverage note and what the row does not read.
	Notes []string
}

// HasRules reports whether any command rule can decide an exec: a deny or ask entry, a constrained tool, or a core
// tools file granted to some of its names only (CoreFiles).
func (e *ExecCommands) HasRules() bool {
	if e == nil || e.Index.Empty() {
		return false
	}
	for _, en := range e.Entries {
		if en.Pattern.List != execmatch.ListAllow {
			return true
		}
	}
	return len(e.Index.ConstrainedTools()) > 0 || e.Index.HasApplets()
}

// OnlyCoreToolNames reports whether the core-tool name rule of a core tools file held to its grants' names (GNU's, the
// Rust one) is the only command rule of the contract: no deny, ask or worded allow entry, so a person wrote no
// word-level rule, and no start is decided by an argument after argv[0].
func (e *ExecCommands) OnlyCoreToolNames() bool {
	return e.HasRules() && !slices.ContainsFunc(e.Entries, func(en ExecCommandEntry) bool { return en.Pattern.List != execmatch.ListAllow }) &&
		len(e.Index.ConstrainedTools()) == 0
}

// toolOf is the tool a basename is: its row's tool, or the name itself.
func toolOf(name string) string {
	if r := rows.Builtin().Lookup(name); r != nil {
		return r.Tool
	}
	return name
}

// execCommands compiles RuleTable.ExecCommands (ADR 0048 (1), (2), (9)): the patterns of the three lists indexed by
// tool, the implicit grants that keep a tool unconstrained, the identities of the ruled commands' files, git's
// candidate set from its exec-path, each entry's notes, the run's own command and MCP commands checked against the
// rules, and the warnings an author can act on. Runs after exec(), which granted the images.
func (k *compiler) execCommands() {
	c := k.c
	if c.Exec == nil {
		return
	}
	ec := &ExecCommands{Helpers: k.execHelpers}
	var patterns []*execmatch.Pattern
	for _, l := range execLists {
		for i, e := range l.of(c.Exec) {
			p, err := execmatch.Parse(e, l.list, rows.Builtin())
			if err != nil {
				continue // validateExec reported it
			}
			patterns = append(patterns, p)
			if l.list == execmatch.ListAllow && p.Bare {
				continue
			}
			ec.Entries = append(ec.Entries, ExecCommandEntry{Pattern: p, Pos: k.pos(l.key + "." + strconv.Itoa(i))})
		}
	}
	if len(ec.Entries) == 0 && len(appletsOf(k.rt.CoreFiles)) == 0 && len(uutilsToolsOf(k.rt.CoreFiles)) == 0 {
		return
	}
	ec.Unconstrained = implicitGrants(k.rt, c)
	unconstrained := map[string]bool{}
	for t := range ec.Unconstrained {
		unconstrained[t] = true
	}
	ec.Identities, ec.IdentitiesMore, ec.Candidates = k.execIdentities(patterns)
	if len(k.uutils) > 0 {
		ec.Uutils = k.uutils
	}
	ec.Loaders = execLoaders(loaderDirs(), k.execCut)
	ec.Index = execmatch.NewIndex(rows.Builtin(), patterns, execmatch.IndexOptions{
		Candidates: ec.Candidates, Identities: ec.Identities, IdentitiesMore: ec.IdentitiesMore, Loaders: ec.Loaders, Unconstrained: unconstrained,
		Applets: appletsOf(k.rt.CoreFiles), Uutils: ec.Uutils, UutilsTools: uutilsToolsOf(k.rt.CoreFiles),
	})
	k.rt.ExecCommands = ec
	k.execCommandNotes(ec)
	k.execOwnCommands(ec)
	k.execCommandWarnings(ec)
}

// implicitGrants is ExecCommands.Unconstrained for rt compiled from c: implicit grants keep "any arguments" (ADR 0048
// (1)), so each maps the tool it names to the grant: the command, each MCP server's command, a #! interpreter of
// either, and the command tego run was given.
func implicitGrants(rt *RuleTable, c *Contract) map[string]string {
	out := map[string]string{}
	for _, r := range rt.Exec {
		for _, src := range strings.Split(r.Source, ",") {
			if src == ExecSourceCommand || strings.HasPrefix(src, ExecSourceMCP+":") || strings.HasPrefix(src, ExecSourceInterpreter+":") {
				if _, ok := out[toolOf(r.Basename)]; !ok {
					out[toolOf(r.Basename)] = src
				}
			}
		}
	}
	if len(c.Command) > 0 {
		out[toolOf(filepath.Base(c.Command[0]))] = ExecSourceCommand
	}
	for _, s := range c.MCP {
		if len(s.Command) > 0 {
			if _, ok := out[toolOf(filepath.Base(s.Command[0]))]; !ok {
				out[toolOf(filepath.Base(s.Command[0]))] = ExecSourceMCP + ":" + s.Name
			}
		}
	}
	if rt.RunCommandGrant != "" {
		out[toolOf(filepath.Base(rt.RunCommandGrant))] = "run command"
	}
	return out
}

// execIdentities resolves every ruled command on the run's PATH (or its path, in an allow entry) and keeps the
// (dev, ino) of each resolved file, unless its row is a multicall dispatcher, the file is GNU's coreutils or BusyBox by
// content (dispatcherFile), or it has several names outside the Nix store (severalNamesOffStore; ADR 0048 (2),
// interpretation 2, as ADR 0174's multi-call amendment changed it), with git's exec-path git; and builds git's candidate set from the exec-path's git-* executables and the row's
// built-ins. Compile lists a directory and runs nothing.
func (k *compiler) execIdentities(patterns []*execmatch.Pattern) (map[execmatch.ID]string, map[execmatch.ID][]string, *execmatch.Candidates) {
	ids := map[execmatch.ID]string{}
	more := map[execmatch.ID][]string{}
	var cand *execmatch.Candidates
	var dirs []string
	if k.rt.PATH != "" {
		dirs = strings.Split(k.rt.PATH, ":")
	}
	b := &execBuilder{k: k}
	// A tool an exec.allow entry constrains keeps the identity reading on a dispatcher file (dispatcherFile): every
	// applet of that file is then read as the tool, as on NixOS before, stricter than Ubuntu's linked file.
	constrained := map[string]bool{}
	for _, p := range patterns {
		if p.List == execmatch.ListAllow && !p.Bare {
			constrained[p.Tool] = true
		}
	}
	// A core tools file granted to some of its names is read as the one program each start runs (ADR 0174 D18 and D23),
	// never by its identity: that reading would make every start of it the constrained tool.
	byName := map[execmatch.ID]bool{}
	for _, c := range k.rt.CoreFiles {
		byName[c.ID] = !c.Whole
	}
	addID := func(path, tool string, row *execmatch.Row) {
		res := k.place(path)
		if res == "" {
			return
		}
		var st syscall.Stat_t
		if err := syscall.Stat(res, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			return
		}
		// ADR 0174, the multi-call amendment: a file is decided by the command's name, with no identity reading, when the
		// ruled tool's own row is a dispatcher, when it is GNU's coreutils or BusyBox by content (dispatcherFile, at any
		// link count), or when it has several names outside the Nix store (severalNamesOffStore: ADR 0048's rule, a
		// stated limit with its own warning). Every other file keeps the identity reading, so a deny or ask of one of its
		// names covers the whole file: a file in the store whatever its link count (a second link there is the
		// optimiser's), and a file of one name elsewhere.
		if row != nil && row.Multicall {
			return
		}
		// The Rust core tools, recognised by content and by being root's, are read by the names a start could run under
		// (ADR 0174 D17), never by identity: a deny of rm leaves ls running and refuses every name that picks rm. A tool an
		// allow entry constrains with words keeps the identity reading below where the file is granted whole, as GNU's
		// file does; a file held to its grants' tools gets none (byName).
		if u, ok := recogniseUutils(res, &st); ok {
			k.recognisedUutils(execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino}, u) //nolint:unconvert // Dev's type differs by platform
			if !constrained[tool] {
				return
			}
		}
		if !constrained[tool] && dispatcherFile(res, &st) || severalNamesOffStore(res, &st) ||
			byName[execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino}] { //nolint:unconvert // Dev's type differs by platform
			return
		}
		// Every ruled tool that resolves to the file is kept, never the last one written: deny, ask and allow entries are
		// all read, and the strictest decides (the fourth code review's F4-1: an ask of cat written after a deny of rm hid
		// the deny on the Rust core tools' one file).
		more = keepIdentity(ids, more, execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino}, tool)
	}
	paths := map[string]string{}
	noted := map[string]bool{}
	var beside []besideEntry
	type inventory struct {
		image string
		names []string
	}
	checked := map[string]inventory{}
	var dispatchers []*dispatcherGroup
	for _, p := range patterns {
		key := p.Command
		path, done := paths[key]
		if !done {
			if strings.Contains(p.Command, "/") {
				path = k.abs(p.Command)
			} else if found, ok := b.searchPath(p.Command, dirs); ok {
				path = found
			}
			paths[key] = path
		}
		// Every deny and ask entry is told when it covers every start of its file, also when an allow entry named the
		// same command first (allow [bzcat] then deny [bzcat] printed only the allow side's warning). An entry whose name
		// leads to no file may still name a tool the Rust core tools hold.
		if note := p.List.String() + "\x00" + p.Entry; p.List != execmatch.ListAllow && !noted[note] {
			noted[note] = true
			if path != "" {
				k.unrecognisedDispatcher(path, p, &dispatchers)
			}
			if f, checked, id, u := uutilsBeside(path, p.Tool, dirs, k.place); f != "" {
				beside = append(beside, besideEntry{entry: fmt.Sprintf("exec.%s %q", p.List, p.Entry), file: f, checked: checked, names: len(u.Names)})
				// The entry covers that file as it covers its own: by the names a start could run under (ADR 0174 D17).
				k.recognisedUutils(id, u)
				if constrained[p.Tool] && !checked && !byName[id] {
					// A tool an allow entry constrains with words keeps the whole-file reading on a build that can take
					// its tool from a link's text, unless the file is held to its grants' tools: each start is then read
					// as the one tool it runs.
					more = keepIdentity(ids, more, id, p.Tool)
				}
			}
		}
		if done || path == "" {
			continue
		}
		addID(path, p.Tool, p.Row)
		if p.Row != nil && p.Row.Autocorrect {
			if baseline := k.baselineAutocorrectEntry(p.Tool); baseline != nil {
				dir, err := completeHelperDir(p.Row, path)
				if err != nil {
					k.baselineInventoryError(baseline, path, err)
					continue
				}
				names := slices.Clone(p.Row.Builtins)
				if dir != "" {
					addID(filepath.Join(dir, p.Row.Tool), p.Tool, p.Row)
					helpers, err := completeDashed(dir, p.Row.Tool, maxDirEntries)
					if err != nil {
						k.baselineInventoryError(baseline, path, err)
						continue
					}
					names = append(names, helpers...)
				}
				candidate := execmatch.NewCandidates(names, p.Row.Common)
				unique := map[string]bool{}
				for _, name := range names {
					if name != "" {
						unique[name] = true
					}
				}
				if len(candidate.Names()) != len(unique) {
					k.baselineInventoryError(baseline, path, fmt.Errorf("matcher retains %d of %d unique command candidates; at least one candidate exceeds its supported bound", len(candidate.Names()), len(unique)))
					continue
				}
				if earlier, ok := checked[p.Tool]; ok && !slices.Equal(earlier.names, candidate.Names()) {
					k.baselineInventoryError(baseline, path, fmt.Errorf("different candidate inventories for ruled images %q (%d names) and %q (%d names) cannot share one autocorrect interpretation", earlier.image, len(earlier.names), path, len(candidate.Names())))
					continue
				}
				checked[p.Tool] = inventory{image: path, names: candidate.Names()}
				cand = candidate
				continue
			}
		}
		if p.Row != nil && len(p.Row.HelperDirs) > 0 {
			if dir := k.helperDir(p.Row, path); dir != "" {
				addID(filepath.Join(dir, p.Row.Tool), p.Row.Tool, p.Row)
				if p.Row.Autocorrect && cand == nil {
					cand = execmatch.NewCandidates(append(listDashed(dir, p.Row.Tool, k.execCut), p.Row.Builtins...), p.Row.Common)
				}
			}
		}
	}
	k.noteDispatchers(dispatchers)
	k.uutilsBesideNote(beside)
	if len(more) == 0 {
		more = nil
	}
	return ids, more, cand
}

// Only an applied baseline naming this autocorrect tool requires a complete
// inventory. Empty/unrelated and record-only snapshots keep existing behavior.
func (k *compiler) baselineAutocorrectEntry(tool string) *BaselineRule {
	if k.rt.Baseline == nil || !k.rt.Baseline.Applied {
		return nil
	}
	for i := range k.rt.Baseline.Entries {
		entry := &k.rt.Baseline.Entries[i]
		if entry.Key != config.BaselineDenyExec {
			continue
		}
		pattern, err := execmatch.Parse(entry.Expanded, execmatch.ListDeny, rows.Builtin())
		if err == nil && pattern.Tool == tool {
			return entry
		}
	}
	return nil
}

func (k *compiler) baselineInventoryError(entry *BaselineRule, image string, err error) {
	var sources []string
	for _, source := range entry.Sources[:min(len(entry.Sources), 8)] {
		sources = append(sources, source.Layer.String()+" layer "+source.String())
	}
	if len(entry.Sources) > len(sources) {
		sources = append(sources, fmt.Sprintf("and %d further sources", len(entry.Sources)-len(sources)))
	}
	k.ds.errorf(baselineEntryPos(entry), CodeBaselinePlacement,
		"baseline.%s %q from %v (owner uid %d, home %q, tier %s): command inventory for %q is incomplete: %s",
		entry.Key, entry.Value, sources, k.rt.Baseline.Owner.UID, k.rt.Baseline.Owner.Home, k.rt.Tier, image, err).
		fix("use a complete supported command inventory, or remove this baseline entry")
}

// completeHelperDir distinguishes an optional absent installation directory
// from an unreadable or unplaceable one. Resolve a final directory symlink
// before listDir's no-follow open, as ordinary lib -> libexec layouts require.
func completeHelperDir(row *execmatch.Row, image string) (string, error) {
	resolved, ok := ResolveUnixPlace(image, ReadPlaceLink)
	if !ok {
		return "", fmt.Errorf("cannot place tool image %q", image)
	}
	prefix := filepath.Dir(filepath.Dir(resolved))
	for _, layout := range []string{"lib", "libexec"} {
		dir := filepath.Join(prefix, layout, row.Tool+"-core")
		fi, err := os.Stat(filepath.Join(dir, row.Tool))
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("inspect helper placement %q: %w", dir, err)
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		placed, ok := ResolveUnixPlace(dir, ReadPlaceLink)
		if !ok {
			return "", fmt.Errorf("cannot place helper directory %q", dir)
		}
		return placed, nil
	}
	return "", nil
}

func completeDashed(dir, tool string, limit int) ([]string, error) {
	entries, more, err := listDir(dir, limit)
	if err != nil {
		return nil, fmt.Errorf("read helper directory %q: %w", dir, err)
	}
	if more {
		return nil, fmt.Errorf("helper directory %q exceeds the %d-entry inventory bound", dir, limit)
	}
	var names []string
	for _, entry := range entries {
		name, ok := strings.CutPrefix(entry.Name(), tool+"-")
		if !ok || name == "" {
			continue
		}
		fi, err := os.Stat(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("inspect helper %q: %w", filepath.Join(dir, entry.Name()), err)
		}
		if fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			names = append(names, name)
		}
	}
	return names, nil
}

// loaderDirs are the directories a distribution installs its dynamic loaders in: the library directories, and their
// multiarch subdirectories (/usr/lib/x86_64-linux-gnu).
func loaderDirs() []string {
	dirs := []string{"/lib", "/lib64", "/lib32", "/libx32", "/usr/lib", "/usr/lib64", "/usr/lib32", "/usr/libx32"}
	for _, g := range []string{"/lib/*-linux-*", "/usr/lib/*-linux-*"} {
		m, _ := filepath.Glob(g)
		dirs = append(dirs, m...)
	}
	return dirs
}

// execLoaders keeps the (dev, ino) of every regular file a loader's basename (execmatch.LoaderName) names in dirs,
// following links (ADR 0048 (3)). The supervisor reads an exec as a loader's by the names it is
// run under and by these identities, which a hard link under another name keeps; a copy is a file of its own (R2).
// Every link of a loader is the loader, so a file of several links counts. Compile lists directories and runs nothing.
// cut hears a directory a permission failure kept from being listed (compiler.namePredictionUnavailable; nil where no
// prediction is made): root lists it and keeps the loaders in it.
func execLoaders(dirs []string, cut func(string, error)) map[execmatch.ID]bool {
	out := map[execmatch.ID]bool{}
	for _, dir := range dirs {
		ents, err := os.ReadDir(dir)
		if err != nil {
			if cut != nil {
				cut(dir, err)
			}
			continue
		}
		for _, e := range ents {
			if !execmatch.LoaderName(e.Name()) {
				continue
			}
			var st syscall.Stat_t
			if err := syscall.Stat(filepath.Join(dir, e.Name()), &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
				continue
			}
			out[execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino}] = true
		}
	}
	return out
}

// helperDir is a row's helper directory for a command resolved at path: <prefix>/lib/<tool>-core (Debian, Ubuntu) or
// <prefix>/libexec/<tool>-core (RHEL, a source build) beside the binary's bin directory, the directory the resolved
// binary names; "" when neither holds the tool. A row's fixed locations are never taken for another install's
// binary: they would grant some other git's files.
func (k *compiler) helperDir(row *execmatch.Row, path string) string {
	res := k.place(path)
	if res == "" {
		res = path
	}
	prefix := filepath.Dir(filepath.Dir(res))
	cands := []string{filepath.Join(prefix, "lib", row.Tool+"-core"), filepath.Join(prefix, "libexec", row.Tool+"-core")}
	for _, d := range cands {
		if fi, err := os.Stat(filepath.Join(d, row.Tool)); err == nil && fi.Mode().IsRegular() {
			return d
		}
	}
	return ""
}

// listDashed lists the <tool>-<name> executables of a directory as names. cut hears a directory a permission failure
// kept from being listed (compiler.namePredictionUnavailable): root lists it and knows the names.
func listDashed(dir, tool string, cut func(string, error)) []string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		if cut != nil {
			cut(dir, err)
		}
		return nil
	}
	var out []string
	for _, e := range ents {
		name, ok := strings.CutPrefix(e.Name(), tool+"-")
		if !ok || name == "" {
			continue
		}
		fi, err := os.Stat(filepath.Join(dir, e.Name()))
		if err != nil || !fi.Mode().IsRegular() || fi.Mode()&0o111 == 0 {
			continue
		}
		out = append(out, name)
	}
	return out
}

// helperImages grants the helper images of every row with a helper closure that an allow entry names, bare or
// constrained (ADR 0048 (2), "the image floor follows"): the tool's own binary in its helper directory, which is
// another inode than the one on PATH, and the dashed helpers its closure runs that are files of their own. A bare
// entry admits every closure; constrained entries the union of theirs. Only where images are restricted.
func (b *execBuilder) helperImages() {
	k := b.k
	if k.c.Exec == nil || k.c.Exec.DenyList() || k.c.Exec.Allow == nil {
		return
	}
	type want struct {
		row     *execmatch.Row
		path    string
		all     bool
		closure map[string]bool
		pos     Pos
	}
	byTool := map[string]*want{}
	var order []string
	var dirs []string
	if k.rt.PATH != "" {
		dirs = strings.Split(k.rt.PATH, ":")
	}
	for i, e := range k.c.Exec.Allow {
		p, err := execmatch.Parse(e, execmatch.ListAllow, rows.Builtin())
		if err != nil || p.Row == nil || len(p.Row.Closure) == 0 {
			continue
		}
		w := byTool[p.Tool]
		if w == nil {
			path := ""
			if strings.Contains(p.Command, "/") {
				path = k.abs(p.Command)
			} else if found, ok := b.searchPath(p.Command, dirs); ok {
				path = found
			}
			if path == "" {
				continue
			}
			w = &want{row: p.Row, path: path, closure: map[string]bool{}, pos: k.pos("exec.allow." + strconv.Itoa(i))}
			byTool[p.Tool] = w
			order = append(order, p.Tool)
		}
		if p.Bare {
			w.all = true
			continue
		}
		if len(p.Path) > 0 {
			for h := range execmatch.Closure(p.Row, p.Path[0]) {
				w.closure[h] = true
			}
		}
	}
	for _, tool := range order {
		w := byTool[tool]
		dir := k.helperDir(w.row, w.path)
		if dir == "" {
			continue
		}
		helpers := []string{filepath.Join(dir, w.row.Tool)}
		set := w.closure
		if w.all {
			set = map[string]bool{}
			for sub := range w.row.Closure {
				set[sub] = true
				for h := range execmatch.Closure(w.row, sub) {
					set[h] = true
				}
			}
		}
		var names []string
		for h := range set {
			first, _, _ := strings.Cut(h, " ")
			names = append(names, first)
		}
		sort.Strings(names)
		for _, n := range names {
			p := filepath.Join(dir, w.row.Tool+"-"+n)
			fi, err := os.Lstat(p)
			if err != nil || !fi.Mode().IsRegular() || fi.Mode()&0o111 == 0 {
				continue // a link to the tool is the tool's own image, granted above
			}
			if !strings.Contains(strings.Join(helpers, "\x00"), p) {
				helpers = append(helpers, p)
			}
		}
		for _, h := range helpers {
			b.add(h, ExecSourceHelper+":"+w.row.Tool, w.pos, false)
			k.execHelpers = append(k.execHelpers, h)
		}
	}
}

// execCommandNotes fills each entry's notes (ADR 0048 (9)): near-misses, the closure an allow entry admits and the
// helper images granted, the row's coverage note, what the row does not read, and a deny command matched by name
// only.
func (k *compiler) execCommandNotes(ec *ExecCommands) {
	var dirs []string
	if k.rt.PATH != "" {
		dirs = strings.Split(k.rt.PATH, ":")
	}
	b := &execBuilder{k: k}
	for i := range ec.Entries {
		en := &ec.Entries[i]
		p := en.Pattern
		if kind, toks := p.NearMisses(ec.Candidates, 5); len(toks) > 0 {
			verb := "refuses"
			if p.List == execmatch.ListAllow {
				verb = "admits"
			}
			en.Notes = append(en.Notes, "also "+verb+" ("+kind+"): "+strings.Join(toks, ", "))
		}
		if p.Row == nil && p.List != execmatch.ListAllow {
			en.Notes = append(en.Notes, "generic reading: it over-matches (a letter inside another option's cluster, an abbreviation)")
		}
		if p.List == execmatch.ListAllow && p.Row != nil && len(p.Path) > 0 && ec.Index.Constrained(p.Tool) {
			if cl := execmatch.Closure(p.Row, p.Path[0]); len(cl) > 0 {
				var names []string
				for h := range cl {
					names = append(names, h)
				}
				sort.Strings(names)
				en.Notes = append(en.Notes, "also admits (helpers): "+strings.Join(names, ", "))
			}
			if len(ec.Helpers) > 0 {
				en.Notes = append(en.Notes, "grants: "+strings.Join(ec.Helpers, ", "))
			}
		}
		if note := p.Coverage(rows.Builtin()); note != "" {
			en.Notes = append(en.Notes, "not covered: "+note)
		}
		if p.Row != nil && p.Row.Residual != "" {
			en.Notes = append(en.Notes, "not read: "+p.Row.Residual)
		}
		if p.List != execmatch.ListAllow && !strings.Contains(p.Command, "/") {
			if _, ok := b.searchPath(p.Command, dirs); !ok {
				en.Notes = append(en.Notes, p.Command+" is not on the run's PATH: matched by name only")
			}
		}
	}
}

// execOwnCommands checks the rules against the run's own commands (ADR 0048 (1)): a deny or ask entry that matches
// the contract's command is an error, since the run could not start; one that matches an MCP server's command warns,
// naming the server that cannot start.
func (k *compiler) execOwnCommands(ec *ExecCommands) {
	image := func(cmd string) string {
		for _, r := range k.rt.Exec {
			if r.Raw == cmd || r.Path == cmd || filepath.Base(r.Path) == filepath.Base(cmd) {
				if res := k.place(r.Path); res != "" {
					return filepath.Base(res)
				}
				return filepath.Base(r.Path)
			}
		}
		return filepath.Base(cmd)
	}
	check := func(argv []string) (execmatch.Result, bool) {
		if len(argv) == 0 || argv[0] == "" {
			return execmatch.Result{}, false
		}
		f := execmatch.Facts{Requested: filepath.Base(argv[0]), Image: image(argv[0]), Argv0: argv[0], Argv: argv, ArgvComplete: true}
		r := ec.Index.Decide(&f)
		return r, r.Outcome == execmatch.OutcomeRefused && !r.Unlisted
	}
	if r, refused := check(k.c.Command); refused {
		k.ds.errorf(k.pos("command"), CodeExecRule, "%s refuses the run's own command %q: the run could not start", r.Rule(), strings.Join(k.c.Command, " ")).
			fix("drop or narrow the entry, or change command:")
	}
	for i, s := range k.c.MCP {
		if len(s.Command) == 0 {
			continue // an HTTP server (R16a): nothing of the run launches it
		}
		if r, refused := check(s.Command); refused {
			k.ds.warnf(k.pos("mcp."+strconv.Itoa(i)+".command"), CodeExecRule, "%s refuses the command of mcp %q (%s): that server cannot start", r.Rule(), s.Name, strings.Join(s.Command, " ")).
				fix("drop or narrow the entry, or remove the server")
		}
	}
}

// execCommandWarnings are the findings an author can act on (ADR 0048 (9)): deny-list mode (every deny-list; beside
// fs.write the copy on disk too), a constrained tool an implicit grant shadows, an allow entry naming options, a
// constrained entry beside a bare one, the reserved ask list, tier landlock's refusal of every image its user cannot
// read (R13), and the best-effort cell per tier.
func (k *compiler) execCommandWarnings(ec *ExecCommands) {
	c := k.c
	if c.Exec.DenyList() {
		// A deny-list leaves images unrestricted at every tier (SEMANTICS §1): no memfd arm, no fileless refusal, no
		// exec-map decision (ADR 0027 decides only an exec-restricted run). A copy of a denied program therefore runs
		// from a memfd or from a file the agent deleted, and its file can be mapped into a process with no exec, with
		// or without a write entry; the rules refuse commands, not the programs' code.
		if c.FS != nil && len(c.FS.Write) > 0 {
			k.ds.warnf(k.pos("exec"), CodeExecRuleCoverage, "exec: is a deny-list beside fs.write: the agent can write files and run them; a copy of git under another name is not git to these rules, and neither is a copy run from a memfd or from a file it deleted").
				fixByLevels("restrict images with exec.allow (and a plane tier for native code under write entries, ADR 0027)", "restrict images with exec.allow").ofLevel()
		} else {
			// The entry the warning names is the first deny entry's tool, else the first ask entry's (an ask-only
			// section is a deny-list too): what it says of the copy is what that entry decides.
			tool, entry := "a denied program", "a deny entry refuses"
			for _, list := range [...]execmatch.List{execmatch.ListDeny, execmatch.ListAsk} {
				i := slices.IndexFunc(ec.Entries, func(en ExecCommandEntry) bool { return en.Pattern.List == list })
				if i < 0 {
					continue
				}
				tool = ec.Entries[i].Pattern.Tool
				if list == execmatch.ListAsk {
					entry = "an ask entry decides"
				}
				break
			}
			fix := "restrict images with exec.allow, which seals or refuses executable memfds and refuses images with no name unless exec.anonymous is set (and at tiers cgroup and bpflsm refuses executable mappings of written files, ADR 0027)"
			if c.ExecAnonymous() {
				fix = "restrict images with exec.allow and drop exec.anonymous: that pair seals or refuses executable memfds and refuses images with no name (and at tiers cgroup and bpflsm refuses executable mappings of written files, ADR 0027)"
			}
			k.ds.warnf(k.pos("exec"), CodeExecRuleCoverage, "exec: is a deny-list, so images are unrestricted: a copy of %s run from a memfd or from a file it deleted is not %s to these rules, and an agent that maps a program's file into its own process runs that code with no exec; %s a command by its name, argv[0] and identity, not the program's code", tool, tool, entry).
				fix("%s", fix).ofLevel()
		}
	}
	lifted := map[string]bool{}
	for _, e := range c.Exec.Allow {
		if !execmatch.IsPattern(e) && !strings.Contains(e, "/") {
			lifted[toolOf(execmatch.Word(e))] = true
		}
	}
	shadowed := map[string]bool{}
	for _, en := range ec.Entries {
		p := en.Pattern
		if p.List != execmatch.ListAllow {
			continue
		}
		if grant, ok := ec.Unconstrained[p.Tool]; ok && !shadowed[p.Tool] {
			shadowed[p.Tool] = true
			k.ds.warnf(en.Pos, CodeExecRuleCoverage, "exec.allow %q constrains %s, which %s grants implicitly: it keeps any arguments, and this entry constrains nothing", p.Entry, p.Tool, grant).
				fix("drop the entry, or deny the subcommands %s must not run", p.Tool)
		}
		if lifted[p.Tool] {
			k.ds.warnf(en.Pos, CodeRedundantRule, "exec.allow %q is redundant: the bare entry %s admits any %s invocation", p.Entry, p.Tool, p.Tool).
				fix("drop the bare entry to constrain %s, or drop this one", p.Tool)
		}
		if len(p.Opts) > 0 {
			k.ds.warnf(en.Pos, CodeExecRuleCoverage, "exec.allow %q names options: they are required, not a whitelist (%s)", p.Entry, p.Reading()).
				fix("to forbid an option, deny it: exec.deny: [%s]", p.Tool+" "+strings.Join(p.Path, " ")+" <option>")
		}
	}
	if len(c.Exec.Ask) > 0 {
		k.ds.warnf(k.pos("exec.ask"), CodeUnenforced, "exec.ask is reserved: every match is refused at every tier (completion_unsupported), until ADR 0044 gives a list floor a completion").
			fix("move the entries to exec.deny to say what happens, or to exec.allow to admit them")
	}
	if !ec.HasRules() {
		return
	}
	// Where the core-tool name rule is the only command rule, the two lines below say what the run does and nothing a
	// person can change by editing a rule, so they are notes.
	names := ec.OnlyCoreToolNames()
	rules := "command rules"
	if names {
		rules = "the core-tool name rule"
	}
	if slices.Contains(k.rt.Reach, backend.TierLandlock) {
		// Every image's #! line is read in a run with command rules (ADR 0048 (3)), and an unprivileged tier-1
		// supervisor reads as the agent's user.
		d := k.ds.warnf(k.pos("exec"), CodeExecRuleCoverage, "%s read every image's #! line: at tier landlock, run unprivileged, the supervisor reads as the agent's user, so every exec of an image that user cannot read (an execute-only file, such as RHEL's sudo, mode 4111) is refused image-unreadable with EACCES, even an image no rule names (ADR 0048 R13); a supervisor running as root (sudo tego run, tiers cgroup and bpflsm) reads every image on a local file system, but an NFS export with root_squash serves it as the anonymous user and a FUSE mount without allow_other or allow_root refuses it", rules).ofLevel()
		if names {
			d.plainNote()
		} else {
			d.fixByLevels("make such images readable by the agent's user, or run at a root tier", "make such images readable by the agent's user")
		}
		d.only(backend.TierLandlock)
	}
	why := map[backend.Tier]string{
		backend.TierLandlock: "argv is copied: the supervisor decides on its copy, and the kernel copies argv again after an allow",
		backend.TierCgroup: "argv is copied unless the decision plane pins the run's execs (where doctor's exec pin " +
			"cell, plane.exec_pin, passed in the plane's mode); on the fanotify fallback an allow is a copied fact",
		backend.TierBPFLSM: "argv is copied unless the plane pins the run's execs (where doctor's exec pin cell, " +
			"plane.exec_pin, passed in the plane's mode)",
	}
	for _, t := range k.rt.Reach {
		w, ok := why[t]
		if !ok {
			continue
		}
		if names {
			d := k.ds.warnf(k.pos("exec"), CodeUnenforced, "best effort (%s): the core-tool name rule is best effort here: %s; a refusal is exact, an allow is recorded in run_start best_effort and never counted as enforced (ADR 0048 (6))", BestEffortExecRules, w).ofLevel()
			d.plainNote()
			d.only(t)
			continue
		}
		k.ds.warnf(k.pos("exec"), CodeUnenforced, "best effort (%s): %s; a refusal is exact, an allow is recorded in run_start best_effort and never counted as enforced (ADR 0048 (6))", BestEffortExecRules, w).
			fix("bound effects with fs and net rules: command rules are launch rules").ofLevel().only(t)
	}
}

// dispatcherStat reads a dispatcher file's folder for dispatcherFile; tests stand in root's ownership.
var dispatcherStat = syscall.Lstat

// dispatcherFile reports whether res, a ruled command's resolved file of one link whose stat is st, is a multi-call
// dispatcher whose way of choosing its program the matcher reads whole, so the file may be decided by name instead of
// by its identity (ADR 0174, the multi-call amendment of ADR 0048 (2)). On NixOS the core tools are one coreutils file
// under symlink names, and on a busybox system one busybox file: each has one link, so interpretation 2 read every exec
// of it as the ruled tool, and exec.deny [rm] refused ls.
//
// Deciding by name is sound only for a program that picks its applet from nothing but names the matcher reads, so the
// file must be, by its content (dispatcherKind), GNU's single-binary coreutils or BusyBox, named as one, and owned with
// its folder by uid 0 with no group or other write bit. GNU's coreutils.c takes the program from argv[0]'s last component;
// how it treats a name it has no program for (argv[1] and --coreutils-prog[-shebang]= read for every such name, or only
// for one ending in coreutils; a leading "-" dropped or not) is not established here, and nothing below depends on it: a
// file named coreutils is always read as carrying the dispatch "coreutils <argv[1]>" too, so a deny of one applet covers
// either reading. BusyBox's appletlib.c takes argv[0]'s basename with one leading "-"
// dropped, and argv[1] after a name starting "busybox", else "applet not found"; neither reads a link. Not recognised,
// and so kept on the identity reading (a deny of one applet refuses the whole file, the safe answer): uutils, whose
// 0.13.0 takes its utility from the text of a link at argv[0]'s path in some starts (measured: a link to a link beat
// deny: [rm] on NixOS, round sixteen), toybox, whose main.c readlinks argv[0], and any file whose content says neither.
//
// Root owns the file and its folder, so neither its name nor its bytes change under the run. Who chose them is another
// question: on NixOS any user the Nix daemon serves may put a root-owned file named coreutils into the store, with any
// bytes, including GNU's markers; a file that claims to be GNU's while choosing its applet another way is a hostile
// package, and a PATH that leads a denied name to it is the same trust as choosing PATH, which could as well lead an
// allowed name to any program: an attacker who controls PATH or the package gains nothing a contract defends.
func dispatcherFile(res string, st *syscall.Stat_t) bool {
	if !multicallDispatcher(filepath.Base(res)) {
		return false
	}
	// The file's own owner and mode are read again through the seam, from its resolved path: st is the caller's stat,
	// whose (dev, ino) the seam's must match.
	var fst, dst syscall.Stat_t
	if dispatcherStat(res, &fst) != nil || fst.Dev != st.Dev || fst.Ino != st.Ino || fst.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		fst.Uid != 0 || fst.Mode&0o022 != 0 ||
		dispatcherStat(filepath.Dir(res), &dst) != nil || dst.Mode&syscall.S_IFMT != syscall.S_IFDIR || dst.Uid != 0 || dst.Mode&0o022 != 0 {
		return false
	}
	kind := dispatcherKind(res, &fst)
	name := filepath.Base(res)
	return kind == "gnu" && name == "coreutils" || kind == "busybox" && strings.HasPrefix(name, "busybox")
}

// maxDispatcherFile bounds the read of a dispatcher file at compile: GNU's single binary and BusyBox are a few MiB. A
// larger file, or one that cannot be read, is not recognised, and keeps the identity reading (fail closed).
var maxDispatcherFile int64 = 32 << 20

// dispatcherRead reads a dispatcher file for dispatcherKind; tests count the reads.
var dispatcherRead = readSmallErr

// dispatcherCacheMax bounds dispatcherKinds; past it a file is still recognised, only not remembered.
const dispatcherCacheMax = 64

// dispatcherKinds remembers dispatcherKind's answer per file for the life of this process: a compile, which asks once
// per ruled entry that resolves to the file (twice for a deny or ask entry), and a run, whose supervisor asks again for
// each new live block set inside its exec decision. A file is read at most once while it stays the same file: the key
// is its device and inode with its size, mtime and ctime, so a replaced or rewritten file is read again. The files asked
// about are root's with no group or other write bit (dispatcherFile), and a run keeps the programs it started with.
var dispatcherKinds = struct {
	sync.Mutex
	m map[dispatcherKey]dispatcherFacts
}{m: map[dispatcherKey]dispatcherFacts{}}

// dispatcherFacts are what one read of a file says: its kind (dispatcherKind) and, for the Rust core tools, the upstream
// version the file's package note names (uutilsBuild).
type dispatcherFacts struct{ kind, build string }

// dispatcherKey is one version of one file.
type dispatcherKey struct {
	dev, ino, size   uint64
	mtimeNs, ctimeNs int64
}

// dispatcherKind recognises a multi-call file by strings its source compiles in (read 2026-12-09): "gnu" for GNU's
// coreutils.c ("--coreutils-prog-shebang=", "unknown program" and "Execute the PROGRAM_NAME built-in program"),
// "busybox" for BusyBox's appletlib.c ("applet not found" and "BusyBox is copyrighted by many authors"); "" for anything
// else, for any file that also holds uutils' own crate names ("uucore", "uutils"), which a Rust build of the core tools
// links in, and for a file that cannot be read or is larger than maxDispatcherFile. A renamed or look-alike file does not
// hold these strings by accident. st is the file's stat, whose identity keys dispatcherKinds.
func dispatcherKind(res string, st *syscall.Stat_t) string { return dispatcherFactsOf(res, st).kind }

// uutilsBuild is the upstream version the package note of a file recognised as the Rust core tools names ("" for none),
// from the same read as its kind.
func uutilsBuild(res string, st *syscall.Stat_t) string { return dispatcherFactsOf(res, st).build }

// dispatcherFactsOf is the one read of a file dispatcherKind and uutilsBuild answer from, remembered in dispatcherKinds.
func dispatcherFactsOf(res string, st *syscall.Stat_t) dispatcherFacts {
	key := dispatcherKey{dev: uint64(st.Dev), ino: st.Ino, size: uint64(st.Size), //nolint:unconvert,gosec // Dev is not uint64 everywhere; a size is never negative
		mtimeNs: st.Mtim.Nano(), ctimeNs: st.Ctim.Nano()}
	dispatcherKinds.Lock()
	facts, ok := dispatcherKinds.m[key]
	dispatcherKinds.Unlock()
	if ok {
		return facts
	}
	// The read is made outside the lock, so a first miss inside the supervisor's live-block decision holds no other
	// decision while it reads up to maxDispatcherFile: two first askers may both read the file once, and agree.
	facts = readDispatcherFacts(res)
	dispatcherKinds.Lock()
	if len(dispatcherKinds.m) < dispatcherCacheMax {
		dispatcherKinds.m[key] = facts
	}
	dispatcherKinds.Unlock()
	return facts
}

// readDispatcherFacts is dispatcherFactsOf's read of the file, with no memory.
func readDispatcherFacts(res string) dispatcherFacts {
	b, err := dispatcherRead(res, maxDispatcherFile, false)
	if err != nil {
		return dispatcherFacts{}
	}
	kind := dispatcherKindOf(b)
	if kind == kindUutils || kind == kindUutilsChecked {
		return dispatcherFacts{kind: kind, build: packageNoteVersion(b, "rust-coreutils")}
	}
	return dispatcherFacts{kind: kind}
}

// dispatcherKindOf is the kind dispatcherKind answers for a file's bytes.
func dispatcherKindOf(b []byte) string {
	// The Rust core tools: uutils' own crate (uucore) and the multi-call format string every version read prints in its
	// usage and --version. Ubuntu's build adds a check that the name a start chose is the name of the link the kernel
	// walked, and exits on a mismatch (its patch, in all three Ubuntu packages read, holds both strings).
	if bytes.Contains(b, []byte("uucore")) {
		switch {
		case !bytes.Contains(b, []byte("(multi-call binary)")):
			return ""
		case bytes.Contains(b, []byte("Security violation: Requested utility")) && bytes.Contains(b, []byte("does not match executable name")):
			return kindUutilsChecked
		}
		return kindUutils
	}
	if bytes.Contains(b, []byte("uutils")) {
		return ""
	}
	switch {
	case bytes.Contains(b, []byte("--coreutils-prog-shebang=")) && bytes.Contains(b, []byte("unknown program")) &&
		bytes.Contains(b, []byte("Execute the PROGRAM_NAME built-in program")):
		return "gnu"
	case bytes.Contains(b, []byte("applet not found")) && bytes.Contains(b, []byte("BusyBox is copyrighted by many authors")):
		return "busybox"
	}
	return ""
}

// The kinds dispatcherKind answers besides "gnu" and "busybox": the Rust core tools (uutils) recognised by content, and
// Ubuntu's build of them, which checks a start's name against the walked link's. Neither is decided by name alone by
// dispatcherFile; they choose the words of the notes.
const (
	kindUutils        = "uutils"
	kindUutilsChecked = "uutils-checked"
)

// uutilsPackagedDirs are folders a distribution installs the Rust core tools' names in beside GNU's (Ubuntu's
// rust-coreutils); a variable for the tests.
var uutilsPackagedDirs = []string{"/usr/lib/cargo/bin/coreutils"}

// besideEntry is a deny or ask entry whose name leads to another file while the Rust core tools hold that tool too;
// checked when that file is Ubuntu's build, which checks a start's name against the walked link's.
type besideEntry struct {
	entry, file string
	checked     bool
	// names is how many names root links the file under in its folder (execmatch.UutilsFile.Names).
	names int
}

// keepIdentity adds tool to the ruled tools a file's identity carries (execIdentities: every one is kept, and the
// strictest decides), and returns more, made when it was nil.
func keepIdentity(ids map[execmatch.ID]string, more map[execmatch.ID][]string, id execmatch.ID, tool string) map[execmatch.ID][]string {
	switch first, ok := ids[id]; {
	case !ok:
		ids[id] = tool
	case first != tool && !slices.Contains(more[id], tool):
		if more == nil {
			more = map[execmatch.ID][]string{}
		}
		more[id] = append(more[id], tool)
	}
	return more
}

// uutilsBeside is the Rust core tools' file that also holds tool, when path, where the entry's name leads, is another
// file or nothing ("", the name leads nowhere): a root-owned file recognised by content, reached as tool or as
// uutils-<tool> in one of the run's PATH folders or a packaged folder, or, for a key of a build read, by any name of a
// packaged folder or as coreutils on the run's PATH (Ubuntu's file holds kill, hostname, more, uptime and b3sum with no
// link of their own); with whether it is Ubuntu's checked build, and its identity. "" for none. place is where a name
// leads (compiler.place in a compile).
func uutilsBeside(path, tool string, dirs []string, place func(string) string) (string, bool, execmatch.ID, execmatch.UutilsFile) {
	var own syscall.Stat_t
	ownRes := ""
	if path != "" {
		ownRes = place(path)
	}
	hasOwn := ownRes != "" && syscall.Stat(ownRes, &own) == nil
	if path != "" && !hasOwn {
		return "", false, execmatch.ID{}, execmatch.UutilsFile{}
	}
	for _, cand := range uutilsCandidates(tool, dirs) {
		res := place(cand)
		var st, fst, dst syscall.Stat_t
		if res == "" || syscall.Stat(res, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || hasOwn && st.Dev == own.Dev && st.Ino == own.Ino ||
			!mayBeRustTools(res, &st) {
			continue
		}
		if dispatcherStat(res, &fst) != nil || fst.Dev != st.Dev || fst.Ino != st.Ino || fst.Uid != 0 || fst.Mode&0o022 != 0 ||
			dispatcherStat(filepath.Dir(res), &dst) != nil || dst.Uid != 0 || dst.Mode&0o022 != 0 {
			continue
		}
		kind := dispatcherKind(res, &st)
		if kind != kindUutils && kind != kindUutilsChecked {
			continue
		}
		if hasOwn && mayBeRustTools(ownRes, &own) && rustTools(ownRes, &own) {
			return "", false, execmatch.ID{}, execmatch.UutilsFile{} // the name leads to the Rust core tools themselves: the entry's own note speaks for it
		}
		u, _ := recogniseUutils(res, &st)
		return res, kind == kindUutilsChecked, execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino}, u //nolint:unconvert // Dev's type differs by platform
	}
	return "", false, execmatch.ID{}, execmatch.UutilsFile{}
}

// recognisedUutils keeps a file recognised as the Rust core tools by its identity, with every name root links it under in
// each folder it was found through (the packaged folder's links, /usr/bin's names of the same file).
func (k *compiler) recognisedUutils(id execmatch.ID, u execmatch.UutilsFile) {
	if k.uutils == nil {
		k.uutils = map[execmatch.ID]execmatch.UutilsFile{}
	}
	for _, n := range k.uutils[id].Names {
		if !slices.Contains(u.Names, n) {
			u.Names = append(u.Names, n)
		}
	}
	k.uutils[id] = u
}

// uutilsCandidates are the paths uutilsBeside tries, in order: tool and uutils-<tool> in each of dirs and the packaged
// folders; then, for a key of a build read, every name of a packaged folder (the package's own links, so the file is
// recognised with that folder's names) and coreutils in each of dirs.
func uutilsCandidates(tool string, dirs []string) []string {
	var out []string
	for _, d := range append(slices.Clone(dirs), uutilsPackagedDirs...) {
		if filepath.IsAbs(d) {
			out = append(out, filepath.Join(d, tool), filepath.Join(d, "uutils-"+tool))
		}
	}
	if r := rows.Builtin().Lookup("coreutils"); r == nil || !slices.Contains(r.Keys, tool) {
		return out
	}
	for _, d := range uutilsPackagedDirs {
		if entries, _, err := listDir(d, maxDirEntries); err == nil {
			for _, e := range entries {
				out = append(out, filepath.Join(d, e.Name()))
			}
		}
	}
	for _, d := range dirs {
		if filepath.IsAbs(d) {
			out = append(out, filepath.Join(d, "coreutils"))
		}
	}
	return out
}

// recogniseUutils reports whether the file res (stat st) is the Rust core tools as the matcher reads them (ADR 0174 D17):
// by its content (uutils' own markers, dispatcherKind), root's, in a folder root owns, with no group or other write bit,
// so neither its bytes nor its names change under a run. The names root links it under in its own folder are the tools
// it holds (L); a folder that cannot be listed leaves none, and every start of the file is then read as every ruled tool.
// A file of one name outside the store whose name does not end coreutils is never read (mayBeRustTools).
func recogniseUutils(res string, st *syscall.Stat_t) (execmatch.UutilsFile, bool) {
	if !mayBeRustTools(res, st) {
		return execmatch.UutilsFile{}, false
	}
	var fst, dst syscall.Stat_t
	if dispatcherStat(res, &fst) != nil || fst.Dev != st.Dev || fst.Ino != st.Ino || fst.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		fst.Uid != 0 || fst.Mode&0o022 != 0 ||
		dispatcherStat(filepath.Dir(res), &dst) != nil || dst.Mode&syscall.S_IFMT != syscall.S_IFDIR || dst.Uid != 0 || dst.Mode&0o022 != 0 {
		return execmatch.UutilsFile{}, false
	}
	kind := dispatcherKind(res, &fst)
	if kind != kindUutils && kind != kindUutilsChecked {
		return execmatch.UutilsFile{}, false
	}
	return execmatch.UutilsFile{Checked: kind == kindUutilsChecked, Build: uutilsBuild(res, &fst), Names: sameFileNames(filepath.Dir(res), st)}, true
}

// sameFileNames lists the names in dir that reach the inode st (a link or a symlink of root's), at most maxDirEntries
// entries read; nil when the folder cannot be listed.
func sameFileNames(dir string, st *syscall.Stat_t) []string {
	entries, _, err := listDir(dir, maxDirEntries)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		var l, s syscall.Stat_t
		p := filepath.Join(dir, e.Name())
		if dispatcherStat(p, &l) != nil || l.Uid != 0 || syscall.Stat(p, &s) != nil || s.Dev != st.Dev || s.Ino != st.Ino {
			continue
		}
		names = append(names, e.Name())
	}
	return names
}

// mayBeRustTools reports, from a stat alone, whether a file is worth reading for the Rust core tools' markers: several
// names (Ubuntu's hard links; on an optimised Nix store every file has two, so there each such file is read once, and
// cached), or a name ending coreutils (nixpkgs' uutils-coreutils, coreutils). A one-name file of another name is never
// read.
func mayBeRustTools(res string, st *syscall.Stat_t) bool {
	return st.Nlink > 1 || strings.HasSuffix(filepath.Base(res), "coreutils")
}

// rustTools reports whether dispatcherKind recognises the file as the Rust core tools, with or without Ubuntu's check.
func rustTools(res string, st *syscall.Stat_t) bool {
	k := dispatcherKind(res, st)
	return k == kindUutils || k == kindUutilsChecked
}

// uutilsBesideNote says, once for each kind of build found, what deny and ask entries whose names lead to other files
// (GNU's) cover of the Rust core tools installed beside them: the file is read as their own would be, by every name it
// runs the tool under and as the tool for a start whose names pick none (ADR 0174 D17); its other tools keep running.
func (k *compiler) uutilsBesideNote(beside []besideEntry) {
	for _, checked := range []bool{true, false} {
		var entries []string
		file, listed := "", false
		for _, b := range beside {
			if b.checked == checked {
				entries, file, listed = append(entries, b.entry), b.file, listed || b.names > 0
			}
		}
		if len(entries) == 0 {
			continue
		}
		built := "a build that can take the tool it runs from the text of a link or from argv[1]"
		if checked {
			built = "built with Ubuntu's check that a start's name is the name of the link it went through"
		}
		if !listed {
			k.ds.warnf(k.pos("exec"), CodeExecMulticall, "%s: the Rust core tools are also installed (%s), %s, but Tego could not list the names that "+
				"file is installed under, so every start of it is read as every core tool these entries name, as one program",
				strings.Join(entries, ", "), file, built).fix("run tego rules check where that folder can be read")
			continue
		}
		k.ds.warnf(k.pos("exec"), CodeExecMulticall, "%s: the Rust core tools are also installed (%s), %s, and these entries cover a start of that "+
			"file as their tool too, by every name that file runs it under and for a start whose names pick no tool (a link named x, /dev/fd/3, a "+
			"script whose own name is no tool); its other tools keep running", strings.Join(entries, ", "), file, built).info()
	}
}

// severalNamesOffStore reports a file with more than one hard link outside the Nix store: ADR 0048 (2) reads it as a
// program that may pick what it runs from its name and decides it by the command's name (the Rust core tools on Ubuntu,
// one file of over a hundred links; bzip2's names; perl's). In the store a second link is the optimiser's
// (/nix/store/.links), not a name of the program, so the link count is not consulted there.
func severalNamesOffStore(res string, st *syscall.Stat_t) bool {
	return st.Nlink > 1 && !UnderStore(wrapperStore, res)
}

// dispatcherGroup is the deny and ask entries whose commands lead to one file that may be a multi-call program: one
// note is written for the file, naming every such entry (a deny and an ask on two names of one file were two notes, or
// three with a second deny).
type dispatcherGroup struct {
	res    string
	st     syscall.Stat_t
	byName bool // decided by the command's name (several names off the store), else the whole file
	// checked is a by-name file recognised as Ubuntu's build of the Rust core tools, which exits when a start's name is
	// not the walked link's: its note says what the entries cover and names no link's text.
	checked bool
	// uutils is a file recognised as the Rust core tools (recogniseUutils), read by the names a start could run under;
	// names is how many names root links it under in its folder.
	uutils bool
	names  int
	pats   []*execmatch.Pattern
}

// unrecognisedDispatcher adds a deny or ask entry whose command resolves to a file that may be a multi-call program
// (more than one name, or named as a dispatcher) and that dispatcherFile does not recognise as GNU's coreutils or
// BusyBox to its file's group in groups; noteDispatchers writes the notes (ADR 0174, the multi-call amendment). Outside
// the Nix store, with several names, the file is decided by name, and a warning says what can pass; otherwise the file
// keeps the identity reading, and a note says the entry covers every start of it.
func (k *compiler) unrecognisedDispatcher(path string, p *execmatch.Pattern, groups *[]*dispatcherGroup) {
	res := k.place(path)
	var st syscall.Stat_t
	if res == "" || syscall.Stat(res, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || p.Row != nil && p.Row.Multicall {
		return
	}
	if st.Nlink == 1 && !multicallDispatcher(filepath.Base(res)) || dispatcherFile(res, &st) {
		return
	}
	if u, ok := recogniseUutils(res, &st); ok {
		for _, g := range *groups {
			if g.st.Dev == st.Dev && g.st.Ino == st.Ino && g.uutils {
				g.pats = append(g.pats, p)
				return
			}
		}
		*groups = append(*groups, &dispatcherGroup{res: res, st: st, byName: true, checked: u.Checked, uutils: true, names: len(u.Names), pats: []*execmatch.Pattern{p}})
		return
	}
	byName := severalNamesOffStore(res, &st)
	checked := false
	// GNU's coreutils and BusyBox pick what they run from argv[0]'s last name or their own option, never a link's
	// text, so a deny of one of their names holds under hard-link names too (a single-binary image): no warning.
	if byName {
		kind := dispatcherKind(res, &st)
		if kind == "gnu" || kind == "busybox" {
			return
		}
		checked = kind == kindUutilsChecked
	}
	for _, g := range *groups {
		if g.st.Dev == st.Dev && g.st.Ino == st.Ino && g.byName == byName { // one file, whatever name led to it
			g.pats = append(g.pats, p)
			return
		}
	}
	*groups = append(*groups, &dispatcherGroup{res: res, st: st, byName: byName, checked: checked, pats: []*execmatch.Pattern{p}})
}

// coreTools is the set of names the matcher's multi-call row lists (execmatch.Rows.MulticallApplets): the core tools. A
// file that has one of them among its names (or is named coreutils) is read as core tools, and only then do the notes
// speak of uutils, toybox and GNU's core tools.
var coreTools = sync.OnceValue(func() map[string]bool {
	set := map[string]bool{}
	for _, n := range rows.Builtin().MulticallApplets() {
		set[n] = true
	}
	return set
})

// looksLikeCoreTools reports whether a file reached by these commands is the core tools: it is named coreutils, or one
// of the commands is a core tool's name.
func looksLikeCoreTools(res string, pats []*execmatch.Pattern) bool {
	if filepath.Base(res) == "coreutils" {
		return true
	}
	for _, p := range pats {
		if coreTools()[p.Tool] {
			return true
		}
	}
	return false
}

// noteDispatchers writes one exec-multicall note for each file in groups.
func (k *compiler) noteDispatchers(groups []*dispatcherGroup) {
	for _, g := range groups {
		core := looksLikeCoreTools(g.res, g.pats)
		var entries, tools, verbs, acts []string
		toolsOf := map[string][]string{} // each entry's own tools, so a verb stands beside the tool it is for
		for _, p := range g.pats {
			e := fmt.Sprintf("exec.%s %q", p.List, p.Entry)
			if !slices.Contains(entries, e) {
				entries = append(entries, e)
			}
			if !slices.Contains(tools, p.Tool) {
				tools = append(tools, p.Tool)
			}
			if !slices.Contains(toolsOf[e], p.Tool) {
				toolsOf[e] = append(toolsOf[e], p.Tool)
			}
			verb := "refuses"
			if p.List == execmatch.ListAsk {
				verb = "asks for"
			}
			if !slices.Contains(verbs, verb) {
				verbs = append(verbs, verb)
			}
		}
		for _, e := range entries {
			verb := "refuses"
			if strings.HasPrefix(e, "exec.ask ") {
				verb = "asks for"
			}
			acts = append(acts, e+" "+verb+" "+joinWords(toolsOf[e]))
		}
		many := len(entries) > 1
		who, resolves := entries[0]+": "+g.pats[0].Command+" resolves", "this entry"
		if many {
			cmds := make([]string, 0, len(g.pats))
			for _, p := range g.pats {
				if !slices.Contains(cmds, p.Command) {
					cmds = append(cmds, p.Command)
				}
			}
			who, resolves = joinWords(entries)+": "+joinWords(cmds)+" resolve", "these entries"
		}
		pos := k.pos("exec")
		if g.uutils {
			what := fmt.Sprintf("%s %s %s", resolves, joinWords(verbs), joinWords(tools))
			if many {
				what = joinWords(acts)
			}
			if g.names == 0 {
				k.ds.warnf(pos, CodeExecMulticall, "%s to %s, the Rust core tools as one program, but Tego could not list the names that file is installed "+
					"under, so every start of it is read as every core tool a deny or ask entry names, as one program", who, g.res).
					fix("run tego rules check where that folder can be read")
				continue
			}
			built := fmt.Sprintf("%d names", g.names)
			if g.checked {
				built += ", built with Ubuntu's check that a start's name is the name of the link it went through"
			}
			k.ds.warnf(pos, CodeExecMulticall, "%s to %s, the Rust core tools as one program (%s): %s by every name that file runs it under, and "+
				"reads a start whose names pick no tool (a link named x, /dev/fd/3, a script whose own name is no tool) as %s too; its other tools "+
				"keep running", who, g.res, built, what, joinWords(tools)).info()
			continue
		}
		if g.byName && g.checked {
			// Ubuntu's build exits when the name a start chose is not the walked link's, so the name Tego reads is the one
			// it runs; a name that is no tool of it runs its first argument, which the matcher reads too.
			what := fmt.Sprintf("%s %s %s", resolves, joinWords(verbs), joinWords(tools))
			if many {
				what = joinWords(acts) // which entry does what, not "refuses and asks for rm and cat"
			}
			k.ds.warnf(pos, CodeExecMulticall, "%s to %s, the Rust core tools as one program with %d names (hard links), built with Ubuntu's "+
				"check that a start's name is the name of the link it went through: %s under each name of that file that runs it, a "+
				"prefixed name and a name that is no tool of it included", who, g.res, g.st.Nlink, what).info()
			continue
		}
		if g.byName {
			// The tools are named in the sentence by the verb that each entry has.
			what := fmt.Sprintf("%s %s %s by name", resolves, joinWords(verbs), joinWords(tools))
			through := fmt.Sprintf("a start arranged through a link whose text names %s can pass", joinWords(tools))
			measured := ""
			fix := "for a deny that holds, deny every name of that file"
			if core {
				measured = " (measured with a copy of the Rust core tools)"
				fix += ", or use GNU's core tools"
			}
			if many {
				what = fmt.Sprintf("%s decide by name (%s)", resolves, joinWords(tools))
			}
			k.ds.warnf(pos, CodeExecMulticall, "%s to %s, a program with %d names (hard links), and Tego does not know how it "+
				"chooses what to run: %s, and %s%s", who, g.res, g.st.Nlink, what, through, measured).fix("%s", fix)
			continue
		}
		each := "this entry"
		if many {
			each = "each entry"
		}
		file := "a file"
		if g.st.Nlink > 1 {
			file = fmt.Sprintf("a file with %d names (hard links)", g.st.Nlink)
		}
		why := "a multi-call program can take it from the text of a link, which no start shows"
		fix := "do not deny part of that file: deny all of it or none of it, or allow the file whole"
		known := ""
		if core {
			known = ", which Tego does not recognise as GNU's coreutils or BusyBox"
			why = "uutils and toybox can take it from the text of a link, which no start shows"
			fix = "do not deny part of that file: deny all of it or none of it, or use GNU's core tools, or allow the file whole"
		}
		k.ds.warnf(pos, CodeExecMulticall, "%s to %s, %s that may run many programs%s: Tego cannot tell how it chooses what to run (%s), "+
			"so %s covers every start of that file, not only %s", who, g.res, file, known, why, each, joinWords(tools)).
			fix("%s", fix).info()
	}
}

// joinWords lists words as a sentence does: a, b and c.
func joinWords(w []string) string {
	if len(w) < 2 {
		return strings.Join(w, "")
	}
	return strings.Join(w[:len(w)-1], ", ") + " and " + w[len(w)-1]
}
