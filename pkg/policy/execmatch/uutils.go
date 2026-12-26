// SPDX-License-Identifier: AGPL-3.0-only

package execmatch

import (
	"slices"
	"strings"
)

// The Rust core tools (uutils) decided by every name a start could run under (ADR 0174 D17).
//
// A file compile recognised as the Rust core tools by its content (UutilsFile, IndexOptions.Uutils) is read here, by its
// (dev, ino), and not by whole-file identity and not by the name it was walked under. Every uutils version read picks the
// tool a start runs from a program name: the file stem of AT_EXECFN or of argv[0], or of the executable's own name. A start
// is read under every name it could run under in the builds that ship (uutilsStartOf). When they all pick a tool, the
// start is those tools and their deny and ask entries decide it. When one of them picks no tool, the program may fall back
// on argv[1] (0.2.x), on the text of a link (0.13.0) or on the executable's name (main), so the start is read as every
// ruled tool of the file, once with argv[1:] and once with argv[2:]: it refuses wherever the rule cannot say.
//
// No reading relies on a build's own check of the name (Ubuntu's build exits when the name a start chose is not the walked
// link's): a start is decided by its names whatever the build checks. Every start of a file that holds a ruled tool is
// guarded, admitted or not, so where the kernel holds the exec pin the names it was decided under are the ones it runs
// under.

// UutilsFile is what compile found of a file it recognised as the Rust core tools: root's, in a folder root owns, holding
// uutils' own markers.
type UutilsFile struct {
	// Checked is Ubuntu's build (0.2.2 on 25.10, 0.10.0 on 26.04, 0.12.0), which exits when the name a start chose is not
	// the name of the link the kernel walked. The rule reads it for the builds' program-path order, not for the check.
	Checked bool
	// Build is the upstream version the file's own package note names ("0.10.0" of rust-coreutils 0.10.0-1ubuntu2), ""
	// when it names none. On Ubuntu's build it says whether the reading of a #! script's own name is one that was read
	// (uutilsSuffixBuilds).
	Build string
	// Names are the names in the file's own folder that reach the same inode (the links and symlinks root made), read as
	// the tools the build holds (L) and as the names the file is linked under.
	Names []string
}

// uutilsSuffixBuilds are the versions of Ubuntu's build whose reading of a #! script's own name was read: 0.2.2 does not
// read it, and 0.10.0 and 0.12.0 take the longest key it ends with and exit on a name that ends with none (0.12.0 read
// from Ubuntu's patch context only). Any other version, or a file whose version is not known, reads the script's name by
// the full rule: 0.13.0 takes a link's text for a name that picks no tool.
var uutilsSuffixBuilds = map[string]bool{"0.2.2": true, "0.10.0": true, "0.12.0": true}

// ScriptNameBySuffix reports whether the file reads a #! script's own name by the suffix rule (uutilsName): Ubuntu's
// build of a version read. Any other build reads that name as it reads every name.
func (f UutilsFile) ScriptNameBySuffix() bool { return f.Checked && uutilsSuffixBuilds[f.Build] }

// uutilsFile is UutilsFile as the index reads it.
type uutilsFile struct {
	checked bool
	// scriptSuffix says a #! script's own name is read by the suffix rule (uutilsName): Ubuntu's build of a version read.
	scriptSuffix bool
	// names are the folder's names for the inode; tools (L) are the keys among them.
	names, tools map[string]bool
	// any is a file known only by the name of an unlinked image: every key stands for a tool of it.
	any bool
	// allow are the tools the grants of a constrained file named (uutilsAllowed); nil for a file no allow constrains.
	allow map[string]bool
}

// initUutils indexes the recognised files, the keys of every build read, and the tools each constrained file's grants
// named. A constrained file compile did not describe has no linked name, and a row set without the coreutils row has
// no key: every start of such a file is refused. Without that row no deny or ask reading is made, as before.
func (ix *Index) initUutils(files map[ID]UutilsFile, granted map[ID][]string) {
	if ix.mc == nil && len(granted) == 0 || len(files)+len(granted) == 0 {
		return
	}
	var keys []string
	if ix.mc != nil {
		keys = ix.mc.Keys
		if len(keys) == 0 {
			keys = append(slices.Clone(ix.mc.Applets), ix.mc.LinkNames...)
		}
	}
	ix.uuKeys = make(map[string]bool, len(keys))
	for _, k := range keys {
		ix.uuKeys[k] = true
		ix.uuLongest = max(ix.uuLongest, len(k))
	}
	ix.mcNameSet = make(map[string]bool, len(ix.mcNames))
	for _, n := range ix.mcNames {
		ix.mcNameSet[n] = true
	}
	ix.uu = make(map[ID]*uutilsFile, len(files))
	for id, f := range files {
		u := &uutilsFile{checked: f.Checked, scriptSuffix: f.ScriptNameBySuffix(), names: map[string]bool{}, tools: map[string]bool{}}
		for _, n := range f.Names {
			u.names[n] = true
			if k, ok := ix.uutilsKey(programStem(n)); ok {
				u.tools[k] = true
			}
		}
		ix.uu[id] = u
	}
	ix.uuAny = &uutilsFile{names: map[string]bool{}, tools: ix.uuKeys, any: true}
	for id, tools := range granted {
		u := ix.uu[id]
		if u == nil {
			u = &uutilsFile{names: map[string]bool{}, tools: map[string]bool{}}
			ix.uu[id] = u
		}
		u.allow = make(map[string]bool, len(tools))
		for _, t := range tools {
			u.allow[t] = true
		}
		// An unlinked old copy is a start of a constrained file that no grant names.
		ix.uuAny.allow = map[string]bool{}
		ix.uuConstrained = true
	}
}

// uutilsSeparator reports whether b may end the prefix before a key in a program name: an ASCII byte that is neither a
// letter nor a digit. Rust's is_alphanumeric is Unicode's, so a byte of a non-ASCII character is no separator.
func uutilsSeparator(b byte) bool {
	return b < 0x80 && !('a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' || '0' <= b && b <= '9')
}

// uutilsKey is the key a stem runs: the longest key it ends with, when that is the whole stem or follows a separator.
// A stem that ends with a key but with no separator before it runs that key in 0.10.0 and later and argv[1]'s in 0.2.x
// (farm, xls), so it is unresolved. ok is false for it and for a stem that ends with no key.
func (ix *Index) uutilsKey(stem string) (string, bool) {
	for i := max(0, len(stem)-ix.uuLongest); i < len(stem); i++ {
		if !ix.uuKeys[stem[i:]] {
			continue
		}
		if i == 0 || uutilsSeparator(stem[i-1]) {
			return stem[i:], true
		}
		return "", false
	}
	return "", false
}

// uutilsKind is what a program name's stem picks.
type uutilsKind uint8

const (
	// uutilsNone: it picks no tool the file is known to hold.
	uutilsNone uutilsKind = iota
	// uutilsTool: it picks one tool.
	uutilsTool
	// uutilsDispatch: it picks the tool argv[1] names (a name ending utils or box).
	uutilsDispatch
)

// uutilsResolve is what the file does under a program name's stem, and the tool for uutilsTool.
func (ix *Index) uutilsResolve(stem string, f *uutilsFile) (uutilsKind, string) {
	if stem == "" {
		return uutilsNone, ""
	}
	if ix.uutilsDispatches(stem) {
		return uutilsDispatch, ""
	}
	if k, ok := ix.uutilsKey(stem); ok && f.tools[k] {
		return uutilsTool, k
	}
	return uutilsNone, ""
}

// uutilsDispatches reports whether a stem ends with one of the endings under which uutils runs the tool argv[1] names.
func (ix *Index) uutilsDispatches(stem string) bool {
	if ix.mc == nil {
		return false
	}
	for _, e := range ix.mc.Argv1Endings {
		if strings.HasSuffix(stem, e) {
			return true
		}
	}
	return false
}

// uutilsFileOf is the recognised file an image is: by its identity, or, for an image whose inode has no link left (so no
// identity) and whose link read " (deleted)", by a name uutils would run under, once any file was recognised: such an
// image is an old copy of a file a package update replaced.
func (ix *Index) uutilsFileOf(id ID, hasID bool, image string, deleted bool) *uutilsFile {
	if len(ix.uu) == 0 {
		return nil
	}
	if hasID {
		return ix.uu[id]
	}
	if deleted && ix.mc != nil && (ix.uuKeys[image] || ix.uutilsDispatches(image) || slices.Contains(ix.mc.Argv1Names, image)) {
		return ix.uuAny
	}
	return nil
}

// uutilsStart is one start of a recognised file: the program the kernel finally runs for an exec, a #! stage or a loader.
type uutilsStart struct {
	file *uutilsFile
	// walked is the walked file's name; protectedLinks says fs.protected_hardlinks was on at the run's start.
	walked         string
	protectedLinks bool
	// names are the names the program could run under (uutilsStartOf).
	names []uutilsName
	// toks are the program's argv[1:].
	toks []string
}

// uutilsName is one name a start could run under. A suffix name is read only by the builds that take the tool from the
// longest key the name ends with and exit when it ends with none (0.10.0 and later on Ubuntu): it picks every key it ends
// with, and the tool argv[1] names when it ends utils or box, and nothing else. Any other name must pick a tool.
type uutilsName struct {
	name   string
	suffix bool
}

// uutilsStartOf is the start of a recognised file that f's own image is (st nil), or that the #! interpreter st of f's chain
// is, with every name it could run under in the builds that ship, from each build's program-path order: 0.2.x reads
// argv[0] (and the executable's name when argv[0] is empty); 0.10.0 and later read AT_EXECFN, or argv[0] when their last
// components are the same, when AT_EXECFN lies under /proc/, or when it opens as a script. So the names are:
//   - for the image itself: AT_EXECFN, argv[0] (an empty one picks no tool), the AT_EXECFN of the exec that loaded it
//     (outer, for a program a loader runs), and on Ubuntu's build the walked link's name;
//   - for a #! interpreter: the #! path (its argv[0]) and the script's pathname (AT_EXECFN, read when the program cannot open
//     the script), and on Ubuntu's build the walked link's name. The versions of Ubuntu's build that were read read the
//     script's pathname by the suffix rule (0.2.2 does not read it at all, uutilsSuffixBuilds); any other build reads it
//     as any other name.
//
// An AT_EXECFN no build takes a tool from (uutilsNoName) is no name. toks are the program's argv[1:]. ok is false when the
// program is no recognised file.
func (ix *Index) uutilsStartOf(f *Facts, st *Stage, toks, outer []string) (uutilsStart, bool) {
	if st != nil {
		file := ix.uutilsFileOf(st.ID, st.HasID, st.Image, st.Deleted)
		if file == nil {
			return uutilsStart{}, false
		}
		names := []uutilsName{{name: st.Path}}
		if fn := f.execFilename(); !uutilsNoName(fn) {
			names = append(names, uutilsName{name: fn, suffix: file.scriptSuffix})
		}
		if file.checked {
			names = append(names, uutilsName{name: st.Image})
		}
		return uutilsStart{file: file, walked: st.Image, protectedLinks: f.HardlinksProtected, names: names, toks: toks}, true
	}
	file := ix.uutilsFileOf(f.ID, f.HasID, f.Image, f.ImageDeleted)
	if file == nil {
		return uutilsStart{}, false
	}
	names := make([]uutilsName, 0, len(outer)+3)
	for _, p := range append(slices.Clone(outer), f.execFilename()) {
		if !uutilsNoName(p) {
			names = append(names, uutilsName{name: p})
		}
	}
	names = append(names, uutilsName{name: f.argv0Of()})
	if file.checked {
		names = append(names, uutilsName{name: f.Image})
	}
	return uutilsStart{file: file, walked: f.Image, protectedLinks: f.HardlinksProtected, names: names, toks: toks}, true
}

// execFilename is AT_EXECFN as the program reads it: the kernel's filename when the facts hold it, else the requested
// pathname.
func (f *Facts) execFilename() string {
	if f.Filename != "" {
		return f.Filename
	}
	return f.requestedPath()
}

// uutilsNoName reports whether no build read takes a tool from AT_EXECFN p: a descriptor's own name /dev/fd/<n> (an execveat
// of an empty path), or a name under /proc/. 0.2.x reads argv[0] only; 0.10.0 reads argv[0] for a name under /proc/ and
// exits on /dev/fd/<n>, whose stem is digits that no key ends with; 0.12.0 does the same or reads argv[0] for both (its
// source is not kept); 0.13.0 and main read argv[0] for both.
// /dev/fd/<n>/<path>, an execveat of a relative path, is a name: 0.10.0 takes its stem.
func uutilsNoName(p string) bool {
	if strings.HasPrefix(p, "/proc/") {
		return true
	}
	n, ok := strings.CutPrefix(p, "/dev/fd/")
	return ok && n != "" && strings.Trim(n, "0123456789") == ""
}

// uutilsLinkedName reports whether root linked the file under this walked name: a name of its folder, a name that picks
// the tool argv[1] names whatever it is (the reading of such a name does not depend on who made it), or any name of a file
// known only by an unlinked image.
func (ix *Index) uutilsLinkedName(f *uutilsFile, walked string) bool {
	return f.any || f.names[walked] || ix.uutilsDispatches(programStem(walked))
}

// uutilsHoldsRuled reports whether a deny or ask entry names a tool the file may hold: a key of a build read, linked or not
// (Ubuntu's file holds kill, hostname, more, uptime and b3sum with no link of their own), or a name it is linked under.
func (ix *Index) uutilsHoldsRuled(f *uutilsFile) bool {
	for _, n := range ix.mcNames {
		if ix.uuKeys[n] || f.tools[n] {
			return true
		}
	}
	return false
}

// addUutils adds the invocations one start of a recognised file runs under its names, and reports whether the start is
// guarded: every start of a file that holds a ruled tool is, admitted or not, so that where the kernel holds the exec pin
// the start runs under the names it was decided under; so is one whose names read a ruled tool or a dispatch.
func (ix *Index) addUutils(b *builder, s uutilsStart) (guard bool) {
	guard = ix.uutilsHoldsRuled(s.file)
	unresolved := !s.protectedLinks && !ix.uutilsLinkedName(s.file, s.walked)
	for _, n := range s.names {
		stem := programStem(n.name)
		if n.suffix {
			guard = ix.addUutilsSuffix(b, stem, s.toks) || guard
			continue
		}
		switch kind, tool := ix.uutilsResolve(stem, s.file); kind {
		case uutilsTool:
			if ix.mcNameSet[tool] {
				b.add2(ix, tool, ViaMulticall, s.toks)
				guard = true
			}
		case uutilsDispatch:
			b.add(ix.mc.Tool, ix.mc, ViaMulticall, s.toks)
			guard = true
		case uutilsNone:
			unresolved = true
		}
	}
	if !unresolved {
		return guard
	}
	// A start whose names pick no tool: any ruled tool of the file, with argv[1:] (a link's text, the executable's name)
	// and with argv[2:] (argv[1] names the tool).
	for _, n := range ix.mcNames {
		if ix.uuKeys[n] || s.file.tools[n] {
			b.add2(ix, n, ViaMulticall, s.toks)
			b.add2(ix, n, ViaMulticall, tail(s.toks, 1))
			guard = true
		}
	}
	return guard
}

// addUutilsSuffix reads a suffix name (uutilsName): every ruled tool that is a key the stem ends with, with no separator
// needed (farm is rm there), and the tool argv[1] names when the stem ends utils or box. It reports whether it read one.
func (ix *Index) addUutilsSuffix(b *builder, stem string, toks []string) (read bool) {
	if stem == "" {
		return false
	}
	for _, n := range ix.mcNames {
		if ix.uuKeys[n] && strings.HasSuffix(stem, n) {
			b.add2(ix, n, ViaMulticall, toks)
			read = true
		}
	}
	if ix.uutilsDispatches(stem) {
		b.add(ix.mc.Tool, ix.mc, ViaMulticall, toks)
		read = true
	}
	return read
}

// An allow of one Rust core tool (ADR 0174 D23).
//
// A file compile constrained (IndexOptions.UutilsTools) starts only when every name the start could run under
// (uutilsStartOf, the names the deny side reads) picks one and the same tool and a grant named that tool. No name is set
// aside because a build checks it: on Ubuntu's build the walked link is one more name that must agree. Every other start
// is refused, so the rule never has to say what a build does with a name that picks no tool. The decision reads no word
// after argv[0].

// uutilsNoTool is the name a refusal carries when the start's names pick no one tool: the file's own.
const uutilsNoTool = "coreutils"

// UutilsGrant is what the name of a grant starts a recognised Rust core tools file as.
type UutilsGrant uint8

// What a grant's name is.
const (
	// UutilsGrantUnknown: the name picks no tool the file is linked as (relpath, a link its author named, a tool of a
	// newer version). The builds differ in what such a name runs, so it admits nothing.
	UutilsGrantUnknown UutilsGrant = iota
	// UutilsGrantTool: the name picks one tool, as a start under it does.
	UutilsGrantTool
	// UutilsGrantWhole: the name runs the tool argv[1] names (coreutils, a name ending utils or box): no name bounds
	// it, so the grant is of every tool the file holds.
	UutilsGrantWhole
)

// UutilsGrantOf reads the name of a grant that reaches the recognised file f as a start under that name is read
// (uutilsResolve), so compile and the decision agree on what a grant named: the tool for UutilsGrantTool.
func UutilsGrantOf(rows *Rows, f UutilsFile, name string) (tool string, grant UutilsGrant) {
	ix := &Index{rows: rows}
	ix.initMulticall()
	ix.initUutils(map[ID]UutilsFile{{}: f}, nil)
	file := ix.uu[ID{}]
	if file == nil {
		return "", UutilsGrantUnknown
	}
	switch kind, tool := ix.uutilsResolve(programStem(name), file); kind {
	case uutilsTool:
		return tool, UutilsGrantTool
	case uutilsDispatch:
		return "", UutilsGrantWhole
	case uutilsNone:
	}
	return "", UutilsGrantUnknown
}

// uutilsAllowed is the tool a start of a constrained file runs when its grants admit it, or the name it is refused as:
// the first tool its names pick that no grant named, so that the refusal says what to add; the file's own when a name
// picks no tool or the tool argv[1] names, or when the names pick several tools that are each granted.
func (ix *Index) uutilsAllowed(s uutilsStart) (tool, refusedAs string) {
	if s.file.any || !s.protectedLinks && !ix.uutilsLinkedName(s.file, s.walked) {
		return "", uutilsNoTool
	}
	var picked []string
	for _, n := range s.names {
		tools, ok := ix.uutilsPicks(n, s.file)
		if !ok {
			return "", uutilsNoTool
		}
		for _, t := range tools {
			if !slices.Contains(picked, t) {
				picked = append(picked, t)
			}
		}
	}
	for _, t := range picked {
		if !s.file.allow[t] {
			return "", t
		}
	}
	if len(picked) != 1 {
		return "", uutilsNoTool
	}
	return picked[0], ""
}

// uutilsPicks are the tools one name of a start could pick; ok is false when the name picks no tool or the tool
// argv[1] names. A suffix name (uutilsName) picks every key it ends with, which holds the longest whatever keys the
// installed build has, and none at all when it ends with no key: the builds that read it exit there.
func (ix *Index) uutilsPicks(n uutilsName, f *uutilsFile) (tools []string, ok bool) {
	stem := programStem(n.name)
	if !n.suffix {
		kind, tool := ix.uutilsResolve(stem, f)
		return []string{tool}, kind == uutilsTool
	}
	if ix.uutilsDispatches(stem) {
		return nil, false
	}
	for i := max(0, len(stem)-ix.uuLongest); i < len(stem); i++ {
		if ix.uuKeys[stem[i:]] {
			tools = append(tools, stem[i:])
		}
	}
	return tools, true
}

// eachConstrainedUutils calls fn for each start of a constrained Rust core tools file the exec makes: its own image, a #!
// interpreter, the program a loader runs (read once more with its operand as argv[0] when the loader gives it an empty
// one, as loadedReadings does). It stops when fn returns false.
func (ix *Index) eachConstrainedUutils(f *Facts, fn func(uutilsStart) bool) {
	if !ix.uuConstrained {
		return
	}
	constrained := func(s uutilsStart, ok bool) bool { return ok && s.file.allow != nil }
	if s, ok := ix.uutilsStartOf(f, nil, nil, nil); constrained(s, ok) && !fn(s) {
		return
	}
	if f.Form == FormScript {
		for i := range f.Interp {
			if s, ok := ix.uutilsStartOf(f, &f.Interp[i], nil, nil); constrained(s, ok) && !fn(s) {
				return
			}
		}
	}
	if f.Loaded == nil {
		return
	}
	for _, lf := range f.loadedReadings() {
		if s, ok := ix.uutilsStartOf(&lf, nil, nil, []string{f.execFilename()}); constrained(s, ok) && !fn(s) {
			return
		}
	}
}

// uutilsConstrains reports whether the exec starts a constrained Rust core tools file: every such start is decided,
// and so guarded and pinned, whatever its names.
func (ix *Index) uutilsConstrains(f *Facts) bool {
	found := false
	ix.eachConstrainedUutils(f, func(uutilsStart) bool {
		found = true
		return false
	})
	return found
}

// uutilsRefusal refuses a start of a constrained Rust core tools file that its grants do not admit (uutilsAllowed). The
// rule is exec.args[<name>], via multicall.
func (ix *Index) uutilsRefusal(f *Facts) (r Result, refused bool) {
	ix.eachConstrainedUutils(f, func(s uutilsStart) bool {
		if _, as := ix.uutilsAllowed(s); as != "" {
			r = Result{Outcome: OutcomeRefused, Unlisted: true, List: ListAllow, Tool: as, Via: ViaMulticall, Guarded: true, Final: true, K: len(f.Argv)}
			refused = true
		}
		return !refused
	})
	return r, refused
}

// uutilsExact rewrites, in e, each start of a constrained Rust core tools file that f makes and its grants admit to the
// one tool it runs, by that name alone and with no identity (exactFacts). e is a copy of f whose Interp is its own.
func (ix *Index) uutilsExact(f, e *Facts) {
	admitted := func(s uutilsStart, ok bool) (string, bool) {
		if !ok || s.file.allow == nil {
			return "", false
		}
		tool, _ := ix.uutilsAllowed(s)
		return tool, tool != ""
	}
	if tool, ok := admitted(ix.uutilsStartOf(f, nil, nil, nil)); ok {
		e.Requested, e.Image, e.Argv0, e.Path, e.HasID, e.Links = tool, tool, tool, "", false, 1
		if len(f.Argv) > 0 {
			e.Argv = append([]string{tool}, f.Argv[1:]...)
		}
	}
	if f.Form == FormScript {
		for i := range f.Interp {
			if tool, ok := admitted(ix.uutilsStartOf(f, &f.Interp[i], nil, nil)); ok {
				st := &e.Interp[i]
				st.Path, st.Image, st.HasID, st.Links = tool, tool, false, 1
			}
		}
	}
	if l := f.Loaded; l != nil {
		lf := f.loadedFacts()
		if tool, ok := admitted(ix.uutilsStartOf(&lf, nil, nil, []string{f.execFilename()})); ok {
			lc := *l
			lc.Path, lc.Image, lc.HasID, lc.Links = tool, tool, false, 1
			if len(l.Argv) > 0 {
				lc.Argv = append([]string{tool}, l.Argv[1:]...)
			}
			e.Loaded = &lc
		}
	}
}
