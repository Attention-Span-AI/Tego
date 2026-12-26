// SPDX-License-Identifier: AGPL-3.0-only

package execmatch

import "slices"

// An allow of one GNU core tool, where the core tools are one program file (ADR 0174 D18).
//
// GNU's single-binary coreutils (NixOS's core tools, coreutils-single images) is one file under many names. Its main
// (src/coreutils.c) runs the program named by gnulib's last_component of argv[0], with install read as ginstall. What it
// does with a name that is no program of the file is not established here: whether it goes on as the coreutils program
// itself, taking its program from argv[1] or --coreutils-prog[-shebang]=, for every such name or only for one ending in
// coreutils, and whether it drops a leading "-". The decision below does not depend on it. A file compile constrained (IndexOptions.Applets) starts only when that name, exactly, is
// one its grants named: nothing is stripped (a leading "-", "lt-", a trailing "/"), and every dispatch through argv[1]
// is refused unless the file was granted whole, which only a grant naming coreutils itself does. The decision reads
// argv[0] alone, for the image, for a #! interpreter (binfmt_script's argv[0] is the #! path) and for a dynamic loader's
// program (the argv[0] the loader gives it), so the pin of argv[0] holds it at the pinned levels.

// GNUProgram is the program GNU's single-binary coreutils runs for argv0: gnulib's last_component (the text after the
// last run of slashes that is followed by more text; trailing slashes stay, leading ones go), with install read as
// ginstall. A name that is no program of the file makes it run as coreutils itself.
func GNUProgram(argv0 string) string {
	base := 0
	for base < len(argv0) && argv0[base] == '/' {
		base++
	}
	slash := false
	for i := base; i < len(argv0); i++ {
		switch {
		case argv0[i] == '/':
			slash = true
		case slash:
			base, slash = i, false
		}
	}
	if name := argv0[base:]; name != "install" {
		return name
	}
	return "ginstall"
}

// GNUTool is the name a person writes for the program GNU's single-binary coreutils runs for argv0: GNUProgram, with
// ginstall read back as install.
func GNUTool(argv0 string) string { return gnuTool(GNUProgram(argv0)) }

// gnuTool is the tool name the allow side reads a GNU program as: the name a person writes, install for ginstall.
func gnuTool(program string) string {
	if program == "ginstall" {
		return "install"
	}
	return program
}

// appletSets turns IndexOptions.Applets into sets of GNU program names.
func appletSets(in map[ID][]string) map[ID]map[string]bool {
	if len(in) == 0 {
		return nil
	}
	out := make(map[ID]map[string]bool, len(in))
	for id, names := range in {
		set := make(map[string]bool, len(names))
		for _, n := range names {
			set[GNUProgram(n)] = true
		}
		out[id] = set
	}
	return out
}

// HasApplets reports whether the index holds a constrained core tools file: GNU's, or the Rust one (uutils.go).
func (ix *Index) HasApplets() bool { return ix != nil && (len(ix.applets) > 0 || ix.uuConstrained) }

// constrainedFile reports whether a file is a constrained GNU file.
func (ix *Index) constrainedFile(id ID, hasID bool) bool {
	if !hasID || ix == nil {
		return false
	}
	_, ok := ix.applets[id]
	return ok
}

// appletsGuardedBy reports whether the image, a #! stage or a loader's program is a constrained GNU file: every start
// of one is decided, and so guarded and pinned.
func (ix *Index) appletsGuardedBy(f *Facts) bool {
	if len(ix.applets) == 0 {
		return false
	}
	if ix.constrainedFile(f.ID, f.HasID) {
		return true
	}
	if f.Form == FormScript && slices.ContainsFunc(f.Interp, func(st Stage) bool { return ix.constrainedFile(st.ID, st.HasID) }) {
		return true
	}
	return f.Loaded != nil && ix.constrainedFile(f.Loaded.ID, f.Loaded.HasID)
}

// appletRefusal refuses a start of a constrained GNU file under a name its grants did not name: the image's argv[0],
// a #! interpreter's #! path, a loader's argv[0] for its program. The rule is exec.args[<name>]; an empty name, which
// GNU runs as coreutils itself, is named coreutils.
func (ix *Index) appletRefusal(f *Facts) (Result, bool) {
	if len(ix.applets) == 0 {
		return Result{}, false
	}
	refuse := func(id ID, argv0 string, via Via) (Result, bool) {
		program := GNUProgram(argv0)
		if ix.applets[id][program] {
			return Result{}, false
		}
		tool := gnuTool(program)
		if tool == "" {
			tool = "coreutils"
		}
		return Result{Outcome: OutcomeRefused, Unlisted: true, List: ListAllow, Tool: tool, Via: via, Guarded: true, Final: true, K: len(f.Argv)}, true
	}
	if ix.constrainedFile(f.ID, f.HasID) {
		if r, ok := refuse(f.ID, f.argv0Of(), ViaArgv0); ok {
			return r, true
		}
	}
	if f.Form == FormScript {
		for _, st := range f.Interp {
			if ix.constrainedFile(st.ID, st.HasID) {
				if r, ok := refuse(st.ID, st.Path, ViaShebang); ok {
					return r, true
				}
			}
		}
	}
	if l := f.Loaded; l != nil && ix.constrainedFile(l.ID, l.HasID) {
		argv0 := ""
		if len(l.Argv) > 0 {
			argv0 = l.Argv[0]
		}
		if r, ok := refuse(l.ID, argv0, ViaLoader); ok {
			return r, true
		}
	}
	return Result{}, false
}

// coreRefusal refuses a start of a constrained core tools file that its grants did not name: GNU's by argv[0]
// (appletRefusal), the Rust one by every name the start could run under (uutilsRefusal).
func (ix *Index) coreRefusal(f *Facts) (Result, bool) {
	if r, refused := ix.appletRefusal(f); refused {
		return r, true
	}
	return ix.uutilsRefusal(f)
}

// exactFacts are the facts the allow side reads when a constrained core tools file starts (condition 4 of the review):
// each such file is read as the one program it runs (GNU's from argv[0], the Rust one's from uutilsAllowed), by that
// name alone, with no identity, so no other reading of the start (its requested name, its walked name coreutils
// dispatching argv[1]) admits or refuses it there. Deny and ask entries read the facts as given. ok is false when no
// constrained file starts.
func (ix *Index) exactFacts(f *Facts) (Facts, bool) {
	gnu, rust := ix.appletsGuardedBy(f), ix.uutilsConstrains(f)
	if !gnu && !rust {
		return Facts{}, false
	}
	e := *f
	e.Interp = slices.Clone(f.Interp)
	if rust {
		ix.uutilsExact(f, &e)
	}
	if !gnu {
		return e, true
	}
	if ix.constrainedFile(f.ID, f.HasID) {
		name := gnuTool(GNUProgram(f.argv0Of()))
		e.Requested, e.Image, e.Argv0, e.Path, e.HasID, e.Links = name, name, name, "", false, 1
		if len(f.Argv) > 0 {
			e.Argv = append([]string{name}, f.Argv[1:]...)
		}
	}
	if f.Form == FormScript {
		for i := range e.Interp {
			if st := &e.Interp[i]; ix.constrainedFile(st.ID, st.HasID) {
				st.Image, st.HasID, st.Links = gnuTool(GNUProgram(st.Path)), false, 1
			}
		}
	}
	if l := f.Loaded; l != nil && ix.constrainedFile(l.ID, l.HasID) {
		lc := *l
		name := ""
		if len(l.Argv) > 0 {
			name = gnuTool(GNUProgram(l.Argv[0]))
			lc.Argv = append([]string{name}, l.Argv[1:]...)
		}
		lc.Path, lc.Image, lc.HasID, lc.Links = name, name, false, 1
		e.Loaded = &lc
	}
	return e, true
}
