// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/policy/execmatch/rows"
)

// An allow of one core tool where the core tools are one program file (ADR 0174 D18 and D23).
//
// On NixOS, and on images built with coreutils-single, every core tool is one GNU coreutils file under many names; on
// Ubuntu 25.10 and later, and with NixOS's uutils-coreutils, it is one Rust file. Landlock grants EXECUTE per file: a
// grant of ls is a grant of the file that is also rm. Every grant of such a file is therefore read for the name it
// starts the file under (an exec.allow entry's, the command's, an MCP server's, a #! interpreter's such as env, a
// wrapper's, the run command's), and the matcher admits a start of the file only as one of those (execmatch applets.go
// for GNU's, uutils.go for the Rust one). A grant naming coreutils itself, or a directory entry holding the file, keeps
// it whole: coreutils runs every program it holds. A grant name that is no program of GNU's file keeps that file whole
// too, since GNU runs such a name as coreutils itself; the same name on the Rust file admits nothing, since its builds
// differ in what they run for it. BusyBox and toybox keep the whole-file rule and the exec-multicall note.

// CoreKindRust is CoreFile.Kind for the Rust core tools; GNU's file has no kind, as in tables written before the Rust
// file was read.
const CoreKindRust = "rust"

// CoreFile is a core tools file of one program under many names that the image floor grants (GNU's single-binary
// coreutils: NixOS, coreutils-single images; the Rust core tools: Ubuntu 25.10 and later): every start of it is admitted
// only as a program one of its grants named.
type CoreFile struct {
	ID execmatch.ID
	// Kind is CoreKindRust for the Rust core tools and empty for GNU's file.
	Kind string `json:",omitempty"`
	// Path is the file, every link followed, as the first rule that grants it reaches it; OtherPaths are the file's
	// other hard links that rules reach it by (Ubuntu's Rust core tools are one file with a hard link per tool).
	Path       string
	OtherPaths []string `json:",omitempty"`
	// Names are what its grants start it as, sorted: for GNU's file the names an exec.allow entry, the command, an MCP
	// server, a #! interpreter, a wrapper or the run command spelled; for the Rust file the tools those names pick
	// (uutils-ls and ls are one tool).
	Names []string
	// Unknown are the grant names of a Rust file that pick no tool of it, sorted: they admit nothing.
	Unknown []string `json:",omitempty"`
	// Whole is a file a grant named as coreutils itself, or a directory entry holds: it may start under any name.
	Whole bool
}

// noteStarted records that a grant starts the file p resolves to under name.
func (b *execBuilder) noteStarted(p, name string) {
	real := b.k.place(p)
	if real == "" || name == "" {
		return
	}
	if b.started == nil {
		b.started = map[string][]string{}
	}
	if !slices.Contains(b.started[real], name) {
		b.started[real] = append(b.started[real], name)
	}
}

// coreFiles are the core tools files the rules grant (GNU's single binary, the Rust core tools), one per file, each
// with what its grants start it as, in the order the rules first reach them.
func (b *execBuilder) coreFiles() []CoreFile {
	var out []CoreFile
	stats := map[execmatch.ID]syscall.Stat_t{}
	for _, r := range b.rules {
		if r.IsDir {
			continue
		}
		real := b.k.place(r.Path)
		var st syscall.Stat_t
		if real == "" || syscall.Stat(real, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			continue
		}
		id := execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino} //nolint:unconvert // Dev's type differs by platform
		kind := ""
		if !gnuCoreFile(real, &st) {
			u, rust := rustCoreFile(real, &st)
			if !rust {
				continue
			}
			// The matcher reads the file's linked names from every folder a grant reached it through.
			kind = CoreKindRust
			b.k.recognisedUutils(id, u)
		}
		i := slices.IndexFunc(out, func(c CoreFile) bool { return c.ID == id })
		if i < 0 {
			out = append(out, CoreFile{ID: id, Kind: kind, Path: real})
			stats[id] = st
			i = len(out) - 1
		}
		if real != out[i].Path && !slices.Contains(out[i].OtherPaths, real) {
			out[i].OtherPaths = append(out[i].OtherPaths, real)
		}
		for _, n := range b.started[real] {
			if !slices.Contains(out[i].Names, n) {
				out[i].Names = append(out[i].Names, n)
			}
		}
	}
	for i := range out {
		c := &out[i]
		slices.Sort(c.Names)
		if c.Kind == CoreKindRust {
			st := stats[c.ID]
			c.Whole = b.dirHolds(c.Path) || b.dirHoldsLink(&st)
			b.rustTools(c)
			continue
		}
		// A name GNU does not run as a program (coreutils itself, a link the contract's author named gls) starts the file as
		// coreutils itself, which takes its program from argv[1] or --coreutils-prog=: no name can bound it, so it is whole.
		c.Whole = b.dirHolds(c.Path) || slices.ContainsFunc(c.Names, func(n string) bool {
			_, program := GNUProgramAt(c.Path, n)
			return !program
		})
	}
	return out
}

// rustTools turns the grant names of a Rust core tools file into the tools they pick, as the matcher reads a start
// under each (execmatch.UutilsGrantOf): a name that runs the tool argv[1] names (coreutils) keeps the file whole, and a
// name that picks no tool admits nothing (Unknown).
func (b *execBuilder) rustTools(c *CoreFile) {
	names := c.Names
	c.Names = nil
	for _, n := range names {
		switch tool, grant := execmatch.UutilsGrantOf(rows.Builtin(), b.k.uutils[c.ID], n); grant {
		case execmatch.UutilsGrantTool:
			if !slices.Contains(c.Names, tool) {
				c.Names = append(c.Names, tool)
			}
		case execmatch.UutilsGrantWhole:
			c.Whole = true
		case execmatch.UutilsGrantUnknown:
			c.Unknown = append(c.Unknown, n)
		}
	}
	slices.Sort(c.Names)
}

// dirHolds reports whether a directory rule grants every file beneath it, p among them.
func (b *execBuilder) dirHolds(p string) bool {
	return slices.ContainsFunc(b.rules, func(r ExecRule) bool {
		if !r.IsDir {
			return false
		}
		dir := strings.TrimSuffix(r.Path, "/")
		if dir == "" {
			dir = "/"
		}
		return isAncestorOrSelf(dir, p) || isAncestorOrSelf(b.k.place(dir), p)
	})
}

// dirHoldsLink reports whether a directory rule's own folder holds a hard link of the file st: Ubuntu links the Rust
// core tools as /usr/bin/coreutils too, outside the folder that holds its tools' names, so the file's first path does
// not say whether a directory entry grants it. A symlink in the folder is no link of the file: a directory rule grants
// what lies beneath it. Only the first maxDirEntries entries are read; a link past them is not seen, and the file then
// stays held to its names.
func (b *execBuilder) dirHoldsLink(st *syscall.Stat_t) bool {
	return slices.ContainsFunc(b.rules, func(r ExecRule) bool {
		if !r.IsDir {
			return false
		}
		dir := b.k.place(r.Path)
		entries, _, err := listDir(dir, maxDirEntries)
		if dir == "" || err != nil {
			return false
		}
		return slices.ContainsFunc(entries, func(e os.DirEntry) bool {
			var l syscall.Stat_t
			return syscall.Lstat(filepath.Join(dir, e.Name()), &l) == nil && l.Dev == st.Dev && l.Ino == st.Ino
		})
	})
}

// gnuCoreFile reports whether res, a resolved regular file whose stat is st, is GNU's single-binary coreutils as
// dispatcherFile recognises it: named coreutils, root's with its folder, and GNU's by content.
func gnuCoreFile(res string, st *syscall.Stat_t) bool {
	return dispatcherFile(res, st) && dispatcherKind(res, st) == "gnu"
}

// rustCoreFile reports whether res, a resolved regular file whose stat is st, is the Rust core tools as the matcher reads
// them (recogniseUutils), with what compile found of it. A file in the Nix store is read only under a name ending
// coreutils: every file of an optimised store has a second link, which is the optimiser's and no name of the program,
// and reading each granted program for the markers would cost every compile there.
func rustCoreFile(res string, st *syscall.Stat_t) (execmatch.UutilsFile, bool) {
	if UnderStore(wrapperStore, res) && !strings.HasSuffix(filepath.Base(res), "coreutils") {
		return execmatch.UutilsFile{}, false
	}
	return recogniseUutils(res, st)
}

// IsGNUCoreFile reports whether path leads to GNU's single-binary coreutils file, as compile recognises one, with the
// file's identity. The run reads it of every file its exec grants hold (ADR 0174 D18).
func IsGNUCoreFile(path string) (execmatch.ID, bool) {
	kind, id, ok := IsCoreFile(path)
	return id, ok && kind == ""
}

// IsCoreFile reports whether path leads to a core tools file compile constrains, GNU's single binary (kind "") or the
// Rust core tools (CoreKindRust), with the file's identity. The run reads it of every file its exec grants hold: a
// file the table did not read would start as every tool it holds.
func IsCoreFile(path string) (kind string, id execmatch.ID, ok bool) {
	real := resolvePath(path)
	var st syscall.Stat_t
	if real == "" || syscall.Stat(real, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return "", execmatch.ID{}, false
	}
	id = execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino} //nolint:unconvert // Dev's type differs by platform
	if gnuCoreFile(real, &st) {
		return "", id, true
	}
	if _, rust := rustCoreFile(real, &st); rust {
		return CoreKindRust, id, true
	}
	return "", execmatch.ID{}, false
}

// GNUProgramAt reports whether path leads to GNU's single-binary coreutils file (core), and whether name is a program
// GNU runs from it (program): a link of that name to the file in the file's own folder, which is where a package of it
// holds every program it has. coreutils itself, an empty name and a name with a slash are no program.
func GNUProgramAt(path, name string) (core, program bool) {
	if _, core = IsGNUCoreFile(path); !core {
		return false, false
	}
	if name == "" || name == "coreutils" || strings.ContainsRune(name, '/') {
		return true, false
	}
	real := resolvePath(path)
	var file, link syscall.Stat_t
	if syscall.Stat(real, &file) != nil || syscall.Stat(filepath.Join(filepath.Dir(real), name), &link) != nil {
		return true, false
	}
	return true, link.Dev == file.Dev && link.Ino == file.Ino
}

// CoreToolAt reports whether path leads to a core tools file compile holds to names (core, with its kind), and the tool
// name runs from it, "" when it runs none of its own: for GNU's file the program a link of that name in the file's own
// folder runs (GNUProgramAt, install for ginstall); for the Rust file the tool the name picks as a start under it does
// (uutils-ls is ls), so coreutils itself, relpath and a name its folder does not link are no tool. Learn and the run's
// closing lines read it to name the tool a start ran or was refused as.
func CoreToolAt(path, name string) (kind, tool string, core bool) {
	kind, _, core = IsCoreFile(path)
	switch {
	case !core:
		return "", "", false
	case kind == CoreKindRust:
		real := resolvePath(path)
		var st syscall.Stat_t
		if syscall.Stat(real, &st) != nil {
			return kind, "", true
		}
		file, _ := rustCoreFile(real, &st)
		tool, _ = execmatch.UutilsGrantOf(rows.Builtin(), file, name)
		return kind, tool, true
	}
	tool = execmatch.GNUTool(name)
	if _, program := GNUProgramAt(path, tool); !program {
		tool = ""
	}
	return kind, tool, true
}

// appletsOf are the index's constrained GNU files: every GNU core file not granted whole, with its names.
func appletsOf(files []CoreFile) map[execmatch.ID][]string {
	return constrainedOf(files, "")
}

// uutilsToolsOf are the index's constrained Rust core tools files: every one not granted whole, with the tools its
// grants named. A file whose grants named none is constrained too, and starts as nothing.
func uutilsToolsOf(files []CoreFile) map[execmatch.ID][]string {
	return constrainedOf(files, CoreKindRust)
}

// constrainedOf maps each core file of kind that is not granted whole to its names.
func constrainedOf(files []CoreFile, kind string) map[execmatch.ID][]string {
	var out map[execmatch.ID][]string
	for _, c := range files {
		if c.Whole || c.Kind != kind {
			continue
		}
		if out == nil {
			out = map[execmatch.ID][]string{}
		}
		out[c.ID] = c.Names
	}
	return out
}

// Programs are the programs a file held to names starts as, Programs()[i] for Names[i]: for GNU's file the program each
// granted name runs (two spellings of one program are one program), for the Rust file its tools, which compile already
// read from the grants' names. The rules comparison orders two tables by them.
func (c *CoreFile) Programs() []string {
	if c.Kind == CoreKindRust {
		return c.Names
	}
	programs := make([]string, len(c.Names))
	for i, n := range c.Names {
		programs[i] = execmatch.GNUProgram(n)
	}
	return programs
}

// At reports whether path, with every link followed, is one of the paths the rules reach the file by.
func (c *CoreFile) At(path string) bool {
	return path != "" && (c.Path == path || slices.Contains(c.OtherPaths, path))
}

// CoreFileOf is the table's core file of identity id, false for none.
func (rt *RuleTable) CoreFileOf(id execmatch.ID) (CoreFile, bool) {
	if rt == nil {
		return CoreFile{}, false
	}
	i := slices.IndexFunc(rt.CoreFiles, func(c CoreFile) bool { return c.ID == id })
	if i < 0 {
		return CoreFile{}, false
	}
	return rt.CoreFiles[i], true
}

// CoreScript is the #! line of a script whose interpreter is a core tools file the table holds to names (#!/usr/bin/env):
// the kernel starts that file on the script's behalf, so the core tools' name rule decides the script's start too, and on
// the Rust file it reads the script's own name (ADR 0174 D23). It holds the chain's first stage only: an interpreter that
// is a script itself is not followed.
type CoreScript struct {
	// Interp is the interpreter as the line spells it, and Arg the line's argument, "" for none.
	Interp string
	Arg    string `json:",omitempty"`
	// Real is the file Interp leads to, every link followed.
	Real string
}

// ReadCoreScript reads the #! line of the file at path, false when it is no script, cannot be read, or its interpreter
// is no core tools file the table holds to names.
func (rt *RuleTable) ReadCoreScript(path string) (CoreScript, bool) {
	return rt.readCoreScript(path, resolvePath)
}

// readCoreScript is ReadCoreScript with place as what follows the interpreter's links.
func (rt *RuleTable) readCoreScript(path string, place func(string) string) (CoreScript, bool) {
	if !slices.ContainsFunc(rt.CoreFiles, func(c CoreFile) bool { return !c.Whole }) {
		return CoreScript{}, false
	}
	interp, arg, ok, err := ReadShebangLine(path)
	if err != nil || !ok || !filepath.IsAbs(interp) {
		return CoreScript{}, false
	}
	real := place(interp)
	var st syscall.Stat_t
	if real == "" || syscall.Stat(real, &st) != nil {
		return CoreScript{}, false
	}
	c, ok := rt.CoreFileOf(execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino}) //nolint:unconvert // Dev's type differs by platform
	if !ok || c.Whole {
		return CoreScript{}, false
	}
	return CoreScript{Interp: interp, Arg: arg, Real: real}, true
}

// coreScripts records, on each granted file that is such a script, what its #! line runs (ExecRule.Script), so that a
// reader of the table that opens no file decides its start as the run does.
func (b *execBuilder) coreScripts() {
	for i := range b.k.rt.Exec {
		r := &b.k.rt.Exec[i]
		if r.IsDir || r.Interp != "" {
			continue
		}
		if s, ok := b.k.rt.readCoreScript(r.Path, b.k.place); ok {
			r.Script = &s
		}
	}
}

// CoreStage is a #! stage whose interpreter is a core tools file the rules grant, as the run reads it: the interpreter
// as the line spells it, the walked file's own name and the file's identity. real is where the interpreter leads; false
// when the rules reach no core tools file there. The walked name is a link root made, so what the host says of hard
// links does not change the reading.
func (rt *RuleTable) CoreStage(spelled, real, arg string) (execmatch.Stage, bool) {
	i := slices.IndexFunc(rt.CoreFiles, func(c CoreFile) bool { return c.At(real) })
	if i < 0 {
		return execmatch.Stage{}, false
	}
	return execmatch.Stage{Path: spelled, Arg: arg, Image: filepath.Base(real), ID: rt.CoreFiles[i].ID, HasID: true, Links: 1}, true
}

// RefusesCoreScript reports whether the core tools' name rule refuses a start of the script at path under its own name,
// with the script's #! line and the name the refusal carries (exec.args[<as>]). Whether a rule grants the script is not
// asked, and a deny entry's refusal is no answer of it.
func (rt *RuleTable) RefusesCoreScript(path string) (s CoreScript, as string, refused bool) {
	if s, refused = rt.ReadCoreScript(path); !refused || rt.ExecCommands == nil {
		return CoreScript{}, "", false
	}
	st, ok := rt.CoreStage(s.Interp, s.Real, s.Arg)
	if !ok {
		return CoreScript{}, "", false
	}
	res := rt.ExecCommands.Index.Decide(&execmatch.Facts{Requested: filepath.Base(path), Path: path, Image: filepath.Base(path),
		Form: execmatch.FormScript, Interp: []execmatch.Stage{st}, Argv: []string{path}, Argv0: path, ArgvComplete: true})
	return s, res.Tool, res.Outcome == execmatch.OutcomeRefused && res.Unlisted && res.Via == execmatch.ViaMulticall
}

// startVerb is "starts" for one name and "start" for several.
func startVerb(c CoreFile) string {
	if len(c.Names) == 1 {
		return "starts"
	}
	return "start"
}

// coreFileNames are the names of a constrained file joined for a sentence: "ls" and "cat", or "no name" for none.
func coreFileNames(c CoreFile) string {
	if len(c.Names) == 0 {
		return "no name"
	}
	return joinWords(c.Names)
}
