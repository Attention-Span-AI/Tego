// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/internal/platform/beneath"
	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// cmdRulesEdit is `tego rules edit <agent | file>`: it opens a copy of the rules file in $VISUAL or $EDITOR (vi when
// neither is set), checks the copy as tego run will compile it, and writes it back only when it passes, so a mistake
// never leaves an agent that tego run refuses.
func cmdRulesEdit() Command {
	return Command{
		Name:    "rules edit",
		Summary: "edit a rules file, then check it",
		Usage:   "<agent | file>",
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			if fs.NArg() != 1 {
				message(stderr, "", 0, 0, "tego rules edit: give the agent or the rules file: tego rules edit <agent | file>", codeUsage)
				return identity.ExitUsage
			}
			if refuseGoverned("rules edit", stderr) { // an edit can widen, and the editor would run inside the run
				return identity.ExitFinding
			}
			m := verbMachine("rules edit", stderr)
			if m == nil {
				return identity.ExitError
			}
			typedIn := workingFolder() // before the move into the agent's project
			// Editing needs no project: with the linked folder gone the rules are still edited, their paths unchecked.
			var deferPaths []agent.CompileOption
			if _, rerr := enterProject(fs.Arg(0), m); rerr != nil {
				if !errors.Is(rerr, registry.ErrProjectGone) {
					printRefusedName(stderr, "tego rules edit", fs.Arg(0), m, rerr)
					return identity.ExitUsage
				}
				fmt.Fprintln(stdout, "! "+rerr.What+": its paths are not checked; run tego setup to link it again")
				deferPaths = append(deferPaths, agent.DeferMissingPaths())
			}
			ref, rerr := resolveContract(fs.Arg(0), false, m)
			if rerr != nil {
				printRefusedName(stderr, "tego rules edit", fs.Arg(0), m, rerr)
				return identity.ExitUsage
			}
			path := ref.label()
			// The folder is opened first and the file read through it (a regular file, no link followed), so the text
			// the edit starts from and the folder every save goes to are the same folder's.
			folder, err := openEditFolder(path)
			var text []byte
			var original os.FileInfo
			if err == nil {
				defer func() { _ = folder.root.Close() }() // a path descriptor: nothing to flush
				text, original, err = folder.read(folder.name)
			}
			if err != nil {
				message(stderr, path, 0, 0, "tego rules edit: "+missingFileWhy(err, path), codeIO)
				return identity.ExitError
			}
			edited, code := editCopy(path, text, stderr)
			if edited == nil {
				return code
			}
			if string(edited) == string(text) {
				fmt.Fprintf(stdout, "✓ No changes to %s\n", path)
				return identity.ExitOK
			}
			missing, err := checkRules(ctx, m, path, path, edited, stderr, deferPaths...)
			if err != nil {
				// A kept text that is edited and still refused is kept under its own name, not one suffix deeper.
				rules := strings.TrimSuffix(path, rejectedSuffix)
				keep := rules + rejectedSuffix
				if err := atomicRulesWrite(folder, filepath.Base(keep), edited, 0o600, nil); err != nil {
					message(stderr, keep, 0, 0, "tego rules edit: could not keep the rejected edit: "+err.Error(), codeIO)
					return identity.ExitError
				}
				was := path + " is unchanged; your edit"
				if path == keep {
					was = "your edit"
				}
				fmt.Fprintf(stdout, "✗ Not saved: the rules have errors (above). %s is in %s\n", was, keep)
				fmt.Fprintln(stdout, record.Printable(goOnFrom(m, rules, keep)))
				return identity.ExitFinding
			}
			effect := compareEdit(ctx, m, path, text, edited, folderKnown(fs.Arg(0), ref.entry, m), deferPaths...)
			saved := saveEdit(ctx, m, path, edited, original, text, folder, effect.direction, stdout, stderr)
			if saved == identity.ExitOK {
				for _, l := range allowsMoreLines(effect.allowsMore, path) {
					fmt.Fprintln(stdout, "! "+l)
				}
				for _, l := range allowsLessLines(effect.allowsLess, path) {
					fmt.Fprintln(stdout, l)
				}
				if l := notComparedLine(effect, path); l != "" {
					fmt.Fprintln(stdout, "! "+l)
				}
				for _, l := range missing {
					fmt.Fprintln(stdout, "! "+l)
				}
				if ref.entry != nil { // by name: the saved rules, which a file of that name in the project is not
					for _, l := range otherCopyLines(fs.Arg(0), path, edited, "", m.Home, workingFolder(), typedIn) {
						fmt.Fprintln(stdout, "! "+l)
					}
				}
				_ = agent.WriteDiagnostics(stderr, effect.warnings)
			}
			return saved
		},
	}
}

// rejectedSuffix ends the name of the file that keeps a refused edit.
const rejectedSuffix = ".rejected"

// goOnFrom is the line after a refused edit of the rules file rules, whose text is in keep: the command that opens the
// kept text, and the one that makes it the rules. Saved rules go back by rules import, which checks them and asks
// before it replaces them; another file is copied, and the next run checks it.
func goOnFrom(m *config.Machine, rules, keep string) string {
	then := "cp " + shellWord(keep) + " " + shellWord(rules)
	if sameDir(filepath.Dir(rules), filepath.Join(m.Registry.Value, registry.AgentsDir)) {
		then = "tego rules import " + shellWord(keep)
	}
	return "  To go on from your edit: tego rules edit " + shellWord(keep) + ", then " + then
}

// editEffect is what a checked edit changes for the next run, read from compiling the old text and the new one.
type editEffect struct {
	// direction is which way the edit moves what the next run may do, for the change history.
	direction rule.Direction
	// allowsMore names what the next run may newly do, in the compiled comparison's words (agentdiff NewlyAllowed);
	// empty unless a family widened. Every widened family names something.
	allowsMore []string
	// allowsLess names what the next run no longer may (agentdiff NoLongerAllowed).
	allowsLess []string
	// notCompared are the families the edit changed that the comparison cannot order (agentdiff.CannotClassify) and the
	// changed entries the comparison does not show because something is not here (leftOut). oldUncompiled says the old
	// text did not compile, so nothing was compared. allowsMore is then silent where the next run may do more, and the
	// person is told so (notComparedLine).
	notCompared   []string
	oldUncompiled bool
	// warnings are the warnings the new text compiles with and the old text did not.
	warnings []agent.Diagnostic
}

// compareEdit compiles the old text and the new one and compares the tables (agentdiff.Compare), as the dashboard
// does. The direction is mixed wherever the comparison cannot say: an old text that does not compile, a family it
// cannot order, a changed entry that names something not here, and a widening that also gives an entry up. here is false
// for rules whose agent does not start in the working directory for sure (folderKnown).
func compareEdit(ctx context.Context, m *config.Machine, path string, before, after []byte, here bool, more ...agent.CompileOption) editEffect {
	e := editEffect{direction: rule.Mixed}
	old, had, oldErr := compiledTable(ctx, m, path, before, more...)
	now, has, err := compiledTable(ctx, m, path, after, more...)
	if err != nil {
		return e
	}
	e.warnings = broughtWarnings(had, has)
	if oldErr != nil {
		e.oldUncompiled = true
		return e
	}
	if !here {
		old, now = old.anywhere(), now.anywhere()
	}
	c, left := compareRules(old, now)
	e.direction, e.allowsMore, e.allowsLess, e.notCompared = c.Journal, c.More, c.Less, c.Unordered
	for _, l := range left {
		e.notCompared = append(e.notCompared, l.entries...)
	}
	return e
}

// folderKnown reports whether the agent whose rules arg names starts in the working directory: a path is edited where the
// person stands, and a project's own entry in its project. A saved agent starts in the project it is linked to, which the
// edit moved to, and without that link wherever its run is typed.
func folderKnown(arg string, e *registry.Entry, m *config.Machine) bool {
	if e == nil || e.Registry == registry.Project {
		return true
	}
	places, rerr := registryPlaces(m)
	if rerr != nil {
		return false
	}
	dir, err := places.ProjectOf(arg)
	return err == nil && dir != ""
}

// notComparedLine is the one line that says a saved edit changed rules the comparison does not order, or that the old
// text did not compile, so the lines above it may not name everything the next run may newly do. It claims no
// widening; "" when everything the edit changed was compared.
func notComparedLine(e editEffect, path string) string {
	switch {
	case e.oldUncompiled:
		return "The rules before this edit did not compile, so the edit was not compared with them: tego rules check " +
			shellQuote(path) + " prints the rules in full"
	case len(e.notCompared) > 0:
		return "This edit changes rules Tego does not compare (" + strings.Join(e.notCompared, ", ") + "): tego rules check " +
			shellQuote(path) + " prints the rules in full"
	}
	return ""
}

// compiledTable is the rules the text compiles to as the file at path, as checkRules compiles it, with what loading and
// compiling it said.
func compiledTable(ctx context.Context, m *config.Machine, path string, text []byte, more ...agent.CompileOption) (comparedRules, []agent.Diagnostic, error) {
	c, ds, err := agent.LoadBytes(path, text, profileSources(m))
	if err != nil {
		return comparedRules{}, ds, err
	}
	opts := append(learnCompileOptions(ctx, m), agent.Offline(), agent.DeferMissingPrograms())
	rt, compiled, err := agent.Compile(c, m, append(opts, more...)...)
	ds = append(ds, compiled...)
	if err != nil {
		return comparedRules{}, ds, err
	}
	return newComparedRules(c, rt, ds), ds, nil
}

// broughtWarnings are the warnings of has that had does not hold, told apart by code and words (a position moves with
// any line added above it). A program that isn't installed has its own line (missingProgramLines) and is left out.
func broughtWarnings(had, has []agent.Diagnostic) []agent.Diagnostic {
	type key struct{ code, message string }
	old := map[key]bool{}
	for _, d := range had {
		old[key{d.Code, d.Message}] = true
	}
	var out []agent.Diagnostic
	for _, d := range has {
		if d.IsError() || d.Code == agent.CodeExecNotOnPath || old[key{d.Code, d.Message}] {
			continue
		}
		out = append(out, d)
	}
	return out
}

// plainGrants says, for a family that lost its whole allow list, which part of the file is gone and what that opens:
// a person who cut a file short in the editor reads "no exec.allow list", not the comparison's name for it. A net:
// section cut off is the default one now (ADR 0179), which opens nothing; net: {mode: open} is what opens the network.
var plainGrants = map[string]string{
	agentdiff.NoDestinationList: "the rules say net: {mode: open} now, so every IP destination is allowed",
	agentdiff.NoProgramList:     "the rules have no exec.allow list now, so any program that no exec.deny entry names may start",
	agentdiff.WholeEnvironment:  "the rules have no env.pass list now, so the agent gets every variable of yours that env.deny, Tego's own refusals and the credential filter do not remove",
	agentdiff.NoRequestList:     "the rules have no net.http list now, so any request to the hosts of models is sent",
}

// maxEditGrants bounds how many things a saved edit's note names each way.
const maxEditGrants = 6

// allowsMoreLines are the lines that tell a person their saved edit lets the next run do more, and what: one line for
// one thing, else a line and the things beneath it, maxEditGrants at most. The edit is saved; nothing is asked.
func allowsMoreLines(grants []string, path string) []string {
	return effectLines("This edit allows more from the next run", grants, moreWords, path)
}

// allowsLessLines are allowsMoreLines for what the edit takes away.
func allowsLessLines(losses []string, path string) []string {
	return effectLines("This edit allows less from the next run, no longer", losses, rule.LossWords, path)
}

func effectLines(says string, grants []string, say func(string) string, path string) []string {
	if len(grants) == 0 {
		return nil
	}
	words := func(g string) string { return record.Printable(say(g)) }
	if len(grants) == 1 {
		return []string{says + ": " + words(grants[0])}
	}
	lines := []string{says + ":"}
	for i, g := range grants {
		if i == maxEditGrants {
			lines = append(lines, fmt.Sprintf("  and %d more: tego rules check %s prints the rules in full", len(grants)-i, shellQuote(path)))
			break
		}
		lines = append(lines, "  "+words(g))
	}
	return lines
}

// editSummary is the journal's words for a whole-text edit: the dashboard's free edit, so the history lists both in one wording.
const editSummary = "free edit of the whole text"

// editGuard is where `tego rules edit` journals an edit: the machine's ledger root holds the change journal (the one
// the dashboard and tego rules history read), and that root and tego's home are not places a contract may be changed.
// "" as the root journals nothing.
func editGuard(m *config.Machine) (rulefile.Guard, string) {
	root, err := ledgerRootOf(m)
	if err != nil || root == "" {
		return rulefile.Guard{}, "the ledger root is not known here"
	}
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		return rulefile.Guard{}, "the ledger root " + root + " does not exist yet"
	}
	g := rulefile.DefaultGuard(root)
	g.Refuse = append(g.Refuse, root)
	if m.Home != "" {
		g.Refuse = append(g.Refuse, filepath.Join(m.Home, ".tego"))
	}
	return g, ""
}

// saveEdit writes the checked edit over the file the editor was opened on and says so. The write goes through the one
// writer the dashboard uses (rulefile.Replace: the same guards, the old text kept as <file>.bak, one journal line via
// "cli"), so the edit is in the change history and tego rules undo can give the old text back. A file the writer's
// guards refuse (not yours alone, a link, under tego's own folders) or a machine with no ledger root yet is still
// saved as before, and the output says that the edit is not in the history and cannot be undone: the limit is stated,
// never silent.
func saveEdit(ctx context.Context, m *config.Machine, path string, edited []byte, original os.FileInfo, text []byte, folder *editFolder, direction rule.Direction, stdout, stderr io.Writer) int {
	// The history's writer gets the folder opened before the editor (Guard.Held, with its identity), as the fallback
	// does: it pins that descriptor and never resolves the path again, so a path pointed elsewhere while the editor
	// was open (at a folder holding the same text) does not take the edit. abs is the path the folder was opened by,
	// links resolved then, for the journal and for words.
	abs := filepath.Join(folder.dir, folder.name)
	g, why := editGuard(m)
	if why == "" {
		id, err := folder.identity()
		if err != nil {
			message(stderr, path, 0, 0, "tego rules edit: "+err.Error(), codeIO)
			return identity.ExitError
		}
		g.Held, g.ExpectedDirectory = folder.root, &id
		if _, err := rulefile.Read(abs, g); err != nil {
			why = "the writer that keeps the history refuses this file: " + err.Error()
		}
	}
	if why != "" {
		if err := writeOverUnchanged(folder, edited, original, text); err != nil {
			message(stderr, path, 0, 0, "tego rules edit: "+err.Error(), codeIO)
			return identity.ExitError
		}
		savedLine(stdout, path, folder)
		fmt.Fprintf(stdout, "Not in the change history, so tego rules undo cannot give the old text back (%s); the old text was not kept.\n", record.Printable(why))
		return identity.ExitOK
	}
	e, err := rulefile.Replace(ctx, g, abs, rulefile.Sum(text), edited,
		rulefile.Change{Via: "cli", Summary: editSummary, Direction: string(direction)})
	switch {
	case errors.Is(err, rulefile.ErrStale):
		message(stderr, path, 0, 0, "tego rules edit: the rules file changed while the editor was open; nothing was saved", codeIO)
		return identity.ExitError
	case errors.Is(err, rulefile.ErrJournal) && e != nil:
		savedLine(stdout, path, folder)
		message(stderr, path, 0, 0, "tego rules edit: "+record.Printable(err.Error())+"; the edit is not in the change history, so tego rules undo cannot undo it", codeIO)
		return identity.ExitError
	case err != nil:
		message(stderr, path, 0, 0, "tego rules edit: "+record.Printable(err.Error()), codeIO)
		return identity.ExitError
	}
	savedLine(stdout, path, folder)
	fmt.Fprintln(stdout, recordedWords(e, path))
	return identity.ExitOK
}

// editCopy opens a copy of text in the person's editor and returns what they saved; nil after printing why not.
func editCopy(path string, text []byte, stderr io.Writer) ([]byte, int) {
	dir, err := os.MkdirTemp("", "tego-edit-")
	if err != nil {
		message(stderr, "", 0, 0, "tego rules edit: "+err.Error(), codeIO)
		return nil, identity.ExitError
	}
	defer func() { _ = os.RemoveAll(dir) }()
	copyFolder, err := openMadeFolder(dir, filepath.Base(path))
	if err == nil {
		defer func() { _ = copyFolder.root.Close() }() // a path descriptor: nothing to flush
		err = copyFolder.create(text)
	}
	if err != nil {
		message(stderr, "", 0, 0, "tego rules edit: "+err.Error(), codeIO)
		return nil, identity.ExitError
	}
	tmp := filepath.Join(copyFolder.dir, copyFolder.name)
	editorVar := "VISUAL"
	editor := strings.Fields(os.Getenv("VISUAL"))
	if len(editor) == 0 {
		editorVar = "EDITOR"
		editor = strings.Fields(os.Getenv("EDITOR"))
	}
	if len(editor) == 0 {
		editorVar = "" // neither is set, so no variable is to blame. nano says on its screen how to save and leave
		editor = []string{"nano"}
	}
	err = runEditor(editor, tmp)
	if err != nil && editorVar == "" && proc.NotFound(err) {
		err = runEditor([]string{"vi"}, tmp)
	}
	if err != nil {
		// The editor's command line comes from the person's environment and may hold anything, so it is never
		// printed: the message names the variable, or says what was tried when neither is set, and gives the
		// cause (pkg/spec/identity envtext.go, rule (b)).
		if editorVar == "" && proc.NotFound(err) {
			message(stderr, "", 0, 0, "tego rules edit: no editor was found (nano and vi were tried, as neither VISUAL nor EDITOR is set); "+
				"install one, or name yours with EDITOR, as in: EDITOR=/path/to/editor tego rules edit "+shellQuote(path)+"; nothing was saved", codeIO)
			return nil, identity.ExitError
		}
		asked, inspect := "the editor tried when neither VISUAL nor EDITOR is set,", ""
		if editorVar != "" {
			asked, inspect = "the editor $"+editorVar+" names", "; "+identity.EnvInspect(editorVar)
		}
		message(stderr, "", 0, 0, fmt.Sprintf("tego rules edit: %s %s%s; nothing was saved", asked, editorFailure(err), inspect), codeIO)
		return nil, identity.ExitError
	}
	edited, _, err := copyFolder.read(copyFolder.name)
	if err != nil {
		message(stderr, "", 0, 0, "tego rules edit: "+err.Error(), codeIO)
		return nil, identity.ExitError
	}
	return edited, identity.ExitOK
}

// runEditor starts the editor on file and waits for it.
func runEditor(editor []string, file string) error {
	cmd := proc.Command(editor[0], append(editor[1:], file)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if _, err := proc.Start(cmd); err != nil {
		return err
	}
	return cmd.Wait()
}

// editFolder is the folder of the rules file tego rules edit opened, held from before the editor to the save: the
// save that does not go through the history's writer (writeOverUnchanged) and the rejected edit are written beneath it,
// and the path is not resolved again. The folder is one an agent may write (a project's), so a link swapped into its
// path while the editor is open, or between the check and the rename, would otherwise take the person's edit
// elsewhere: into another folder's agent.yaml.
type editFolder struct {
	root *sys.FD // the folder, opened with beneath.Root: no link on its path
	dir  string  // its path, links resolved, for words
	name string  // the rules file's name in it
}

// savedLine says the edit is saved. When the folder held is no longer the one at its path (it was moved, or the path
// now leads elsewhere), the edit went to the folder opened, wherever it is now, and the line says so rather than name
// a path that holds something else.
func savedLine(stdout io.Writer, path string, f *editFolder) {
	if f.moved() {
		fmt.Fprintf(stdout, "✓ Saved and checked %s: the folder was moved while you edited; saved in the folder you opened, which %s no longer leads to\n",
			f.name, f.dir)
		return
	}
	fmt.Fprintf(stdout, "✓ Saved and checked %s\n", path)
}

// openMadeFolder holds the temporary folder os.MkdirTemp made at dir, for the editor's copy named name: the folder's
// links are resolved once and it is opened with no link on its path, and it must be a 0700 folder of this user's, as
// MkdirTemp made it, so a folder put in its place before this open is refused.
func openMadeFolder(dir, name string) (*editFolder, error) {
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	root, err := beneath.Root(resolved)
	if err != nil {
		return nil, err
	}
	f := &editFolder{root: root, dir: resolved, name: name}
	var st unix.Stat_t
	if err := root.Fstat(&st); err != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0o777 != 0o700 {
		_ = root.Close() // a path descriptor: nothing to flush
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%s is not the private folder that was made for the edit", resolved)
	}
	return f, nil
}

// create makes the folder's file f.name, exclusively, holding text, for the editor to open.
func (f *editFolder) create(text []byte) error {
	fd, _, err := beneath.Open(context.Background(), f.root, f.dir, f.name,
		beneath.Options{Flags: unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL, Mode: 0o600})
	if err != nil {
		return err
	}
	file, err := fd.Release(filepath.Join(f.dir, f.name))
	if err != nil {
		_ = fd.Close() // Release failed; the owner still holds it, and nothing was written
		return err
	}
	_, err = file.Write(text)
	if cerr := file.Close(); err == nil {
		err = cerr
	}
	return err
}

// identity is the device and inode of the folder held.
func (f *editFolder) identity() (registry.DirectoryIdentity, error) {
	var st unix.Stat_t
	if err := f.root.Fstat(&st); err != nil {
		return registry.DirectoryIdentity{}, err
	}
	return registry.DirectoryIdentity{Device: uint64(st.Dev), Inode: st.Ino}, nil
}

// moved reports whether the folder at f.dir now is not the folder held (or there is none): looked up again for words
// alone; nothing is written through it.
func (f *editFolder) moved() bool {
	now, err := beneath.Root(f.dir)
	if err != nil {
		return true
	}
	defer func() { _ = now.Close() }() // a path descriptor: nothing to flush
	var a, b unix.Stat_t
	if now.Fstat(&a) != nil || f.root.Fstat(&b) != nil {
		return true
	}
	return a.Dev != b.Dev || a.Ino != b.Ino
}

// openEditFolder resolves the folder of the rules file at path once and opens it with no link on its path.
func openEditFolder(path string) (*editFolder, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return nil, err
	}
	root, err := beneath.Root(dir)
	if err != nil {
		return nil, err
	}
	return &editFolder{root: root, dir: dir, name: filepath.Base(abs)}, nil
}

// read reads name in the folder through its descriptor (no link followed, no FIFO opened: beneath.Open), as
// readRulesPath reads a rules file, and says what it read.
func (f *editFolder) read(name string) ([]byte, os.FileInfo, error) {
	fd, _, err := beneath.Open(context.Background(), f.root, f.dir, name, beneath.Options{Flags: unix.O_RDONLY})
	if err != nil {
		return nil, nil, err
	}
	file, err := fd.Release(filepath.Join(f.dir, name))
	if err != nil {
		_ = fd.Close() // Release failed; the owner still holds it
		return nil, nil, err
	}
	defer func() { _ = file.Close() }() // read-only
	st, err := file.Stat()
	if err != nil {
		return nil, nil, err
	}
	data, err := config.ReadRulesFile(context.Background(), file, file.Name(), agent.MaxContractSize+1)
	if err == nil && len(data) > agent.MaxContractSize {
		err = fmt.Errorf("%s: %w", file.Name(), agent.ErrTooLarge)
	}
	return data, st, err
}

// writeOverUnchanged replaces only the version opened before the editor, keeping its mode; the file is read again
// through the held folder just before it is replaced.
func writeOverUnchanged(f *editFolder, text []byte, original os.FileInfo, before []byte) error {
	return atomicRulesWrite(f, f.name, text, original.Mode().Perm(), func() error {
		data, now, err := f.read(f.name)
		if err != nil {
			return err
		}
		if !os.SameFile(original, now) || !now.ModTime().Equal(original.ModTime()) || !bytes.Equal(data, before) {
			return errors.New("the rules file changed while the editor was open; nothing was saved")
		}
		return nil
	})
}

// atomicRulesWrite publishes text as name in the held folder f, a complete file or none, mode as given: a temporary
// file made exclusively beneath it (createTemp: beneath.Open O_CREAT|O_EXCL), written and synced, check run, then
// renamed onto name with renameat, both names relative to the held descriptor, so neither a link swapped into the
// folder's path nor a folder swapped for another reaches the rename. A link or anything but a regular file at name is
// refused, before and after check (fstatat, no link followed); renameat would replace a link that came after, not
// follow it. The final look, through the descriptor, refuses a name that holds another file than the one written.
func atomicRulesWrite(f *editFolder, name string, text []byte, mode os.FileMode, check func() error) error {
	regular := func() error {
		var st unix.Stat_t
		err := f.root.Fstatat(name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		if err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG {
			return errors.New("destination must be a regular file, not a link")
		}
		return nil
	}
	if err := regular(); err != nil {
		return err
	}
	tmp, file, err := createTemp(f.root, f.dir, ".tego-edit-")
	if err != nil {
		return err
	}
	// Gone after the rename (ENOENT): either way the temporary name goes.
	defer func() { _ = f.root.Borrow(func(n int) error { return unix.Unlinkat(n, tmp, 0) }) }()
	defer func() { _ = file.Close() }() // retain the created inode through publication; Sync reports write failures
	if _, err = file.Write(text); err == nil {
		err = file.Chmod(mode)
	}
	if err == nil {
		err = file.Sync()
	}
	if err != nil {
		return err
	}
	if check != nil {
		if err := check(); err != nil {
			return err
		}
	}
	if err := regular(); err != nil {
		return err
	}
	if err := f.root.Borrow(func(n int) error { return unix.Renameat(n, tmp, n, name) }); err != nil {
		return fmt.Errorf("rename %s to %s in %s: %w", tmp, name, f.dir, err)
	}
	held, err := file.Stat()
	if err != nil {
		return err
	}
	var published unix.Stat_t
	if err := f.root.Fstatat(name, &published, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if st, ok := held.Sys().(*syscall.Stat_t); !ok || st.Dev != published.Dev || st.Ino != published.Ino {
		return errors.New("the rules file changed underneath publication; check it before running")
	}
	return nil
}

// checkRules compiles a rules file's text as the file at path, the way tego learn --save checks what it saves and
// tego compile --offline checks a file, and prints its errors. A program the rules name that isn't installed yet is
// no error here, so rules can be saved and changed before it is: the returned lines name each such program, for the
// caller to print. tego run and tego rules check still refuse until it is installed. The errors name the file from: path
// itself, or the file or link a person gave whose text is to be saved as path.
func checkRules(ctx context.Context, m *config.Machine, path, from string, text []byte, stderr io.Writer, more ...agent.CompileOption) ([]string, error) {
	c, ds, err := agent.LoadBytes(path, text, profileSources(m))
	if err == nil {
		opts := append(learnCompileOptions(ctx, m), agent.Offline(), agent.DeferMissingPrograms())
		_, ds, err = agent.Compile(c, m, append(opts, more...)...)
	}
	if err != nil {
		if errs := slices.DeleteFunc(ds, func(d agent.Diagnostic) bool { return d.Severity != agent.SeverityError }); len(errs) > 0 {
			for i := range errs {
				if errs[i].File == path {
					errs[i].File = from
				}
			}
			_ = agent.WriteDiagnostics(stderr, errs)
		} else {
			message(stderr, from, 0, 0, err.Error(), agent.CodeSchema)
		}
		return nil, err
	}
	return missingProgramLines(ds, c.Name), nil
}

// quotedWord is the first quoted word of a diagnostic's message: the program an exec-not-on-path line names.
var quotedWord = regexp.MustCompile(`"(?:package:)?([^"]+)"`) // package:gcc waits for gcc

// missingProgramLines is one line per program the rules name that isn't installed, each once, in the order found.
func missingProgramLines(ds []agent.Diagnostic, name string) []string {
	var lines []string
	seen := map[string]bool{}
	for _, d := range ds {
		if d.Code != agent.CodeExecNotOnPath {
			continue
		}
		program := d.Message
		if m := quotedWord.FindStringSubmatch(d.Message); m != nil {
			program, _, _ = strings.Cut(m[1], " ") // "kubectl get" is the program kubectl
		}
		if seen[program] {
			continue
		}
		seen[program] = true
		lines = append(lines, program+" isn't installed: install it, then check with tego rules check "+name)
	}
	return lines
}

// editorFailure says why an editor did not finish, without its command line: it was not found, it could not be
// started (with the system's reason, permission denied among them), it exited with a status, or a signal ended it.
func editorFailure(err error) string {
	// A finished process's state, as the error of a wait carries it (the standard library's exit error).
	var exit interface {
		ExitCode() int
		Sys() any
	}
	if errors.As(err, &exit) {
		if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return "was ended by signal " + strconv.Itoa(int(ws.Signal())) + " (" + ws.Signal().String() + ")"
		}
		return "exited with status " + strconv.Itoa(exit.ExitCode())
	}
	var errno syscall.Errno
	switch {
	case proc.NotFound(err):
		return "was not found"
	case errors.Is(err, fs.ErrPermission):
		return "could not be started: permission denied"
	case errors.As(err, &errno):
		return "could not be started: " + errno.Error()
	}
	return "could not be started"
}
