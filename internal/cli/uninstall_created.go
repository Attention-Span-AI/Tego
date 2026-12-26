// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The last group of tego uninstall: what Tego's list (created.go) says it made on this machine outside its own folders.
// Rule of the group: a file is removed only when the list shows Tego wrote it and it is still as Tego wrote it; a link is
// never followed; a folder goes only when it is empty; the list itself goes last, and only when nothing it names is left.

// manyNames shows at most four names, then a count.
func manyNames(names []string) string {
	if len(names) <= 4 {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:4], ", ") + fmt.Sprintf(" and %d more", len(names)-4)
}

// printableName is a name read from disk as it may be printed: the tree's printable filter for text an agent could have chosen
// (record.Printable) turns every control character into an escape, so a name never moves the cursor or forges a line.
func printableName(name string) string { return record.Printable(name) }

// printableNames is manyNames over names read from disk.
func printableNames(names []string) string {
	safe := make([]string, len(names))
	for i, n := range names {
		safe[i] = printableName(n)
	}
	return manyNames(safe)
}

// notWritten names a line of the list that failed the check made when it is used (ADR 0172), and leaves it where it is.
func (e *uninstallEnv) notWritten(p *uninstallPlan, path string) {
	p.left = append(p.left, printableName(e.tilde(path))+": not removed: the list's entry is not one Tego could have written")
}

// whereTegoMadeIt reports whether t, with the links in its parent folders followed, is inside the home (also followed) or
// in the place outside it that the list names (createdThing.At). Anything else stays, and the last screen says why.
func (e *uninstallEnv) whereTegoMadeIt(p *uninstallPlan, t createdThing) bool {
	at, err := outsideHome(e.home, t.Path)
	switch {
	case err != nil:
		p.left = append(p.left, printableName(e.tilde(t.Path))+": not removed: the way to it could not be followed ("+oneLine(err.Error())+")")
	case at != "" && at != t.At:
		p.left = append(p.left, printableName(e.tilde(t.Path))+": not removed: a link leads out of your home, to "+printableName(at)+
			", and Tego has no record of making it there. Look at it and remove it yourself")
	default:
		return true
	}
	return false
}

func (p *uninstallPlan) forget(kind, path string) {
	p.forgotten = append(p.forgotten, createdThing{Kind: kind, Path: path})
}

func (e *uninstallEnv) scanCreated(ctx context.Context, p *uninstallPlan) {
	list, err := loadCreated(e.home)
	if err != nil {
		p.notes = append(p.notes, "Could not read the list of what Tego made ("+oneLine(err.Error())+"), so only what can be shown to be Tego's is offered.")
		list = &createdList{Version: 1}
	}
	// the installer's note counts here, in memory: nothing is written until the person has said yes (adoptNote)
	if e.self != "" {
		for _, t := range readInstallNote(e.home, filepath.Dir(e.self)) {
			if t.Kind == createdLingerAt && len(list.of(createdLingerAt)) > 0 {
				continue
			}
			list.add(t)
		}
	}
	p.list = list
	e.planSamples(p, list)
	e.planProjectStates(p, list)
	e.planLogins(p, list)
	e.planNode(p, list)
	e.planFeatureData(p, list)
	e.planSystemdFolders(p)
	e.planFolders(p, list)
	e.planLinger(p, list)
}

// ---- the sample project --------------------------------------------------------------------------------------

// sampleStaysBecause says why a recorded sample project does not go with Tego by itself, "" when it does: Tego made
// the folder, every file it wrote there is as it wrote it, nothing else is in it, and no agent kept anything there.
func sampleStaysBecause(t createdThing, s sampleState) string {
	switch {
	case len(s.changed) > 0:
		return "you changed " + printableNames(s.changed) + " since Tego wrote " + pronoun(len(s.changed))
	case len(s.extra) > 0:
		return "it holds what Tego did not write (" + printableNames(s.extra) + ")"
	case !t.MadeDir:
		return "the folder was there before Tego wrote in it"
	case len(s.same) < len(t.Files):
		return "files Tego wrote there are gone"
	case keepsAgentState(t.Path):
		return "an agent kept its sessions or settings in its .tego folder"
	}
	return ""
}

// keepsAgentState reports whether an agent left files in the folder of its own that the rules give it under .tego:
// its sessions, its settings, a sign-in made inside a run. A folder that cannot be read counts as holding some.
func keepsAgentState(dir string) bool {
	found := false
	for _, own := range []string{"claude", "pi"} {
		_ = filepath.WalkDir(filepath.Join(dir, ".tego", own), func(_ string, d fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) || (err == nil && d.IsDir()) {
				return nil
			}
			found = true
			return fs.SkipAll
		})
	}
	return found
}

// takesAgentState reports whether --everything also deletes what an agent left in the sample's .tego/claude and
// .tego/pi: Tego made that .tego folder (the sample's entry names it, or tego init's own), which then goes whole unless a
// file of the person's is in it (removeSample, planProjectStates).
func takesAgentState(list *createdList, t createdThing) bool {
	tego := filepath.Join(t.Path, ".tego")
	made := containsString(t.Dirs, ".tego") || slices.ContainsFunc(list.of(createdProject), func(p createdThing) bool { return p.Path == tego })
	return made && keepsAgentState(t.Path)
}

func (e *uninstallEnv) planSamples(p *uninstallPlan, list *createdList) {
	listed := map[string]bool{}
	for _, t := range list.of(createdSample) {
		t := t
		listed[t.Path] = true
		if !underHome(e.home, t.Path) || !sampleNamesOK(t) {
			e.notWritten(p, t.Path)
			continue
		}
		if !e.whereTegoMadeIt(p, t) {
			continue
		}
		planned, err := os.Lstat(t.Path)
		if err != nil || !planned.IsDir() {
			p.forget(createdSample, t.Path) // gone, or no longer a folder: nothing of it to remove
			continue
		}
		s := inspectSample(t)
		shown := printableName(e.tilde(t.Path))
		what := fmt.Sprintf("remove the sample project %s (%d file%s Tego wrote there, as it wrote them)", shown, len(s.same), plural(len(s.same)))
		if len(s.same) == 0 {
			what = "remove the sample project " + shown + " (Tego wrote nothing there that is still unchanged)"
		}
		// An untouched sample goes with Tego. Any other waits for the last group, and the last screen says why.
		group, why := groupCreated, sampleStaysBecause(t, s)
		if why == "" {
			group = groupTego
		} else {
			line := "Kept: " + shown + ", because " + why + ". tego uninstall --everything (after a reinstall) removes what is still as Tego wrote it there."
			if takesAgentState(list, t) {
				line += " That also deletes the agent's .tego/claude and .tego/pi there, with its sessions, settings and sign-in, unless .tego holds a file of yours."
				if len(projectFilesOfTheirs(os.DirFS(filepath.Join(t.Path, ".tego")))) == 0 {
					what += ", and the agent's .tego/claude and .tego/pi (sessions, settings, sign-in)"
				}
			}
			p.sampleStays = append(p.sampleStays, line)
		}
		p.steps = append(p.steps, step{group: group, text: what, do: func(context.Context) error {
			if group == groupTego && p.servicesStay {
				return stepKept{shown + ": kept, a service of yours stays and may use it; tego uninstall --stop-agents removes both"}
			}
			stays, err := removeSample(t, planned, false)
			if errors.Is(err, errChangedWhileRunning) {
				return stepKept{printableName(e.tilde(t.Path)) + ": " + changedWhileRunningNote}
			}
			e.sampleOutcome(p, t, stays, false)
			return err
		}})
		if len(s.changed) > 0 {
			names := printableNames(s.changed)
			n := len(s.changed)
			p.steps = append(p.steps, step{group: groupCreated,
				text:     fmt.Sprintf("ask about %d file%s you changed in %s since Tego wrote %s (%s)", n, plural(n), shown, pronoun(n), names),
				ask:      fmt.Sprintf("Also delete the %d file%s in %s that you changed since Tego wrote %s (%s)? This cannot be undone.", n, plural(n), shown, pronoun(n), names),
				keepNote: fmt.Sprintf("%s: kept the %d file%s you changed (%s)", shown, n, plural(n), names),
				do: func(context.Context) error {
					stays, err := removeSample(t, planned, true)
					if errors.Is(err, errChangedWhileRunning) {
						return stepKept{shown + ": " + changedWhileRunningNote}
					}
					e.sampleOutcome(p, t, stays, true)
					return err
				}})
		}
	}
	// a sample project from before Tego kept a list, or one the list lost: it cannot be shown to be unchanged (asked about
	// only for --everything)
	sample := filepath.Join(e.home, guideSample)
	if st, err := os.Lstat(sample); err == nil && st.IsDir() && !listed[sample] {
		shown := printableName(e.tilde(sample))
		if !e.everything {
			p.after = append(p.after, "Kept: "+shown+", because Tego has no record of making it. Delete the folder yourself when you no longer need it.")
			return
		}
		p.steps = append(p.steps, step{group: groupCreated,
			text:     "ask about " + shown + " (the sample project; Tego has no record of what it wrote there)",
			ask:      "Delete " + shown + " and everything in it? Tego has no record of what it wrote there, so it cannot tell your changes from its own. This cannot be undone.",
			keepNote: shown + ": kept (Tego has no record of making it, so it cannot show it is unchanged); delete the folder yourself when you no longer need it",
			do: func(context.Context) error {
				if st, err := os.Lstat(sample); err != nil || !st.IsDir() {
					return nil
				}
				return os.RemoveAll(sample)
			}})
	}
}

func pronoun(n int) string {
	if n == 1 {
		return "it"
	}
	return "them"
}

// sampleOutcome says what a sample removal left: the files the person changed (named) and anything else in the folder.
func (e *uninstallEnv) sampleOutcome(p *uninstallPlan, t createdThing, stays []string, includeChanged bool) {
	shown := printableName(e.tilde(t.Path))
	if len(stays) == 0 {
		p.forget(createdSample, t.Path)
		return
	}
	s := inspectSample(t)
	if !includeChanged && len(s.changed) > 0 {
		// the changed files are asked about by the step that follows; only the rest is said here
		stays = s.extra
	}
	if len(stays) > 0 {
		p.left = append(p.left, fmt.Sprintf("%s still holds %d file%s or folder%s Tego did not write (%s): they are yours, so they stay", shown, len(stays), plural(len(stays)), plural(len(stays)), printableNames(stays)))
	}
}

// ---- the .tego folder of a project --------------------------------------------------------------------------

// projectScratch are the places under a project's .tego that hold only what a run writes for itself: its caches and
// temporary files, and the own folder the rules give Claude Code and Pi there (sessions, settings, a sign-in made
// inside a run).
var projectScratch = map[string]bool{"cache": true, "tmp": true, "claude": true, "pi": true}

func (e *uninstallEnv) planProjectStates(p *uninstallPlan, list *createdList) {
	for _, t := range list.of(createdProject) {
		t := t
		if !underHome("", t.Path) || filepath.Base(t.Path) != ".tego" || e.isOwnTegoFolder(t.Path) { // "": any clean absolute path
			e.notWritten(p, t.Path)
			continue
		}
		if !underHome(e.home, t.Path) {
			if isDir(t.Path) {
				p.left = append(p.left, printableName(t.Path)+": not removed: this project is outside your home folder. Look at it and remove it yourself")
			} else {
				p.forget(createdProject, t.Path)
			}
			continue
		}
		if !e.whereTegoMadeIt(p, t) {
			continue
		}
		tego, err := os.Lstat(t.Path)
		if err != nil || !tego.IsDir() {
			p.forget(createdProject, t.Path)
			continue
		}
		project, err := os.Stat(filepath.Dir(t.Path))
		if err != nil {
			p.forget(createdProject, t.Path)
			continue
		}
		goes := ""
		if kept := agentFoldersIn(t.Path); len(kept) > 0 {
			goes = ", with " + namesList(kept) + " in it: the agent's sessions, settings and sign-in"
		}
		p.steps = append(p.steps, step{group: groupCreated,
			text: "remove " + printableName(e.tilde(t.Path)) + " (the folder Tego made in that project, when it holds nothing of yours" + goes + ")",
			do: func(context.Context) error {
				shown := printableName(e.tilde(t.Path))
				mine, err := removeProjectState(t.Path, project, tego)
				switch {
				case errors.Is(err, errChangedWhileRunning):
					return stepKept{shown + ": " + changedWhileRunningNote}
				case err != nil:
					return err
				case len(mine) > 0:
					return stepKept{fmt.Sprintf("%s: kept, it holds %d file%s of yours (%s)", shown, len(mine), plural(len(mine)), printableNames(mine))}
				}
				p.forget(createdProject, t.Path)
				return nil
			}})
	}
}

// agentFoldersIn are the agents' own folders in a project's .tego folder at path.
func agentFoldersIn(path string) (names []string) {
	for i := range agentknow.Agents {
		needs := agentknow.Agents[i].Needs
		if needs != nil && projectScratch[needs.Own] && isDir(filepath.Join(path, needs.Own)) && !slices.Contains(names, needs.Own) {
			names = append(names, needs.Own)
		}
	}
	return names
}

// isOwnTegoFolder reports whether path is Tego's own ~/.tego, compared with the links in both followed.
func (e *uninstallEnv) isOwnTegoFolder(path string) bool {
	own := filepath.Join(e.home, ".tego")
	if r, err := filepath.EvalSymlinks(filepath.Dir(own)); err == nil {
		own = filepath.Join(r, ".tego")
	}
	if r, err := filepath.EvalSymlinks(filepath.Dir(path)); err == nil {
		path = filepath.Join(r, filepath.Base(path))
	}
	return path == own
}

// errChangedWhileRunning means a folder is no longer the one the plan checked: nothing was removed from it.
var errChangedWhileRunning = errors.New("the folder changed while the removal ran")

const changedWhileRunningNote = "changed while this ran: not removed"

// leftOnce says a line on the last screen, once however many steps reach it.
func (p *uninstallPlan) leftOnce(line string) {
	if !slices.Contains(p.left, line) {
		p.left = append(p.left, line)
	}
}

// openPlanned opens the folder dir once and returns it only while it is the folder the plan saw (same device and inode).
// os.OpenRoot follows a link in the name, so the comparison is what binds the removal to the checked folder: a link
// swapped in for it, or for a folder above it, opens some other folder. Everything after goes through the returned root,
// never by path again. A folder that is gone returns fs.ErrNotExist.
func openPlanned(dir string, planned os.FileInfo) (*os.Root, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	opened, err := root.Stat(".")
	if err != nil {
		_ = root.Close() // nothing was changed through it
		return nil, err
	}
	if !os.SameFile(opened, planned) {
		_ = root.Close()
		return nil, errChangedWhileRunning
	}
	return root, nil
}

// removeProjectState removes the .tego folder at path unless it holds something of the person's (then it returns what).
// The project folder is opened once and must be the one the plan saw; .tego must be the plan's too, and is checked and
// emptied through that folder.
func removeProjectState(path string, project, tego os.FileInfo) (mine []string, err error) {
	root, err := openPlanned(filepath.Dir(path), project)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }() // only read and removed through
	return removeScratchFolder(root, filepath.Base(path), tego)
}

// removeScratchFolder removes the folder name inside root unless it holds files of the person's (it then returns them).
// planned is the folder the plan saw, nil when the plan saw none. A name that is a link, or another folder than planned,
// is errChangedWhileRunning. The folder's contents go through the root opened on it, so a swap of name for a link after
// the check cannot send the removal elsewhere.
func removeScratchFolder(root *os.Root, name string, planned os.FileInfo) (mine []string, err error) {
	st, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	switch {
	case !st.IsDir() && planned == nil:
		return nil, nil // a link or a file is not a folder to remove, and nothing said it would be one
	case !st.IsDir() || (planned != nil && !os.SameFile(st, planned)):
		return nil, errChangedWhileRunning
	}
	inner, err := root.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = inner.Close() }()
	opened, err := inner.Stat(".")
	if err != nil {
		return nil, err
	}
	if !os.SameFile(opened, st) {
		return nil, errChangedWhileRunning
	}
	if mine = projectFilesOfTheirs(inner.FS()); len(mine) > 0 {
		return mine, nil
	}
	entries, err := fs.ReadDir(inner.FS(), ".")
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if err := inner.RemoveAll(e.Name()); err != nil {
			return nil, err
		}
	}
	return nil, root.Remove(name)
}

// projectFilesOfTheirs lists the regular files in a project's .tego folder that are not in cache or tmp: contracts and
// notes the person may have written or edited.
func projectFilesOfTheirs(dir fs.FS) []string {
	var out []string
	_ = fs.WalkDir(dir, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == "." {
			return nil
		}
		top, _, _ := strings.Cut(path, "/")
		if projectScratch[top] && d.IsDir() {
			return fs.SkipDir
		}
		if !d.IsDir() && ".tego/"+path != ownIgnoreFile { // that one is Tego's, and means nothing without the folder
			out = append(out, path)
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// ---- folders -----------------------------------------------------------------------------------------------

// whenEmpty says in the plan that a folder goes only when nothing is left in it by then. The line of a finished step leaves
// it out (doneText).
const whenEmpty = " when empty by then"

// systemdFolders are the folders only unit files and timer stamps live in, which a copy of the example units and the clean-up
// timer make, the two systemd folders above them last: each goes only when it is empty by then.
var systemdFolders = []string{".config/systemd/user", ".local/share/systemd/timers", ".config/systemd", ".local/share/systemd"}

func (e *uninstallEnv) planSystemdFolders(p *uninstallPlan) {
	var present []string
	for _, rel := range systemdFolders {
		if st, err := os.Lstat(filepath.Join(e.home, rel)); err == nil && st.IsDir() {
			present = append(present, e.tilde(filepath.Join(e.home, rel)))
		}
	}
	if len(present) == 0 {
		return
	}
	p.steps = append(p.steps, step{group: groupCreated,
		text: "remove " + strings.Join(present, ", ") + whenEmpty + " (only unit files and timer stamps live there)",
		do: func(context.Context) error {
			var gone []string // one that holds something else is not Tego's, and no line is due
			for _, rel := range systemdFolders {
				full := filepath.Join(e.home, rel)
				if st, err := os.Lstat(full); err == nil && st.IsDir() && os.Remove(full) == nil { // only when empty
					gone = append(gone, e.tilde(full))
				}
			}
			if len(gone) == 0 {
				return stepDone{}
			}
			return stepDone{"Removed " + strings.Join(gone, ", ")}
		}})
}

func (e *uninstallEnv) planFolders(p *uninstallPlan, list *createdList) {
	var folders []string
	listed := map[string]bool{}
	for _, t := range list.of(createdFolder) {
		if t.Path == filepath.Join(e.home, configDirRel) {
			continue // ~/.config holds the list itself until the last step: finishList takes it away
		}
		if underHome(e.home, t.Path) {
			folders = append(folders, t.Path)
			listed[t.Path] = true
		}
	}
	sort.Slice(folders, func(i, j int) bool { return len(folders[i]) > len(folders[j]) })
	for _, f := range folders {
		f := f
		st, err := os.Lstat(f)
		if err != nil || !st.IsDir() {
			p.forget(createdFolder, f)
			continue
		}
		p.steps = append(p.steps, step{group: groupCreated,
			text: "remove the folder " + printableName(e.tilde(f)) + whenEmpty + " (Tego made it)",
			do: func(context.Context) error {
				switch err := os.Remove(f); {
				case err == nil || errors.Is(err, fs.ErrNotExist):
					p.forget(createdFolder, f)
				case fileExistsNonEmpty(f):
					return stepKept{printableName(e.tilde(f)) + ": kept, it holds other files of yours"}
				default:
					return err
				}
				return nil
			}})
	}
	if cfg := filepath.Join(e.home, configDirRel); list.configDirEntry(e.home) {
		if st, err := os.Lstat(cfg); err == nil && st.IsDir() {
			p.steps = append(p.steps, step{group: groupCreated,
				text: "remove the folder " + e.tilde(cfg) + whenEmpty + " (tego setup made it; the list that is in it goes first)",
				do:   func(context.Context) error { return stepDone{} }}) // finishList does it, after the last step
		}
	}
	// a folder an install from before the list made: it may have been there before Tego (asked about only for --everything)
	bin := filepath.Join(e.home, ".local", "bin")
	if st, err := os.Lstat(bin); err == nil && st.IsDir() && !listed[bin] && p.hasGroup(groupPrograms) && e.everything {
		p.steps = append(p.steps, step{group: groupCreated,
			text:     "ask about the folder " + e.tilde(bin) + " if it is empty by then (Tego has no record of making it)",
			ask:      "Remove " + e.tilde(bin) + " when it is empty? Tego has no record of whether it made it. On Ubuntu, Debian and Fedora an existing folder also puts it on your PATH.",
			keepNote: e.tilde(bin) + ": kept (Tego has no record of making it)",
			do: func(context.Context) error {
				if fileExistsNonEmpty(bin) {
					return stepKept{e.tilde(bin) + ": kept, it holds other files of yours"}
				}
				err := os.Remove(bin)
				if errors.Is(err, fs.ErrNotExist) {
					return nil
				}
				return err
			}})
	}
}

// ---- linger -------------------------------------------------------------------------------------------------

// lingerBy is the By of a linger-found entry that records a change Tego itself made.
const lingerBy = "tego"

func (e *uninstallEnv) planLinger(p *uninstallPlan, list *createdList) {
	found := list.of(createdLingerAt)
	if len(found) == 0 || e.linger == nil {
		return
	}
	on, offCmd := e.linger()
	// Only a change Tego made itself is Tego's to undo. The installer's reading ("off when installed") does not say who
	// turned it on since, and a person's own lingering services stop at logout when it goes off: an entry with no By, and an
	// old list that may hold a wrong one, leave it on (reportLinger says so in one sentence).
	if found[0].Linger != "off" || found[0].By != lingerBy || !on {
		return
	}
	p.steps = append(p.steps, step{group: groupCreated,
		text: "turn linger back off for your account (Tego turned it on)",
		do: func(ctx context.Context) error {
			p.lingerReported = true
			if p.servicesStay {
				return stepKept{"linger is still on for your account: the services above need it. To turn it off later: " + offCmd}
			}
			if e.lingerOff == nil {
				return stepKept{"linger is still on for your account (Tego could not ask the system to turn it off). To turn it off: " + offCmd}
			}
			if err := e.lingerOff(ctx); err != nil {
				return stepKept{"linger is still on for your account: the system did not let Tego turn it off (" + lingerOffWords(err.Error()) + "). To turn it off: " + offCmd}
			}
			p.lingerDone = true
			p.forget(createdLingerAt, "")
			return nil
		}})
}

// ---- the list, last -----------------------------------------------------------------------------------------

// adoptNote writes the installer's note into the list on disk and removes the note: after the person said yes.
func (e *uninstallEnv) adoptNote() {
	if e.self != "" {
		adoptInstallNote(e.home, filepath.Dir(e.self))
	}
}

// finishList writes what is left of the list, or removes it when nothing is. It runs after every other step.
func (e *uninstallEnv) finishList(p *uninstallPlan, servicesStay bool) {
	if p.list == nil {
		return
	}
	full := filepath.Join(e.home, createdRel)
	unlock, err := lockCreated(e.home, false)
	if errors.Is(err, errCreatedBusy) {
		p.listStays = true
		p.left = append(p.left, e.tilde(full)+": not changed: "+err.Error())
		return
	}
	if err != nil {
		return // its folder is gone, and the list with it
	}
	defer unlock()
	c, err := loadCreated(e.home)
	if err != nil {
		return
	}
	for _, f := range p.forgotten {
		if f.Kind == createdLingerAt {
			c.Things = dropKind(c.Things, createdLingerAt)
			continue
		}
		c.remove(f.Kind, f.Path)
	}
	for _, t := range c.of(createdProject) {
		// one that is gone, as the test project's is with it, and one outside the home, which is only ever named
		if _, err := os.Lstat(t.Path); errors.Is(err, fs.ErrNotExist) || p.doAll && !underHome(e.home, t.Path) {
			c.remove(createdProject, t.Path)
		}
	}
	if p.doAll {
		// linger the installer found on is not Tego's to turn off; one it found off but that is off now needs no line
		on, _ := e.lingerNow()
		if f := c.of(createdLingerAt); len(f) > 0 && (f[0].By != lingerBy || !on || p.lingerDone) {
			c.Things = dropKind(c.Things, createdLingerAt)
		}
	}
	// ~/.config goes with the list: the list is the last thing in it, so it can only be taken away once the list is.
	// Only when the person said yes to this group, only a real folder, and os.Remove only removes an empty one.
	cfg := filepath.Join(e.home, configDirRel)
	cfgListed := c.configDirEntry(e.home)
	if cfgListed && len(c.Things) == 1 && p.doAll {
		c.remove(createdFolder, cfg)
	}
	if len(c.Things) == 0 {
		if err := os.Remove(full); err == nil {
			_ = os.Remove(filepath.Dir(full)) // only when it is now empty
			if st, err := os.Lstat(cfg); cfgListed && err == nil && st.IsDir() {
				_ = os.Remove(cfg)
			}
		}
		return
	}
	if err := saveCreated(e.home, c); err != nil {
		return
	}
	p.listStays = true
	if p.doAll {
		p.left = append(p.left, e.tilde(full)+": stays on purpose, it names a folder or project Tego made that now holds files of yours (kept above), so that "+
			"after a reinstall tego uninstall --everything can remove it once you have emptied it; delete this file by hand if you want nothing of Tego left")
	} else {
		p.after = append(p.after, "The list of what Tego made stays in "+e.tilde(full)+", so that tego uninstall --everything can remove it after a reinstall.")
	}
}

func dropKind(in []createdThing, kind string) []createdThing {
	out := in[:0]
	for _, t := range in {
		if t.Kind != kind {
			out = append(out, t)
		}
	}
	return out
}

func (e *uninstallEnv) lingerNow() (bool, string) {
	if e.linger == nil {
		return false, ""
	}
	return e.linger()
}
