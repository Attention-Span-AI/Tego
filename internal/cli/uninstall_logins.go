// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/attention-span-ai/tego/internal/agentknow"
)

// planLogins plans the folders an agent keeps a login of its own in (setup_guide_kept.go). Of one the list names, the
// login goes with Tego's own files, as the saved sign-ins do, and the settings and sessions the agent kept beside it are
// the person's to give up, so they take the last group; where there are none the folder goes whole. One the list does not
// name is the person's, or a run made it: it stays, and the last screen names it. All of it stays while a service that
// may use it does.
func (e *uninstallEnv) planLogins(p *uninstallPlan, list *createdList) {
	things := list.of(createdLogin)
	for _, t := range things {
		if !e.keptFolder(t.Path) {
			e.notWritten(p, t.Path)
		}
	}
	for _, a := range agentknow.Agents {
		for i := range a.KeptLogins {
			k := &a.KeptLogins[i]
			at := slices.IndexFunc(things, func(t createdThing) bool { return t.Path == filepath.Join(e.home, k.Folder) })
			if at < 0 || e.whereTegoMadeIt(p, things[at]) {
				e.planLogin(p, a.Display, k, at >= 0)
			}
		}
	}
	for _, at := range signInsLeft(filepath.Join(e.home, ".tego")) {
		p.appendStep(groupTego, "remove "+printableName(e.tilde(at))+" (a sign-in that did not finish)", func(context.Context) error { return os.RemoveAll(at) })
	}
}

// planLogin is planLogins for one login, whose folder the list names when listed.
func (e *uninstallEnv) planLogin(p *uninstallPlan, agent string, k *agentknow.KeptLogin, listed bool) {
	dir := filepath.Join(e.home, k.Folder)
	shown := printableName(e.tilde(dir))
	planned, err := os.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if listed {
			p.forget(createdLogin, dir)
		}
		return
	case err != nil:
		p.left = append(p.left, shown+": not removed: it could not be looked at ("+oneLine(err.Error())+")")
		return
	case !planned.IsDir():
		p.left = append(p.left, shown+": not removed: it is no folder now. "+agent+"'s login may be where it leads")
		return
	case !listed:
		p.left = append(p.left, shown+": not removed: it is not in the list of what Tego made. It may hold "+agent+"'s login. To remove it: rm -r "+shown)
		return
	}
	add := func(g stepGroup, text, file string) { // file is the one to remove in the folder, "" for the folder
		p.steps = append(p.steps, step{group: g, keepWithServices: true, text: text, do: func(context.Context) error {
			err := removePlanned(dir, planned, file)
			if errors.Is(err, errChangedWhileRunning) {
				return stepKept{shown + ": " + changedWhileRunningNote}
			}
			if err == nil && file == "" {
				p.forget(createdLogin, dir)
				// Tego's own folder above it, once nothing else is in it.
				if own := filepath.Dir(dir); slices.ContainsFunc(p.list.of(createdFolder), func(t createdThing) bool { return t.Path == own }) && os.Remove(own) == nil {
					p.forget(createdFolder, own)
				}
			}
			return err
		}})
	}
	if onlyTegosSettings(dir, k) {
		add(groupTego, "remove "+shown+" ("+agent+"'s login from tego setup)", "")
		return
	}
	if fileExistsLstat(filepath.Join(dir, k.File)) {
		add(groupTego, "remove "+shown+"/"+k.File+" ("+agent+"'s login from tego setup)", k.File)
	}
	add(groupCreated, "remove "+shown+" ("+agent+"'s settings and sessions under Tego)", "")
	p.sampleStays = append(p.sampleStays, "Kept: "+shown+", with "+agent+"'s settings and sessions. To remove it: rm -r "+shown)
}

// keptFolder reports whether path is a folder tego setup keeps an agent's login in.
func (e *uninstallEnv) keptFolder(path string) bool {
	for _, a := range agentknow.Agents {
		for _, k := range a.KeptLogins {
			if path == filepath.Join(e.home, k.Folder) {
				return true
			}
		}
	}
	return false
}

// onlyTegosSettings reports whether dir holds nothing but k's login and the settings Tego wrote: the agent never ran.
func onlyTegosSettings(dir string, k *agentknow.KeptLogin) bool {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	return !slices.ContainsFunc(ents, func(e os.DirEntry) bool {
		return e.Name() != k.File && (e.Name() != "config.toml" || fileDigest(filepath.Join(dir, e.Name())) != sha256Hex([]byte(keptSettings)))
	})
}

// removePlanned removes dir, or only the file named in it, while dir is still the folder the plan saw.
func removePlanned(dir string, planned os.FileInfo, file string) error {
	parent, err := os.OpenRoot(filepath.Dir(dir))
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }() // only removed through
	name := filepath.Base(dir)
	if now, err := parent.Lstat(name); err != nil || !os.SameFile(now, planned) {
		return errChangedWhileRunning
	}
	if file == "" {
		return parent.RemoveAll(name)
	}
	if err := parent.Remove(name + "/" + file); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
