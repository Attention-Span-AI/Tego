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
	"strings"
)

// planNode offers to remove the Node.js that tego setup fetched for an agent (setup_guide_node.go): the folder, whole,
// with the agent npm put in it, and the links into it in ~/.local/bin. Only the one path Tego installs to is taken, and
// only when the list names it. When the person used its npm for packages of their own, the removal asks and names them.
func (e *uninstallEnv) planNode(p *uninstallPlan, list *createdList) {
	dir := filepath.Join(e.home, nodeDirRel)
	for _, t := range list.of(createdNode) {
		if t.Path != dir {
			e.notWritten(p, t.Path)
			continue
		}
		if !e.whereTegoMadeIt(p, t) {
			continue
		}
		planned, err := os.Lstat(dir)
		if err != nil || !planned.IsDir() {
			p.forget(createdNode, dir)
			continue
		}
		shown := printableName(e.tilde(dir))
		agents, theirs := nodePackages(dir)
		what := "Node.js"
		if len(agents) > 0 {
			what += " and " + namesList(agents)
		}
		s := step{group: groupCreated, text: "remove " + shown + " (" + what + ", which tego setup installed) and the links to it in ~/" + localBin,
			do: func(context.Context) error {
				if err := removeNode(e.home, dir, planned); errors.Is(err, errChangedWhileRunning) {
					return stepKept{shown + ": " + changedWhileRunningNote}
				} else if err != nil {
					return err
				}
				p.forget(createdNode, dir)
				return nil
			}}
		if n := len(theirs); n > 0 {
			s.ask = fmt.Sprintf("Delete %s? It also holds %d package%s you installed with its npm (%s).", shown, n, plural(n), printableNames(theirs))
			s.keepNote = fmt.Sprintf("%s: kept, it holds %d package%s you installed with its npm (%s)", shown, n, plural(n), printableNames(theirs))
		}
		p.steps = append(p.steps, s)
	}
	for _, left := range nodeStagesLeft(e.home) {
		p.appendStep(groupCreated, "remove "+printableName(e.tilde(left))+" (a download of Node.js by tego setup that never ended)",
			func(context.Context) error { return os.RemoveAll(left) })
	}
}

// nodePackages are the packages installed globally in the Node.js at dir: the agents the guide installs, by the name
// the person knows, and any other. Those that came with Node.js itself are not named.
func nodePackages(dir string) (agents, theirs []string) {
	root := filepath.Join(dir, "lib", "node_modules")
	names := []string{}
	ents, _ := os.ReadDir(root) // unreadable: nothing to name, and the removal then says why it failed
	for _, ent := range ents {
		if !strings.HasPrefix(ent.Name(), "@") {
			names = append(names, ent.Name())
			continue
		}
		scoped, _ := os.ReadDir(filepath.Join(root, ent.Name()))
		for _, s := range scoped {
			names = append(names, ent.Name()+"/"+s.Name())
		}
	}
	for _, n := range names {
		i := slices.IndexFunc(guideAgents, func(a guideAgent) bool { return a.npmPackage == n })
		switch {
		case i >= 0:
			agents = append(agents, guideAgents[i].label)
		case n != "npm" && n != "corepack" && !strings.HasPrefix(n, "."):
			theirs = append(theirs, n)
		}
	}
	return agents, theirs
}

// removeNode removes the links into dir from ~/.local/bin, then dir while it is the folder the plan saw. The folders
// above it are in the list by themselves.
func removeNode(home, dir string, planned os.FileInfo) error {
	bin := filepath.Join(home, localBin)
	ents, err := os.ReadDir(bin)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	parent, err := os.OpenRoot(filepath.Dir(dir))
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }() // only removed through
	name := filepath.Base(dir)
	if now, err := parent.Lstat(name); err != nil || !os.SameFile(now, planned) {
		return errChangedWhileRunning
	}
	for _, ent := range ents {
		if at := filepath.Join(bin, ent.Name()); linksInto(at, dir) {
			if err := os.Remove(at); err != nil {
				return err
			}
		}
	}
	return parent.RemoveAll(name)
}
