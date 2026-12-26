// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// FeatureData is a kind of folder that a feature makes and keeps outside Tego's own folders. The command that makes one
// writes it into the list of created things.
type FeatureData struct {
	// Kind is its kind in the list.
	Kind string
	// What it is, for the person who removes Tego.
	What string
	// Names are the paths in the folder that are the feature's, in the order in which they are removed; ok is false for a
	// folder that is not the feature's.
	Names func(dir *os.Root) (names []string, ok bool, err error)
}

var featureData []FeatureData

// RegisterFeatureData tells `tego uninstall` of a kind of folder. It is called from an init.
func RegisterFeatureData(d FeatureData) { featureData = append(featureData, d) }

// planFeatureData is the step for each folder of a feature that the list names. The folder need not lie in the home, since
// the machine config may name another place, so what vouches for it is the feature itself, and this account's ownership.
func (e *uninstallEnv) planFeatureData(p *uninstallPlan, list *createdList) {
	for _, d := range featureData {
		for _, t := range list.of(d.Kind) {
			shown := printableName(e.tilde(t.Path))
			if !filepath.IsAbs(t.Path) || filepath.Clean(t.Path) != t.Path {
				e.notWritten(p, t.Path)
				continue
			}
			planned, err := os.Lstat(t.Path)
			if errors.Is(err, fs.ErrNotExist) {
				p.forget(d.Kind, t.Path)
				continue
			}
			if err != nil {
				p.left = append(p.left, shown+": not removed: it could not be looked at ("+oneLine(err.Error())+")")
				continue
			}
			if uid, ok := ownerOf(planned); !planned.IsDir() || !ok || uid != e.euid || !holdsFeatureData(t.Path, planned, d) {
				e.notWritten(p, t.Path)
				continue
			}
			p.steps = append(p.steps, step{group: groupCreated, text: "remove " + shown + " (" + d.What + ")", do: func(context.Context) error {
				mine, err := removeFeatureData(t.Path, planned, d)
				switch {
				case errors.Is(err, errChangedWhileRunning):
					return stepKept{shown + ": " + changedWhileRunningNote}
				case err != nil:
					return err
				}
				p.forget(d.Kind, t.Path)
				if len(mine) > 0 {
					return stepKept{shown + ": the folder is kept, it holds files of yours (" + printableNames(mine) + ")"}
				}
				return nil
			}})
			p.sampleStays = append(p.sampleStays, "Kept: "+shown+", "+d.What+". To remove it: rm -r "+shellQuote(t.Path))
		}
	}
}

func holdsFeatureData(path string, planned os.FileInfo, d FeatureData) bool {
	dir, err := openPlanned(path, planned)
	if err != nil {
		return false
	}
	defer func() { _ = dir.Close() }() // only read through
	_, ok, err := d.Names(dir)
	return ok && err == nil
}

// removeFeatureData removes what is the feature's in the folder, and the folder when nothing else is in it; else it names
// what stays.
func removeFeatureData(path string, planned os.FileInfo, d FeatureData) (mine []string, err error) {
	dir, err := openPlanned(path, planned)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }() // only removed through
	names, ok, err := d.Names(dir)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errChangedWhileRunning
	}
	for _, name := range names {
		// A folder in which something else lies stays, with that.
		if err := dir.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTEMPTY) {
			return nil, err
		}
	}
	left, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		return nil, err
	}
	for _, f := range left {
		mine = append(mine, f.Name())
	}
	if len(mine) > 0 {
		return mine, nil
	}
	return nil, os.Remove(path) // only when it is still empty, and a link is removed as a link
}
