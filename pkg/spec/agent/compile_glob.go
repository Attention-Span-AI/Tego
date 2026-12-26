// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"errors"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Bounds of the expansion of fs.watch and fs.deny_read globs (SEMANTICS §2), every glob of one compile together.
// A glob may name a directory the agent writes into (fs.watch: ["./out/*"]), so how many entries it lists and
// matches is the agent's choice, and I6 bounds every read compile makes there: filepath.Glob listed each directory
// whole and returned every match, so a directory of millions of planted names cost the next compile, perhaps under
// sudo, unbounded time and memory, and one rule per match. The two counts decide what the expansion covers; its wall
// clock is the scans' guard (scanGuardTime), which refuses the compile.
var (
	globScanMaxEntries = 50000
	globMaxMatches     = 4096
)

// globStop says why an expansion stopped before it had read every entry it would have; "" is a whole expansion.
type globStop string

const (
	globWhole   globStop = ""
	globEntries globStop = "entries"
	globTime    globStop = "time"
	globMatches globStop = "matches"
	globUnread  globStop = "unread"
	// globRefused: a probe the expansion made refuses the compile (probeFailed), which says why.
	globRefused globStop = "refused"
)

// globBudget is what is left of the bounds for the compile's globs.
type globBudget struct {
	left    int
	matches int
	guard   scanGuard
	// cut, when set, is told each step of an expansion that failed: the name looked for, the directory stat'ed,
	// the link resolved, the directory listed. An expansion reads such a step as "nothing there", which is the
	// agent's own view; a deny_read expansion passes compiler.namePredictionUnavailable, so a root-tier prediction
	// knows a permission failure hid names root's expansion finds.
	cut func(path string, err error)
	// probeFailed, when set, is told a link's resolution the kernel did not answer (compiler.probeFailed), which refuses
	// the compile: the expansion reads it as nothing there, which is the machine's answer, not the tree's.
	probeFailed func(err error)
	// acc is the compile's (access.refused): a look or a listing a place of the agent's own refused refuses the compile.
	acc *access
	// unread is the folder the expansion last made could not list whole (globUnread), for its error to name.
	unread unlistedFolder
}

// unlistedFolder is a folder an expansion could not list whole and why: denied says a permission refusal the tree
// answers (a folder of another account's, or one a security module keeps), else the machine failed the listing.
type unlistedFolder struct {
	dir    string
	err    error
	denied bool
}

// refuse tells probeFailed of err, a probe that refuses the compile.
func (g *globBudget) refuse(err error) {
	if err != nil && g.probeFailed != nil {
		g.probeFailed(err)
	}
}

// failed tells cut of a step that failed.
func (g *globBudget) failed(path string, err error) {
	if g.cut != nil && err != nil {
		g.cut(path, err)
	}
}

// look is the file type at path (statMode), stat's when follow is set, else lstat's. A look the machine failed, or
// one a folder of the agent's own refused (access.failure), is told to probeFailed, which refuses the compile: the
// expansion reads it as nothing there, which is not the tree's answer.
func (g *globBudget) look(path string, follow bool) (uint32, error) {
	mode, err := statMode(path, follow)
	op := "lstat"
	if follow {
		op = "stat"
	}
	g.refuse(g.acc.failure(op, path, err))
	return mode, err
}

// newGlobBudget is the bounds of a compile's globs, whole, under the guard of their expansion.
func newGlobBudget(guard scanGuard) *globBudget {
	return &globBudget{left: globScanMaxEntries, matches: globMaxMatches, guard: guard}
}

// expand is filepath.Glob's expansion of the absolute pattern within the budget: each directory is listed through
// listDir with what is left of the entries (O_DIRECTORY, O_NONBLOCK: a FIFO or a device where a directory was is
// not opened), a directory reached through a symlink is listed at where the kernel's walk leads, and the matches
// found are counted against the budget's. stop says why the expansion ended short; the matches before it are
// returned.
func (g *globBudget) expand(pattern string) ([]string, globStop, error) {
	if _, err := filepath.Match(pattern, ""); err != nil {
		return nil, globWhole, err
	}
	g.unread = unlistedFolder{}
	ms, stop := g.glob(pattern)
	if stop == globWhole && len(ms) > g.matches {
		ms, stop = ms[:g.matches], globMatches
	}
	g.matches -= len(ms)
	return ms, stop, nil
}

func (g *globBudget) glob(pattern string) ([]string, globStop) {
	if !hasGlobMeta(pattern) {
		if _, err := g.look(pattern, false); err != nil {
			g.failed(pattern, err)
			return nil, globWhole
		}
		return []string{pattern}, globWhole
	}
	dir, file := filepath.Split(pattern)
	if dir != "/" {
		dir = dir[:len(dir)-1]
	}
	dirs := []string{dir}
	if hasGlobMeta(dir) {
		var stop globStop
		if dirs, stop = g.glob(dir); stop != globWhole {
			return nil, stop
		}
	}
	var out []string
	for _, d := range dirs {
		if g.guard.over() {
			return out, globTime
		}
		if g.left <= 0 {
			return out, globEntries
		}
		ms, stop := g.dirMatches(d, file)
		out = append(out, ms...)
		if stop != globWhole {
			return out, stop
		}
		if len(out) > g.matches {
			return out[:g.matches], globMatches
		}
	}
	return out, globWhole
}

// dirMatches lists the names in dir that match the one-component pattern file. A folder that could not be listed at
// all, for any reason but that it is not there (or is no folder), is unread (globUnread), never a folder that matches
// nothing: the files it holds are the ones the glob names. One of the agent's own whose mode takes its owner's read or
// search away refuses the compile (globRefused, access.refused).
func (g *globBudget) dirMatches(dir, file string) ([]string, globStop) {
	mode, err := g.look(dir, true)
	if err != nil || mode != unix.S_IFDIR {
		g.failed(dir, err)
		return nil, globWhole
	}
	list := dir
	if mode, err := g.look(dir, false); err == nil && mode == unix.S_IFLNK {
		r, ok, err := g.acc.resolveProbe(dir)
		g.refuse(err)
		if !ok {
			// The stat above followed the link, so the walk is permitted and something else failed (no /proc, or a
			// probe the kernel did not answer, which refuses the compile).
			return nil, globWhole
		}
		list = r
	}
	es, more, err := listDir(list, g.left)
	if len(es) == 0 {
		g.failed(list, err) // a directory that could not be opened: its names are unread
	}
	g.left -= len(es)
	var out []string
	for _, e := range es {
		if ok, _ := filepath.Match(file, e.Name()); ok {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	var partial *partialListError
	switch {
	case errors.As(err, &partial):
		g.unread = unlistedFolder{dir: list, err: err}
		return out, globUnread
	case permission(err):
		if d := g.acc.refused("open", list, err, needList); d.refusal != nil {
			g.refuse(d.refusal)
			return out, globRefused
		}
		g.unread = unlistedFolder{dir: list, err: err, denied: true}
		return out, globUnread
	case errors.Is(err, unix.ENOTDIR):
		// The stat above found a folder: no folder now is the folder's own answer where a second look gives it too
		// (access.answerHolds), else the tree changed under the listing, which refuses the compile.
		if f := g.acc.failureOf("open", list, err, needList); f != nil {
			g.refuse(f)
			return out, globRefused
		}
	case err != nil && !errors.Is(err, unix.ENOENT):
		g.unread = unlistedFolder{dir: list, err: err}
		return out, globUnread
	case more:
		return out, globEntries
	}
	return out, globWhole
}
