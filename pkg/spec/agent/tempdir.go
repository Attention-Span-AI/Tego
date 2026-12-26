// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"path/filepath"
	"strings"
)

// TempDir is the folder env.set.TMPDIR names when it lies inside a write entry of the table.
type TempDir struct {
	// Path is the folder, absolute and clean.
	Path string
	// Entry is the write entry it lies inside, the deepest one.
	Entry FSRule
	// Rel is the folder beneath the entry: one name or several.
	Rel string
}

// TempDirInWrite reports the folder env.set.TMPDIR names when it lies strictly inside a write entry the contract
// declared: the one folder besides a missing write entry that a run makes for itself (SEMANTICS §2). TMPDIR is a
// folder by definition; no other env.set value is read, since a value may name a file. A relative TMPDIR names the
// folder it names from the folder the run starts in (rt.Cwd), as the contract's own relative paths do (E28); a table
// with no such folder has none to make for it. It answers false for a TMPDIR that is a write entry itself or lies
// outside every one, that lies in a write entry the product added (a standard device, a runtime grant, the run's own
// .tego/tmp, a fence entry), and for one that another fs rule covers inside the entry (coveredInside): the run makes
// nothing where a rule of its own refuses the agent. It reads the table only.
func (rt *RuleTable) TempDirInWrite() (TempDir, bool) {
	if rt == nil {
		return TempDir{}, false
	}
	p := rt.Set["TMPDIR"]
	if !filepath.IsAbs(p) {
		if p == "" || !filepath.IsAbs(rt.Cwd) {
			return TempDir{}, false
		}
		p = filepath.Join(rt.Cwd, p)
	}
	p = filepath.Clean(p)
	entry, base := -1, "" // the deepest entry p lies inside, and its spelling p lies beneath: as declared, or as its links resolve
	for i, r := range rt.FS {
		if r.Kind != FSWrite || r.StdDevice || r.Runtime != "" || r.ProjectTemp != "" || r.Fence {
			continue
		}
		// A program that opens TMPDIR reaches the same folder through the entry's name and through what it resolves to.
		for _, b := range []string{r.Path, r.Resolved} {
			if b != "" && b != p && isAncestorOrSelf(b, p) && len(b) > len(base) {
				entry, base = i, b
			}
		}
	}
	if entry < 0 {
		return TempDir{}, false
	}
	t := TempDir{Path: p, Entry: rt.FS[entry], Rel: strings.TrimPrefix(strings.TrimPrefix(p, base), "/")}
	if rt.coveredInside(entry, t) {
		return TempDir{}, false
	}
	return t, true
}

// coveredInside reports whether an fs row other than rt.FS[entry], t's entry, lies at t's folder or between the folder
// and the entry: a deny_read, deny_write, ask, ask deny_write, watch or implicit row, or a write row the product added.
// One folder has two names, through the entry's declared path and through what it resolves to, and a row is written
// with either: each row's path and resolved path is asked against the folder and the entry spelled both ways.
func (rt *RuleTable) coveredInside(entry int, t TempDir) bool {
	for _, e := range []string{t.Entry.Path, t.Entry.Resolved} {
		if e == "" {
			continue
		}
		folder := filepath.Join(e, t.Rel)
		for list, rows := range [][]FSRule{rt.FS, rt.DenyWrite, rt.FSAsk, rt.AskDenyWrite} {
			for i, r := range rows {
				if list == 0 && i == entry {
					continue
				}
				for _, q := range []string{r.Path, r.Resolved} {
					if q != "" && q != e && isAncestorOrSelf(e, q) && isAncestorOrSelf(q, folder) {
						return true
					}
				}
			}
		}
	}
	return false
}
