// SPDX-License-Identifier: AGPL-3.0-only

package fsplan

import (
	"iter"
	"path/filepath"
	"strings"
)

// Lineage yields p, then each directory above it as repeated filepath.Dir names them, ending with "/" (or "." for a
// relative p). filepath.Dir cleans what it returns, which costs the length of the path, so a loop of filepath.Dir from
// a path to the root costs its depth times its length: for a folder 1500 levels deep, 4.5 million bytes for one walk,
// and the compile asks that walk several times of every .env file the scan finds where the agent writes. Lineage
// takes the first step with filepath.Dir and every later one by cutting the last name off, which on a clean path is
// what filepath.Dir returns, in the time of that name.
func Lineage(p string) iter.Seq[string] {
	return func(yield func(string) bool) {
		if !yield(p) || p == "/" || p == "." {
			return
		}
		for cur := filepath.Dir(p); yield(cur) && cur != "/" && cur != "."; {
			cur = cleanParent(cur)
		}
	}
}

// cleanParent is filepath.Dir(p) for a clean p.
func cleanParent(p string) string {
	switch i := strings.LastIndexByte(p, '/'); {
	case i < 0:
		return "."
	case i == 0:
		return "/"
	default:
		return p[:i]
	}
}
