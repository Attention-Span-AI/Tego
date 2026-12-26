// SPDX-License-Identifier: AGPL-3.0-only

package subpath

import (
	"path/filepath"
	"strings"
)

// Within reports whether p is dir or lies beneath it. Both are cleaned first; "/" holds every absolute path and "."
// every relative one that does not climb out of it; an absolute path is never within a relative folder, nor the
// reverse; an empty p or dir is within nothing and holds nothing.
func Within(p, dir string) bool {
	if p == "" || dir == "" {
		return false
	}
	p, dir = filepath.Clean(p), filepath.Clean(dir)
	switch {
	case p == dir:
		return true
	case dir == "/":
		return p[0] == '/'
	case dir == ".":
		return p[0] != '/' && p != ".." && !strings.HasPrefix(p, "../")
	}
	if !strings.HasPrefix(p, dir) || p[len(dir)] != '/' {
		return false
	}
	// A clean path holds ".." only at its start, so the rest can climb out only when dir is made of ".." alone.
	rest := p[len(dir)+1:]
	return rest != ".." && !strings.HasPrefix(rest, "../")
}
