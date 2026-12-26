// SPDX-License-Identifier: AGPL-3.0-only

package fsplan

import (
	"math/rand"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// dirLoop is the walk Lineage replaces: p, then filepath.Dir until "/" or ".".
func dirLoop(p string) []string {
	var out []string
	for cur := p; ; cur = filepath.Dir(cur) {
		out = append(out, cur)
		if cur == "/" || cur == "." || filepath.Dir(cur) == cur {
			return out
		}
	}
}

// TestLineageIsTheDirLoop holds Lineage to the loop of filepath.Dir it replaces, name for name, for clean and unclean
// paths, absolute and relative, and for random ones made of the names that make cleaning matter.
func TestLineageIsTheDirLoop(t *testing.T) {
	paths := []string{"", "/", ".", "..", "a", "/a", "a/", "/a/", "//", "///a//b//", "/a/./b", "/a/b/..", "/../a",
		"../a/b", "../..", "./a", "a/../..", "/a/b/c/d", "a//b/./c/../d/", strings.Repeat("/d", 1500)}
	names := []string{"", ".", "..", "a", "bc", "/"}
	rng := rand.New(rand.NewSource(1))
	for range 2000 {
		var b strings.Builder
		if rng.Intn(2) == 0 {
			b.WriteString("/")
		}
		for range rng.Intn(8) {
			b.WriteString(names[rng.Intn(len(names))])
			b.WriteString("/")
		}
		b.WriteString(names[rng.Intn(len(names))])
		paths = append(paths, b.String())
	}
	for _, p := range paths {
		if got, want := slices.Collect(Lineage(p)), dirLoop(p); !slices.Equal(got, want) {
			t.Errorf("Lineage(%q) = %q, want %q", p, got, want)
		}
	}
}

// TestLineageStops: a range over Lineage that breaks ends the walk there.
func TestLineageStops(t *testing.T) {
	var seen []string
	for cur := range Lineage("/a/b/c") {
		seen = append(seen, cur)
		if cur == "/a/b" {
			break
		}
	}
	if !slices.Equal(seen, []string{"/a/b/c", "/a/b"}) {
		t.Errorf("seen %q", seen)
	}
}
