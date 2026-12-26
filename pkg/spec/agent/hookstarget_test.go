// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// hooksTarget expands "~" and "~/" to the home directory, as git does, and leaves "~user" unresolved rather
// than taking it as a directory of that name in the worktree; placed (asGitWalks, here with no ".." to walk) and
// read as Husky's (huskyDir), each is the hooks directory the set holds.
func TestHooksTargetTilde(t *testing.T) {
	for _, tc := range []struct{ v, want string }{
		{"~", "/home/me"},
		{"~/h", "/home/me/h"},
		{"~bob/h", ""},
		{"~bob", ""},
		{"h", "/w/h"},
		{"/abs/h", "/abs/h"},
		{".husky/_", "/w/.husky"},
		{"./.husky//_/", "/w/.husky"},
	} {
		got := hooksTarget(tc.v, "/w", "/home/me")
		if got != "" {
			placed, err := outsideCompile.asGitWalks(got)
			if err != nil {
				t.Fatalf("asGitWalks(%q): %v", got, err)
			}
			got = huskyDir(placed)
		}
		if got != tc.want {
			t.Errorf("hooksTarget(%q) = %q, want %q", tc.v, got, tc.want)
		}
	}
}

// A core.hooksPath naming another user's home ("~bob/h") is not resolved: the entry's warning says compile
// could not read it, naming the value, and nothing named "~bob" in the worktree stands in for it.
func TestDenyWriteOtherUsersHooksPathIsUnenforced(t *testing.T) {
	f := newFixture(t)
	src := filepath.Join(f.project, "src")
	gitRepo(t, f, src)
	f.file(filepath.Join(src, ".git", "config"), "[core]\n\thooksPath = ~bob/h\n", 0o644)
	const contract = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"src/\"]\n"
	rt, ds := f.compile(f.load(contract))
	for _, p := range denyWritePaths(rt) {
		if strings.Contains(p, "~bob") {
			t.Errorf("the value was taken literally: %s is in the set", p)
		}
	}
	if !cutBy(ds, "src/", `core.hooksPath "~bob/h"`) {
		t.Errorf("the entry's warning must name the hooksPath value compile could not resolve:\n%s", render(ds))
	}
	if slices.Contains(denyWritePaths(rt), filepath.Join(src, "~bob", "h")) {
		t.Error("a literal ~bob/h under the worktree is in the set")
	}
}
