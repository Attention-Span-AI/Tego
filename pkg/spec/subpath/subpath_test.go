// SPDX-License-Identifier: AGPL-3.0-only

package subpath

import "testing"

func TestWithin(t *testing.T) {
	for _, c := range []struct {
		p, dir string
		want   bool
	}{
		{"/a/b", "/a/b", true},
		{"/a/b/c", "/a/b", true},
		{"/a/b/c/d", "/a/b", true},
		{"/a", "/a/b", false},
		{"/a/bc", "/a/b", false},
		{"/a/b/..c", "/a/b", true},
		{"/a/b", "/", true},
		{"/", "/", true},
		{"/", "/a", false},
		{"/a/b", "", false},
		{"", "/a/b", false},
		{"", "", false},
		{"", "/", false},
		{"", ".", false},
		{"/a/b/c", "/a/b/", true},
		{"/a/b", "/a/b/", true},
		{"/a/b/", "/a/b", true},
		{"/a//b/c", "/a/b", true},
		{"/a/b/c", "/a//b", true},
		{"/a/./b/c", "/a/b", true},
		{"/a/b/../c", "/a/b", false},
		{"/a/b/../../etc", "/a/b", false},
		{"/a/x/../b/c", "/a/b", true},
		{"a/b/c", "a/b", true},
		{"a/b", "a/b", true},
		{"a/bc", "a/b", false},
		{"a/b", "/a", false},
		{"/a/b", "a", false},
		{"a", ".", true},
		{".", ".", true},
		{"..", ".", false},
		{"../a", ".", false},
		{"..a", ".", true},
		{"/a", ".", false},
		{"../a", "..", true},
		{"..a", "..", false},
		{"a", "..", false},
		{"../..", "..", false},
		{"../../a", "..", false},
		{"../../a", "../..", true},
	} {
		if got := Within(c.p, c.dir); got != c.want {
			t.Errorf("Within(%q, %q) = %v, want %v", c.p, c.dir, got, c.want)
		}
	}
}
