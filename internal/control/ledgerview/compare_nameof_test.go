// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import "testing"

// TestNameOf: a path under the run's working folder is named from it, any other by its file name. A run started in /
// holds every absolute path, so /etc/x is named etc/x, not x.
func TestNameOf(t *testing.T) {
	for _, tc := range []struct {
		name, cwd, p, want string
	}{
		{"under the folder", "/w/proj", "/w/proj/confidential/plan.md", "confidential/plan.md"},
		{"outside the folder", "/w/proj", "/etc/x", "x"},
		{"a folder that only shares the prefix", "/w/proj", "/w/project/x", "x"},
		{"the folder itself", "/w/proj", "/w/proj", "proj"},
		{"a run started in /", "/", "/etc/x", "etc/x"},
		{"a run started in /, a file at the top", "/", "/x", "x"},
		{"a run started in /, the root itself", "/", "/", "/"},
		{"no folder recorded", "", "/etc/x", "x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &CmpSide{Run: &Run{Cwd: tc.cwd}}
			if got := s.nameOf(tc.p); got != tc.want {
				t.Errorf("nameOf(%q) with cwd %q = %q, want %q", tc.p, tc.cwd, got, tc.want)
			}
		})
	}
}
