// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import "testing"

// TestSplitCgroupPathTakesWholeFolders: the standard mount is split off only as a whole folder; a path whose first
// folder merely starts with its name is not under it and comes back whole, as the function's doc says.
func TestSplitCgroupPathTakesWholeFolders(t *testing.T) {
	for _, c := range []struct{ abs, mount, rel string }{
		{"/sys/fs/cgroup", "/sys/fs/cgroup", "/"},
		{"/sys/fs/cgroup/tego.slice/run.scope", "/sys/fs/cgroup", "/tego.slice/run.scope"},
		{"/sys/fs/cgroup2/tego.slice/run.scope", "", "/sys/fs/cgroup2/tego.slice/run.scope"},
		{"/sys/fs/cgroupx", "", "/sys/fs/cgroupx"},
		{"/other/tego.slice", "", "/other/tego.slice"},
		{"", "", ""},
	} {
		if mount, rel := splitCgroupPath(c.abs); mount != c.mount || rel != c.rel {
			t.Errorf("splitCgroupPath(%q) = %q, %q, want %q, %q", c.abs, mount, rel, c.mount, c.rel)
		}
	}
}
