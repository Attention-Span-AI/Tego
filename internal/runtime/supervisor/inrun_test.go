// SPDX-License-Identifier: AGPL-3.0-only

package supervisor

import "testing"

// TestInRunHoldsNothingWithoutACgroup: a policy with no run cgroup refuses every signal (Policy.Cgroup), so the
// membership test holds no process either; a trailing slash on the cgroup still names the same run.
func TestInRunHoldsNothingWithoutACgroup(t *testing.T) {
	const (
		run     = "/user.slice/run-1.scope"
		member  = 100
		child   = 101
		sibling = 102
		outside = 50
	)
	for _, tc := range []struct {
		name   string
		cgroup string
		pid    int
		want   bool
	}{
		{"no cgroup, a process elsewhere", "", outside, false},
		{"no cgroup, a process in the run", "", member, false},
		{"only a slash", "/", outside, false},
		{"the run itself", run, member, true},
		{"the run with a trailing slash", run + "/", member, true},
		{"beneath the run", run, child, true},
		{"a folder that only shares the prefix", run, sibling, false},
		{"outside the run", run, outside, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			f.cgroups = map[int]string{member: run, child: run + "/sub", sibling: run + "x", outside: "/user.slice/x"}
			pol := testPolicy(nil, nil, nil)
			pol.Cgroup = tc.cgroup
			l, _ := newTestLoop(t, f, pol)
			got, err := l.inRun(tc.pid)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("inRun(%d) with cgroup %q = %v, want %v", tc.pid, tc.cgroup, got, tc.want)
			}
		})
	}
}
