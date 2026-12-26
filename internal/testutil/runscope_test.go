// SPDX-License-Identifier: AGPL-3.0-only

package testutil

import "testing"

func TestRunScopeDir(t *testing.T) {
	const (
		run    = "run-r-34e22161-0dnohg8ss8siw-htk854.scope"
		system = "/sys/fs/cgroup/tego.slice/tego-t2-reap.slice/" + run
		user   = "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/tego.slice/tego-a.slice/" + run
		inner  = system + "/agent/tego.slice/tego-b.slice/run-r-00000000-0000000000000-000000.scope"
	)
	for _, tc := range []struct{ name, in, want string }{
		{"the agent leaf", system + "/agent", system},
		{"the deputy leaf", system + "/deputy", system},
		{"a cgroup the agent made beneath its leaf", system + "/agent/build/job-3", system},
		{"the scope itself", system, system},
		{"an unprivileged run's leaf", user + "/agent", user},
		{"the path /proc/<pid>/cgroup gives, with no mount", "/tego.slice/tego-t2-reap.slice/" + run + "/agent", "/tego.slice/tego-t2-reap.slice/" + run},
		{"a run inside a run is the inner one's", inner + "/agent", inner},
		{"a trailing slash", system + "/agent/", system},
		{"an adopted run's flat scope", "/sys/fs/cgroup/tego.slice/tego-a.slice/adopt-r-34e22161-0dnohg8ss8siw-htk854.scope", "/sys/fs/cgroup/tego.slice/tego-a.slice/adopt-r-34e22161-0dnohg8ss8siw-htk854.scope"},
		{"a session scope with a child named agent", "/sys/fs/cgroup/user.slice/session-3.scope/agent", "/sys/fs/cgroup/user.slice/session-3.scope/agent"},
		{"systemd's own run-<unit>.scope", "/sys/fs/cgroup/tego.slice/tego-a.slice/run-u412.scope/agent", "/sys/fs/cgroup/tego.slice/tego-a.slice/run-u412.scope/agent"},
		{"a run's name outside an agent's slice", "/sys/fs/cgroup/app.slice/" + run + "/agent", "/sys/fs/cgroup/app.slice/" + run + "/agent"},
		{"an agent's slice outside tego.slice", "/sys/fs/cgroup/user.slice/tego-a.slice/" + run + "/agent", "/sys/fs/cgroup/user.slice/tego-a.slice/" + run + "/agent"},
		{"the root", "/", "/"},
		{"nothing", "", ""},
	} {
		if got := RunScopeDir(tc.in); got != tc.want {
			t.Errorf("%s: RunScopeDir(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}
}
