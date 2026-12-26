// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestControllersResultLeadsWithTheRootStepsWhenCPUIsNotOffered: on AlmaLinux 9.8 as a new user, D3's line ended
// with `to allow those limits, add "+cpu" to cgroup.subtree_control of .../user@1001.service (as root: ...)`
// (kit/acc2/alma/02-doctor.out), a write the kernel refuses there because that cgroup's cgroup.controllers lists
// memory pids only. D3 reads cgroup.controllers and leads with the administrator's steps then; where cpu is offered
// the line is the one it was. D3 stays ok either way, so the tier does not move.
func TestControllersResultLeadsWithTheRootStepsWhenCPUIsNotOffered(t *testing.T) {
	root := t.TempDir()
	write := func(name, s string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("cgroup.subtree_control", "memory pids\n")
	write("cgroup.controllers", "memory pids\n")
	r := controllersResult(root, delegateFix, false, nil)
	if !r.OK || r.Fix != "" {
		t.Fatalf("D3 with cpu not offered: %+v", r)
	}
	if strings.Contains(r.Detail, `limits, add "+cpu"`) ||
		!strings.Contains(r.Detail, "; to allow those limits, as root: Delegate=cpu memory pids") ||
		!strings.Contains(r.Detail, root+"/cgroup.controllers does not offer cpu") {
		t.Errorf("D3 with cpu not offered: %s", r.Detail)
	}
	write("cgroup.controllers", "cpu memory pids\n")
	if r := controllersResult(root, delegateFix, false, nil); !r.OK ||
		strings.Contains(r.Detail, `limits, add "+cpu"`) ||
		!strings.Contains(r.Detail, "; to allow those limits, as root: Delegate=cpu memory pids") ||
		!strings.Contains(r.Detail, "CPUWeight=100 under [Slice] in /etc/systemd/user/app.slice.d/") ||
		!strings.Contains(r.Detail, `(a hand-written "+cpu" in `+root+"/cgroup.subtree_control lasts only until the reboot)") {
		t.Errorf("D3 with cpu offered: %+v", r)
	}
}

// TestControllersResultSaysWhenTheControllersFileCouldNotBeRead: D3 never reads an unreadable cgroup.controllers
// as "offers nothing" ("<root>/cgroup.controllers does not offer cpu" would be a statement about a kernel it had
// not read). It says the file could not be read, and still leads with the administrator's steps.
func TestControllersResultSaysWhenTheControllersFileCouldNotBeRead(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "cgroup.subtree_control"), []byte("memory pids\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := controllersResult(root, delegateFix, false, nil)
	if !r.OK || r.Fix != "" {
		t.Fatalf("D3 with cgroup.controllers unreadable: %+v", r)
	}
	if strings.Contains(r.Detail, "does not offer") ||
		!strings.Contains(r.Detail, "; to allow those limits, as root: Delegate=cpu memory pids") ||
		!strings.Contains(r.Detail, root+"/cgroup.controllers could not be read") {
		t.Errorf("D3 with cgroup.controllers unreadable: %s", r.Detail)
	}
}

// TestControllersResultByTheStateOfCPU is D3's line for the three states a user manager's cgroup can be in, on a fake
// tree (public issue 110): cpu listed in cgroup.controllers (available) and not in cgroup.subtree_control, which is what
// AlmaLinux 9.8 shows after the user@ drop-in alone (a run's cgroup is a child of this one, so it gets only what this
// one's cgroup.subtree_control passes down, and "not enabled" is true there); cpu in cgroup.subtree_control (no
// complaint); cpu in neither (the line says the file does not offer it). The lasting setting, never the hand write alone,
// is what the line names where it names a fix.
func TestControllersResultByTheStateOfCPU(t *testing.T) {
	for _, tc := range []struct {
		name, controllers, subtree string
		complains                  bool
		want, deny                 []string
	}{
		{"available, not enabled", "cpu memory pids\n", "memory pids\n", true,
			[]string{"not enabled: cpu,", "as root: Delegate=cpu memory pids", "CPUWeight=100 under [Slice] in /etc/systemd/user/app.slice.d/",
				"lasts only until the reboot"}, []string{"does not offer", `limits, add "+cpu"`}},
		{"enabled", "cpu memory pids\n", "cpu memory pids\n", false, []string{"controllers: cpu memory pids"},
			[]string{"not enabled", "app.slice.d"}},
		{"not available", "memory pids\n", "memory pids\n", true,
			[]string{"not enabled: cpu,", "as root: Delegate=cpu memory pids", "/cgroup.controllers does not offer cpu"},
			[]string{`limits, add "+cpu"`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for name, s := range map[string]string{"cgroup.controllers": tc.controllers, "cgroup.subtree_control": tc.subtree} {
				if err := os.WriteFile(filepath.Join(root, name), []byte(s), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			r := controllersResult(root, delegateFix, false, nil)
			if !r.OK || r.Fix != "" {
				t.Fatalf("D3 is not ok with no fix: %+v", r)
			}
			if got := strings.Contains(r.Detail, "not enabled: cpu"); got != tc.complains {
				t.Errorf("complaint = %v, want %v: %s", got, tc.complains, r.Detail)
			}
			for _, w := range tc.want {
				if !strings.Contains(r.Detail, w) {
					t.Errorf("detail lacks %q: %s", w, r.Detail)
				}
			}
			for _, d := range tc.deny {
				if strings.Contains(r.Detail, d) {
					t.Errorf("detail carries %q: %s", d, r.Detail)
				}
			}
		})
	}
}
