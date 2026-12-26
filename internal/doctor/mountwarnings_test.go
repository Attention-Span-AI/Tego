// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// TestDoctorExplainsPlainFolderChroot replays the captured chroot tables before any contract is compiled. A
// missing root row keeps refusing the table, but doctor must name the situation and an actionable remedy. A
// self-bound root and a root on its own filesystem have the row and receive no such warning.
func TestDoctorExplainsPlainFolderChroot(t *testing.T) {
	const diagnosis = "Tego is running inside a root that is not a mount point, so the kernel does not show the filesystem under it; " +
		"make the root a mount point, for example bind the folder onto itself before entering it, or run Tego outside that root"
	for _, tc := range []struct {
		name    string
		missing bool
	}{
		{"chroot-dir", true}, {"chroot-dir-proc-only", true}, {"chroot-selfbind", false}, {"chroot-own-fs", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join("../../pkg/spec/agent/testdata/chroot-mountinfo", tc.name+".mountinfo")
			mt, _, err := agent.ReadMountSnapshot(path)
			if tc.missing {
				if mt != nil || !errors.Is(err, agent.ErrMountSnapshot) {
					t.Fatalf("plain-folder chroot table = %v, %v; want no table and ErrMountSnapshot", mt, err)
				}
			} else if err != nil {
				t.Fatalf("root at a mount point: %v", err)
			}
			got := runDoctorMountFixture(t, path, t.TempDir())
			want := "WARNING: mount alias check unavailable: "
			if tc.missing {
				if !strings.Contains(got, want) || !strings.Contains(got, diagnosis) {
					t.Errorf("doctor did not explain the plain-folder chroot and its remedy:\n%s", got)
				}
			} else if strings.Contains(got, want) || strings.Contains(got, diagnosis) {
				t.Errorf("doctor warned about a root row present in the table:\n%s", got)
			}
		})
	}
}

// Run must acquire these facts at check time, rather than repeat the generic fallback clause or read a run-probe
// cache. These are the previous round's modeled fixtures, not observations of installed distributions.
func TestDoctorDiagnosesHomeAliases(t *testing.T) {
	for _, tc := range []struct{ name, home, alias string }{
		{"atomic", "/var/home/alice", "/sysroot/ostree/deploy/fedora/var/home/alice"},
		{"toolbox", "/home/alice", "/run/host/var/home/alice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			home := filepath.Join(root, tc.home)
			if err := os.MkdirAll(home, 0o700); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join("../../pkg/spec/agent/testdata/mountcompat", tc.name+".mountinfo"))
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, "mountinfo")
			if err := os.WriteFile(path, []byte(strings.ReplaceAll(string(data), "{{ROOT}}", root)), 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.name == "atomic" {
				link := filepath.Join(root, "home/alice")
				if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(home, link); err != nil {
					t.Fatal(err)
				}
				home = link // doctor's passwd spelling must follow the host's /home link too.
			}
			got := runDoctorMountFixture(t, path, home)
			for _, want := range []string{"WARNING", "this host shows your home", filepath.Join(root, tc.home),
				filepath.Join(root, tc.alias), "cgroup without a decision plane refuses", "cgroup and bpflsm with a decision plane can hold", "remaining contract"} {
				if !strings.Contains(got, want) {
					t.Errorf("doctor omitted %q: %s", want, got)
				}
			}
			// A later check must see current facts, even when the capability probes return the same answers.
			if err := os.WriteFile(path, []byte("1 0 8:1 / / rw - ext4 /dev/root rw\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if next := runDoctorMountFixture(t, path, home); strings.Contains(next, "this host shows your home") {
				t.Errorf("doctor retained an earlier mount warning: %s", next)
			}
		})
	}
}

func TestDoctorNamesDetachedProtectedTargetAndRepeatedNetworkSource(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(filepath.Join(home, ".ssh/keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "mountinfo")
	data := fmt.Sprintf("1 0 8:1 / / rw - ext4 /dev/root rw\n"+
		"2 1 8:1 %s %s rw - ext4 /dev/root rw\n"+
		"3 1 0:42 / %s rw - nfs server:/export rw\n"+
		"4 1 0:43 / %s rw - nfs server:/export rw\n", filepath.Join(home, ".ssh/keys"),
		filepath.Join(root, "other-keys"), filepath.Join(root, "a"), filepath.Join(root, "b"))
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	got := runDoctorMountFixture(t, path, home)
	for _, want := range []string{filepath.Join(home, ".ssh"), filepath.Join(root, "other-keys"),
		"cgroup and bpflsm refuse", "detached part", "same network source string", "not recognised", "deny the other path too"} {
		if !strings.Contains(got, want) {
			t.Errorf("doctor omitted %q: %s", want, got)
		}
	}
}

// The same-device unlinked directory makes both alias queries uncertain even when
// the snapshot also establishes a detached part or a whole-tree alias.
func TestDoctorUncertainMountAliases(t *testing.T) {
	for _, tc := range []struct {
		name, aliasRoot, device      string
		makeRoot, regular, uncertain bool
	}{
		{"detached-directory", ".ssh/keys", "8:1", true, false, true},
		{"whole-tree-directory", ".ssh", "8:1", true, false, true},
		{"home-directory", "", "8:1", true, false, true},
		{"unreadable-root", ".ssh/keys", "8:1", false, false, true},
		{"other-device", ".ssh/keys", "8:2", true, false, false},
		{"regular-root", ".ssh/keys", "8:1", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			home := filepath.Join(root, "home")
			if err := os.MkdirAll(filepath.Join(home, ".ssh/keys"), 0o700); err != nil {
				t.Fatal(err)
			}
			unlinked := filepath.Join(root, "unlinked")
			if tc.makeRoot {
				if tc.regular {
					if err := os.WriteFile(unlinked, []byte("ordinary file"), 0o600); err != nil {
						t.Fatal(err)
					}
				} else if err := os.Mkdir(unlinked, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			id := uint64(3)
			if tc.makeRoot {
				var st unix.Statx_t
				if err := unix.Statx(unix.AT_FDCWD, unlinked, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &st); err != nil {
					t.Fatal(err)
				}
				if st.Mask&unix.STATX_MNT_ID == 0 || st.Mnt_id <= 2 {
					t.Fatal("fixture needs a distinct mount ID")
				}
				id = st.Mnt_id
			}
			path := filepath.Join(root, "mountinfo")
			data := fmt.Sprintf("1 0 8:1 / / rw - ext4 /dev/root rw\n"+
				"2 1 8:1 %s %s rw - ext4 /dev/root rw\n"+
				"%d 1 %s /former//deleted %s rw - ext4 /dev/root rw\n",
				filepath.Join(home, tc.aliasRoot), filepath.Join(root, "other-keys"), id, tc.device, unlinked)
			if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			got := runDoctorMountFixture(t, path, home)
			if strings.Contains(got, "cannot tell whether folder") != tc.uncertain {
				t.Errorf("uncertainty warning = %t, want %t:\n%s", !tc.uncertain, tc.uncertain, got)
			}
			if !strings.Contains(got, filepath.Join(root, "other-keys")) {
				t.Errorf("lost the established alias warning:\n%s", got)
			}
			if tc.uncertain && (!strings.Contains(got, unlinked) || strings.Contains(got, "can hold whole-tree aliases")) {
				t.Errorf("uncertainty omitted its mount or retained reassurance:\n%s", got)
			}
			if tc.name == "detached-directory" {
				_, warning, ok := strings.Cut(got, "; WARNING: ")
				if !ok {
					t.Fatalf("no mount warning:\n%s", got)
				}
				warning, _, _ = strings.Cut(warning, "\n")
				checkGolden(t, "mount-alias-uncertain.txt.golden", strings.ReplaceAll(warning, root, "{{ROOT}}")+"\n")
			}
		})
	}
}

func runDoctorMountFixture(t *testing.T, path, home string) string {
	t.Helper()
	oldChecks, oldMountInfo, oldHome := machineChecks, doctorMountInfo, doctorPasswdHome
	t.Cleanup(func() { machineChecks, doctorMountInfo, doctorPasswdHome = oldChecks, oldMountInfo, oldHome })
	machineChecks = passingChecks(&calls{})
	doctorMountInfo = path
	doctorPasswdHome = func(int) (string, error) { return home, nil }
	r, err := Run(context.Background(), &config.Machine{}, "")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := r.WriteText(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// A second-place warning is attached to a probe that passed even when the fanotify probe did not run (an ordinary
// user's does not: it needs root), so the brief says it for that user too; and the brief cuts a long one at a clause, not
// in a word.
func TestSecondPlaceWarningReachesTheOrdinaryUsersBrief(t *testing.T) {
	long := `this host shows a detached part of built-in protected target "/home/u/.ssh" at "/persist/home/u/.ssh/keys"; tiers cgroup and bpflsm refuse to start a run with this compiled deny_read target because the decision plane cannot hold the detached part`
	got := warningWords(long)
	if len(got) >= len(long) || !strings.HasSuffix(got, " (tego machine check --verbose has the rest)") || strings.Contains(got, "...") {
		t.Fatalf("not cut at a clause: %q", got)
	}
	cut := strings.TrimSuffix(got, " (tego machine check --verbose has the rest)")
	if !strings.HasPrefix(long, cut) || !strings.HasPrefix(long[len(cut):], ";") {
		t.Errorf("cut %q is not at the end of a clause of the warning", cut)
	}
	if got != warningWords(got[:0]+long) {
		t.Errorf("not stable")
	}
	// The ordinary user's report: fanotify skipped (it needs root), landlock passed. The facts are readable without root.
	root := t.TempDir()
	home := filepath.Join(root, "home", "alice")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join("../../pkg/spec/agent/testdata/mountcompat", "toolbox.mountinfo"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "mountinfo")
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(string(data), "{{ROOT}}", root)), 0o600); err != nil {
		t.Fatal(err)
	}
	oldInfo, oldHome := doctorMountInfo, doctorPasswdHome
	t.Cleanup(func() { doctorMountInfo, doctorPasswdHome = oldInfo, oldHome })
	doctorMountInfo = path
	doctorPasswdHome = func(int) (string, error) { return home, nil }
	r := &Report{Results: []Result{
		{ID: CheckLandlock, OK: true, Detail: "ABI 7"},
		{ID: CheckFanotify, OK: false, Skipped: true, Detail: "requires root to test"},
	}}
	r.addMountWarnings(1000)
	if w := r.Warnings(); len(w) != 1 || strings.Contains(w[0], "...") {
		t.Fatalf("warnings = %q", w)
	}
}

// The second-place heads-up appears on every doctor of a machine whose folders are bind mounts, by design of that
// machine, and used to read as a problem with no action. The brief says one short line that nothing needs doing; the
// full sentence stays in the report for --verbose.
func TestSecondPlaceWarningIsOneShortLineInTheBrief(t *testing.T) {
	for _, w := range []string{
		`this host shows built-in protected target "/home/u/.ssh" at a second place "/persist/home/u/.ssh"; tier landlock applies each compiled deny entry to the second place too; for compiled deny_read entries covering this content, tier cgroup without a decision plane refuses to start`,
		`this host shows your home "/home/u" at a second place "/persist/home/u"; tier landlock applies each compiled deny entry to the second place too`,
	} {
		got := warningWords(w)
		for _, want := range []string{"also appears at", "nothing needs doing", "--verbose"} {
			if !strings.Contains(got, want) {
				t.Errorf("warningWords(%q) = %q, lacks %q", w[:40], got, want)
			}
		}
		if len(got) > 180 || strings.Contains(got, "landlock") {
			t.Errorf("not short: %q", got)
		}
	}
	if !strings.Contains(warningWords(`this host shows built-in protected target "/home/u/.ssh" at a second place "/persist/home/u/.ssh"`), `"/persist/home/u/.ssh"`) {
		t.Errorf("the second place is not named")
	}
}
