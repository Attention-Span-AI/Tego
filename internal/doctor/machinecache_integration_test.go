// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package doctor

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	bpfobj "github.com/attention-span-ai/tego/internal/bpf"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// The real-kernel tests of the run-probe cache's two halves (machinecache.go), run as root where every capability is
// held, in the guest rows' empty-home view. Each starts from no kept answer and leaves none.

// coldkeyRoot is the root process the tests ask as, its key, and the cache's directory.
func coldkeyRoot(t *testing.T) (c *runCache, key runCacheKey, release string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("the two halves are root's: run as `sudo go test -tags integration,tegobpf` or `make vm-root-test`")
	}
	c = defaultRunCache()
	uid, _ := config.InvokingUID()
	rep, err := ForRun(context.Background(), nil, backend.TierLandlock)
	if err != nil {
		t.Fatal(err)
	}
	var ok bool
	if key, ok = c.key(rep.Kernel, uid); !ok {
		if bpfobj.Available() {
			t.Fatal("a root build with the objects could not read the run-probe cache's key")
		}
		t.Skip("no bpf_hash in a build without the objects, so there is no run-probe cache to test")
	}
	if !c.qualifies(key) {
		t.Skip("this root process does not hold every capability in the initial user namespace, so it shares no machine half")
	}
	c.dropAll(key)
	t.Cleanup(func() { c.dropAll(key) })
	return c, key, rep.Kernel
}

// inAnotherCgroup moves this process into a new cgroup directly below the cgroup2 root, as another terminal's scope or a
// service is another cgroup, and back when the test ends.
func inAnotherCgroup(t *testing.T) string {
	t.Helper()
	var fs unix.Statfs_t
	if err := unix.Statfs("/sys/fs/cgroup", &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		t.Skip("no cgroup2 hierarchy at /sys/fs/cgroup to make another cgroup in")
	}
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	own := ""
	for _, line := range strings.Split(string(b), "\n") {
		if p, ok := strings.CutPrefix(line, "0::"); ok {
			own = p
		}
	}
	if own == "" {
		t.Skip("this process is in no cgroup2 path")
	}
	dir := filepath.Join("/sys/fs/cgroup", fmt.Sprintf("tego-coldkey-%d", os.Getpid()))
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Skipf("cannot make a cgroup: %v", err)
	}
	pid := fmt.Sprint(os.Getpid())
	t.Cleanup(func() {
		_ = os.WriteFile(filepath.Join("/sys/fs/cgroup", own, "cgroup.procs"), []byte(pid), 0o644)
		_ = os.Remove(dir)
	})
	if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(pid), 0o644); err != nil {
		t.Skipf("cannot move into a cgroup: %v", err)
	}
	return strings.TrimPrefix(dir, "/sys/fs/cgroup")
}

// rigLoads counts the probe rigs of the decision plane loaded while it is set (planeRigWatch): a run that read the
// machine half loads none.
func rigLoads() (count func() int, restore func()) {
	old := planeRigWatch
	n := 0
	planeRigWatch = func(event, _ string, _ []uint32) {
		if event == "before-load" {
			n++
		}
	}
	return func() int { return n }, func() { planeRigWatch = old }
}

// TestIntegrationSecondScopeReadsMachineHalf: the first root run of a boot probes in full and keeps the machine half and
// its process half; a second run moved into another cgroup reads the machine half, loads no plane rig, and still runs the
// process half: D7's cgroup rows are attached in this uid's subtree and D8 is asked again. The rows and the tiers it is
// offered are the first run's.
func TestIntegrationSecondScopeReadsMachineHalf(t *testing.T) {
	c, key, _ := coldkeyRoot(t)
	ctx := context.Background()
	loads, restore := rigLoads()
	defer restore()

	start := time.Now()
	first, err := ForRun(ctx, nil, backend.TierCgroup)
	if err != nil {
		t.Fatal(err)
	}
	tookFirst := time.Since(start)
	if _, err := os.Stat(filepath.Join("/run/tego", c.machineName(key.machine()))); err != nil {
		t.Skipf("this machine does not give tier cgroup, so nothing is kept: %s", first.WhyNot(backend.TierCgroup))
	}
	if first.FromCache() {
		t.Fatal("the first run after a drop read the cache")
	}
	firstLoads := loads()

	scope := inAnotherCgroup(t)
	start = time.Now()
	second, err := ForRun(ctx, nil, backend.TierCgroup)
	if err != nil {
		t.Fatal(err)
	}
	tookSecond := time.Since(start)
	t.Logf("first run %v (%d plane rigs), the same process in %s: %v (%d more rigs, from cache %v)", tookFirst, firstLoads, scope,
		tookSecond, loads()-firstLoads, second.FromCache())
	if !second.FromCache() {
		t.Fatal("a second run from another cgroup probed in full instead of reading the machine half")
	}
	if loads() != firstLoads {
		t.Errorf("the second run loaded %d plane rigs, want none", loads()-firstLoads)
	}
	// Where the first run adopted its plane answer from a pinned build (a tier-2 run leaves its build pinned for bpf.linger,
	// so where the root suites run one after another on one machine an earlier test's run has left this one), that answer
	// is never filed machine-wide (the pin may outlive the state it was proven in): the second run adopts it from the pin
	// again, the same mode and still no rig. Else the first probed the plane, and the second reads that answer from the cache.
	wantSource := planeSourceRunCache
	if first.Plane != nil && first.Plane.Source == planeSourcePin {
		wantSource = planeSourcePin
	}
	if first.Plane == nil || second.Plane == nil || second.Plane.Source != wantSource || second.Plane.Selected != first.Plane.Selected {
		t.Errorf("the second run's plane %+v, want the first's answer (%+v) from %s", second.Plane, first.Plane, wantSource)
	}
	// D7's rows are the first run's, in the same order, and every cgroup row was attached by this run in this place.
	if len(second.Programs) != len(first.Programs) {
		t.Fatalf("rows: %d, then %d", len(first.Programs), len(second.Programs))
	}
	for i, r := range second.Programs {
		w := first.Programs[i]
		if r.Hook != w.Hook || r.OK() != w.OK() || r.Loaded != w.Loaded || r.Attached != w.Attached || r.Absent != w.Absent {
			t.Errorf("row %d: %+v, the first run's %+v", i, r, w)
		}
	}
	for _, tier := range backend.Tiers() {
		if first.Probe()[tier] != second.Probe()[tier] || first.WhyNot(tier) != second.WhyNot(tier) {
			t.Errorf("tier %s: first %v %q, second %v %q", tier, first.Probe()[tier], first.WhyNot(tier), second.Probe()[tier],
				second.WhyNot(tier))
		}
	}
	// The second run kept a process half of its own; a third run from this cgroup probes nothing.
	third, err := ForRun(ctx, nil, backend.TierCgroup)
	if err != nil {
		t.Fatal(err)
	}
	if !third.FromCache() || loads() != firstLoads {
		t.Errorf("a third run from the second cgroup: from cache %v, %d more rigs", third.FromCache(), loads()-firstLoads)
	}
	if tookFirst > 3*time.Second && tookSecond > tookFirst/2 {
		t.Errorf("the second scope took %v against %v for the first: the machine half saved nothing", tookSecond, tookFirst)
	}
}

// TestIntegrationMachineCheckHalfIsReadByALaterRun: a root `tego machine check` (doctor.Run) keeps the machine half
// without reading it, and a later root run reads it: no plane rig is loaded, and the run probes its own place.
func TestIntegrationMachineCheckHalfIsReadByALaterRun(t *testing.T) {
	c, key, _ := coldkeyRoot(t)
	ctx := context.Background()
	rep, err := Run(ctx, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("/run/tego", c.machineName(key.machine()))
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		t.Skipf("doctor kept no machine half on this machine: tier cgroup %v, plane %+v: %v", rep.Probe()[backend.TierCgroup], rep.Plane != nil, err)
	}
	if st.Uid != 0 || st.Mode&0o077 != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
		t.Fatalf("the machine half doctor kept: uid %d mode %#o links %d", st.Uid, st.Mode, st.Nlink)
	}
	m, _, ok := c.loadMachine(key.machine())
	if !ok || m.Writer.Cmd != "doctor" {
		t.Fatalf("the machine half is not doctor's valid one: %+v %v", m.Writer, ok)
	}
	if _, err := os.Stat(filepath.Join("/run/tego", c.processName(key))); !os.IsNotExist(err) {
		t.Errorf("doctor kept a process half: %v", err)
	}
	// Doctor never reads it: with the half edited to say another writer, a second doctor probes everything again and
	// replaces it with its own answer, whatever the file said.
	edited := m
	edited.Writer.UID, edited.Writer.PID = 4242, 4242
	if _, err := c.storeMachine(edited); err != nil {
		t.Fatal(err)
	}
	if again, err := Run(ctx, nil, ""); err != nil || again.FromCache() {
		t.Errorf("doctor.Run with a kept machine half: %v, from cache %v", err, again != nil && again.FromCache())
	}
	if m2, _, ok := c.loadMachine(key.machine()); !ok || m2.Writer.PID == 4242 || m2.Nonce == m.Nonce {
		t.Errorf("doctor did not replace the half it found: %+v %v", m2.Writer, ok)
	}
	loads, restore := rigLoads()
	defer restore()
	run, err := ForRun(ctx, nil, backend.TierCgroup)
	if err != nil {
		t.Fatal(err)
	}
	if !run.FromCache() || loads() != 0 {
		t.Errorf("a run after `tego machine check`: from cache %v, %d plane rigs loaded", run.FromCache(), loads())
	}
	for _, tier := range backend.Tiers() {
		if tier.AtOrBelow(backend.TierCgroup) && (run.Probe()[tier] != rep.Probe()[tier] || run.WhyNot(tier) != rep.WhyNot(tier)) {
			t.Errorf("tier %s: doctor %v %q, run %v %q", tier, rep.Probe()[tier], rep.WhyNot(tier), run.Probe()[tier], run.WhyNot(tier))
		}
	}
}

// TestIntegrationTamperedMachineHalfIsRefused: an answer that is not exactly root's is read by no run, and the run that
// meets it probes in full and replaces it. The answer planted is a copy of the real one, so only who and where it is
// differ: owned by a user, with a second link, in a directory a user owns, behind a link, and a file mounted from another
// file system over the answer's name.
func TestIntegrationTamperedMachineHalfIsRefused(t *testing.T) {
	c, key, _ := coldkeyRoot(t)
	ctx := context.Background()
	if rep, err := ForRun(ctx, nil, backend.TierCgroup); err != nil {
		t.Fatal(err)
	} else if _, err := os.Stat(filepath.Join("/run/tego", c.machineName(key.machine()))); err != nil {
		t.Skipf("this machine does not give tier cgroup, so nothing is kept: %s", rep.WhyNot(backend.TierCgroup))
	}
	dir := "/run/tego"
	path := filepath.Join(dir, c.machineName(key.machine()))
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	refused := func(t *testing.T, what string) {
		t.Helper()
		rep, err := ForRun(ctx, nil, backend.TierCgroup)
		if err != nil {
			t.Fatal(err)
		}
		if rep.FromCache() {
			t.Errorf("%s: the answer was read", what)
		}
	}
	restore := func(t *testing.T) {
		t.Helper()
		_ = unix.Unmount(path, unix.MNT_DETACH)
		_ = os.Remove(path + ".2")
		if err := os.WriteFile(path, good, 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Chown(path, 0, 0)
		_ = os.Chmod(path, 0o600)
	}
	t.Run("a file a user owns", func(t *testing.T) {
		defer restore(t)
		if err := os.Chown(path, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		refused(t, "owned by a user")
	})
	t.Run("a file with a second link", func(t *testing.T) {
		defer restore(t)
		if err := os.Link(path, path+".2"); err != nil {
			t.Fatal(err)
		}
		refused(t, "with a second link")
	})
	t.Run("a link to a valid copy", func(t *testing.T) {
		defer restore(t)
		copyPath := filepath.Join(t.TempDir(), "copy")
		if err := os.WriteFile(copyPath, good, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(copyPath, path); err != nil {
			t.Fatal(err)
		}
		refused(t, "behind a link")
	})
	t.Run("a file mounted over the name", func(t *testing.T) {
		defer restore(t)
		forged := filepath.Join(t.TempDir(), "forged")
		if err := os.WriteFile(forged, good, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mount(forged, path, "", unix.MS_BIND, ""); err != nil {
			t.Skipf("cannot bind a file over the answer: %v", err)
		}
		var onDir, onFile unix.Stat_t
		if unix.Stat(dir, &onDir) == nil && unix.Stat(path, &onFile) == nil && onDir.Dev == onFile.Dev {
			t.Skip("the forged file is on the answer's own file system, which is what the check is about")
		}
		refused(t, "mounted from another file system")
	})
	t.Run("a directory a user owns", func(t *testing.T) {
		defer restore(t)
		moved := dir + ".real"
		if err := os.Rename(dir, moved); err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = os.RemoveAll(dir)
			if err := os.Rename(moved, dir); err != nil {
				t.Fatal(err)
			}
		}()
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(dir, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{c.machineName(key.machine()), c.processName(key)} {
			b, err := os.ReadFile(filepath.Join(moved, name))
			if err != nil {
				continue
			}
			if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		refused(t, "in a directory a user owns")
	})
	// Nothing of the above is left: the next run keeps a root's answer and reads it.
	restore(t)
	if _, err := ForRun(ctx, nil, backend.TierCgroup); err != nil {
		t.Fatal(err)
	}
	if rep, err := ForRun(ctx, nil, backend.TierCgroup); err != nil || !rep.FromCache() {
		t.Errorf("after the tampering was undone the answer was not read (%v)", err)
	}
	if b, err := os.ReadFile(path); err != nil || !bytes.Contains(b, []byte(`"nonce"`)) {
		t.Errorf("the answer on disk: %v", err)
	}
}

// TestIntegrationFailedLaunchDropsBothHalvesOnARealKernel: the report of a run that read an answer discards both halves
// when its launch fails, the machine half and the process half read, and a run after it probes in full.
func TestIntegrationFailedLaunchDropsBothHalvesOnARealKernel(t *testing.T) {
	c, key, _ := coldkeyRoot(t)
	ctx := context.Background()
	if rep, err := ForRun(ctx, nil, backend.TierCgroup); err != nil {
		t.Fatal(err)
	} else if _, err := os.Stat(filepath.Join("/run/tego", c.machineName(key.machine()))); err != nil {
		t.Skipf("this machine does not give tier cgroup, so nothing is kept: %s", rep.WhyNot(backend.TierCgroup))
	}
	read, err := ForRun(ctx, nil, backend.TierCgroup)
	if err != nil || !read.FromCache() {
		t.Fatalf("the second run did not read the answer: %v", err)
	}
	read.DiscardCache()
	for _, p := range []string{c.machineName(key.machine()), c.processName(key)} {
		if _, err := os.Stat(filepath.Join("/run/tego", p)); !os.IsNotExist(err) {
			t.Errorf("a failed launch left %s: %v", p, err)
		}
	}
	after, err := ForRun(ctx, nil, backend.TierCgroup)
	if err != nil || after.FromCache() {
		t.Errorf("the run after a failed launch read an answer: %v", err)
	}
}
