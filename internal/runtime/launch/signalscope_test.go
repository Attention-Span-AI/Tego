// SPDX-License-Identifier: AGPL-3.0-only

package launch

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"golang.org/x/sys/unix"
)

// The stage stacks the signal-scope layer only when an open deputy was started and the kernel scopes signals: below Landlock
// ABI 6 the supervisor decides the agent's signals, and a run with no deputy has nothing to keep apart.
func TestNeedsSignalScope(t *testing.T) {
	for _, tc := range []struct {
		deputyUp bool
		abi      int
		want     bool
	}{
		{true, 7, true},
		{true, 6, true},
		{true, 5, false},
		{true, 0, false},
		{false, 7, false},
	} {
		if got := needsSignalScope(tc.deputyUp, tc.abi); got != tc.want {
			t.Errorf("needsSignalScope(%v, %d) = %v, want %v", tc.deputyUp, tc.abi, got, tc.want)
		}
	}
}

// A stage whose deputy is up and whose read of the Landlock ABI fails refuses the run at the landlock step: the launcher may
// have left the signal arm out of the filter, and the stage cannot tell whether the kernel's scope stands in for it.
func TestScopeSignalsRefusesWhenTheABICannotBeRead(t *testing.T) {
	prev := landlockABI
	landlockABI = func() (int, error) { return 0, syscall.ENOSYS }
	t.Cleanup(func() { landlockABI = prev })
	err := (&stage{deputyUp: true}).scopeSignals()
	var se *stepError
	if !errors.As(err, &se) || se.step != StepLandlock || se.errno != syscall.ENOSYS {
		t.Fatalf("scopeSignals with an unreadable ABI = %v, want a refusal at the landlock step with ENOSYS", err)
	}
	if err := (&stage{}).scopeSignals(); err != nil {
		t.Fatalf("scopeSignals with no deputy = %v, want nil: nothing to keep apart, and the ABI is not read", err)
	}
}

// What the layer is: it scopes signals, it handles reparenting and nothing else, and its one rule allows reparenting. Landlock
// denies a rename or link into another directory in every layer that does not allow it by a rule, listed as handled or not, so a
// layer of signals alone, or one that handled reparenting without the rule, would take every such call away from the agent.
func TestSignalScopeLayerIsWhatItIs(t *testing.T) {
	attr := signalScopeAttr()
	if attr.Scoped != unix.LANDLOCK_SCOPE_SIGNAL {
		t.Errorf("scoped %#x, want the signal scope %#x only", attr.Scoped, unix.LANDLOCK_SCOPE_SIGNAL)
	}
	if attr.Handled_access_fs != unix.LANDLOCK_ACCESS_FS_REFER {
		t.Errorf("handles file access %#x, want reparenting %#x only", attr.Handled_access_fs, unix.LANDLOCK_ACCESS_FS_REFER)
	}
	if attr.Handled_access_net != 0 {
		t.Errorf("handles network access %#x, want none", attr.Handled_access_net)
	}
	if attr.Quiet_access_fs != 0 || attr.Quiet_access_net != 0 || attr.Quiet_scoped != 0 {
		t.Errorf("sets a quiet mask: %+v", attr)
	}
	if signalScopeRule != attr.Handled_access_fs {
		t.Errorf("the one rule allows %#x, want exactly what the layer handles, %#x", signalScopeRule, attr.Handled_access_fs)
	}
}

// The layer is built: on a kernel that has the signal scope the ruleset is made and takes its rule (nothing is restricted here).
// This catches a ruleset the kernel refuses (an attribute it does not know, a rule it will not take) and a rule that cannot be
// added. It cannot catch a layer that is missing its rule, or whose rule is on the wrong directory: such a ruleset is made without
// an error and takes every rename and link of the run away. That is what TestSignalScopeLayerKeepsReparenting guards.
func TestSignalScopeRulesetIsBuilt(t *testing.T) {
	abi, err := sys.LandlockABI()
	if err != nil || abi < minSignalScopeABI {
		t.Skipf("Landlock ABI %d (%v): no signal scope on this kernel", abi, err)
	}
	rs, err := signalScopeRuleset()
	if err != nil {
		t.Fatalf("the layer was not built: %v", err)
	}
	if err := rs.Close(); err != nil {
		t.Error(err)
	}
}

const (
	reparentDirEnv    = "TEGO_TEST_SIGNALSCOPE_DIR"    // the helper's folder, which holds A, B and C
	reparentParentEnv = "TEGO_TEST_SIGNALSCOPE_PARENT" // the parent test process, which the helper tests with signal 0
)

// A layer that handles reparenting and carries no rule for it takes every rename and link of the run away, and the unit tests
// above cannot see it: the ruleset is made, the rule is the only thing missing. So the layer is applied for real, in a child
// of this test, over a domain of the kind a run has: the child handles file access including reparenting, grants it on the
// folders A and B and not on C, applies the layer through the call scopeSignals makes (stackSignalScope), and then a rename, a
// link and an exchange from A to B must succeed (the run's own ruleset decides, as it did before the layer), from A to C must
// fail with EXDEV (as it did before the layer), and signal 0 to this process, which delivers nothing, must fail with EPERM
// (the layer scopes signals; the child's first domain does not).
func TestSignalScopeLayerKeepsReparenting(t *testing.T) {
	if abi, err := sys.LandlockABI(); err != nil || abi < minSignalScopeABI {
		t.Skipf("Landlock ABI %d (%v): the layer is stacked from ABI %d (Linux 6.12)", abi, err, minSignalScopeABI)
	}
	dir := t.TempDir()
	for _, d := range []string{"A", "B", "C"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"A/f1", "A/f2", "A/f3", "A/f4", "A/f5", "B/e3"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSignalScopeReparentHelper$")
	cmd.Env = append(os.Environ(), reparentDirEnv+"="+dir, reparentParentEnv+"="+strconv.Itoa(os.Getpid()))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the child that applies the layer: %v\n%s", err, out)
	}
}

// TestSignalScopeReparentHelper is not a test: the child of TestSignalScopeLayerKeepsReparenting, which does nothing unless
// reparentDirEnv names its folder. It exits 0, or with a line on standard error saying which step went wrong.
func TestSignalScopeReparentHelper(t *testing.T) {
	dir := os.Getenv(reparentDirEnv)
	if dir == "" {
		t.Skip("helper process")
	}
	parent, _ := strconv.Atoi(os.Getenv(reparentParentEnv))
	die := func(format string, a ...any) {
		fmt.Fprintf(os.Stderr, format+"\n", a...)
		os.Exit(3)
	}
	// Landlock restricts the calling thread: every call after the layer must be made on it.
	runtime.LockOSThread()
	all := uint64(unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_FILE | unix.LANDLOCK_ACCESS_FS_MAKE_REG | unix.LANDLOCK_ACCESS_FS_REFER)
	if err := sys.SetNoNewPrivs(); err != nil {
		die("no_new_privs: %v", err)
	}
	rs, err := sys.LandlockCreateRulesetFD(&sys.LandlockRulesetAttr{Handled_access_fs: all})
	if err != nil {
		die("first ruleset: %v", err)
	}
	for _, g := range []struct {
		name   string
		access uint64
	}{{"A", all}, {"B", all}, {"C", all &^ unix.LANDLOCK_ACCESS_FS_REFER}} {
		d, err := sys.Own(unix.Open(filepath.Join(dir, g.name), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
		if err != nil {
			die("open %s: %v", g.name, err)
		}
		if err := rs.AddLandlockPath(d, g.access); err != nil {
			die("rule for %s: %v", g.name, err)
		}
		_ = d.Close()
	}
	if err := rs.RestrictLandlock(0); err != nil {
		die("first domain: %v", err)
	}
	_ = rs.Close()
	if err := stackSignalScope(0); err != nil {
		die("the layer: %v", err)
	}

	p := func(f string) string { return filepath.Join(dir, f) }
	var bad []string
	want := func(what string, got, want error) {
		if !errors.Is(got, want) && !(want == nil && got == nil) {
			bad = append(bad, fmt.Sprintf("%s: %v, want %v", what, got, want))
		}
	}
	want("rename A to B", unix.Rename(p("A/f1"), p("B/f1")), nil)
	want("link A to B", unix.Link(p("A/f2"), p("B/f2l")), nil)
	want("exchange A and B", unix.Renameat2(unix.AT_FDCWD, p("A/f3"), unix.AT_FDCWD, p("B/e3"), unix.RENAME_EXCHANGE), nil)
	want("rename A to C", unix.Rename(p("A/f4"), p("C/f4")), unix.EXDEV)
	want("link A to C", unix.Link(p("A/f5"), p("C/f5l")), unix.EXDEV)
	// Signal 0 delivers nothing: it asks only whether the kernel would allow a signal to the parent.
	want("signal 0 to the parent test process", unix.Kill(parent, 0), unix.EPERM)
	if len(bad) > 0 {
		die("%s", strings.Join(bad, "\n"))
	}
	os.Exit(0)
}
