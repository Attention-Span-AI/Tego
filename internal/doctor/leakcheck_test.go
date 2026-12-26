// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"errors"
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/testutil"
)

// anyTracerEnv makes the test binary, started as the plane probe's child, one that any process of its user may trace.
const anyTracerEnv = "TEGO_TEST_ANY_TRACER"

// TestMain fails this package's tests when one leaves behind a goroutine the runtime can prove is leaked
// (testutil.LeakCheckMain): the fanotify probe's opener and the seccomp probe's thread must each end with
// the probe that started them (ADR 0029 step 1).
//
// It also makes the test binary the plane probe's child (/proc/self/exe __doctor-plane-probe), as cmd/tego is.
// The binary fails, too, when anything in the invoking user's real ~/.tego or ~/.bash_history changed while the tests
// ran (testutil.GuardedLeakCheckMain, tools/isocheck GO-4): its integration tests run the tegotesthooks binary
// (forrun_integration_test.go).
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == PlaneProbeCommand {
		if os.Getenv(anyTracerEnv) != "" {
			// Under Yama's default a process is traced by its ancestors alone; this lets a sibling do it.
			if err := unix.Prctl(unix.PR_SET_PTRACER, ^uintptr(0), 0, 0, 0); err != nil && !errors.Is(err, unix.EINVAL) {
				fmt.Fprintln(os.Stderr, "PR_SET_PTRACER:", err)
				os.Exit(1)
			}
		}
		os.Exit(PlaneProbeMain(os.Args[2:]))
	}
	os.Exit(testutil.GuardedLeakCheckMain(m))
}
