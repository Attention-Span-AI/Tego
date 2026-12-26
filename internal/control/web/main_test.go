// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/control/draftcompile"
	"github.com/attention-span-ai/tego/internal/testutil"
)

// TestMain prints this binary's clock times in UTC: the pages print them in the local zone (time.Local), and the
// Locked goldens (TestLockedPagesUnchanged) hold them in UTC. time.Local is a variable that every time.Now reads, so it
// is set once, here, before any test or goroutine of one runs, and never again. A test that set it for its own length
// raced each goroutine still reading the clock then, such as the connection goroutines of an earlier test's HTTP
// server, which finish after its Close (the race job failed TestLockedPagesUnchanged so after TestEventsStream).
// t.Setenv("TZ") does not reach it either, since time.Local is read from TZ only once.
//
// It also fails the binary when a helper worker of this image outlives the tests. Some fixtures hold a worker in a
// read that never returns or stop it; each one left behind stays on the machine that ran the tests until someone kills
// it, so the check ends it too.
//
// The tests run under testutil.GuardedMain: the browser tests of the live forms start the tego binary
// (live_forms_chrome_test.go), and a test that wrote the invoking user's real ~/.tego must fail the binary. The
// workers check is the guard's too (testutil.AfterTests), so TestMain ends in the one shape tools/isocheck GO-4 holds.
//
// Every check a page's test makes with the real compiler has the test binary's own timeout as its compile budget
// (draftcompile.StretchBudget, testutil.BinaryBudget): these tests hold what a page says of a check's answer, and
// a compiler child that a busy machine kept waiting past the 3 s a person's check has is no answer. It is set once,
// here, before any check runs. The tests of the budget itself are draftcompile's.
func TestMain(m *testing.M) {
	if handled, code := draftcompile.Helper(os.Args, os.Stdin, os.Stdout); handled {
		os.Exit(code)
	}
	time.Local = time.UTC
	flag.Parse() // BinaryBudget reads -test.timeout as parsed
	draftcompile.StretchBudget(testutil.BinaryBudget())
	// These tests judge what a check of a contract answers, not how fast this machine and its disk are. Set once for the binary, because
	// its tests run side by side; a test that waits for the limit to run out gives it back for itself (helperHangMarker).
	contracts.StretchChecks(testutil.BinaryBudget())
	testutil.AfterTests(func() error {
		left, err := contracts.OwnHelpersLeft(10 * time.Second)
		if err != nil || len(left) == 0 {
			return err
		}
		return errors.Join(fmt.Errorf("helper workers of this test image outlived its tests: pids %v", left), endHelpers(10*time.Second))
	})
	os.Exit(testutil.GuardedMain(m))
}
