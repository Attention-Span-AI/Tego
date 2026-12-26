// SPDX-License-Identifier: AGPL-3.0-only

package contracts

import (
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// A helper that is still there is found, though it is undumpable and its /proc/<pid>/exe cannot be read, by whichever
// name it holds its slot; once it has ended nothing is left. A test binary's own end-of-run check stands on it.
func TestOwnHelpersLeftFindsAnUndumpableHelper(t *testing.T) {
	for _, governed := range []bool{false, true} {
		t.Run("governed="+strconv.FormatBool(governed), func(t *testing.T) {
			standsAt(t, governed, nil)
			prev, prevRoot := helperReservationPool, keptSlotRoot
			OwnHelperPool()
			root := keptSlotRoot
			t.Cleanup(func() { helperReservationPool, keptSlotRoot = prev, prevRoot; _ = os.RemoveAll(root) })
			left := func(wait time.Duration) []int {
				t.Helper()
				pids, err := OwnHelpersLeft(wait)
				if err != nil {
					t.Fatal(err)
				}
				return pids
			}
			if pids := left(0); len(pids) != 0 {
				t.Fatalf("a pool nobody used has helpers: %v", pids)
			}
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			as, err := readHelperCredentials()
			if err != nil {
				t.Fatal(err)
			}
			w, err := startHelper(admissionCtx(t), as)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(w.close)
			if err := w.cmd.Wait(); err != nil {
				t.Fatalf("launcher: %v", err)
			}
			pid := workerOf(t, w)
			if _, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe"); err == nil && os.Geteuid() != 0 {
				t.Fatal("the worker's image link can be read: it is not undumpable, and this test proves nothing")
			}
			if pids := left(0); len(pids) != 1 || pids[0] != pid {
				t.Fatalf("helpers left: %v, want the worker %d", pids, pid)
			}
			w.close()
			testutil.Eventually(t, func() bool { return len(left(0)) == 0 }, "the pool is empty once its worker has ended")
		})
	}
}

// The user's own pool is every command's: a test binary on it must not take their helpers for its own.
func TestOwnHelpersLeftRefusesTheUsersPool(t *testing.T) {
	prev := helperReservationPool
	helperReservationPool = agent.HelperSlotPool
	t.Cleanup(func() { helperReservationPool = prev })
	if pids, err := OwnHelpersLeft(0); err == nil {
		t.Fatalf("the user's pool was listed as this process's own: %v", pids)
	}
}
