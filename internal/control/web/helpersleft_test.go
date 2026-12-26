// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/testutil"
)

// helperMarker is the file beside this test binary that makes the workers started while it exists stop themselves
// (pathcheck_dispatch_test.go: ".hang" once ready, ".nostart" before their first frame). The caller writes it. The
// test's cleanup takes it away and ends the workers, whatever the product under the test did with them.
func helperMarker(t *testing.T, suffix string) string {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	marker := executable + suffix
	t.Cleanup(func() {
		_ = os.Remove(marker)
		if err := endHelpers(10 * time.Second); err != nil {
			t.Error(err)
		}
	})
	return marker
}

// helperHangMarker is the marker of a worker that hangs once it is ready, for a test that waits until the check's time is over: it is the
// product's own limit again until the test ends.
func helperHangMarker(t *testing.T) string {
	t.Helper()
	t.Cleanup(contracts.StretchChecks(contracts.CheckTimeout))
	return helperMarker(t, ".hang")
}

// endHelpers ends the workers of this test binary that are still there, stopped ones included, and waits up to wait
// for them to be gone. It looks again until none is left: a worker that was still starting when the marker went can
// stop itself after the first look. Call it when no other test of this binary has a request under way.
func endHelpers(wait time.Duration) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	deadline := time.Now().Add(wait)
	for {
		left, err := contracts.OwnHelpersLeft(0)
		if err != nil {
			return err
		}
		for _, pid := range left {
			endHelper(pid)
		}
		// A worker stopped before its first frame has not said who it is yet (contracts.OwnHelpersLeft gives it as
		// 0): it wrote its pid beside the binary before it stopped.
		paths, _ := filepath.Glob(executable + ".pid.*")
		for _, path := range paths {
			if pid, err := strconv.Atoi(strings.TrimPrefix(path, executable+".pid.")); err == nil {
				endHelper(pid)
			}
			_ = os.Remove(path)
		}
		if len(left) == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("helper workers of this test binary could not be ended: pids %v", left)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// endHelper ends pid when it is a helper: a worker that ended by itself may have left its number to another process.
func endHelper(pid int) {
	if pid <= 0 {
		return
	}
	args, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if words := strings.Split(string(args), "\x00"); len(words) > 1 && words[1] == contracts.HelperCommand {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
}

// A worker that the fixture stops once it is ready (stopOnceReady) ends when its caller goes before that. It is not
// stopped then, and its input is the fixture's own pipe, whose writing end the worker itself holds: without a watch
// on the caller's pipe it lives for ever.
func TestHangingWorkerEndsWhenItsCallerGoesBeforeItIsReady(t *testing.T) {
	if err := os.WriteFile(helperHangMarker(t), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	worker := exec.Command("/proc/self/exe", contracts.HelperCommand, "worker")
	worker.Env = []string{"GORACE=atexit_sleep_ms=0"}
	request, err := worker.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	reply, err := worker.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	defer func() { _ = worker.Process.Kill(); <-ended }()
	// Its first frame, the credentials: the worker runs, and waits for a request that never comes.
	var length [8]byte
	_, headerErr := io.ReadFull(reply, length[:])
	if headerErr == nil {
		_, headerErr = io.CopyN(io.Discard, reply, int64(binary.BigEndian.Uint64(length[:])))
	}
	_ = request.Close()
	_ = reply.Close()
	go func() { err := worker.Wait(); ended <- err; close(ended) }()
	if headerErr != nil {
		t.Fatalf("the worker's first frame: %v", headerErr)
	}
	testutil.Await(t, ended, "the worker ends when its caller has gone before it was ready")
}
