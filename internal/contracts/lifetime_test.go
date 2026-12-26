// SPDX-License-Identifier: AGPL-3.0-only

package contracts

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/testutil"
)

// killedCallerArg makes this test binary, re-executed, a caller that asks for a check that never answers.
const killedCallerArg = "--contracts-killed-caller"

// neverReturn blocks in a read as a check does whose location does not answer and whose operation has no context to
// look at.
func neverReturn() error {
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	_, err = io.ReadAll(r)
	return errors.Join(err, w.Close())
}

func init() {
	// Writes its pid and never looks at its context.
	RegisterHelperOperation("test-ignores-its-caller", func(_ context.Context, payload []byte) ([]byte, error) {
		if err := os.WriteFile(string(payload), []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
			return nil, err
		}
		return nil, neverReturn()
	})
	// Holds the worker, waits until its caller has gone, and finishes its work only when the test says so.
	RegisterHelperOperation("test-kept-worker", func(ctx context.Context, payload []byte) ([]byte, error) {
		dir := string(payload)
		done, err := KeepWorker(ctx)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, "pid"), []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
			return nil, err
		}
		<-ctx.Done()
		if _, err := KeepWorker(ctx); err == nil {
			return nil, errors.New("a worker whose caller has gone was kept again")
		}
		if err := os.WriteFile(filepath.Join(dir, "caller-gone"), nil, 0o600); err != nil {
			return nil, err
		}
		if _, err := os.ReadFile(filepath.Join(dir, "go-on")); err != nil { // a named pipe
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, "finished"), nil, 0o600); err != nil {
			return nil, err
		}
		done()
		done() // a second call gives nothing back twice
		return nil, neverReturn()
	})
	if len(os.Args) == 3 && os.Args[1] == killedCallerArg {
		OwnHelperPool()
		_, err := HelperExchange(context.Background(), "test-ignores-its-caller", []byte(os.Args[2]))
		fmt.Println("the check that never answers returned:", err)
		os.Exit(1)
	}
}

// helperGone waits for the worker pid to end, and ends it itself when the test fails first.
func helperGone(t *testing.T, pid int, what string) {
	t.Helper()
	testutil.Eventually(t, func() bool { return !workerAlive(pid) }, what)
}

// workerAlive is whether pid is still a process that has not ended (a zombie has).
func workerAlive(pid int) bool { return processStart(pid) != 0 }

// endWorkerOf ends the worker whose pid the operation wrote to pidfile, when the product under the test did not.
func endWorkerOf(t *testing.T, pidfile string) {
	t.Helper()
	t.Cleanup(func() {
		if pid := helperPidOf(pidfile); pid > 0 && workerAlive(pid) {
			_ = unix.Kill(pid, unix.SIGKILL)
		}
	})
}

// A worker whose caller gives its check up ends, though the operation it runs never looks at its context and never
// returns.
func TestWorkerEndsWithItsCallerWhateverItsOperationDoes(t *testing.T) {
	pidfile := filepath.Join(t.TempDir(), "helper.pid")
	endWorkerOf(t, pidfile)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	answer := make(chan error, 1)
	go func() { _, err := HelperExchange(ctx, "test-ignores-its-caller", []byte(pidfile)); answer <- err }()
	testutil.Eventually(t, func() bool { return helperPidOf(pidfile) > 0 }, "the operation runs")
	cancel()
	if err := testutil.Await(t, answer, "the check ends with its caller"); !errors.Is(err, context.Canceled) {
		t.Fatalf("the check's answer: %v", err)
	}
	helperGone(t, helperPidOf(pidfile), "the worker ends once its caller has given the check up")
}

// The same when the caller is a process that is killed: nothing of it runs any more to close or cancel anything.
func TestWorkerEndsWhenItsCallersProcessIsKilled(t *testing.T) {
	pidfile := filepath.Join(t.TempDir(), "helper.pid")
	endWorkerOf(t, pidfile)
	caller := exec.Command("/proc/self/exe", killedCallerArg, pidfile)
	caller.Stdout, caller.Stderr = os.Stderr, os.Stderr
	if err := caller.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = caller.Process.Kill(); _ = caller.Wait() })
	testutil.Eventually(t, func() bool { return helperPidOf(pidfile) > 0 }, "the operation runs")
	if err := caller.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	helperGone(t, helperPidOf(pidfile), "the worker ends once its caller has been killed")
}

// A worker that is kept (KeepWorker) finishes what it does though its caller has gone, and ends then, whatever the
// operation does after it.
func TestKeptWorkerFinishesBeforeItEnds(t *testing.T) {
	dir := t.TempDir()
	at := func(name string) string { return filepath.Join(dir, name) }
	there := func(name string) bool { _, err := os.Stat(at(name)); return err == nil }
	endWorkerOf(t, at("pid"))
	if err := unix.Mkfifo(at("go-on"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	answer := make(chan error, 1)
	go func() { _, err := HelperExchange(ctx, "test-kept-worker", []byte(dir)); answer <- err }()
	testutil.Eventually(t, func() bool { return helperPidOf(at("pid")) > 0 }, "the operation runs")
	cancel()
	testutil.Await(t, answer, "the check ends with its caller")
	testutil.Eventually(t, func() bool { return there("caller-gone") }, "the kept operation sees that its caller has gone")
	pid := helperPidOf(at("pid"))
	if !workerAlive(pid) {
		t.Fatal("the worker ended in the middle of what it was kept for")
	}
	testutil.EventuallyErr(t, func() error { // ENXIO until the operation reads it
		f, err := os.OpenFile(at("go-on"), os.O_WRONLY|unix.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		return f.Close()
	}, "the kept operation waits for the test")
	helperGone(t, pid, "the worker ends once it is no longer kept")
	if !there("finished") {
		t.Fatal("the worker ended before it had finished what it was kept for")
	}
}

// Outside a helper there is no caller to go and nothing to hold.
func TestKeepWorkerOutsideAHelper(t *testing.T) {
	done, err := KeepWorker(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	done()
}
