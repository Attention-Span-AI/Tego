// SPDX-License-Identifier: Apache-2.0

package cgroup

import (
	"context"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/startphase"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/runtime/hoststate"
)

// The build's LOADING lock (public issue 64, ADR 0022 note 2026-11-27). A launcher that loads a build's programs on
// several threads (bpf.load: parallel) verifies up to four programs at once, each holding the kernel's working memory for
// checking a program of some hundred thousand instructions. The build lock does not bound that: every launcher holds it
// shared through Prepare, so N cold launchers of one build would hold N times four of them. So a parallel launcher that
// finds an object of the build not whole in the kernel takes this lock, exclusively, before it loads anything, and looks
// again: a launcher ahead of it has by then loaded and pinned the build, and it adopts that, which is also less work
// than verifying every program N times. The lock is bpf-<hash>.loading in /run/tego (ADR 0034), held until newBPFKernel
// returns, so a launcher that waited finds the host-wide links and the plane's too. It is waited for with a bound
// (loadingLockBound): a launcher that cannot take it in time loads as it did before the lock, so a stuck holder delays
// and never refuses a run. A serial launcher takes none and behaves as it always did; a warm one (everything adopted)
// takes none.

// loadingLockBound is how long a launcher waits for the loading lock before it loads without it; a test shortens it.
var loadingLockBound = 90 * time.Second

// loadingLockFile is the name of build hash's loading lock.
func loadingLockFile(hash string) string { return "bpf-" + hash + ".loading" }

// acquireLoadingLock takes build hash's loading lock exclusively, polling a non-blocking flock so that the wait has a
// bound (it ends at the bound, not before it) and a cancelled context ends it. It returns the held file; a nil file
// with a nil error means the bound ran out and the caller loads without the lock. Release it with unlockClose.
func acquireLoadingLock(ctx context.Context, d *hoststate.Dir, hash string, bound time.Duration) (*os.File, error) {
	f, err := d.OpenFile(loadingLockFile(hash), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(bound)
	for pause := 2 * time.Millisecond; ; pause = min(pause*2, 50*time.Millisecond) {
		switch err := sys.Flock(f, unix.LOCK_EX|unix.LOCK_NB); {
		case err == nil:
			return f, nil
		case !errors.Is(err, unix.EWOULDBLOCK):
			_ = f.Close()
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			_ = f.Close()
			return nil, err
		}
		left := time.Until(deadline)
		if left <= 0 {
			_ = f.Close()
			return nil, nil
		}
		// The last pause is cut to what is left, so the wait ends at its bound and not up to one pause before it.
		time.Sleep(min(pause, left))
	}
}

// lockLoading takes the loading lock before this launcher loads, when it loads on several threads and holds none yet.
// It reports whether it took the lock just now, which tells the caller to look for what a launcher ahead of it has
// pinned. Any failure (no state directory, a refused open, the bound) is a launcher that loads without the lock.
func (k *bpfKernel) lockLoading(ctx context.Context) bool {
	if k.loadThreads <= 1 || k.loading != nil || k.state == nil {
		return false
	}
	end := startphase.Begin(k.phase, "load.wait")
	f, err := acquireLoadingLock(ctx, k.state, k.hash, loadingLockBound)
	end()
	if err != nil || f == nil {
		return false
	}
	k.loading = f
	return true
}

// unlockLoading lets the loading lock go; newBPFKernel defers it.
func (k *bpfKernel) unlockLoading() {
	if k.loading != nil {
		unlockClose(k.loading)
		k.loading = nil
	}
}
