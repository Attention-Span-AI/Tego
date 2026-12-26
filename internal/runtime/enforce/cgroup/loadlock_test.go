// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/runtime/hoststate"
)

func stateDirOf(t *testing.T) *hoststate.Dir {
	t.Helper()
	d, err := hoststate.OpenAt(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// TestLoadingLockLetsOneLauncherLoadAtATime: the second launcher of a build waits until the first lets the lock go, then
// holds it itself, and a launcher of another build is not held up.
func TestLoadingLockLetsOneLauncherLoadAtATime(t *testing.T) {
	t.Parallel()
	d := stateDirOf(t)
	first, err := acquireLoadingLock(context.Background(), d, "h1", time.Second)
	if err != nil || first == nil {
		t.Fatalf("first launcher: %v, %v", first, err)
	}
	if other, err := acquireLoadingLock(context.Background(), d, "h2", time.Second); err != nil || other == nil {
		t.Fatalf("another build's lock was held up: %v, %v", other, err)
	} else {
		unlockClose(other)
	}
	got := make(chan error, 1)
	go func() {
		f, err := acquireLoadingLock(context.Background(), d, "h1", 30*time.Second)
		if err == nil && f == nil {
			err = errors.New("the bound ran out")
		}
		if f != nil {
			unlockClose(f)
		}
		got <- err
	}()
	select {
	case err := <-got:
		t.Fatalf("the second launcher did not wait for the first: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	unlockClose(first)
	select {
	case err := <-got:
		if err != nil {
			t.Fatalf("the second launcher: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the second launcher never got the lock after the first let it go")
	}
}

// TestLoadingLockWaitIsBoundedAndCancellable: a holder that never lets go delays a launcher by the bound and no more, and
// a cancelled context ends the wait at once.
func TestLoadingLockWaitIsBoundedAndCancellable(t *testing.T) {
	t.Parallel()
	d := stateDirOf(t)
	held, err := acquireLoadingLock(context.Background(), d, "h1", time.Second)
	if err != nil || held == nil {
		t.Fatal(err)
	}
	defer unlockClose(held)
	start := time.Now()
	f, err := acquireLoadingLock(context.Background(), d, "h1", 120*time.Millisecond)
	if f != nil || err != nil {
		t.Fatalf("a bound that ran out = %v, %v, want neither a lock nor an error", f, err)
	}
	if took := time.Since(start); took < 100*time.Millisecond || took > 5*time.Second {
		t.Errorf("the wait took %v for a bound of 120 ms", took)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if f, err := acquireLoadingLock(ctx, d, "h1", time.Minute); f != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled wait = %v, %v", f, err)
	}
}

// TestLockLoadingIsForParallelLaunchersAndOnce: a serial launcher takes no lock (today's behaviour exactly), a parallel
// one takes it on its first miss and reports it, a second miss of the same launcher does not wait on itself, and the
// release lets the next launcher in.
func TestLockLoadingIsForParallelLaunchersAndOnce(t *testing.T) {
	t.Parallel()
	d := stateDirOf(t)
	serial := &bpfKernel{loadThreads: 1, state: d, hash: "h1"}
	if serial.lockLoading(context.Background()) || serial.loading != nil {
		t.Fatal("a serial launcher took the loading lock")
	}
	noState := &bpfKernel{loadThreads: 4, hash: "h1"}
	if noState.lockLoading(context.Background()) {
		t.Fatal("a launcher with no state directory took a lock")
	}
	par := &bpfKernel{loadThreads: 4, state: d, hash: "h1"}
	if !par.lockLoading(context.Background()) || par.loading == nil {
		t.Fatal("a parallel launcher did not take the loading lock on its miss")
	}
	if par.lockLoading(context.Background()) {
		t.Error("the same launcher took the lock twice: its second miss would wait on itself")
	}
	old := loadingLockBound
	loadingLockBound = 80 * time.Millisecond
	defer func() { loadingLockBound = old }()
	late := &bpfKernel{loadThreads: 4, state: d, hash: "h1"}
	if late.lockLoading(context.Background()) {
		t.Error("a second launcher took the lock while the first held it")
	}
	par.unlockLoading()
	par.unlockLoading() // idempotent
	loadingLockBound = time.Second
	if !late.lockLoading(context.Background()) {
		t.Error("the lock was not free after the first launcher let it go")
	}
	late.unlockLoading()
}

// rawLoadMode is the bytes of build hash's mode file.
func rawLoadMode(d *hoststate.Dir, hash string) []byte {
	f, err := d.OpenFile(loadModeFile(hash), os.O_RDONLY, 0)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	b := make([]byte, 2*loadModeSize)
	n, _ := f.ReadAt(b, 0)
	return b[:n]
}

// wholeLoadModeRecord is whether b is exactly one record some writer wrote.
func wholeLoadModeRecord(b []byte) bool {
	for _, threads := range []int{1, 2, 3, 4} {
		word := loadModeWord(threads)
		if string(b) == word+strings.Repeat(" ", loadModeSize-1-len(word))+"\n" {
			return true
		}
	}
	return false
}

// TestLoadModeRecordIsNeverTorn: launchers that write the mode file at once leave one whole record, whichever wrote last.
// What a reader meets while writers are at work is not held to that: the file is created and then written, and a read
// is not ordered against a write in flight, so a reader can find it empty or half one record and half another (a
// hosted runner's test read 0, false, and the same test read "serial  4" with 100 runs at one CPU). Such a read says
// no mode recorded, which is no failure (loadmode.go), and never a mode out of range. The record the writers leave at
// rest is whole.
func TestLoadModeRecordIsNeverTorn(t *testing.T) {
	t.Parallel()
	d := stateDirOf(t)
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 200 {
				threads := []int{1, 2, 3, 4}[(w+i)%4]
				if err := writeLoadMode(d, "h1", threads); err != nil {
					t.Error(err)
					return
				}
				if got, ok := readLoadMode(d, "h1"); ok && (got < 1 || got > 4) {
					t.Errorf("a record read as %d", got)
					return
				}
			}
		}()
	}
	wg.Wait()
	if b := rawLoadMode(d, "h1"); !wholeLoadModeRecord(b) {
		t.Errorf("after every writer returned, the file holds %q: not one whole record", b)
	}
	if got, ok := readLoadMode(d, "h1"); !ok || got < 1 || got > 4 {
		t.Errorf("after every writer returned, the record reads as %d, %v", got, ok)
	}
}
