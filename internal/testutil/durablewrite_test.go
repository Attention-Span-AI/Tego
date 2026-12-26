// SPDX-License-Identifier: AGPL-3.0-only

package testutil

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The probe reports the longest write it saw, a write still stalled when it is ended included.
func TestProbeDurableWritesSeesAStall(t *testing.T) {
	calls := 0
	end := ProbeDurableWrites(t, t.TempDir(), func(string) error {
		calls++
		if calls == 2 {
			time.Sleep(600 * time.Millisecond)
		}
		return nil
	})
	time.Sleep(900 * time.Millisecond)
	if got := end(); got < 550*time.Millisecond || got > 2*time.Second {
		t.Fatalf("the probe saw %v of a 600ms stall", got)
	}
	block := make(chan struct{})
	end = ProbeDurableWrites(t, t.TempDir(), func(string) error { <-block; return nil })
	time.Sleep(400 * time.Millisecond)
	got := end()
	close(block)
	if got < 350*time.Millisecond {
		t.Fatalf("a write that was still stalled counted %v, want about 400ms", got)
	}
	if err := DurableWrite(t.TempDir()); err != nil {
		t.Fatal(err)
	}
}

// The probe's last write has ended before the directory made for it is removed. A write still running then leaves a
// file in a directory the test is deleting, and the test fails in its cleanup ("directory not empty").
func TestProbeDurableWritesEndsBeforeItsDirectoryIsRemoved(t *testing.T) {
	var (
		running atomic.Bool
		begun   sync.Once
		started = make(chan struct{})
		release = make(chan struct{})
	)
	dir := t.TempDir()
	// Registered after the directory and before the probe: it runs after the probe's cleanup and before the removal.
	t.Cleanup(func() {
		if running.Load() {
			t.Error("the directory is removed while a write of the probe is still running")
		}
	})
	end := ProbeDurableWrites(t, dir, func(string) error {
		running.Store(true)
		begun.Do(func() { close(started) })
		<-release
		running.Store(false)
		return nil
	})
	<-started
	end()
	time.AfterFunc(50*time.Millisecond, func() { close(release) })
}
