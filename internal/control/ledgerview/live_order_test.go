// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestAnOlderLiveReadingNeverReplacesANewerOne: two requests read which runs are live, one before a launch and one
// after it, and apply their readings in the other order. The store keeps the newer reading's "running" at each place a
// reading is applied: bring (the run needs no read), finish (the run is read) and publishReadFailure, whether or not
// another request is reading the run.
func TestAnOlderLiveReadingNeverReplacesANewerOne(t *testing.T) {
	root, id := t.TempDir(), "r-aaaa-0070-ordere"
	askingRun(t, root, id)
	if err := os.MkdirAll(filepath.Join(root, ".live"), 0o700); err != nil {
		t.Fatal(err)
	}
	setProbeAge(t, 0)
	s := Open(root)
	before, err := s.liveRuns() // the run is not listed yet
	if err != nil {
		t.Fatal(err)
	}
	listLive(t, root, id)
	startLauncher(t, filepath.Join(root, id))
	after, err := s.liveRuns()
	if err != nil {
		t.Fatal(err)
	}
	if before.of(id).live || !after.of(id).live || before.seq >= after.seq {
		t.Fatalf("before the launch %+v, after it %+v; want not running, then running, numbered in that order", before.of(id), after.of(id))
	}
	fi, err := lookRecord(root, id, ledgerID{})
	if err != nil {
		t.Fatal(err)
	}

	// held is the run's state after the newer reading has been applied by a read of the run.
	held := func(t *testing.T) *runState {
		t.Helper()
		s := &Store{root: root, runs: map[string]*runState{}, intern: map[string]string{}, probes: map[string]lockProbe{}}
		s.mu.Lock()
		defer s.mu.Unlock()
		st := s.state(id)
		s.bring([]want{{st: st, seen: fi, live: after.of(id)}}, true)
		if !st.pub.Live {
			t.Fatalf("the newer reading applied: live %v, want true", st.pub.Live)
		}
		t.Cleanup(func() { s.mu.Lock(); st.dropStream(); s.mu.Unlock() })
		return st
	}
	check := func(t *testing.T, st *runState, p *Run) {
		t.Helper()
		if !st.live || !st.pub.Live || (p != nil && !p.Live) {
			t.Fatalf("after the older reading: held %v, published %v, returned a run with Live %v; want running", st.live, st.pub.Live, p != nil && p.Live)
		}
	}
	t.Run("bring", func(t *testing.T) {
		st := held(t)
		s := st.store
		s.mu.Lock()
		defer s.mu.Unlock()
		rev := s.rev
		s.bring([]want{{st: st, live: before.of(id)}}, true)
		check(t, st, nil)
		if s.rev != rev {
			t.Fatalf("an older reading moved the revision %d -> %d", rev, s.rev)
		}
	})
	t.Run("finish", func(t *testing.T) {
		st := held(t)
		s := st.store
		appendLines(t, root, id, line(id, "asker", 2, time.Date(2026, 11, 2, 9, 0, 2, 0, time.UTC), "ask", `"ask_id":"q-2","hold":"open","op":"open","target":"/p/held/b"`))
		fi, err := lookRecord(root, id, st.pub.file)
		if err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.bring([]want{{st: st, seen: fi, live: before.of(id)}}, true)
		if st.pub.Lines != 3 {
			t.Fatalf("the run was not read again: %d lines", st.pub.Lines)
		}
		check(t, st, nil)
	})
	t.Run("publishReadFailure", func(t *testing.T) {
		st := held(t)
		s := st.store
		s.mu.Lock()
		defer s.mu.Unlock()
		p := s.publishReadFailure(st, before.of(id), true, "the record is unreadable")
		check(t, st, p)
	})
	t.Run("publishReadFailure while another request reads", func(t *testing.T) {
		st := held(t)
		s := st.store
		s.mu.Lock()
		defer s.mu.Unlock()
		st.reading = make(chan struct{})
		defer func() { st.reading = nil }()
		p := s.publishReadFailure(st, before.of(id), false, "the record is unreadable")
		if !p.Live {
			t.Fatal("the view handed out says not running")
		}
	})
	t.Run("the newer reading after the older one", func(t *testing.T) {
		s := &Store{root: root, runs: map[string]*runState{}, intern: map[string]string{}, probes: map[string]lockProbe{}}
		s.mu.Lock()
		defer s.mu.Unlock()
		st := s.state(id)
		s.bring([]want{{st: st, seen: fi, live: before.of(id)}}, true)
		if st.pub.Live {
			t.Fatal("running before the launch was seen")
		}
		s.bring([]want{{st: st, live: after.of(id)}}, true)
		if !st.pub.Live {
			t.Fatal("the newer reading was not applied")
		}
		st.dropStream()
	})
}
