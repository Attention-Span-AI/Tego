// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks

package startphase

import (
	"bytes"
	"testing"
	"time"
)

var testProcessInit = time.Now()

// TestProcessCreatedIsBeforeNowAndNotLongAgo: a process's creation on the boot clock is before this package's
// initialisation and not minutes ago, to the tick (10 ms) its start time is kept in.
func TestProcessCreatedIsBeforeNowAndNotLongAgo(t *testing.T) {
	created, ok := processCreated()
	now, ok2 := boottime()
	if !ok || !ok2 {
		t.Fatal("this process's creation or the boot clock could not be read")
	}
	if age, min := now-created, time.Since(testProcessInit); age < min {
		t.Errorf("age %v is less than the time since this package initialised, %v", age, min)
	}
	if now-created > 10*time.Minute {
		t.Errorf("age %v: a test process does not live that long, so the start tick was misread", now-created)
	}
}

// TestAPhaseLineCarriesWhenThePhaseBegan: the phase's own line is followed by "tego-phase-at <name> <µs>", the boot
// clock at its end less its length, and by nothing when the clock cannot be read.
func TestAPhaseLineCarriesWhenThePhaseBegan(t *testing.T) {
	var out bytes.Buffer
	var plain []string
	sink := withStartOffset(func(n string, _ time.Duration) { plain = append(plain, n) },
		func() (time.Duration, bool) { return 9500 * time.Millisecond, true }, &out)
	sink("probe.d7", 6*time.Second)
	if got, want := out.String(), "tego-phase-at probe.d7 3500000\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	out.Reset()
	blind := withStartOffset(func(n string, _ time.Duration) { plain = append(plain, n) },
		func() (time.Duration, bool) { return 0, false }, &out)
	blind("compile", time.Second)
	if out.Len() != 0 || len(plain) != 2 {
		t.Errorf("clock unreadable: wrote %q, base sink saw %v", out.String(), plain)
	}
}
