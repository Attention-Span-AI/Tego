// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"strings"
	"testing"
)

// TestSwimShowsTheFishUntilStopped: on a terminal the fish swims with its timer, and stop clears its line and leaves
// nothing drawn after it; a plain screen (a screen reader, a test's answers) gets no animation at all.
func TestSwimShowsTheFishUntilStopped(t *testing.T) {
	// The first frame is drawn before the fish looks for a stop, and stop waits for its last write, so a stop right
	// away still shows one fish and leaves nothing drawn after the cleared line.
	var out bytes.Buffer
	g := &walk{out: &out}
	stop := g.swim()
	stop()
	stop() // a second stop is harmless
	got := out.String()
	if !strings.Contains(got, "><(((º>") || !strings.Contains(got, "0:00") {
		t.Fatalf("no fish and timer: %q", got)
	}
	if !strings.HasSuffix(got, "\r\033[K") {
		t.Errorf("the fish's line is not cleared at the end: %q", got[max(0, len(got)-40):])
	}

	var plain bytes.Buffer
	(&walk{out: &plain, accessible: true}).swim()()
	if plain.Len() != 0 {
		t.Errorf("plain screen got animation: %q", plain.String())
	}
}
