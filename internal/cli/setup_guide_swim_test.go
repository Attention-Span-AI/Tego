// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// TestSwimShowsTheFishUntilStopped: on a terminal the fish swims with its timer, and stop clears its line and leaves
// nothing drawn after it; a plain screen (a screen reader, a test's answers) gets no animation at all.
func TestSwimShowsTheFishUntilStopped(t *testing.T) {
	var out bytes.Buffer
	g := &walk{out: &out}
	stop := g.swim()
	time.Sleep(400 * time.Millisecond)
	stop()
	stop() // a second stop is harmless
	got := out.String()
	if !strings.Contains(got, "><(((º>") || !strings.Contains(got, "0:00") {
		t.Fatalf("no fish and timer: %q", got)
	}
	if !strings.HasSuffix(got, "\r\033[K") {
		t.Errorf("the fish's line is not cleared at the end: %q", got[max(0, len(got)-40):])
	}
	n := out.Len()
	time.Sleep(300 * time.Millisecond)
	if out.Len() != n {
		t.Error("the fish kept drawing after stop")
	}

	var plain bytes.Buffer
	(&walk{out: &plain, accessible: true}).swim()()
	if plain.Len() != 0 {
		t.Errorf("plain screen got animation: %q", plain.String())
	}
}
