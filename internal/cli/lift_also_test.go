// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestLiftSummaryListsTheFilesALiftLetsRun: before the person confirms a lift of an exec entry, the summary names the
// files besides the entry that the lift lets run (what its wrapper starts), and says nothing more for an entry with none.
func TestLiftSummaryListsTheFilesALiftLetsRun(t *testing.T) {
	gh := "/nix/store/a-gh/bin/gh"
	also := []string{"/nix/store/a-gh/bin/.gh-wrapped"}
	got := liftSummary("lift", "r1", liveblock.KindExec, gh, record.LiveFenceSourceNew, time.Time{}, "", also)
	if !strings.Contains(got, "run "+gh+", and the files it starts, which the run holds refused with it: /nix/store/a-gh/bin/.gh-wrapped") {
		t.Errorf("the summary does not list the wrapper's target:\n%s", got)
	}
	if plain := liftSummary("lift", "r1", liveblock.KindExec, gh, record.LiveFenceSourceNew, time.Time{}, "", nil); strings.Contains(plain, "the files it starts") {
		t.Errorf("an entry with no files of its own lists some:\n%s", plain)
	}
}
