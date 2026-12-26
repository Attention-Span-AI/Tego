// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"fmt"
	"slices"
	"testing"
)

// TestAFileThatRunsLaterIsListedPastTheCap: a package installation writes thousands of files, and the settings file
// written after them is the one a person must see. The list stays at its cap and says it was cut.
func TestAFileThatRunsLaterIsListedPastTheCap(t *testing.T) {
	b := &builder{rc: &Receipt{}, seen: map[string]bool{}}
	b.act.fresh = map[string]bool{}
	f := &b.rc.Files
	for i := range MaxPaths {
		b.add(&f.Written, "w", fmt.Sprintf("/w/node_modules/%d.js", i))
		b.rename(fmt.Sprintf("/w/tmp/%d", i), fmt.Sprintf("/w/node_modules/%d.js", i))
	}
	if f.Truncated {
		t.Fatal("cut at the cap itself")
	}
	const settings, hook = "/h/.claude/settings.json", "/h/.claude/hooks/x.sh"
	for _, p := range []string{"/w/ordinary", settings, hook, settings} {
		b.add(&f.Written, "w", p)
	}
	b.rename("/w/a", "/w/b")
	b.rename("/h/.claude/new", settings)
	if !f.Truncated || len(f.Written) != MaxPaths || len(f.Renamed) != MaxPaths {
		t.Fatalf("truncated %v, %d written, %d renamed; want true and %d each", f.Truncated, len(f.Written), len(f.Renamed), MaxPaths)
	}
	if got := f.Written[MaxPaths-3:]; !slices.Equal(got, []string{fmt.Sprintf("/w/node_modules/%d.js", MaxPaths-3), settings, hook}) {
		t.Errorf("the last written are %q", got)
	}
	if got := f.Renamed[MaxPaths-1]; got != (Rename{From: "/h/.claude/new", To: settings}) {
		t.Errorf("the last rename is %+v", got)
	}

	// Where every listed path runs later there is no ordinary one to leave out.
	b = &builder{rc: &Receipt{}, seen: map[string]bool{}}
	for i := range MaxPaths + 5 {
		b.add(&b.rc.Files.Written, "w", fmt.Sprintf("/h/.claude/hooks/%d.sh", i))
	}
	if n := len(b.rc.Files.Written); n != MaxPaths || !b.rc.Files.Truncated {
		t.Errorf("%d listed, truncated %v", n, b.rc.Files.Truncated)
	}
}
