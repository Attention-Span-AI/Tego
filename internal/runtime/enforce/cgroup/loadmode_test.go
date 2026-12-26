// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/hoststate"
)

// TestLoadModeIsRecordedPerBuildAndReadBack is the file `tego doctor` reads: the mode a launcher loaded the build in,
// one word, per build hash, last writer wins, and nothing for a build that recorded none or a file that says
// anything else.
func TestLoadModeIsRecordedPerBuildAndReadBack(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	d, err := hoststate.OpenAt(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if _, ok := readLoadMode(d, "h1"); ok {
		t.Fatal("a build that recorded no mode reads one")
	}
	for _, threads := range []int{4, 2, 1} {
		if err := writeLoadMode(d, "h1", threads); err != nil {
			t.Fatal(err)
		}
		if got, ok := readLoadMode(d, "h1"); !ok || got != threads {
			t.Errorf("wrote %d threads, read %d, %v", threads, got, ok)
		}
	}
	if _, ok := readLoadMode(d, "h2"); ok {
		t.Error("another build's mode was read from h1's file")
	}
	for _, text := range []string{"", "fast\n", "parallel\n", "parallel1\n", "parallel9\n", "parallelx\n"} {
		if err := os.WriteFile(filepath.Join(dir, loadModeFile("h3")), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, ok := readLoadMode(d, "h3"); ok {
			t.Errorf("%q was read as %d threads", text, got)
		}
	}
	if loadModeWord(1) != "serial" || loadModeWord(3) != "parallel3" {
		t.Errorf("words %q, %q", loadModeWord(1), loadModeWord(3))
	}
}

// TestLoadModeFileIsTheBuildsStateAndGoesWithIt: the mode file is named so that the stale-state sweep takes it with
// the build's other files once the build's pins are gone.
func TestLoadModeFileIsTheBuildsStateAndGoesWithIt(t *testing.T) {
	t.Parallel()
	if hash, ok := stateHash(loadModeFile("abc123")); !ok || hash != "abc123" {
		t.Errorf("stateHash(%q) = %q, %v", loadModeFile("abc123"), hash, ok)
	}
}
