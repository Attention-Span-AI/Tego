// SPDX-License-Identifier: AGPL-3.0-only

package rulefile

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
)

// TestPruneStopsWhenARunsStartCannotBeRead: a run still in the ledger root whose record cannot be looked at (here a
// link where its events file is) leaves the prune with an error that names the run and nothing removed, where it used
// to take the run as having no start and age out the lines it may still read. A run with no record yet is no error: its
// start is not known, as before.
func TestPruneStopsWhenARunsStartCannotBeRead(t *testing.T) {
	g, path := fixture(t)
	clock(t, time.Now().Add(-60*day))
	write(t, g, path, textA, textB)
	now = time.Now
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	before := writeIDs(t, g.LedgerRoot)
	o := PruneOptions{Before: time.Now().Add(-30 * day)}

	const noRecord = "r-aaaa-0004-empty"
	if err := os.Mkdir(filepath.Join(g.LedgerRoot, noRecord), 0o700); err != nil {
		t.Fatal(err)
	}
	const unreadable = "r-aaaa-0005-unreadable"
	namedRunAt(t, g.LedgerRoot, unreadable, time.Now().Add(-45*day))
	events := filepath.Join(g.LedgerRoot, unreadable, ledger.EventsFile)
	if err := os.Rename(events, events+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(events+".real", events); err != nil {
		t.Fatal(err)
	}
	_, err := Prune(context.Background(), g.LedgerRoot, o)
	if err == nil || !strings.Contains(err.Error(), unreadable) {
		t.Fatalf("prune = %v; want an error naming %s", err, unreadable)
	}
	if got := writeIDs(t, g.LedgerRoot); !slices.Equal(got, before) {
		t.Errorf("the journal holds %v after the refused prune, want %v", got, before)
	}

	if err := os.Remove(events); err != nil { // the record is gone: no start known, no error
		t.Fatal(err)
	}
	if p, err := Prune(context.Background(), g.LedgerRoot, o); err != nil {
		t.Errorf("a run with no record: %+v, %v; want no error", p, err)
	}
}
