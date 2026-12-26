// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// endsAfter is a budget that ends after so many looks at it.
type endsAfter struct {
	context.Context
	looks int
}

func (e *endsAfter) Err() error {
	if e.looks == 0 {
		return context.DeadlineExceeded
	}
	e.looks--
	return nil
}

func TestCountRunsRoom(t *testing.T) {
	root, now := t.TempDir(), time.Unix(1_700_000_000, 0)
	const one, two = "r-12345678-0000000000000-abcdef", "r-12345678-0000000000001-abcdef"
	for path, size := range map[string]int{
		one + "/events.jsonl":        1000,
		one + "/" + BlobsDir + "/ab": 200,
		two + "/events.000000.jsonl": 30,
		two + "/events.000001.jsonl": 4,
		"not-a-run/events.jsonl":     50_000,
	} {
		p := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, make([]byte, size), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runs, err := RunFolders(root)
	if err != nil || len(runs) != 2 {
		t.Fatalf("run folders %q, %v, want two", runs, err)
	}
	r := CountRunsRoom(context.Background(), root, runs, now)
	if r.Bytes != 1234 || r.Runs != 2 || r.Counted != 2 || r.Least {
		t.Errorf("counted %+v, want 1234 bytes in 2 runs", r)
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if r := CountRunsRoom(ended, root, runs, now); r.Counted != 0 || r.Runs != 2 || r.Line() != "" {
		t.Errorf("a count that had no time says %+v %q, want nothing", r, r.Line())
	}
	if n, whole := blobsSize(ended, filepath.Join(root, one)); n != 0 || whole {
		t.Errorf("a run whose bodies were not all looked at: %d bytes, whole %v", n, whole)
	}

	// A budget that ends inside a run counts what it saw of it, and takes it for no other's size.
	for looks, want := range map[int]RunsRoom{
		1: {Cut: 1000, Runs: 2, First: one, At: now},
		2: {Bytes: 1200, Counted: 1, Runs: 2, First: one, At: now},
	} {
		if got := countRuns(&endsAfter{Context: context.Background(), looks: looks}, root, runs, now); got != want {
			t.Errorf("a budget of %d looks: %+v, want %+v", looks, got, want)
		}
	}

	const three = "r-12345678-0000000000002-abcdef"
	for name, tc := range map[string]struct {
		runs []string
		at   time.Duration
		want bool
	}{
		"a minute later":                         {[]string{one, two}, time.Minute, true},
		"with a new run":                         {[]string{one, two, three}, time.Minute, true},
		"an hour later":                          {[]string{one, two}, time.Hour, false},
		"after a run was taken":                  {[]string{one}, time.Minute, false},
		"after the oldest went and another came": {[]string{two, three}, time.Minute, false},
		"after all went":                         {nil, time.Minute, false},
		"the clock went back":                    {[]string{one, two}, -time.Minute, false},
	} {
		if got := r.Stands(tc.runs, now.Add(tc.at)); got != tc.want {
			t.Errorf("%s: stands %v, want %v", name, got, tc.want)
		}
	}
}

// TestRunsRoomLine: the line comes from 5 GiB on, says when its number is not exact, and names a command that helps where no
// run is past the retention. Where the budget ended first, the runs counted by then stand for the rest: a person with very
// many runs would else never be told.
func TestRunsRoomLine(t *testing.T) {
	const how = " GiB on disk. To remove the old ones: tego gc. To keep only the last 7 days: tego gc --keep 7d"
	for name, tc := range map[string]struct {
		room RunsRoom
		want string
	}{
		"no runs":                     {RunsRoom{}, ""},
		"below":                       {RunsRoom{Bytes: 4 << 30, Runs: 3, Counted: 3}, ""},
		"above":                       {RunsRoom{Bytes: 6 << 30, Runs: 3, Counted: 3}, "Your runs take 6.0" + how},
		"one of another account":      {RunsRoom{Bytes: 6 << 30, Runs: 3, Counted: 3, Least: true}, "Your runs take at least 6.0" + how},
		"a tenth counted, all above":  {RunsRoom{Bytes: 1 << 30, Runs: 100, Counted: 10}, "Your runs take about 10.0" + how},
		"a tenth counted, all below":  {RunsRoom{Bytes: 1 << 28, Runs: 100, Counted: 10}, ""},
		"the first alone, cut short":  {RunsRoom{Cut: 6 << 30, Runs: 101}, "Your runs take at least 6.0" + how},
		"a long one after short ones": {RunsRoom{Bytes: 1 << 20, Cut: 6 << 30, Runs: 100, Counted: 10}, "Your runs take at least 6.0" + how},
		"a cut one among many":        {RunsRoom{Bytes: 6 << 30, Cut: 1 << 30, Runs: 100, Counted: 10}, "Your runs take about 60.0" + how},
	} {
		if got := tc.room.Line(); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
