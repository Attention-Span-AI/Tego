// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const (
	// runsRoomWorthSaying is the room from which a person is told of it.
	runsRoomWorthSaying = 5 << 30
	// runsRoomStands is how long a count is used before the runs are counted again: a count looks at every run folder.
	runsRoomStands = time.Hour
	// runsRoomBudget bounds one count. The runs counted by then stand for the rest.
	runsRoomBudget = 2 * time.Second
)

// RunsRoom is how much disk the runs under one ledger root take: their records and the bodies kept beside them.
type RunsRoom struct {
	// Bytes is what the counted runs take, and Cut what was seen of one more, in which the budget ended.
	Bytes, Cut int64
	// Runs is how many run folders there were, First the first of them by name (this machine's oldest), and Counted how
	// many the budget sufficed for.
	Runs    int
	First   string
	Counted int
	// Least says that the counted runs take more: one is another account's, or its record cannot be listed.
	Least bool
	At    time.Time
}

// Gone says that a run it counted was removed since, going by the run folders there are now: a person who just removed
// old runs is not told to do it again.
func (r RunsRoom) Gone(runs []string) bool {
	return len(runs) < r.Runs || r.Runs > 0 && runs[0] != r.First
}

// Stands says the count still answers for a root that holds these run folders now: it is under an hour old, and no run
// was removed since.
func (r RunsRoom) Stands(runs []string, now time.Time) bool {
	age := now.Sub(r.At)
	return !r.At.IsZero() && age >= 0 && age < runsRoomStands && !r.Gone(runs)
}

// Line says how much disk the runs take and what removes the old ones; "" below 5 GiB. It names two commands: tego gc goes
// by the machine's retention, and where no run is that old it removes none.
func (r RunsRoom) Line() string {
	size, how := float64(r.Bytes+r.Cut), ""
	if r.Least || r.Counted < r.Runs {
		how = "at least "
	}
	if r.Counted > 0 && r.Counted < r.Runs {
		if all := float64(r.Bytes) / float64(r.Counted) * float64(r.Runs); all > size {
			size, how = all, "about "
		}
	}
	if size < runsRoomWorthSaying {
		return ""
	}
	return fmt.Sprintf("Your runs take %s%.1f GiB on disk. To remove the old ones: tego gc. To keep only the last 7 days: tego gc --keep 7d", how, size/(1<<30))
}

// RunFolders are the names of the run folders under root.
func RunFolders(root string) ([]string, error) {
	ents, err := os.ReadDir(root)
	var out []string
	for _, e := range ents {
		if e.IsDir() && IsRunID(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out, err
}

// CountRunsRoom counts the room the run folders named runs under root take.
func CountRunsRoom(ctx context.Context, root string, runs []string, now time.Time) RunsRoom {
	ctx, cancel := context.WithTimeout(ctx, runsRoomBudget)
	defer cancel()
	return countRuns(ctx, root, runs, now)
}

// countRuns is CountRunsRoom with the budget in ctx.
func countRuns(ctx context.Context, root string, runs []string, now time.Time) RunsRoom {
	r := RunsRoom{Runs: len(runs), At: now}
	if len(runs) > 0 {
		r.First = runs[0]
	}
	for _, id := range runs {
		if ctx.Err() != nil {
			break
		}
		dir := filepath.Join(root, id)
		size, err := RecordSize(dir)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			r.Counted++
			r.Least = true // another account's run, or a record that cannot be listed
			continue
		}
		blobs, whole := blobsSize(ctx, dir)
		if !whole {
			r.Cut = size + blobs // an agent that works day and night has a run no other stands for
			break
		}
		r.Counted++
		r.Bytes += size + blobs
	}
	return r
}
