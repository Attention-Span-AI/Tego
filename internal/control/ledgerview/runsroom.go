// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"context"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
)

// RunsRoom is the last count of the room the root's runs take, zero before the first. It never makes a page wait: a
// count that no longer stands (an hour old, or a run was removed) is made anew beside the request, one at a time, and
// a later look shows it. The count is this process's own; tego status keeps its in the root, which the dashboard
// does not write.
func (s *Store) RunsRoom(now time.Time) ledger.RunsRoom {
	runs, err := ledger.RunFolders(s.root)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		return s.room
	}
	if !s.counting && !s.room.Stands(runs, now) {
		s.counting = true
		go func() { // ends by itself: a count is bounded in time
			r := ledger.CountRunsRoom(context.Background(), s.root, runs, now)
			s.mu.Lock()
			defer s.mu.Unlock()
			s.room, s.counting = r, false
		}()
	}
	if s.room.Gone(runs) {
		return ledger.RunsRoom{} // the old number is no longer true, and the new one is not there yet
	}
	return s.room
}
