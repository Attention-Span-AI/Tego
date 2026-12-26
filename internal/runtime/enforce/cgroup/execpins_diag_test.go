// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

import (
	"fmt"
	"strings"
	"testing"
)

// missingPinReading says which step of an exec's pin handling a "pin missing" kill points at, from the two facts a test
// can read after the exec was killed by sched_process_exec (reason PIN_MISSING): whether the pin's entry is still in the
// slot's pin map, and the seq the kill sample names. bprm_check's first stage deletes the entry when it arms the task
// (step 5 of tego_pin_first) and writes the pin's seq to the task's state before it sets armed; the check at
// sched_process_exec names the state's seq, or 0 when it finds no state of the run. So:
//
//   - entry still there: the first stage never reached step 5 for this exec, and as the exec was not refused, it did
//     not run at all for it: the program was skipped, or did not see the exec as the run's. The kill sample's argv says
//     which exec it was; one that is not the cell's own is the task's earlier exec, whose bprm_check ran before the task
//     was moved into the run and whose sched_process_exec ran after (public issue 102);
//   - entry gone, seq named: the stage armed the task and the state was unarmed, or replaced, before the check read it;
//   - entry gone, seq 0: the stage took the pin and the check then found no state of this run and gen (a task storage
//     lookup that failed, or a state of another run or gen).
func missingPinReading(entryStillInMap bool, seq uint32) string {
	switch {
	case entryStillInMap && seq != 0:
		return fmt.Sprintf("inconsistent: the pin's entry is still in the map and the kill sample names seq %d, which only an armed task state carries", seq)
	case entryStillInMap:
		return "bprm_check's first stage never took this exec's pin (its entry is still in the map) although it refused nothing: the pin step did not run for this exec (compare the kill sample's argv with the cell's own exec: an earlier exec of the task, moved into the run in the middle of it, is killed here)"
	case seq != 0:
		return fmt.Sprintf("bprm_check armed the task (the entry is gone and the kill sample names seq %d) and the state was unarmed or replaced before sched_process_exec read it", seq)
	default:
		return "bprm_check took the pin (the entry is gone) and sched_process_exec then found no state of this run and gen (seq 0): the task storage lookup failed, or the state is another run's or gen's"
	}
}

func TestMissingPinReadingSeparatesTheThreeStates(t *testing.T) {
	for _, c := range []struct {
		entry bool
		seq   uint32
		want  string
	}{
		{true, 0, "never took this exec's pin"},
		{false, 7, "armed the task"},
		{false, 0, "found no state of this run and gen"},
		{true, 3, "inconsistent"},
	} {
		if got := missingPinReading(c.entry, c.seq); !strings.Contains(got, c.want) {
			t.Errorf("missingPinReading(%v, %d) = %q, want it to say %q", c.entry, c.seq, got, c.want)
		}
	}
}
