// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// pathSearchLines is process pid's refused start of id along PATH=/usr/local/bin:/usr/bin:/bin, one refused exec line
// per folder, each with the refused line that mirrors it, as the launcher writes them.
func pathSearchLines(pid int, at time.Duration) []line {
	var out []line
	for i, dir := range []string{"/usr/local/bin", "/usr/bin", "/bin"} {
		t := at + time.Duration(i)*time.Millisecond
		out = append(out,
			line{kind: record.KindExec, pid: pid, at: t, verdict: record.VerdictRefused, rule: "exec.deny[id]", reason: record.ReasonExecNotAllowed,
				payload: record.ExecPayload{Path: dir + "/id", Argv: []string{"id", "-u"}, ExecID: "x"}},
			line{kind: record.KindRefused, pid: pid, at: t, rule: "exec.deny[id]", reason: record.ReasonExecNotAllowed,
				payload: record.RefusedPayload{Op: "exec", Target: dir + "/id", Reason: record.ReasonExecNotAllowed, Rule: "exec.deny[id]"}})
	}
	return out
}

// TestPathSearchOfARefusedProgramCountsOnce (PW-7): the record keeps a refused line for each folder a program search
// tried, and the receipt counts the command once: the total, the count by rule and the list, which says how many
// places were tried. A second command of the same program is another refusal.
func TestPathSearchOfARefusedProgramCountsOnce(t *testing.T) {
	lines := append([]line{start("off", true)}, pathSearchLines(7, time.Second)...)
	lines = append(lines, pathSearchLines(8, 2*time.Second)...)
	lines = append(lines, end(10*time.Second, 0))
	rc := compute(t, lines, Options{})
	rf := rc.Refusals
	if rf.Total != 2 || rf.Folded != 4 || len(rf.List) != 2 || len(rf.ByRule) != 1 || rf.ByRule[0].Count != 2 {
		t.Fatalf("two searches of three folders: total %d folded %d list %d by rule %+v, want 2, 4, 2 and one rule counted twice", rf.Total, rf.Folded, len(rf.List), rf.ByRule)
	}
	for _, r := range rf.List {
		if r.Target != "/usr/local/bin/id" || r.Tried != 3 {
			t.Errorf("refusal %+v, want the first folder and 3 places tried", r)
		}
	}
	var out bytes.Buffer
	if err := rc.Text(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "tried 3 places") {
		t.Errorf("the receipt's text does not say the search tried 3 places:\n%s", out.String())
	}
}

// TestRefusedStartsOfOneProgramAreEachCountedOtherwise: the same program refused by two processes, or by one process
// with another line between, or with other arguments, is not a search.
func TestRefusedStartsOfOneProgramAreEachCountedOtherwise(t *testing.T) {
	a := pathSearchLines(7, time.Second)[0]
	b := pathSearchLines(8, 2*time.Second)[2]
	c := pathSearchLines(7, 3*time.Second)[0]
	d := pathSearchLines(7, 5*time.Second)[0]
	d.payload = record.ExecPayload{Path: "/bin/id", Argv: []string{"id", "-g"}, ExecID: "x"}
	rc := compute(t, []line{start("off", true), a, b,
		{kind: record.KindFS, pid: 7, at: 2500 * time.Millisecond, verdict: record.VerdictAllow, rule: "fs.read[/p]",
			payload: record.FSPayload{Op: record.FSOpen, Path: "/p/x"}},
		c, d, end(10*time.Second, 0)}, Options{})
	if rc.Refusals.Total != 4 || rc.Refusals.Folded != 0 {
		t.Errorf("total %d folded %d, want 4 and 0", rc.Refusals.Total, rc.Refusals.Folded)
	}
}

// TestARepeatOfOnePathCountsEveryTime: one process that starts the same path with the same arguments three times, seconds
// apart (an exec in place in a retry loop), was refused three times, not once "tried 3 places": a search tries a different
// path for each folder. A search over two folders counts once with "tried 2 places", and the same search again counts again.
func TestARepeatOfOnePathCountsEveryTime(t *testing.T) {
	rm := func(at time.Duration) line {
		return line{kind: record.KindExec, pid: 7, at: at, verdict: record.VerdictRefused, rule: "exec.deny[rm]", reason: record.ReasonExecNotAllowed,
			payload: record.ExecPayload{Path: "/usr/bin/rm", Argv: []string{"rm", "x"}, ExecID: "x"}}
	}
	rc := compute(t, []line{start("off", true), rm(time.Second), rm(4 * time.Second), rm(9 * time.Second), end(10*time.Second, 0)}, Options{})
	if rc.Refusals.Total != 3 || rc.Refusals.Folded != 0 {
		t.Errorf("three starts of one path: total %d folded %d, want 3 and 0", rc.Refusals.Total, rc.Refusals.Folded)
	}
	twice := append(pathSearchLines(7, time.Second)[:4:4], pathSearchLines(7, 5*time.Second)[:4:4]...) // two folders, then again
	rc = compute(t, append(append([]line{start("off", true)}, twice...), end(10*time.Second, 0)), Options{})
	if rc.Refusals.Total != 2 || rc.Refusals.Folded != 2 || len(rc.Refusals.List) != 2 || rc.Refusals.List[0].Tried != 2 || rc.Refusals.List[1].Tried != 2 {
		t.Errorf("a two-folder search twice: total %d folded %d list %+v, want 2, 2 and each tried at 2 places", rc.Refusals.Total, rc.Refusals.Folded, rc.Refusals.List)
	}
}

// TestSpellingsAndOwnPathsAreNotASearch (review, third round): three spellings of one path count three; two programs of one
// name, each started by its own path, count two; a real search (one bare argv[0], two folders, at once) counts once; the same
// search more than the bound after the last try counts again.
func TestSpellingsAndOwnPathsAreNotASearch(t *testing.T) {
	exec := func(at time.Duration, path string, argv ...string) line {
		return line{kind: record.KindExec, pid: 7, at: at, verdict: record.VerdictRefused, rule: "exec.deny[rm]", reason: record.ReasonExecNotAllowed,
			payload: record.ExecPayload{Path: path, Argv: argv, ExecID: "x"}}
	}
	total := func(ls ...line) *Receipt {
		return compute(t, append(append([]line{start("off", true)}, ls...), end(time.Minute, 0)), Options{})
	}
	if rc := total(exec(time.Second, "/usr/bin/rm", "rm", "x"), exec(time.Second+time.Millisecond, "/usr//bin/rm", "rm", "x"),
		exec(time.Second+2*time.Millisecond, "/usr/bin/./rm", "rm", "x")); rc.Refusals.Total != 3 {
		t.Errorf("three spellings of one path: total %d, want 3", rc.Refusals.Total)
	}
	if rc := total(exec(time.Second, "/opt/a/rm", "/opt/a/rm", "x"), exec(time.Second+time.Millisecond, "/opt/b/rm", "/opt/b/rm", "x")); rc.Refusals.Total != 2 {
		t.Errorf("two programs of one name by their own paths: total %d, want 2", rc.Refusals.Total)
	}
	rc := total(exec(time.Second, "/opt/a/rm", "rm", "x"), exec(time.Second+time.Millisecond, "/usr/bin/rm", "rm", "x"))
	if rc.Refusals.Total != 1 || rc.Refusals.List[0].Tried != 2 {
		t.Errorf("a real search: total %d list %+v, want 1 tried at 2 places", rc.Refusals.Total, rc.Refusals.List)
	}
	if rc := total(exec(time.Second, "/opt/a/rm", "rm", "x"), exec(7*time.Second, "/usr/bin/rm", "rm", "x")); rc.Refusals.Total != 2 {
		t.Errorf("the same search after the bound: total %d, want 2", rc.Refusals.Total)
	}
}
