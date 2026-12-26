// SPDX-License-Identifier: AGPL-3.0-only

package mirror

import (
	"encoding/json"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// refusedExec is process pid's refused start of path with argv, under rule.
func refusedExec(pid int, mono uint64, rule, path string, argv ...string) *record.Event {
	p, _ := json.Marshal(record.ExecPayload{Path: path, Argv: argv})
	return &record.Event{Kind: record.KindExec, PID: pid, TID: pid, MonoNS: mono, Rule: rule,
		Verdict: record.VerdictRefused, Reason: record.ReasonExecNotAllowed, Payload: p}
}

// execMirror is the refused line that mirrors a refusedExec.
func execMirror(pid int, mono uint64, rule string) *record.Event {
	return &record.Event{Kind: record.KindRefused, PID: pid, TID: pid, MonoNS: mono, Rule: rule, Reason: record.ReasonExecNotAllowed}
}

// TestSearchTries: one process that tries the same refused program in several folders (a PATH search) is one refusal:
// the tries after the first are named, with how many places the search has tried so far. Another rule, another
// program name, other arguments, another process or a line of the same process between each start a new search.
func TestSearchTries(t *testing.T) {
	const rule = "exec.deny[id]"
	cases := []struct {
		name  string
		lines []*record.Event
		want  []int // the tries each line reports: 0 when it continues no search
	}{
		{"two folders", []*record.Event{
			refusedExec(7, 100, rule, "/usr/bin/id", "id", "-u"),
			refusedExec(7, 200, rule, "/bin/id", "id", "-u")}, []int{0, 2}},
		{"a client's search for the interpreter of a server behind the relay", []*record.Event{
			refusedExec(7, 100, "mcp[files].relay", "/usr/local/bin/python3", "python3", "server.py"),
			refusedExec(7, 200, "mcp[files].relay", "/usr/bin/python3", "python3", "server.py"),
			refusedExec(7, 300, "mcp[files].relay", "/bin/python3", "python3", "server.py")}, []int{0, 2, 3}},
		{"three folders, with the mirrors between", []*record.Event{
			refusedExec(7, 100, rule, "/usr/local/bin/id", "id"), execMirror(7, 100, rule),
			refusedExec(7, 200, rule, "/usr/bin/id", "id"), execMirror(7, 200, rule),
			refusedExec(7, 300, rule, "/bin/id", "id")}, []int{0, 0, 2, 0, 3}},
		{"the same path again is a repeat, not a search", []*record.Event{
			refusedExec(7, 1_000_000_000, rule, "/usr/bin/rm", "rm", "x"), refusedExec(7, 4_000_000_000, rule, "/usr/bin/rm", "rm", "x"),
			refusedExec(7, 9_000_000_000, rule, "/usr/bin/rm", "rm", "x")}, []int{0, 0, 0}},
		{"a search, then the same search again", []*record.Event{
			refusedExec(7, 100, rule, "/usr/bin/id", "id"), refusedExec(7, 200, rule, "/bin/id", "id"),
			refusedExec(7, 300, rule, "/usr/bin/id", "id"), refusedExec(7, 400, rule, "/bin/id", "id")}, []int{0, 2, 0, 2}},
		{"a path already tried ends the search even after a new one", []*record.Event{
			refusedExec(7, 100, rule, "/usr/bin/id", "id"), refusedExec(7, 200, rule, "/bin/id", "id"),
			refusedExec(7, 300, rule, "/usr/local/bin/id", "id"), refusedExec(7, 400, rule, "/bin/id", "id")}, []int{0, 2, 3, 0}},
		{"three spellings of one path", []*record.Event{
			refusedExec(7, 1000, rule, "/usr/bin/rm", "rm", "x"), refusedExec(7, 2000, rule, "/usr//bin/rm", "rm", "x"),
			refusedExec(7, 3000, rule, "/usr/bin/./rm", "rm", "x")}, []int{0, 0, 0}},
		{"two programs of one name, each started by its own path", []*record.Event{
			refusedExec(7, 1000, rule, "/opt/a/rm", "/opt/a/rm", "x"), refusedExec(7, 2000, rule, "/opt/b/rm", "/opt/b/rm", "x")}, []int{0, 0}},
		{"two programs of one name that name themselves differently", []*record.Event{
			refusedExec(7, 1000, rule, "/opt/a/rm", "rm", "x"), refusedExec(7, 2000, rule, "/opt/b/rm", "/opt/b/rm", "x")}, []int{0, 0}},
		{"a real search: one bare argv0, two folders, at once", []*record.Event{
			refusedExec(7, 1_000_000, rule, "/opt/a/rm", "rm", "x"), refusedExec(7, 1_050_000, rule, "/usr/bin/rm", "rm", "x")}, []int{0, 2}},
		{"the same search after the bound is a refusal of its own", []*record.Event{
			refusedExec(7, 1_000_000, rule, "/opt/a/rm", "rm", "x"), refusedExec(7, 1_000_000+MaxTryGap+1, rule, "/usr/bin/rm", "rm", "x")}, []int{0, 0}},
		{"a search whose tries are within the bound of each other, not of the first", []*record.Event{
			refusedExec(7, 1_000_000, rule, "/opt/a/rm", "rm", "x"), refusedExec(7, 1_000_000+MaxTryGap-1, rule, "/usr/bin/rm", "rm", "x"),
			refusedExec(7, 1_000_000+2*MaxTryGap-2, rule, "/bin/rm", "rm", "x")}, []int{0, 2, 3}},
		{"no clock on a try", []*record.Event{
			refusedExec(7, 0, rule, "/opt/a/rm", "rm", "x"), refusedExec(7, 0, rule, "/usr/bin/rm", "rm", "x")}, []int{0, 0}},
		{"another program name", []*record.Event{
			refusedExec(7, 100, rule, "/usr/bin/id", "id"), refusedExec(7, 200, rule, "/bin/idd", "id")}, []int{0, 0}},
		{"other arguments", []*record.Event{
			refusedExec(7, 100, rule, "/usr/bin/id", "id", "-u"), refusedExec(7, 200, rule, "/bin/id", "id", "-g")}, []int{0, 0}},
		{"another rule", []*record.Event{
			refusedExec(7, 100, rule, "/usr/bin/id", "id"), refusedExec(7, 200, "exec.deny[id -u]", "/bin/id", "id")}, []int{0, 0}},
		{"another process in between does not break it", []*record.Event{
			refusedExec(7, 100, rule, "/usr/bin/id", "id"), write(9, 150), refusedExec(7, 200, rule, "/bin/id", "id")}, []int{0, 0, 2}},
		{"a line of the same process in between does", []*record.Event{
			refusedExec(7, 100, rule, "/usr/bin/id", "id"), write(7, 150), refusedExec(7, 200, rule, "/bin/id", "id")}, []int{0, 0, 0}},
		{"two processes' searches do not mix", []*record.Event{
			refusedExec(7, 100, rule, "/usr/bin/id", "id"), refusedExec(8, 110, rule, "/usr/bin/id", "id"),
			refusedExec(7, 200, rule, "/bin/id", "id"), refusedExec(8, 210, rule, "/bin/id", "id")}, []int{0, 0, 2, 2}},
		{"a start that ran in between is another command", []*record.Event{
			refusedExec(7, 100, rule, "/usr/bin/id", "id"),
			{Kind: record.KindExec, PID: 7, MonoNS: 150, Verdict: record.VerdictAllow, Rule: "exec.allow[ls]"},
			refusedExec(7, 200, rule, "/bin/id", "id")}, []int{0, 0, 0}},
		{"no process id", []*record.Event{
			refusedExec(0, 100, rule, "/usr/bin/id", "id"), refusedExec(0, 200, rule, "/bin/id", "id")}, []int{0, 0}},
	}
	for _, c := range cases {
		var p Pairs
		for i, e := range c.lines {
			e.Seq = uint64(i + 1)
			if got := p.TakeLine(e).Tries; got != c.want[i] {
				t.Errorf("%s: line %d reports %d tries, want %d", c.name, i+1, got, c.want[i])
			}
		}
	}
}
