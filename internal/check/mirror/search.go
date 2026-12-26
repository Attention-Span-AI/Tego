// SPDX-License-Identifier: AGPL-3.0-only

package mirror

import (
	"path"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// maxProcs is how many processes' last lines are kept. A search is a few lines of one process in a row, so the
// processes that matter are the ones that wrote lately; a search of a process that fell out of the list counts each
// of its tries.
const maxProcs = 16

// procLine is the last line of one process, when that line was a refused start: what the next one must be to be
// another try of the same search. A process whose last line was anything else has no entry.
type procLine struct {
	argv0   string // the argv[0] the search's tries pass: the name as typed
	byPath  bool   // the start named its own path (argv[0] holds a slash and is the tried path): never a search
	mono    uint64 // when this try was received, in ns
	pid     int
	rule    string
	reason  record.Reason
	program string
	args    string
	tries   int      // places tried so far, this line's included
	first   uint64   // the seq of the search's first try
	paths   []string // the paths the search has tried: a path met again is a repeat of the start, not another place
}

// MaxTryGap is how long, in nanoseconds, may lie between one try of a program search and the next (5 s). A search by the C
// library or a shell asks for the next folder as soon as the kernel has answered the last, so its tries are microseconds
// apart; a try's line is stamped when its call is received (mono_ns, R23a), so the gap holds the supervisor's decision of
// the previous try, which is milliseconds, seconds under a heavy load, and as long as ask.timeout (5 minutes by default)
// only for an exec held for a person. 5 s covers the load; a held search is split into several refusals, which over-counts,
// the safe side. Two refused starts further apart than this are two refusals whatever they share.
const MaxTryGap = 5_000_000_000

// maxSearchPaths bounds the paths kept for one search; a PATH has far fewer folders, and a search that passes it is
// counted again from its next line.
const maxSearchPaths = 64

// search reports whether f is another try of the program search its process began with its last line: a refused
// start under the same rule and reason of the same program name with the same arguments and the same argv[0] as the
// search's first try (the name as typed), at a path the search has not tried yet (compared as cleaned text: the record's
// spelling is all there is, no link is followed), within MaxTryGap of the previous try, with no other line of the
// process in between (a mirror of a refused start is not another line: the caller does not pass one). The same path again
// is the process starting it again, and a start whose argv[0] is its own path is a start by path, not a search: each is a
// refusal of its own. A PATH search
// (execvp, env, a shell) tries one folder after another, and the record keeps one refused line for each; a person
// counts the command once. tries is how many places the search has tried so far when f is a later one (2 or more), and
// of is the seq of its first.
func (p *Pairs) search(f *Fields) (tries int, of uint64) {
	if f.PID == 0 {
		return 0, 0
	}
	i := slices.IndexFunc(p.procs, func(l procLine) bool { return l.pid == f.PID })
	var prev procLine
	if i >= 0 {
		prev = p.procs[i]
		p.procs = slices.Delete(p.procs, i, i+1)
	}
	if f.Kind != record.KindExec || f.Verdict != record.VerdictRefused || f.Program == "" {
		return 0, 0 // any other line of the process ends its search
	}
	file := path.Clean(f.Path)
	cur := procLine{pid: f.PID, rule: f.Rule, reason: f.Reason, program: f.Program, args: f.Args, tries: 1, first: f.Seq,
		paths: []string{file}, argv0: f.Argv0, mono: f.MonoNS, byPath: strings.Contains(f.Argv0, "/") && path.Clean(f.Argv0) == file}
	if i >= 0 && prev.rule == cur.rule && prev.reason == cur.reason && prev.program == cur.program && prev.args == cur.args &&
		prev.argv0 == cur.argv0 && !prev.byPath && !cur.byPath && prev.mono != 0 && cur.mono != 0 && cur.mono >= prev.mono && cur.mono-prev.mono <= MaxTryGap &&
		!slices.Contains(prev.paths, file) && len(prev.paths) < maxSearchPaths {
		cur.tries, cur.first = prev.tries+1, prev.first
		cur.paths = slices.Concat(prev.paths, []string{file})
		tries, of = cur.tries, cur.first
	}
	p.procs = slices.Insert(p.procs, 0, cur)
	if len(p.procs) > maxProcs {
		p.procs = p.procs[:maxProcs]
	}
	return tries, of
}
