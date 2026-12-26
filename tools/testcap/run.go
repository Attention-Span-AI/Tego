// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"regexp"
	"strconv"
	"strings"
)

// printedSeconds matches the "--- PASS: Name (0.12s)" line a test ends with, indented for a subtest: the time the
// testing package measured, which a stream converted after the run (go tool test2json on a saved log) still carries
// when its events do not.
var printedSeconds = regexp.MustCompile(`^\s*--- (?:PASS|FAIL|SKIP|BENCH): (\S+) \((\d+(?:\.\d+)?)s\)`)

// Results of a test or a package. A test or package that began and never ended (a timeout, a crash, a killed run)
// is unfinished.
const (
	resPass       = "pass"
	resFail       = "fail"
	resSkip       = "skip"
	resUnfinished = "unfinished"
)

// pkg is what the stream said of one package, kept until the package ends.
type pkg struct {
	name        string
	events      []event // output, run and result events of the package and its tests, in stream order
	result      string  // empty until the package's own result arrives
	elapsed     *float64
	failedBuild string
}

// instance is one run of one test; a test that runs twice (-count) has two.
type instance struct {
	name    string
	result  string // empty while it runs
	elapsed float64
	timed   bool  // elapsed is known
	output  []int // the package's output events of this run, its subtests' included, as indexes into pkg.events
}

// instances returns every run of every test of p in the order it began, each with the output events that belong to that
// run, found in one pass over the events. A test's seconds are its result event's, else the "(0.12s)" its own summary
// line printed.
func (p *pkg) instances() []*instance {
	var all []*instance
	current := map[string]*instance{} // the run that has not ended
	latest := map[string]*instance{}  // the newest run, ended or not: output that follows a result is its own
	printed := map[*instance]float64{}
	get := func(name string) *instance {
		if in := current[name]; in != nil {
			return in
		}
		in := &instance{name: name}
		current[name], latest[name] = in, in
		all = append(all, in)
		return in
	}
	for i, e := range p.events {
		if e.Test == "" {
			continue
		}
		switch e.Action {
		case "run":
			get(e.Test)
		case "output":
			// Output after a test's result (a panic's dump follows its FAIL line) is that run's own.
			in := latest[e.Test]
			if in == nil {
				in = get(e.Test)
			}
			in.output = append(in.output, i)
			for j := strings.LastIndex(e.Test, "/"); j > 0; j = strings.LastIndex(e.Test[:j], "/") {
				if parent := latest[e.Test[:j]]; parent != nil {
					parent.output = append(parent.output, i)
				}
			}
			if m := printedSeconds.FindStringSubmatch(e.Output); m != nil && m[1] == e.Test {
				printed[in], _ = strconv.ParseFloat(m[2], 64)
			}
		case resPass, resFail, resSkip:
			in := get(e.Test)
			in.result = e.Action
			if e.Elapsed != nil {
				in.elapsed, in.timed = *e.Elapsed, true
			}
			delete(current, e.Test)
		}
	}
	for _, in := range all {
		switch secs, ok := printed[in]; {
		case in.result == "":
			in.result, in.timed = resUnfinished, false
		case ok && in.elapsed == 0:
			in.elapsed, in.timed = secs, true
		}
	}
	return all
}

// outputOf is what the package printed for the run in, in stream order.
func (p *pkg) outputOf(in *instance) string {
	var b strings.Builder
	for _, i := range in.output {
		b.WriteString(p.events[i].Output)
	}
	return b.String()
}

// packageOutput is everything the package printed, in stream order.
func (p *pkg) packageOutput() string {
	var b strings.Builder
	for _, e := range p.events {
		if e.Action == "output" {
			b.WriteString(e.Output)
		}
	}
	return b.String()
}

// finished is the package's result with a package that never ended read as unfinished.
func (p *pkg) finished() string {
	if p.result == "" {
		return resUnfinished
	}
	return p.result
}
