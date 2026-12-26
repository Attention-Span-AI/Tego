// SPDX-License-Identifier: AGPL-3.0-only

// Package startphase times the phases of `tego run`'s start (the mode probe, Prepare's steps, Arm) for the
// start-latency budget and a guest perf run. A product build
// times nothing: Default is nil, so Begin returns a no-op and costs one comparison. A binary built with
// -tags tegotesthooks prints one "tego-phase <name> <microseconds>" line per phase to stderr when
// TEGO_TEST_PHASE_TIMING is set (hooks.go), and with TEGO_TEST_LOAD_STATS beside it the cold start's per-program
// counts and kernel stacks (Stat, Stack). With TEGO_TEST_PHASE_MEM naming a directory, each process of the build
// (the launcher and its helpers) also writes its resident memory by kind, its Go heap and a heap profile there at the
// phases' ends and the named marks (Mark).
package startphase

import "time"

// Sink receives one finished phase: its name and how long it took.
type Sink func(name string, d time.Duration)

// Default is the sink a caller uses when it was given none. It is set once, in an init function of a test build,
// and never after.
var Default Sink

// Begin starts phase name on sink (Default when sink is nil) and returns the function that ends it. With no sink
// the returned function does nothing.
func Begin(sink Sink, name string) func() {
	if sink == nil {
		sink = Default
	}
	if sink == nil {
		return func() {}
	}
	t := time.Now()
	if CPUNow != nil && CPUSink != nil {
		c := CPUNow()
		return func() {
			sink(name, time.Since(t))
			CPUSink(name, CPUNow()-c)
		}
	}
	return func() { sink(name, time.Since(t)) }
}

// CPUNow is the process's CPU time so far (user plus system, every thread), and CPUSink receives what a phase used
// of it: the CPU the whole process spent between a phase's Begin and its end, beside the phase's wall time, so a
// phase that waits (a link's close) is told from one that works (a program's verification, which runs in the
// loading thread's system time). A phase that overlaps another counts the other's CPU too. A test build sets both in
// its init when TEGO_TEST_PHASE_CPU is set beside TEGO_TEST_PHASE_TIMING, and never after; a product build has
// neither, and Begin reads one comparison more.
var (
	CPUNow  func() time.Duration
	CPUSink func(name string, cpu time.Duration)
)

// Report sends an already measured phase to sink (Default when nil), for a phase whose name is known only at its end
// (an object that was adopted or loaded).
func Report(sink Sink, name string, d time.Duration) {
	if sink == nil {
		sink = Default
	}
	if sink != nil {
		sink(name, d)
	}
}

// DefaultMark receives the named points of a launch where a test build samples the process's memory (Mark): the
// compile's end, the agent's release. A test build sets it in its init when TEGO_TEST_PHASE_MEM names a directory, and
// never after; a product build has none, so Mark costs one comparison.
var DefaultMark func(name string)

// Mark names a point of the launch for the memory sampler of a test build (hooks.go), and does nothing in a product
// build.
func Mark(name string) {
	if DefaultMark != nil {
		DefaultMark(name)
	}
}

// DefaultStat and DefaultStack receive the cold start's attribution beside the phases: a count
// (a program's verified instructions and states, printed "tego-stat <name> <n>"), and the kernel frames a slow load's
// thread was sampled in ("tego-phase-stack <name> <samples> <frames>"). A test build sets both in its init when
// TEGO_TEST_LOAD_STATS is set beside TEGO_TEST_PHASE_TIMING, and never after; a product build has neither.
var (
	DefaultStat  func(name string, v int64)
	DefaultStack func(name string, samples int, frames string)
)

// Attributing reports whether this process attributes its BPF loads: a test build whose phases are timed and that was
// asked for the attribution too (TEGO_TEST_LOAD_STATS). The attribution costs more than a clock read (the verifier's
// statistics log, a stack sampler, a bpf_prog_info read per program), so it is a knob of its own: a timed launch that
// did not ask for it loads exactly as it did before the attribution existed.
func Attributing() bool { return Default != nil && DefaultStat != nil }

// Stat sends count v of name to DefaultStat, when there is one.
func Stat(name string, v int64) {
	if DefaultStat != nil {
		DefaultStat(name, v)
	}
}

// Stack sends samples samples of frames, the kernel stack a slow phase name was found in, to DefaultStack, when there
// is one.
func Stack(name string, samples int, frames string) {
	if DefaultStack != nil {
		DefaultStack(name, samples, frames)
	}
}
