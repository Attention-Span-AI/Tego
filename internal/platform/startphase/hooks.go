// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks

package startphase

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// EnvTestPhaseTiming turns the timing lines on in a binary built with -tags tegotesthooks: any non-empty value.
// A product build does not contain this file; a test build ignores it under AT_SECURE, like every TEGO_TEST_
// variable.
const EnvTestPhaseTiming = "TEGO_TEST_PHASE_TIMING"

// EnvTestLoadStats adds the cold start's load attribution to the timing lines (any non-empty value, and only with
// EnvTestPhaseTiming): each program's verifier statistics and the kernel stacks of a slow load (Attributing).
const EnvTestLoadStats = "TEGO_TEST_LOAD_STATS"

// EnvTestPhaseCPU adds the CPU time each phase used to the timing lines ("tego-phase-cpu <name> <microseconds>"; any
// non-empty value, and only with EnvTestPhaseTiming): the process's user plus system time between the phase's start
// and end, every thread, so a phase that overlaps another counts the other's CPU as well. It adds when each phase began
// too ("tego-phase-at <name> <microseconds>" on CLOCK_BOOTTIME, and one "tego-phase-at process.created" for the
// process's own creation, to 10 ms): a launch's processes share that clock, so the time no phase covers (the scope's
// re-execution before the first phase, the child stage after run_start) is read off the lines against the launch's own
// stamp on the same clock.
const EnvTestPhaseCPU = "TEGO_TEST_PHASE_CPU"

// boottime is CLOCK_BOOTTIME now: the clock a process's start tick is counted on. Every process of a launch reads the
// same one, so the lines of the launcher, its re-executed self and the probe's children share a timeline.
func boottime() (time.Duration, bool) {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil {
		return 0, false
	}
	return time.Duration(ts.Nano()), true
}

// processCreated is when this process was created on that clock, to the kernel's clock tick (10 ms): its start time,
// field 22 of /proc/self/stat, in ticks since boot (USER_HZ is 100 on Linux). ok is false where it cannot be read.
func processCreated() (time.Duration, bool) {
	b, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return 0, false
	}
	// The command name is in parentheses and may hold spaces: the fields count from the last ")".
	i := strings.LastIndexByte(string(b), ')')
	if i < 0 {
		return 0, false
	}
	f := strings.Fields(string(b)[i+1:])
	if len(f) < 20 { // field 22 is the 20th after the command name and the state
		return 0, false
	}
	ticks, err := strconv.ParseUint(f[19], 10, 64)
	if err != nil {
		return 0, false
	}
	return time.Duration(ticks) * 10 * time.Millisecond, true
}

// withStartOffset is sink with one more line per phase on w: when the phase began, now on the boot clock less its
// length.
func withStartOffset(sink Sink, now func() (time.Duration, bool), w io.Writer) Sink {
	return func(name string, d time.Duration) {
		sink(name, d)
		if at, ok := now(); ok {
			fmt.Fprintf(w, "tego-phase-at %s %d\n", name, (at - d).Microseconds())
		}
	}
}

// processCPU is the process's user plus system CPU time so far.
func processCPU() time.Duration {
	var ru unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

func init() {
	if os.Getenv(EnvTestPhaseTiming) == "" {
		return
	}
	if secure, err := config.DetectSecureExec(); err != nil || secure {
		return
	}
	Default = func(name string, d time.Duration) {
		fmt.Fprintf(os.Stderr, "tego-phase %s %d\n", name, d.Microseconds())
	}
	if os.Getenv(EnvTestPhaseCPU) != "" {
		if at, ok := processCreated(); ok {
			fmt.Fprintf(os.Stderr, "tego-phase-at process.created %d\n", at.Microseconds())
		}
		CPUNow = processCPU
		CPUSink = func(name string, cpu time.Duration) {
			fmt.Fprintf(os.Stderr, "tego-phase-cpu %s %d\n", name, cpu.Microseconds())
		}
		// The phase's own line, "tego-phase-at <name> <microseconds>": when it began, counted from this process's
		// creation, so the timeline of a cold start has its gaps (before the first phase, after run_start).
		Default = withStartOffset(Default, boottime, os.Stderr)
	}
	if os.Getenv(EnvTestLoadStats) == "" {
		return
	}
	DefaultStat = func(name string, v int64) {
		fmt.Fprintf(os.Stderr, "tego-stat %s %d\n", name, v)
	}
	DefaultStack = func(name string, samples int, frames string) {
		fmt.Fprintf(os.Stderr, "tego-phase-stack %s %d %s\n", name, samples, frames)
	}
}
