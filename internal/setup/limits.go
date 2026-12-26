// SPDX-License-Identifier: AGPL-3.0-only

package setup

import (
	"fmt"
	"strings"

	"golang.org/x/sys/unix"
)

// maxPids is the process cap a composed contract carries. It bounds a runaway, a process tree that keeps multiplying,
// and not ordinary work: a cold Go build or test compile peaked near 200 tasks on 16 cpus and an idle agent near 35
// (measured once, with no cargo build); the cap leaves a build on a machine several times larger room, as an estimate.
const maxPids = 4096

// minMemoryGiB is the least a composed contract's memory cap is, whatever the machine holds.
const minMemoryGiB = 2

// limits is the numbers a composed contract's limits: block carries.
type limits struct{ pids, memoryGiB int }

// limitsFor is the limits block for a machine with memory bytes of memory: three quarters of it, rounded down to a
// whole GiB, and at least minMemoryGiB.
func limitsFor(memory uint64) limits {
	return limits{pids: maxPids, memoryGiB: max(minMemoryGiB, int(memory/4*3>>30))}
}

// machineMemory is the machine's memory in bytes. It is a variable so a test fixes it: a composed contract's text
// must not depend on the machine the tests run on. readMachineMemory is the real read.
var machineMemory = readMachineMemory

// readMachineMemory is the memory sysinfo(2) reports, in bytes; 0 when the call fails.
func readMachineMemory() uint64 {
	var si unix.Sysinfo_t
	if unix.Sysinfo(&si) != nil {
		return 0
	}
	return uint64(si.Totalram) * uint64(si.Unit)
}

// limitsSection is limits: with the two numbers that bound a runaway, and the words saying so.
func (t contractText) limitsSection(b *strings.Builder) {
	b.WriteString("\n# These two numbers bound a runaway (a process tree that keeps multiplying, a program that eats the machine's\n")
	b.WriteString("# memory), not ordinary work. memory is three quarters of this machine's memory when this file was made, never\n")
	b.WriteString("# under 2GiB. Change them here. A run needs the machine's memory and process controllers to apply them; without one\n")
	b.WriteString("# the run is refused, and its error names the controller and how to delegate it.\n")
	fmt.Fprintf(b, "limits:\n  pids: %d\n  memory: %dGiB\n", t.limits.pids, t.limits.memoryGiB)
}
