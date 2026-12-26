// SPDX-License-Identifier: AGPL-3.0-only

package setup

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func init() {
	// Every composed contract in this package's tests is made on a machine of 16 GiB, so its golden text does not
	// depend on the one the tests run on.
	machineMemory = func() uint64 { return 16 << 30 }
}

// TestLimitsForTheMachine: pids is fixed, and memory is three quarters of the machine's, rounded down to a whole GiB,
// with a floor of 2 GiB.
func TestLimitsForTheMachine(t *testing.T) {
	for _, tc := range []struct {
		name   string
		memory uint64
		gib    int
	}{
		{"16 GiB", 16 << 30, 12},
		{"15 GiB and a bit, three quarters is 11.4", 15<<30 + 1<<29, 11},
		{"64 GiB", 64 << 30, 48},
		{"2 GiB, three quarters is 1.5: the floor", 2 << 30, 2},
		{"512 MiB", 512 << 20, 2},
		{"nothing read", 0, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := limitsFor(tc.memory); got.pids != 4096 || got.memoryGiB != tc.gib {
				t.Errorf("limitsFor(%d) = %+v, want pids 4096 and memory %d GiB", tc.memory, got, tc.gib)
			}
		})
	}
}

// TestComposedContractCarriesLimits: the contract a person gets says the two numbers, with the words that name them a
// bound on a runaway; a small machine gets the floor; and the size is the machine's, not a constant.
func TestComposedContractCarriesLimits(t *testing.T) {
	dir := project(t, "src/")
	for _, tc := range []struct {
		memory uint64
		want   string
	}{
		{16 << 30, "limits:\n  pids: 4096\n  memory: 12GiB\n"},
		{3 << 30, "limits:\n  pids: 4096\n  memory: 2GiB\n"},
	} {
		r := compose(t, Options{Presets: []string{"no-prod"}, Writes: []string{"src"}, Dir: dir, MemoryBytes: tc.memory})
		got := string(r.Contract)
		if !strings.Contains(got, tc.want) || !strings.Contains(got, "bound a runaway") || !strings.Contains(got, "three quarters of this machine's memory") {
			t.Errorf("memory %d: the contract lacks %q with its words:\n%s", tc.memory, tc.want, got)
		}
	}
}

// TestMachineMemoryIsTheMachinesOwn: the production read is positive and agrees with /proc/meminfo's MemTotal, so a
// composed contract made on a real machine does not carry the 2GiB floor for want of a number.
func TestMachineMemoryIsTheMachinesOwn(t *testing.T) {
	got := readMachineMemory()
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		t.Skipf("no /proc/meminfo: %v", err)
	}
	var kb uint64
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "MemTotal:"); ok {
			if _, err := fmt.Sscanf(strings.TrimSpace(rest), "%d", &kb); err != nil {
				t.Fatalf("MemTotal line %q: %v", line, err)
			}
		}
	}
	want := kb << 10
	if got == 0 || got < want-want/50 || got > want+want/50 {
		t.Errorf("readMachineMemory() = %d, MemTotal is %d bytes", got, want)
	}
}
