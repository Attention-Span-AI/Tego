// SPDX-License-Identifier: AGPL-3.0-only

package landlock

import (
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// TestFilterRelayArm is ADR 0126's 2026-12-21 amendment: a run that relays a stdio MCP server answers ptrace,
// process_vm_readv, process_vm_writev and pidfd_getfd EPERM in every process of the run, on both architectures, so no
// process of the run takes over, reads or copies the sockets of the relay's shim or server. A run without one leaves
// them to the kernel, except pidfd_getfd, which a run with built-ins notifies and net.assurance: kernel refuses ENOSYS
// before this arm is reached.
func TestFilterRelayArm(t *testing.T) {
	for _, arch := range []Arch{ArchX86_64, ArchARM64} {
		tab, err := tableFor(arch)
		if err != nil {
			t.Fatal(err)
		}
		names := map[string]bool{}
		for _, s := range tab.Attach {
			names[s.Name] = true
		}
		for _, want := range []string{"ptrace", "process_vm_readv", "process_vm_writev", "pidfd_getfd"} {
			if !names[want] || len(names) != 4 {
				t.Fatalf("%s: the relay arm holds %v, want ptrace, process_vm_readv, process_vm_writev and pidfd_getfd", arch, tab.Attach)
			}
		}
		for _, s := range tab.Attach {
			for _, tc := range []struct {
				name string
				o    filterOpts
				want uint32
			}{
				{"no relay", filterOpts{abi: 7, procScope: true}, retAllow},
				{"relay", filterOpts{abi: 7, procScope: true, relayGuard: true}, retEPERM},
				{"relay at a root tier", filterOpts{abi: 7, procScope: true, rootTier: true, relayGuard: true}, retEPERM},
				{"relay under record: full", filterOpts{abi: 7, full: true, relayGuard: true}, retEPERM},
			} {
				if got := planeVerdict(t, arch, tc.o, s.NR, 0, 1, 0, 0); got != tc.want {
					t.Errorf("%s %s, %s: %#x, want %#x", arch, s.Name, tc.name, got, tc.want)
				}
			}
		}
		const pidfdGetfd = 438
		if got := planeVerdict(t, arch, filterOpts{abi: 7, relayGuard: true, strictNet: true}, pidfdGetfd); got != retENOSYS {
			t.Errorf("%s pidfd_getfd under net.assurance: kernel and the relay: %#x, want the strict client's ENOSYS", arch, got)
		}
		if got := planeVerdict(t, arch, filterOpts{abi: 7, relayGuard: true, builtin: true}, pidfdGetfd); got != retNotify {
			t.Errorf("%s pidfd_getfd with built-ins and the relay: %#x, want the built-ins' notification", arch, got)
		}
	}
}

// TestPrepareGuardsTheRelayOfAStdioServer: Prepare installs the relay arm exactly when the contract relays a stdio
// server. A relayed url server has no process in the run, and an unrelayed stdio server is not the relay's. The relay
// arm answers every ptrace call before the TRACEME arm of the same filter is reached, so the supervisor is asked of a
// TRACEME only in a run that relays no stdio server.
func TestPrepareGuardsTheRelayOfAStdioServer(t *testing.T) {
	server := []string{"/usr/bin/true"}
	for _, tc := range []struct {
		name string
		mcp  []agent.MCPServer
		want bool
	}{
		{"no mcp", nil, false},
		{"stdio, not relayed", []agent.MCPServer{{Name: "s", Command: server}}, false},
		{"url, relayed", []agent.MCPServer{{Name: "u", URL: "https://mcp.example.com/", Tools: &agent.MCPTools{}}}, false},
		{"stdio, relayed", []agent.MCPServer{{Name: "s", Command: server, Tools: &agent.MCPTools{Deny: []string{"x"}}}}, true},
		{"url and stdio, relayed", []agent.MCPServer{{Name: "u", URL: "https://mcp.example.com/", Tools: &agent.MCPTools{}},
			{Name: "s", Command: server, Tools: &agent.MCPTools{}}}, true},
	} {
		h, _ := prepare(t, 7, &agent.RuleTable{Contract: &agent.Contract{MCP: tc.mcp}})
		if h.filterOpts.relayGuard != tc.want {
			t.Errorf("%s: relay arm %v, want %v", tc.name, h.filterOpts.relayGuard, tc.want)
		}
		if !h.filterOpts.traceme {
			t.Errorf("%s: the filter has no TRACEME arm: the case proves nothing of the two arms' order", tc.name)
		}
		tab, err := tableFor(NativeArch())
		if err != nil {
			t.Fatal(err)
		}
		for request, want := range map[uint64]uint32{unix.PTRACE_TRACEME: retNotify, unix.PTRACE_ATTACH: retAllow} {
			if tc.want {
				want = retEPERM
			}
			if got := planeVerdict(t, NativeArch(), h.filterOpts, tab.Attach[0].NR, request); got != want {
				t.Errorf("%s: %s request %d: %#x, want %#x", tc.name, tab.Attach[0].Name, request, got, want)
			}
		}
	}
}
