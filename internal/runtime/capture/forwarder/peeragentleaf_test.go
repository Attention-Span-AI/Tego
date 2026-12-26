// SPDX-License-Identifier: AGPL-3.0-only

package forwarder

import (
	"net"
	"net/netip"
	"testing"
)

// The peer of a connection is looked for among the agent's processes: the admitter is handed the agent's leaf of the
// run's scope, so a scope that always has two leaves does not make every admission walk its tree (ADR 0161), and a run
// that gave no leaf is admitted against its scope as before.
func TestResolveAddrsAdmitsAgainstTheAgentLeaf(t *testing.T) {
	for _, tc := range []struct {
		name  string
		agent uint64
		want  uint64
	}{
		{"a run with an agent leaf", 44822, 44822},
		{"a run with none", 0, 44821},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := testRun
			run.AgentCgroupID = tc.agent
			var got uint64
			l, _ := newPeerListener(t, run, func(_, _ netip.AddrPort, cg uint64) (int, error) {
				got = cg
				return 1, nil
			})
			local := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9000}
			if _, err := l.resolveAddrs("127.0.0.1:9001", local); err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("the admitter was handed cgroup %d, want %d", got, tc.want)
			}
		})
	}
}
