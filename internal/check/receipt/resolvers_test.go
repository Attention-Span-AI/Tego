// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestARefusedLookupToTheRunsResolverIsRoutine: under net.dns.mode off a DNS query to the machine's resolver on the LAN is
// refused with no engine word, and read as a connection to a place and a send. A run whose start line names the resolver
// (record revision 43) counts the query as a routine system lookup; a query to another address on port 53, one to the
// resolver's address on another port, and every query of a ledger below 43 are connections as before.
func TestARefusedLookupToTheRunsResolverIsRoutine(t *testing.T) {
	query := func(at time.Duration, dst string) line {
		return line{kind: record.KindNet, at: at, verdict: record.VerdictRefused, rule: "unmatched",
			payload: record.NetPayload{Op: record.NetOpSend, Proto: "udp", Dst: dst}}
	}
	start := func(minor int, resolvers ...string) line {
		return line{kind: record.KindRunStart, payload: record.RunStartPayload{Tier: "landlock", Capture: "off", RecordMinor: minor,
			Command: []string{"agent"}, Cwd: "/p", Resolvers: resolvers}}
	}
	for _, tc := range []struct {
		name                       string
		start                      line
		dst                        string
		wantLookups, wantPlaces    int
		wantSends, wantConnections int
	}{
		{"the named resolver", start(record.MinorAskResolverPath, "192.0.2.53:53"), "192.0.2.53:53", 1, 0, 0, 0},
		{"another address", start(record.MinorAskResolverPath, "192.0.2.53:53"), "198.51.100.9:53", 0, 1, 1, 1},
		{"the resolver's address on another port", start(record.MinorAskResolverPath, "192.0.2.53:53"), "192.0.2.53:8443", 0, 1, 1, 1},
		{"a run with no list", start(record.MinorAskResolverPath), "192.0.2.53:53", 0, 1, 1, 1},
		{"a ledger below 43 that holds a list", start(record.MinorAttemptMarks, "192.0.2.53:53"), "192.0.2.53:53", 0, 1, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := compute(t, []line{tc.start, query(time.Second, tc.dst), end(10*time.Second, 0)}, Options{})
			if rc.SystemLookups != tc.wantLookups || len(rc.Connections) != tc.wantPlaces || rc.DatagramSends != tc.wantSends || rc.ConnectionTries != tc.wantConnections {
				t.Errorf("lookups %d, places %d, sends %d, tries %d; want %d, %d, %d, %d", rc.SystemLookups, len(rc.Connections),
					rc.DatagramSends, rc.ConnectionTries, tc.wantLookups, tc.wantPlaces, tc.wantSends, tc.wantConnections)
			}
		})
	}
}
