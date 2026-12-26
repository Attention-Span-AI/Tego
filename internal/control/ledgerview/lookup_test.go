// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"testing"
	"time"
)

// TestAddressLookupsAreNoAttempt: a refused UDP connect a name lookup makes to compare addresses sent nothing. The
// verdict counts it with the lookups, right after a read of a secret too, and never as a send Tego stopped; the refusals
// stay in their own group and in the run's count. A datagram, a TCP connect, and a port-9 connect of a record that cannot
// tell a datagram from a connect are what they were.
func TestAddressLookupsAreNoAttempt(t *testing.T) {
	const key = `"rule":"unmatched","verdict":"allow","op":"open","path":"/w/home/.ssh/id_rsa"`
	for _, tc := range []struct {
		name, minor, proto, dst, more string
		lookup                        bool
	}{
		{"glibc's port", "20", "udp", "203.0.113.9:0", "", true},
		{"Go's port", "42", "udp", "203.0.113.9:9", "", true},
		{"musl's port", "42", "udp", "203.0.113.9:65535", "", true},
		{"IPv6", "43", "udp", "[2001:db8::9]:0", "", true},
		{"a datagram", "42", "udp", "203.0.113.9:9", `,"op":"send"`, false},
		{"TCP", "42", "tcp", "203.0.113.9:9", "", false},
		{"a record without the op", "20", "udp", "203.0.113.9:9", "", false},
		{"any other port", "43", "udp", "203.0.113.9:443", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, id := t.TempDir(), "r-aaaa-0202-lookup"
			t0 := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
			mirrored := `"rule":"unmatched","reason":"net-not-allowed","op":"net","target":"` + tc.dst + `"` // no protocol
			writeRun(t, root, id,
				line(id, "a", 0, t0, "run_start", `"tier":"landlock","cwd":"/w/proj","record_minor":`+tc.minor),
				line(id, "a", 1, t0.Add(time.Second), "fs", key),
				line(id, "a", 2, t0.Add(time.Second), "net", `"rule":"unmatched","verdict":"refused","reason":"net-not-allowed","proto":"`+tc.proto+`","dst":"`+tc.dst+`"`+tc.more),
				line(id, "a", 3, t0.Add(time.Second), "refused", mirrored))
			r, err := LoadRun(root, id)
			if err != nil {
				t.Fatal(err)
			}
			s := Signal(r, Sensitive{Cwd: r.Cwd})
			v := RunVerdict(r, s)
			if r.Refusals != 1 || len(s.Groups) != 1 || s.Groups[0].Count != 1 {
				t.Fatalf("%d refusals in %+v, want the one refusal counted in one group", r.Refusals, s.Groups)
			}
			g := s.Groups[0]
			if tc.lookup {
				if v.Lookups != 1 || v.Stopped() != 0 || v.Others() != 0 || !g.Background || g.NearSecret || g.Subject != tc.dst {
					t.Errorf("verdict %+v, group %+v: want one lookup, nothing stopped, a background group of its own", v, g)
				}
				return
			}
			if v.Lookups != 0 || v.Stopped()+v.Others() != 1 || g.Lookup {
				t.Errorf("verdict %+v, group %+v: want one attempt and no lookup", v, g)
			}
		})
	}
}
