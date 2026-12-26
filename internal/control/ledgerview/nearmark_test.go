// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"testing"
	"time"
)

// A connect next to a secret read marks the row its host has, however long before the read the host was first tried: a
// row without the mark would hide the marked line. The lines are 4 s apart, so only a neighbour of the read is within
// NearSecretWindow of it.
func TestALaterConnectNextToASecretMarksItsRow(t *testing.T) {
	read := [2]string{"fs", `"rule":"unmatched","verdict":"allow","op":"open","path":"/w/home/.ssh/id_rsa"`}
	other := [2]string{"fs", `"rule":"unmatched","verdict":"allow","op":"open","path":"/w/proj/main.go"`}
	to := func(dst string) [2]string { return refusedConnect("unmatched", dst) }
	reached := [2]string{"net", `"rule":"net[0]","verdict":"allow","op":"connect","proto":"tcp","dst":"203.0.113.7:443"`}
	for _, c := range []struct {
		name  string
		lines [][2]string
		dests []string // the destinations marked
	}{
		{"another port, after the read", [][2]string{to("203.0.113.7:443"), other, read, to("203.0.113.7:8443")},
			[]string{"203.0.113.7:8443"}},
		{"the same port, after the read", [][2]string{to("203.0.113.7:443"), other, read, to("203.0.113.7:443")},
			[]string{"203.0.113.7:443"}},
		{"another port, before the read", [][2]string{to("203.0.113.7:443"), other, to("203.0.113.7:8443"), read},
			[]string{"203.0.113.7:8443"}},
		{"the same port, before the read", [][2]string{to("203.0.113.7:443"), other, to("203.0.113.7:443"), read},
			[]string{"203.0.113.7:443"}},
		{"a host the run also reached", [][2]string{reached, to("203.0.113.7:80"), other, read, to("203.0.113.7:80")},
			[]string{"203.0.113.7:80"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := burstRun(t, 4*time.Second, c.lines...)
			s := Signal(r, Sensitive{Cwd: r.Cwd})
			if len(s.Groups) != 1 {
				t.Fatalf("%d rows: %+v", len(s.Groups), s.Groups)
			}
			if g := s.Groups[0]; !g.NearSecret || g.Background || g.Severity != SevHigh {
				t.Errorf("the host's row carries no mark: %+v", g)
			}
			marked := map[string]bool{}
			for _, d := range s.Outbound {
				if d.NearSecret {
					marked[d.Key] = true
				}
			}
			for _, k := range c.dests {
				if !marked[k] {
					t.Errorf("destination %s carries no mark: %+v", k, s.Outbound)
				}
			}
			if v := RunVerdict(r, s); v.Sends == 0 || v.Kind != VerdictProtected {
				t.Errorf("the verdict names no send: %+v", v)
			}
		})
	}

	// Connects far from every read leave the row unmarked.
	r := burstRun(t, 4*time.Second, read, other, other, to("203.0.113.7:443"), to("203.0.113.7:8443"))
	s := Signal(r, Sensitive{Cwd: r.Cwd})
	if len(s.Groups) != 1 || s.Groups[0].NearSecret {
		t.Errorf("a row marked with no connect next to a read: %+v", s.Groups)
	}

	// A connect the run's budget turned away marks no destination: the limit is why it was refused, and the verdict
	// counts no send for it.
	r = burstRun(t, 4*time.Second, to("203.0.113.7:443"), other, read, refusedConnect("limits.requests", "203.0.113.7:443"))
	s = Signal(r, Sensitive{Cwd: r.Cwd})
	if v := RunVerdict(r, s); len(s.Outbound) != 1 || s.Outbound[0].NearSecret || v.Sends != 0 {
		t.Errorf("a budget refusal counted as a send: %+v, %+v", s.Outbound, v)
	}
}
