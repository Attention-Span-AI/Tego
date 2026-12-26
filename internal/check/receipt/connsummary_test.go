// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestConnectionSummarySaysWhatWasRefused (public issue 162): "1 connection to 1 place" for an attempt the rules
// refused read as a connection that was made. The summary names the refused attempts apart from the made ones, and
// keeps its words for a run that refused none.
func TestConnectionSummarySaysWhatWasRefused(t *testing.T) {
	net := func(at time.Duration, verdict record.Verdict, dst string) line {
		l := line{kind: record.KindNet, at: at, verdict: verdict, rule: "net.allow[203.0.113.7:443]",
			payload: record.NetPayload{Op: "connect", Proto: "tcp", Dst: dst}}
		if verdict == record.VerdictRefused {
			l.rule = "unmatched"
		}
		return l
	}
	made, refused := record.VerdictAllow, record.VerdictRefused
	for _, tc := range []struct {
		name  string
		lines []line
		want  string
	}{
		{"none refused", []line{net(time.Second, made, "203.0.113.7:443")}, "1 connection to 1 place."},
		{"one refused", []line{net(time.Second, refused, "93.184.216.34:80")}, "1 connection attempt to 1 place, refused."},
		{"all refused", []line{net(time.Second, refused, "93.184.216.34:80"), net(2*time.Second, refused, "93.184.216.35:80")},
			"2 connection attempts to 2 places, all refused."},
		{"some refused", []line{net(time.Second, made, "203.0.113.7:443"), net(2*time.Second, made, "203.0.113.7:443"), net(3*time.Second, refused, "93.184.216.34:80")},
			"3 connection attempts to 2 places: 2 made, 1 refused."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := append([]line{start("off", true)}, tc.lines...)
			rc := compute(t, append(lines, end(10*time.Second, 0)), Options{})
			if got := rc.ConnectionSummary(); got != tc.want {
				t.Errorf("summary %q, want %q", got, tc.want)
			}
		})
	}
}
