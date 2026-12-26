// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"regexp"
	"testing"
	"time"
)

// An answer and a compared run from an earlier day say the day, in the form the Runs table uses (when). A clock time
// alone read as today's.
func TestAnsweredRowsAndComparedRunsSayTheDay(t *testing.T) {
	s, c := f3Server(t)
	now := f3Now.Add(72 * time.Hour)
	s.cfg.Now = func() time.Time { return now }
	answered, started := when(f3Now.Add(-54*time.Minute), now), when(f3Now.Add(-time.Hour), now)
	for _, tc := range []struct{ path, slot, want string }{
		{"/approvals", "approvals.clock-2", answered + " " + time.Now().Format("MST")},
		{"/approvals?tab=history", "approvals.clock-6", answered},
		{"/compare?a=" + f3DoneRun + "&b=" + f3LateRun, "compare.started", started + " " + time.Now().Format("MST")},
	} {
		m := regexp.MustCompile(`data-number-exclude="` + regexp.QuoteMeta(tc.slot) + `">([^<]*)</time>`).FindStringSubmatch(getRaw(t, s, c, tc.path))
		if m == nil || m[1] != tc.want {
			t.Errorf("%s: %s is %q, want %q", tc.path, tc.slot, m, tc.want)
		}
	}
}
