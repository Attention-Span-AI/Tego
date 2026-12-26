// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/control/runact"
	"github.com/attention-span-ai/tego/internal/liveblock"
)

// Block now offers the read and write kinds `tego block` has (0070), and what it says after placing one names the half
// it refuses.
func TestBlockNowOffersReadAndWrite(t *testing.T) {
	s, c, _ := liveFenceServer(t)
	mustContain(t, "the Block now form", get(t, s, c, "/runs/"+adjRun),
		`<option value="read">Reads of</option>`, `<option value="write">Changes to</option>`)
	was := blockRun
	t.Cleanup(func() { blockRun = was })
	for _, tc := range []struct{ kind, word, want string }{
		{"read", "blocked", "Blocked reads of /data/x on run " + shortRun(adjRun) + ". Reads are refused from the next try on."},
		{"write", "blocked", "Blocked changes to /data/x on run " + shortRun(adjRun) + ". Changes are refused from the next try on; reading it still works."},
		{"read", "already blocked", "Reads of /data/x were already blocked on run " + shortRun(adjRun) + "."},
		{"write", "was not blocked", "Changes to /data/x were not blocked on run " + shortRun(adjRun) + "."},
	} {
		blockRun = func(_ context.Context, _, run, kind, value string, _ bool, _ time.Time, _ string) (runact.Blocked, error) {
			return runact.Blocked{Run: run, Rule: liveblock.Rule(liveblock.Kind(kind), value), Word: tc.word, ReadsSeen: true}, nil
		}
		b := follow(t, s, c, post(s, "/runs/"+adjRun+"/block", url.Values{"csrf": {s.csrf}, "kind": {tc.kind}, "value": {"/data/x"}}, own, "", c))
		if !strings.Contains(b, tc.want) {
			t.Errorf("%s, %s: the line after Block now lacks %q", tc.kind, tc.word, tc.want)
		}
	}
}
