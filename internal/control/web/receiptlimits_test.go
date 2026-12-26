// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"context"
	"fmt"
	"html"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/check/receipt"
	"github.com/attention-span-ai/tego/internal/ledger"
)

// TestReceiptTabPrintsItsOwnLimits: the block "What this receipt can vouch for" prints the limits the receipt states
// in its own binding.limits, word for word: the test reads them from the JSON's receipt, not from a copy (issue 163).
func TestReceiptTabPrintsItsOwnLimits(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	t0 := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	for i, tier := range []string{"cgroup", "observe"} {
		run := fmt.Sprintf("r-aaaaaaaa-00000000003%02d-limits", i)
		finishRun(t, root, run,
			line(run, "worker", 0, t0, "run_start", `"tier":"`+tier+`","command":["worker"],"cwd":"/w/proj","capabilities":{"record.reads_mmap_chmod":true},"reads_notified":{"notified":true,"why":"record-full"}`),
			line(run, "worker", 1, t0.Add(9*time.Second), "run_end", `"reason":"exit","exit_code":0`))
		r, err := ledger.OpenReader(filepath.Join(root, run))
		if err != nil {
			t.Fatal(err)
		}
		rc, err := receipt.Compute(context.Background(), r, receipt.Options{Bind: &receipt.MadeBy{TegoVersion: "test", Commit: "abc"}})
		_ = r.Close()
		if err != nil {
			t.Fatal(err)
		}
		want := rc.Binding.Limits
		if len(want) < 3 {
			t.Fatalf("%s: the receipt states %d limits", tier, len(want))
		}
		s := newServer(t, root)
		b := get(t, s, login(t, s), "/runs/"+run+"/receipt")
		block := b[strings.Index(b, "What this receipt can vouch for"):]
		block = block[:strings.Index(block, "Tests result")]
		for _, l := range want {
			if w := html.EscapeString(upperFirst(l.Why)); !strings.Contains(block, "<li>"+w+"</li>") {
				t.Errorf("%s: the block lacks the limit %q in the receipt's words:\n%s", tier, w, block)
			}
		}
		if n := strings.Count(block, `rc-limits"`); n != 1 {
			t.Errorf("%s: %d limit lists, want 1", tier, n)
		}
	}
}
