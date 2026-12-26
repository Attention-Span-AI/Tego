// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"fmt"
	"testing"
	"time"
)

// BenchmarkPollUnchanged is what every poll of a run that did not change costs: the listing's look at a run that is one
// file (one lstat of events.jsonl) and the store's decision that nothing is to be read. B/op and allocs/op are the
// numbers kept (docs/DASHBOARD.md, "The read model and split records"); strace -c on the test binary counts its system
// calls.
func BenchmarkPollUnchanged(b *testing.B) {
	for _, settled := range []bool{true, false} {
		name := "racy" // read within racySlack of its last change: a poll holds the file to its tail
		if settled {
			name = "settled"
		}
		b.Run(name, func(b *testing.B) {
			root, id := b.TempDir(), "r-aaaa-0200-pollone"
			t0 := time.Date(2026, 10, 27, 9, 0, 0, 0, time.UTC)
			ls := make([]string, 2000)
			for i := range ls {
				ls[i] = line(id, "codex", i, t0.Add(time.Duration(i)*time.Millisecond), "fs",
					fmt.Sprintf(`"rule":"fs.read[./]","verdict":"allow","op":"open","path":"/home/u/proj/src/f%d.go"`, i%37))
			}
			writeRun(b, root, id, ls...)
			s := Open(root)
			if _, err := s.Snapshot(); err != nil {
				b.Fatal(err)
			}
			if settled {
				time.Sleep(racySlack + 100*time.Millisecond)
				if _, err := s.Snapshot(); err != nil { // the look that finds the file settled
					b.Fatal(err)
				}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if _, err := s.Snapshot(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
