// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"fmt"
	"testing"
)

// BenchmarkGrowingSplitPoll is a poll that finds a live split run grown: 3 lines appended to its newest segment, then the
// listing's look and the read of the new lines. strace -c on the test binary counts its system calls per poll: they do not
// grow with the number of segments.
func BenchmarkGrowingSplitPoll(b *testing.B) {
	for _, segments := range []int{3, 500} {
		b.Run(fmt.Sprintf("%d-segments", segments), func(b *testing.B) {
			root, id := b.TempDir(), "r-aaaa-0300-growsplit"
			all := fixtureLines(id, 2*segments+3*b.N+3)
			sizes := make([]int, segments-1)
			for i := range sizes {
				sizes[i] = 2
			}
			writeSplit(b, root, id, all[:2*segments], sizes...)
			markLive(b, root, id, true)
			s := Open(root)
			if _, err := s.Snapshot(); err != nil {
				b.Fatal(err)
			}
			next := 2 * segments
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				b.StopTimer()
				appendSegment(b, root, id, segments-1, all[next:next+3]...)
				next += 3
				b.StartTimer()
				if _, err := s.Snapshot(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkOneFileViews is what the views of a run that is one file cost once the store has read it: a line, an explanation,
// an older window, the stamp of its result and the whole download. strace -c counts its system calls per round.
func BenchmarkOneFileViews(b *testing.B) {
	root, id := b.TempDir(), "r-aaaa-0300-onefile"
	writeOne(b, root, id, fixtureLines(id, 400))
	s := Open(root)
	r, err := s.Run(id)
	if err != nil {
		b.Fatal(err)
	}
	snap, err := s.Snapshot()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := Line(root, id, 200); err != nil {
			b.Fatal(err)
		}
		if _, err := Explain(root, r, 200); err != nil {
			b.Fatal(err)
		}
		if _, err := WindowBefore(root, r, 300); err != nil {
			b.Fatal(err)
		}
		if _, ok := StampRun(root, id); !ok {
			b.Fatal("no stamp")
		}
		if len(downloadOf(snap, id)) == 0 {
			b.Fatal("no download")
		}
	}
}
