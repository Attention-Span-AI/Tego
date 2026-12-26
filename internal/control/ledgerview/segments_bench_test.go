// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"fmt"
	"testing"
	"time"
)

// BenchmarkPollUnchangedSplit is BenchmarkPollUnchanged for a run split into segments: the cost of a poll does not grow
// with the number of segments (the look asks for the newest segment, the next name and the last sealed one).
func BenchmarkPollUnchangedSplit(b *testing.B) {
	for _, segments := range []int{3, 40} {
		b.Run(fmt.Sprintf("%d-segments", segments), func(b *testing.B) {
			root, id := b.TempDir(), "r-aaaa-0200-pollsplit"
			sizes := make([]int, segments-1)
			for i := range sizes {
				sizes[i] = 2000 / segments
			}
			writeSplit(b, root, id, fixtureLines(id, 2000), sizes...)
			s := Open(root)
			if _, err := s.Snapshot(); err != nil {
				b.Fatal(err)
			}
			time.Sleep(racySlack + 100*time.Millisecond)
			if _, err := s.Snapshot(); err != nil { // the look that finds the newest segment settled
				b.Fatal(err)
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

// BenchmarkSplitAppendRead is the read of a live split run that gains 10 lines in its newest segment, and every 100
// iterations a new segment: the cost of an append is the new lines' alone, a split included.
func BenchmarkSplitAppendRead(b *testing.B) {
	root, id := b.TempDir(), "r-aaaa-0200-appsplit"
	all := fixtureLines(id, 60_000+10*b.N+10)
	writeSegment(b, root, id, 0, all[:30_000]...)
	writeSegment(b, root, id, 1, all[30_000:60_000]...)
	s := Open(root)
	if _, err := s.Run(id); err != nil {
		b.Fatal(err)
	}
	seg, next := 1, 60_000
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		b.StopTimer()
		if i%100 == 99 {
			seg++
			writeSegment(b, root, id, seg)
		}
		appendSegment(b, root, id, seg, all[next:next+10]...)
		next += 10
		b.StartTimer()
		if _, err := s.Run(id); err != nil {
			b.Fatal(err)
		}
	}
}
