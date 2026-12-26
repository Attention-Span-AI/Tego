// SPDX-License-Identifier: AGPL-3.0-only

package liveblock

import (
	"testing"
	"time"
)

// TestPlacedCountsEveryBlockAPersonPlaced: a block counts whether it refuses now, waits for its time or is over, and a
// fence refusal of an Adjustable run's own never does. The launcher keeps an approval out of what it passes to the
// agent's next run while any block is placed, since a block is dropped at a restart.
func TestPlacedCountsEveryBlockAPersonPlaced(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		name    string
		entries []Entry
		want    int
	}{
		{"none", nil, 0},
		{"a block in force", []Entry{{Kind: KindNet, Value: "api.example.com:443"}}, 1},
		{"a block waiting for its time", []Entry{{Kind: KindExec, Value: "/usr/bin/curl", From: now.Add(time.Hour)}}, 1},
		{"a block that is over", []Entry{{Kind: KindPath, Value: "/srv/data", Until: now.Add(-time.Hour)}}, 1},
		{"a fence refusal alone", []Entry{{Kind: KindNet, Value: "api.example.com:443", Fence: true}}, 0},
		{"a fence refusal and a block", []Entry{{Kind: KindNet, Value: "api.example.com:443", Fence: true},
			{Kind: KindWrite, Value: "/srv/out"}}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := CompileEntries(c.entries, 1, Resolved{}).Placed(); got != c.want {
				t.Fatalf("Placed() = %d, want %d", got, c.want)
			}
		})
	}
	var s *Set
	if s.Placed() != 0 {
		t.Fatal("a nil Set holds a block")
	}
}

// TestPlacedCountsWhateverTheBlocksBecome: the count is of entries, taken where they are compiled, so a kind of block no list
// of Set's names (here one no code knows) is counted as the five today are. A Set that lists a block Placed did not count
// would let an approval outlive a block that a restart drops.
func TestPlacedCountsWhateverTheBlocksBecome(t *testing.T) {
	for _, c := range []struct {
		name  string
		entry Entry
	}{
		{"an exec block", Entry{Kind: KindExec, Value: "/usr/bin/curl"}},
		{"a command-words block", Entry{Kind: KindExec, Value: "curl --upload"}},
		{"a host block", Entry{Kind: KindNet, Value: "api.example.com:443"}},
		{"a socket block", Entry{Kind: KindNet, Value: "/run/x.sock"}},
		{"a path block", Entry{Kind: KindPath, Value: "/srv/data"}},
		{"a read block", Entry{Kind: KindRead, Value: "/srv/data"}},
		{"a write block", Entry{Kind: KindWrite, Value: "/srv/data"}},
		{"a kind of block nothing here knows", Entry{Kind: Kind("future"), Value: "x"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := CompileEntries([]Entry{c.entry}, 1, Resolved{}).Placed(); got != 1 {
				t.Fatalf("Placed() = %d for %+v, want 1", got, c.entry)
			}
			c.entry.Fence = true
			if got := CompileEntries([]Entry{c.entry}, 1, Resolved{}).Placed(); got != 0 {
				t.Fatalf("Placed() = %d for the fence's own %+v, want 0", got, c.entry)
			}
		})
	}
}
