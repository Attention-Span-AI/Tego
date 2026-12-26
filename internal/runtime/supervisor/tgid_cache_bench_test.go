// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import "testing"

// groupsOfFour answers Tgid and InGroup from the tid alone, threads in groups of four, with no lock or read, so the
// benchmarks below measure the cache and not the kernel.
type groupsOfFour struct{ kernel }

func (groupsOfFour) Tgid(tid int) (int, error)  { return tid / 4 * 4, nil }
func (groupsOfFour) InGroup(tgid, tid int) bool { return tid/4*4 == tgid }

// BenchmarkTgidCacheHit is tgidOf for threads the cache holds: the answer every notification of a known thread takes.
func BenchmarkTgidCacheHit(b *testing.B) {
	l := &Loop{k: groupsOfFour{}}
	for tid := 1; tid <= 1000; tid++ {
		l.tgidOf(tid)
	}
	for i := 0; b.Loop(); i++ {
		l.tgidOf(1 + i%1000)
	}
}

// BenchmarkTgidCacheChurn is tgidOf for a new thread each time, over four times as many threads as the cache holds:
// a miss, an insert and, once full, an eviction per call.
func BenchmarkTgidCacheChurn(b *testing.B) {
	l := &Loop{k: groupsOfFour{}}
	for i := 0; b.Loop(); i++ {
		l.tgidOf(1 + i%(4*tgidCacheSize))
	}
}
