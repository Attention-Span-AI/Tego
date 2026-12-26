// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"runtime"
	"sync"
	"sync/atomic"
)

// ForEach calls do with 0 to n-1, up to eight at a time, and returns when all are done. A list of runs reads one record in
// each call.
func ForEach(n int, do func(i int)) {
	var next atomic.Int64
	var wg sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), 8, n) {
		wg.Go(func() {
			for i := int(next.Add(1)) - 1; i < n; i = int(next.Add(1)) - 1 {
				do(i)
			}
		})
	}
	wg.Wait()
}
