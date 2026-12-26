// SPDX-License-Identifier: AGPL-3.0-only

package status

import (
	"fmt"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
)

// deriveFull is Derive as it was before the fold skimmed lines: every line decoded in full by Iter. It is the
// reference the skimming Derive is held equal to (TestPrefilteredDeriveEqualsDerive) and the old side of
// BenchmarkDeriveFull.
func deriveFull(r *ledger.Reader, lockHeld bool, now time.Time, stallAfter time.Duration, opts ...Option) (*Snapshot, error) {
	o := options{mono: ledger.SystemClock{}.Mono}
	for _, opt := range opts {
		opt(&o)
	}
	d := &derivation{s: &Snapshot{LockHeld: lockHeld, StallAfter: stallAfter, StallAfterSource: SourceRunStart}}
	for e, err := range r.Iter() {
		if err != nil {
			return nil, fmt.Errorf("status: read run: %w", err)
		}
		if err := d.take(e); err != nil {
			return nil, err
		}
	}
	d.settleStallAfter()
	d.settleSince(r)
	d.settleIdle(r, now, o.mono())
	d.conclude(r)
	return d.s, nil
}
