// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"

	"github.com/attention-span-ai/tego/internal/check/receipt"
	"github.com/attention-span-ai/tego/internal/ledger"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// earlySummary is the end summary's one pass over a run's record, begun when the run starts, so that the closing line
// waits for the record's last lines and one raw read of it, not for the whole pass (ADR 0183). What it found counts only
// when the record on disk at the end is still, byte for byte, what it read (ledger.EarlyPass.Unchanged). In every other
// case, a pass that failed among them, the summary reads the record as it does without one. A nil earlySummary is a pass
// that was not begun.
type earlySummary struct {
	run    string
	keep   bool
	r      *ledger.Reader
	pass   *ledger.EarlyPass
	along  *ledger.Verifier // nil without an anchor
	cancel context.CancelFunc
	ended  chan struct{} // closed when the pass ended; rc and unbound are the pass's own until then
	// rc is the receipt, nil when the pass failed; unbound is receiptOptions' word on it.
	rc      *receipt.Receipt
	unbound string
}

// beginSummary starts the pass over the record of the run s, which holds its run_start and whose agent has not started.
// The run never waits for the pass. nil when the record cannot be opened: the summary finds the same at the end and says it.
func beginSummary(ctx context.Context, m *config.Machine, anchor string, s tegoruntime.StartedRun) *earlySummary {
	r, err := ledger.OpenReader(s.Dir)
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	by, hash := receiptStamp(), executableSHA256
	e := &earlySummary{run: string(s.ID), keep: receipt.Exact(by), r: r, pass: r.ReadEarly(ctx), cancel: cancel, ended: make(chan struct{})}
	r.SkipNewerVersions()
	if anchor != "" {
		e.along = r.VerifyAlong()
	}
	go func() {
		defer close(e.ended)
		// A fault in the receipt's code must not end a live run. The summary then makes its own pass at the end, where the
		// same fault is reported as any other.
		defer func() {
			if recover() != nil {
				e.rc = nil
			}
		}()
		var opt receipt.Options
		opt, e.unbound = receiptOptions(m, e.keep, by, hash)
		if rc, err := receipt.Compute(ctx, r, opt); err == nil {
			e.rc = rc
		}
	}()
	return e
}

// finish lets the pass read what is left of the run's record and reports whether what it found stands for the record as
// it is on disk now, which now opens.
func (e *earlySummary) finish(ctx context.Context, run string, keep bool, now *ledger.Reader) bool {
	if e == nil || e.run != run || e.keep != keep {
		return false
	}
	e.pass.WriterDone()
	select {
	case <-e.ended:
	case <-ctx.Done():
		return false
	}
	return e.rc != nil && e.pass.Unchanged(ctx, now)
}

// stop ends the pass wherever it is and releases its reader, waiting for neither.
func (e *earlySummary) stop() {
	if e == nil {
		return
	}
	e.cancel()
	go func() {
		<-e.ended
		_ = e.r.Close() // read-only descriptors
	}()
}
