// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"context"
	"errors"
	"fmt"

	"github.com/attention-span-ai/tego/internal/check/mirror"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// CountRefused is the run's Refusals.Total without the rest of its receipt, for a list of many runs: it decodes a refused
// start and skims every other line.
func CountRefused(ctx context.Context, r *ledger.Reader) (int, error) {
	if r == nil {
		return 0, errors.New("receipt: no ledger reader")
	}
	var pairs mirror.Pairs
	refused, lines := 0, 0
	for lk, err := range r.Skims(func(record.Kind) bool { return false }) {
		if err != nil {
			return 0, fmt.Errorf("%s: %w", RecordName(r), err)
		}
		if lines++; lines%ctxEvery == 0 && ctx.Err() != nil {
			return 0, ctx.Err()
		}
		f := mirror.Fields{Kind: lk.Skim.Kind, Verdict: lk.Skim.Verdict, Rule: lk.Skim.Rule, Reason: lk.Skim.Reason,
			PID: lk.Skim.PID, MonoNS: lk.Skim.MonoNS, Seq: lk.Skim.Seq}
		e := lk.Event
		if e == nil && f.Kind == record.KindExec && f.Verdict == record.VerdictRefused {
			if e, err = record.Decode(lk.Line); err != nil {
				return 0, fmt.Errorf("%s: %w", RecordName(r), err) // a line that is skimmed decodes
			}
		}
		if e != nil {
			f = mirror.FieldsOf(e)
		}
		l := pairs.Classify(f)
		if !anotherTry(f.Kind, f.Verdict, l) && refusedAction(f.Kind, f.Verdict, l) {
			refused++
		}
	}
	return refused, nil
}

// anotherTry reports whether a line is one more folder of a program search that an earlier refused line counts (mirror,
// Pairs.TakeLine): the record keeps the line, the count does not take it again.
func anotherTry(k record.Kind, v record.Verdict, l mirror.Line) bool {
	return k == record.KindExec && l.Tries >= 2 && v == record.VerdictRefused
}

// refusedAction reports whether a line is a refused action. One counts once: the action line, or a refused line written on
// its own; a refused line that mirrors a refused action before it is that action again (measure R19, internal/check/mirror).
func refusedAction(k record.Kind, v record.Verdict, l mirror.Line) bool {
	return k.IsAction() && v == record.VerdictRefused || k == record.KindRefused && !l.Mirror
}
