// SPDX-License-Identifier: AGPL-3.0-only

package pricetable

import (
	"math"
	"testing"

	"github.com/attention-span-ai/tego/internal/ledger"
)

// An input that is a bound may have been billed at any of the rates an uncached token has, so it is charged at the
// dearest of the entry's input and cache-write rates; a reported input is charged at the input rate.
func TestABoundedInputIsPricedAtTheDearestInputRate(t *testing.T) {
	long := 6.0
	table := &PriceTable{Models: map[string]ModelPrice{
		"writes":   {InputPerMTok: 2, OutputPerMTok: 10, CacheWritePerMTok: 3},
		"lifetime": {InputPerMTok: 2, OutputPerMTok: 10, CacheWritePerMTok: 3, CacheWrite1hPerMTok: &long},
		"plain":    {InputPerMTok: 2, OutputPerMTok: 10},
	}}
	for model, rate := range map[string]float64{"writes": 3, "lifetime": 6, "plain": 2} {
		u := ledger.TokenUsage{Model: model, In: 1000, Out: 100, InputBound: true}
		if got, ok := table.Cost(u); !ok || math.Abs(got-(1000*rate+100*10)/1e6) > 1e-15 {
			t.Errorf("%s, bounded: cost %v priced %v, want the input at %v", model, got, ok, rate)
		}
		u.InputBound = false
		if got, ok := table.Cost(u); !ok || math.Abs(got-(1000*2+100*10)/1e6) > 1e-15 {
			t.Errorf("%s, reported: cost %v priced %v, want the input rate", model, got, ok)
		}
	}
	// The upper bound of an unpriced answer takes the dearest of them over the table. One entry here prices no cache
	// write, so MaxCost already charges writes at the highest output rate.
	if got, ok := table.MaxCost(ledger.TokenUsage{Model: "unknown", In: 1000, InputBound: true}); !ok || math.Abs(got-1000*10/1e6) > 1e-15 {
		t.Errorf("MaxCost bounded: %v priced %v, want the input at 10", got, ok)
	}
	if got, ok := table.MaxCost(ledger.TokenUsage{Model: "unknown", In: 1000}); !ok || math.Abs(got-1000*2/1e6) > 1e-15 {
		t.Errorf("MaxCost reported: %v priced %v, want the input at 2", got, ok)
	}
}
