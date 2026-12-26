// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"slices"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestStatedLimitsAreTheBindingsOwn (public issue 163): the limits a receipt without a binding states (the
// dashboard's) are, word for word, the ones the same run's bound receipt carries in binding.limits, at an enforced
// tier and at a watched one, which has one limit more.
func TestStatedLimitsAreTheBindingsOwn(t *testing.T) {
	for _, tier := range []string{string(backend.TierLandlock), string(backend.TierObserve)} {
		t.Run(tier, func(t *testing.T) {
			st := line{kind: record.KindRunStart, payload: record.RunStartPayload{Tier: tier, Command: []string{"sh", "agent.sh"}, Cwd: "/p"}}
			lines := []line{st, end(time.Second, 0)}
			bound := compute(t, lines, Options{Bind: &testBy})
			plain := compute(t, lines, Options{})
			if plain.Binding != nil {
				t.Fatal("the plain receipt carries a binding")
			}
			if len(bound.Binding.Limits) < 3 {
				t.Fatalf("the bound receipt states %d limits", len(bound.Binding.Limits))
			}
			if got := plain.StatedLimits(); !slices.Equal(got, bound.Binding.Limits) {
				t.Errorf("limits %+v, want the binding's %+v", got, bound.Binding.Limits)
			}
			if got := bound.StatedLimits(); !slices.Equal(got, bound.Binding.Limits) {
				t.Errorf("a bound receipt states %+v, want its binding's %+v", got, bound.Binding.Limits)
			}
			if watched := tier == string(backend.TierObserve); slices.ContainsFunc(plain.StatedLimits(), func(l Limit) bool { return l.Code == LimitRecordOnly }) != watched {
				t.Errorf("record-only limit present for %s: %v", tier, !watched)
			}
		})
	}
}
