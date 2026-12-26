// SPDX-License-Identifier: AGPL-3.0-only

package draftcompile

import (
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// The facts are the one part of the answer that can be dropped: a read that does not end in the time left gives no facts
// and says so, and never holds the comparison.
func TestFactsAreDroppedWhenTheirReadDoesNotEndInTime(t *testing.T) {
	want := []agentdiff.EntryFact{{At: "/x"}}
	facts, places, ok := factsWithin(time.Now().Add(time.Hour), func() ([]agentdiff.EntryFact, []agentdiff.EntryFact) { return want, want })
	if !ok || len(facts) != 1 || len(places) != 1 {
		t.Fatalf("a read that ends in time: %v %v %v", facts, places, ok)
	}

	release := make(chan struct{})
	defer close(release)
	facts, places, ok = factsWithin(time.Now().Add(20*time.Millisecond), func() ([]agentdiff.EntryFact, []agentdiff.EntryFact) {
		<-release
		return want, want
	})
	if ok || facts != nil || places != nil {
		t.Fatalf("a read that never ends gave %v %v %v", facts, places, ok)
	}
}
