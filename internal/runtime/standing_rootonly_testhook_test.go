// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks

package runtime

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestRootOnlyApprovalsKeepNoAnswers: under the root-only approval floor a run starts, keeps and passes on nothing, and says
// why; the floor reaches standingOffReason as the run's own authority.
func TestRootOnlyApprovalsKeepNoAnswers(t *testing.T) {
	m := &config.Machine{}
	config.SetOwnerOnlyForTest(m)
	a, err := m.ApprovalAuthority()
	if err != nil || !a.OwnerOnly() {
		t.Fatalf("the floor: %v", err)
	}
	g := newWindowRig(t)
	run := g.mustRemember(rememberOpts{authority: a})
	not := run.gaps(record.GapStandingNotCarried)
	if len(not) != 1 || !strings.Contains(not[0].Standing.Detail, "root-only") {
		t.Fatalf("the not-carried gap = %+v, want the root-only floor named", not)
	}
	if run.r.runStartAskRemember() != "" || run.r.standingSummary() != nil || run.r.keepsAnswers() {
		t.Fatal("a run under the root-only floor keeps answers")
	}
}
