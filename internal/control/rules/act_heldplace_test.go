// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/testutil/ledgertest"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// "Act on this" for a write the built-in deny_write set refused at a place not there yet (ADR 0177): tego rule never
// changes a built-in refusal, so no level is offered, and every Allow says which one place the person names in fs.write
// to lift it (the place itself; a folder above it, or a file inside it, grants the run nothing there).
func TestActOnNamesThePlaceThatLiftsABuiltInRefusal(t *testing.T) {
	t.Parallel()
	f := realFixture(t)
	writeFile(t, f.contract, directionHead+"fs:\n  write: [./out/]\n")
	f.ref(t, f.contract)
	place := filepath.Join(f.proj, "out", ".claude")
	const run = "r-aaaa-0009-rules"
	f.writeRun(t, run, f.contract, 3, ledgertest.Event(t, record.KindRefused,
		record.RefusedPayload{Op: "mkdir", Target: filepath.Join(place, "settings.json")}, func(e *record.Event) {
			e.Rule, e.Reason = "fs.deny_write["+place+"]", record.ReasonMkdirOutsideContract
		}))
	plan, err := f.s.ActOn(t.Context(), ActReq{Run: run, Seq: 3})
	if err != nil {
		t.Fatal(err)
	}
	allows := 0
	for _, c := range plan.Choices {
		if c.Action != "allow" {
			continue
		}
		allows++
		if c.OK || !strings.Contains(c.Why, "naming that place in fs.write yourself: "+place+" itself") {
			t.Errorf("the Allow at %s: %+v, want refused with the place to name", plan.Levels[c.Scope.Level], c)
		}
	}
	if allows == 0 {
		t.Errorf("no Allow choice at all: %+v", plan.Choices)
	}
}
