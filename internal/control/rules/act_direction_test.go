// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// "Act on this" gives the picked change the compiled comparison's direction, as Change rules does, and names what the
// change newly allows (here "Always allow" on an ask widens reads and drops the approval broker: mixed, not the action's "widens") for the confirmation (ActPlan.Review), which the action's own word never could.
func TestActOnTakesItsDirectionFromTheCompiledComparison(t *testing.T) {
	t.Parallel()
	f := realFixture(t)
	writeFile(t, f.contract, directionHead+"fs:\n  ask_read: [./docs/]\n")
	f.ref(t, f.contract)
	pick, err := f.s.ActOn(t.Context(), ActReq{Run: runA, Seq: 1, Action: "allow", Scope: Scope{Level: 1}})
	if err != nil || pick.PickErr != "" || pick.Direction != "mixed" || len(pick.Review) == 0 || len(pick.Sentences) == 0 {
		t.Fatalf("err %v, pick err %q, direction %q, review %q", err, pick.PickErr, pick.Direction, pick.Review)
	}
	// The plan is mixed (the approval broker goes too); the sentence about the entry says what the rows do at its place, a
	// question that becomes a read that goes ahead, in the direction its family has: mixed, never less than the comparison.
	if s := pick.Sentences[0]; s.Direction != "mixed" || s.Before != "Asks you before it reads ./docs/" || s.After != "May read ./docs/" {
		t.Fatalf("the sentence: %+v", s)
	}
}

// A comparison that cannot be made proposes nothing.
func TestActOnWithoutAComparisonProposesNothing(t *testing.T) {
	t.Parallel()
	f := realFixture(t)
	writeFile(t, f.contract, directionHead+"fs:\n  ask_read: [./docs/]\n")
	f.ref(t, f.contract)
	f.s.Machine = nil
	pick, err := f.s.ActOn(t.Context(), ActReq{Run: runA, Seq: 1, Action: "allow", Scope: Scope{Level: 1}})
	if err == nil && (pick.Diff != "" || pick.Ack != "" && pick.Direction != "") {
		t.Fatalf("a change that cannot be compared was proposed: %+v", pick)
	}
}

// A "never allow" is read back from the compiled tables: a refusal at a wider folder that a write entry of a profile
// the contract extends overrides beneath it is not offered as a refusal. The file's own text shows no such entry (the
// edit core's lexical check sees only entries this file spells), the compiler accepts the contract, and the compiled
// comparison does not show a narrowing, so the plan comes back with no change and says why.
func TestActOnNeverAllowIsReadBackFromTheCompiledTable(t *testing.T) {
	t.Parallel()
	block := func(t *testing.T, f *fixture) *ActPlan {
		t.Helper()
		choices, err := f.s.ActOn(t.Context(), ActReq{Run: runA, Seq: 1})
		if err != nil {
			t.Fatal(err)
		}
		wide := -1
		for i, l := range choices.Levels {
			if filepath.Clean(l) == filepath.Clean(f.proj) {
				wide = i
			}
		}
		if wide < 0 {
			t.Fatalf("no level at the project folder among %+v", choices.Levels)
		}
		pick, err := f.s.ActOn(t.Context(), ActReq{Run: runA, Seq: 1, Action: "block", Scope: Scope{Level: wide}})
		if err != nil {
			t.Fatal(err)
		}
		return pick
	}
	t.Run("a nearer write entry of a profile reopens it", func(t *testing.T) {
		f := realFixture(t)
		profiles := filepath.Join(f.dir, "profiles")
		if err := os.MkdirAll(profiles, 0o700); err != nil {
			t.Fatal(err)
		}
		// The profile's write entry lies beneath the folder the refusal is made at, above the file the line is about.
		writeFile(t, filepath.Join(profiles, "docs.yaml"), "version: 0\nname: docs\nfs:\n  write: ["+filepath.Join(f.proj, "docs")+"/]\n")
		f.s.Machine.Profiles.Value = profiles
		writeFile(t, f.contract, directionHead+"extends: docs\nfs:\n  ask_read: [./askme/]\n")
		f.ref(t, f.contract)
		pick := block(t, f)
		if pick.PickErr == "" || pick.Diff != "" || pick.Ack != "" || pick.Direction != "" {
			t.Fatalf("a refusal the compiled table does not hold was proposed: %+v", pick)
		}
		if !strings.Contains(pick.PickErr, "lies nearer to it than the refusal") {
			t.Errorf("the plan does not say why it proposes nothing: %q", pick.PickErr)
		}
		// The menu says the same before anything is picked: the choice is not offered.
		menu, err := f.s.ActOn(t.Context(), ActReq{Run: runA, Seq: 1})
		if err != nil {
			t.Fatal(err)
		}
		unheld := 0
		for _, c := range menu.Choices {
			if c.Action == "block" && c.OK && c.Scope.Level == 2 {
				t.Errorf("the menu offers the refusal at the folder whose nearer entry reopens it: %+v", c)
			}
			if c.Action == "block" && !c.OK && strings.Contains(c.Why, "lies nearer to it than the refusal") {
				unheld++
			}
		}
		if unheld == 0 {
			t.Errorf("no block choice of the menu says a nearer entry decides instead: %+v", menu.Choices)
		}
	})
	t.Run("the same refusal with nothing nearer is offered", func(t *testing.T) {
		f := realFixture(t)
		writeFile(t, f.contract, directionHead+"fs:\n  ask_read: [./askme/]\n")
		f.ref(t, f.contract)
		if pick := block(t, f); pick.PickErr != "" || pick.Direction != "narrows" || pick.Diff == "" {
			t.Fatalf("a refusal nothing nearer reopens was not offered: %+v", pick)
		}
	})
}
