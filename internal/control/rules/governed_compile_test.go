// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/control/draftcompile"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// End to end, with the real helper and compiler: the worker a governed request starts marks its compilations
// governed, so they never take the compiler slot kept for a person's own check (draftcompile.WithGoverned). With the
// shared slots held, a person's Preview is still compiled and a governed program's is refused as busy. The mark is
// made across the whole way there: the launcher's mode, the worker's standing and the worker's compiler context.
func TestGovernedWorkerCompilationsLeaveThePersonsSlot(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	m := config.Builtin()
	m.Home = f.s.Home
	s := &Service{Ledger: f.s.Ledger, Home: f.s.Home, Machine: m, PATH: "/usr/bin:/bin"}
	if !s.remote() {
		t.Fatal("fixture bypasses the worker")
	}
	req := NewReq{Dir: f.newProject(t, "slots"), Name: "slots", PreviewOnly: true,
		Text: []byte("version: 0\nname: slots\ncommand: [sh]\n")}
	release, err := draftcompile.HoldSharedSlotsForTest(fmt.Sprintf("%x", sha256.Sum256(s.key())))
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	preview := func(governed bool) string {
		t.Helper()
		ctx := contracts.WithGovernedCaller(t.Context(), func() bool { return governed })
		ctx, closeSession := contracts.WithHelperSession(ctx)
		defer closeSession()
		p, err := s.PlanNew(ctx, req)
		if err != nil {
			return err.Error()
		}
		switch {
		case p.OK:
			return "compiled"
		case p.Checking: // a check refused a slot has not finished: the page says it is still checking and asks again
			return "still checking"
		}
		return fmt.Sprintf("problems %q, diagnostics %q", p.Problems, p.Diagnostics)
	}
	if got := preview(false); got != "compiled" {
		t.Fatalf("a person's Preview with the shared slots held: %s", got)
	}
	if got := preview(true); got != "still checking" {
		t.Fatalf("a governed program's Preview with the shared slots held: %s, want still checking: its compilation took the person's slot", got)
	}
}
