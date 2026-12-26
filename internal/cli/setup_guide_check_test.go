// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/guide"
	"github.com/attention-span-ai/tego/internal/guide/guidetest"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestGuidedSetupStoresTheCheck: the guide a person at a terminal gets stores the machine check it makes, as the
// checklist does, so the dashboard's guide, which reads only stored files, sees the machine checked and names the step
// that is true after setup (run the agent under its rules), never "check this machine: tego setup" again.
func TestGuidedSetupStoresTheCheck(t *testing.T) {
	f := onFixture(t, guidetest.Fresh)
	noLogins(t)
	fakeProgram(t, "claude")
	t.Chdir(f.Home)
	code, out, errs := runGuide(t, "2\n1\n\n2\nsk-test-123\n")
	if code != identity.ExitOK {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	stored, err := guide.ReadChecks(f.Home)
	if err != nil {
		t.Fatalf("the guided setup stored no check: %v", err)
	}
	if len(stored) != 1 || stored[0].Where != f.Probe.Where || stored[0].Tier != f.Probe.Tier ||
		stored[0].Build != guidetest.Build || stored[0].BootID != guidetest.BootID {
		t.Fatalf("stored checks %+v, want one from %s with tier %s of this build and boot", stored, f.Probe.Where, f.Probe.Tier)
	}

	// The dashboard's inputs: the stored files alone, no shell asking, no working directory.
	in := f.Inputs(t)
	in.Dir, in.PATH = "", os.Getenv("PATH")
	s := guide.Compute(t.Context(), in)
	for _, st := range s.Steps {
		if st.ID == guide.StepCheck && st.State != guide.Done {
			t.Errorf("the dashboard's check step is %s after the guided setup: %v", st.State, st.Fact)
		}
	}
	if s.Next.Rule != guide.RuleContractDone || s.Next.Command != "tego run "+guideSample {
		t.Errorf("the dashboard's next step after the guided setup is %s %q %q, want %s %q", s.Next.Rule, s.Next.Text,
			s.Next.Command, guide.RuleContractDone, "tego run "+guideSample)
	}
	if _, err := os.Stat(filepath.Join(f.Home, ".tego", "state", "check.json")); err != nil {
		t.Errorf("check.json: %v", err)
	}
}

// TestGuidedSetupSaysWhenItCannotStoreTheCheck: with no build to name (the executable could not be stat'ed), no check
// is stored, and the guide says in one line that the dashboard will not see it, instead of leaving the person to find
// "check this machine" there.
func TestGuidedSetupSaysWhenItCannotStoreTheCheck(t *testing.T) {
	f := onFixture(t, guidetest.Fresh)
	noLogins(t)
	fakeProgram(t, "claude")
	t.Chdir(f.Home)
	prev := setupInputs
	setupInputs = func(in *guide.Inputs) { prev(in); in.Build = "" }
	t.Cleanup(func() { setupInputs = prev })
	code, out, errs := runGuide(t, "2\n1\n\n2\nsk-test-123\n")
	if code != identity.ExitOK {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	if want := "This check was not stored, so the dashboard will not see it: this boot's id or this build could not be read"; !strings.Contains(out, want) {
		t.Errorf("the guide does not say %q:\n%s", want, out)
	}
	if _, err := os.Stat(filepath.Join(f.Home, ".tego", "state", "check.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("check.json: %v, want none", err)
	}
}

// TestGuidedSetupStoresACheckThatFoundNoTier: a machine where no tier runs ends the guide at its first screen; the check
// is stored all the same, so the dashboard names the check's own fix rather than a setup that was already run.
func TestGuidedSetupStoresACheckThatFoundNoTier(t *testing.T) {
	f := onFixture(t, guidetest.NotReady)
	noLogins(t)
	t.Chdir(f.Home)
	code, out, errs := runGuide(t, "")
	if code != identity.ExitFinding {
		t.Fatalf("exit %d, want %d\n%s\n%s", code, identity.ExitFinding, out, errs)
	}
	stored, err := guide.ReadChecks(f.Home)
	if err != nil || len(stored) != 1 || stored[0].Tier != "" || stored[0].FirstFix != guidetest.Fix {
		t.Fatalf("stored checks %+v, %v; want one with no tier and the probe's fix", stored, err)
	}
	in := f.Inputs(t)
	in.Dir = ""
	if s := guide.Compute(t.Context(), in); s.Next.Rule != guide.RuleCheckBlocked {
		t.Errorf("the dashboard's next step is %s %q, want %s", s.Next.Rule, s.Next.Text, guide.RuleCheckBlocked)
	}
}
