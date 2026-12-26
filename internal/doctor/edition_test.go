// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"bytes"
	"cmp"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/enforce"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// The tests describe a source tree with every tier, whichever edition they run in; this file's name the other.
func init() {
	backend.RebuildAdvice = cmp.Or(backend.RebuildAdvice, "use a tego built with the BPF objects")
}

// TestDoctorOffersOnlyWhatTheEditionHas: on a machine that could run every tier, the edition without the root tiers
// reports ready at Basic and names no other level, no root and no boot setting. A person who asks for one by
// name reads why it is not there and what to do.
func TestDoctorOffersOnlyWhatTheEditionHas(t *testing.T) {
	st := state(func(st *probeState) {
		st.built = func(tier backend.Tier) error {
			if tier == backend.TierLandlock {
				return nil
			}
			return &enforce.NotBuiltError{Tier: tier, Why: backend.NotBuiltWhy(), Fix: backend.NotBuiltFix()}
		}
		fail(st, CheckLSM, "bpf is not in the active LSM list", "add bpf to lsm= and reboot")
	})
	report := func() (*Report, string) {
		r := st.report(nil, "")
		var out bytes.Buffer
		if err := r.WriteText(&out); err != nil {
			t.Fatal(err)
		}
		return r, out.String() + strings.Join(r.Lines(Brief{}), "\n")
	}
	if _, full := report(); !strings.Contains(full, "cgroup needs") {
		t.Fatalf("a full tree's report names no missing tier: this test reads nothing\n%s", full)
	}
	advice := backend.RebuildAdvice
	t.Cleanup(func() { backend.RebuildAdvice = advice })
	backend.RebuildAdvice = ""
	r, text := report()
	if r.Tier != backend.TierLandlock || len(r.Missing) != 0 || r.Fix != "" {
		t.Errorf("tier %q, missing %v, fix %q", r.Tier, r.Missing, r.Fix)
	}
	for _, word := range []string{"cgroup needs", "missing for", "Plus", "Max", "reboot", "fix:"} {
		if strings.Contains(text, word) {
			t.Errorf("the report says %q:\n%s", word, text)
		}
	}
	for _, tier := range []backend.Tier{backend.TierCgroup, backend.TierBPFLSM} {
		if why := r.WhyNot(tier); !strings.Contains(why, backend.NotBuiltWhy()) || !strings.Contains(why, backend.NotBuiltFix()) {
			t.Errorf("why not %s: %q", tier, why)
		}
	}
}
