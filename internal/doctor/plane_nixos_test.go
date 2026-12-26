// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// TestPlaneAdviceNamesTheNixOSOption: every line that says to pin bpf.plane in /etc/tego/config.yaml also names the
// option of the NixOS module that owns that file, and says nothing of it on another system.
func TestPlaneAdviceNamesTheNixOSOption(t *testing.T) {
	for _, id := range []string{"nixos", "debian"} {
		t.Run(id, func(t *testing.T) {
			onNixOS(t, id)
			pinned := state(func(st *probeState) { st.plane = passingPlane(config.PlaneFmodRet) })
			tally := planeRowTally{failed: []string{"lsm/path_link"}}
			for name, got := range map[string]string{
				"tier bpflsm refused by a pin":         pinned.whyNot()[backend.TierBPFLSM],
				"the plane fix":                        pinned.planeFix(),
				"the pin advice":                       planePinHow(),
				"failed rows":                          tally.failedRows(PlaneModeResult{}).Fix,
				"a fixture that could not be prepared": planeFixtureFix([]string{"socket: EACCES"}),
			} {
				if !strings.Contains(got, "bpf.plane") || !strings.Contains(got, "/etc/tego/config.yaml") {
					t.Fatalf("%s: lost its words: %q", name, got)
				}
				if has := strings.Contains(got, "programs.tego.settings.bpf.plane"); has != (id == "nixos") {
					t.Errorf("%s on %s: %q", name, id, got)
				}
			}
		})
	}
}
