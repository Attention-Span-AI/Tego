// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/nixos"
)

// TestRingBudgetAdviceNamesTheNixOSOption: the advice to raise bpf.ring_budget in /etc/tego/config.yaml also names the
// option of the NixOS module that owns that file, and only on NixOS.
func TestRingBudgetAdviceNamesTheNixOSOption(t *testing.T) {
	for _, id := range []string{"nixos", "debian"} {
		t.Run(id, func(t *testing.T) {
			f := filepath.Join(t.TempDir(), "os-release")
			if err := os.WriteFile(f, []byte("ID="+id+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(nixos.UseOSRelease(f))
			got := captureUnavailableFix([]string{"the uprobe capture did not start"})
			if !strings.Contains(got, "bpf.ring_budget in /etc/tego/config.yaml") {
				t.Fatalf("lost its words: %q", got)
			}
			if has := strings.Contains(got, "programs.tego.settings.bpf.ring_budget"); has != (id == "nixos") {
				t.Errorf("on %s: %q", id, got)
			}
		})
	}
}
