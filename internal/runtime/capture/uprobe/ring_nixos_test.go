// SPDX-License-Identifier: AGPL-3.0-only

package uprobe

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/nixos"
)

// TestNoCaptureRingErrorNamesTheNixOSOption: the advice to raise bpf.ring_budget in /etc/tego/config.yaml also names the
// option of the NixOS module that owns that file, and only on NixOS.
func TestNoCaptureRingErrorNamesTheNixOSOption(t *testing.T) {
	for _, id := range []string{"nixos", "debian"} {
		t.Run(id, func(t *testing.T) {
			f := filepath.Join(t.TempDir(), "os-release")
			if err := os.WriteFile(f, []byte("ID="+id+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(nixos.UseOSRelease(f))
			got := errNoCaptureRing(3).Error()
			if !strings.Contains(got, "slot 3") || !strings.Contains(got, "bpf.ring_budget in /etc/tego/config.yaml") {
				t.Fatalf("lost its words: %q", got)
			}
			if has := strings.Contains(got, "programs.tego.settings.bpf.ring_budget"); has != (id == "nixos") {
				t.Errorf("on %s: %q", id, got)
			}
		})
	}
}
