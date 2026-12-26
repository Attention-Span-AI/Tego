// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/nixos"
)

// TestTierTooltipOnNixOS: the top tier's "what is missing" says to add bpf to the kernel's lsm= list; on NixOS the
// kernel command line is generated, and the list is the option security.lsm.
func TestTierTooltipOnNixOS(t *testing.T) {
	for _, id := range []string{"nixos", "debian"} {
		t.Run(id, func(t *testing.T) {
			f := filepath.Join(t.TempDir(), "os-release")
			if err := os.WriteFile(f, []byte("ID="+id+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(nixos.UseOSRelease(f))
			var got string
			for _, tf := range tierFacts(nil) {
				if tf.Name == "bpflsm" {
					got = tf.Missing
				}
			}
			if !strings.HasPrefix(got, "Run with sudo · ") {
				t.Fatalf("lost its words: %q", got)
			}
			if nix := strings.Contains(got, "security.lsm"); nix != (id == "nixos") || strings.Contains(got, "lsm= list") == (id == "nixos") {
				t.Errorf("on %s: %q", id, got)
			}
		})
	}
}
