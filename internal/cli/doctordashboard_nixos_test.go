// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/nixos"
	"github.com/attention-span-ai/tego/internal/platform/peer"
)

// The missing tcp_diag module is fixed on NixOS by boot.kernelModules, not by a file in /etc/modules-load.d; every
// other system keeps its line.
func TestDashboardFixOnNixOS(t *testing.T) {
	f := filepath.Join(t.TempDir(), "os-release")
	for id, nix := range map[string]bool{"nixos": true, "ubuntu": false} {
		if err := os.WriteFile(f, []byte("ID="+id+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		restore := nixos.UseOSRelease(f)
		got := classifyTCPDiag(peer.ErrNoTCPDiag)
		restore()
		if !got.Missing || got.Fix == "" {
			t.Fatalf("%s: %+v", id, got)
		}
		if nix {
			if !strings.Contains(got.Fix, `boot.kernelModules = [ "tcp_diag" "inet_diag" "unix_diag" ]`) || strings.Contains(got.Fix, "modules-load.d") {
				t.Errorf("nixos: %s", got.Fix)
			}
		} else if got.Fix != dashboardFix {
			t.Errorf("%s: %s", id, got.Fix)
		}
	}
}
