// SPDX-License-Identifier: AGPL-3.0-only

package forwarder

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/nixos"
)

func TestNoSockDiagWarningNamesTheMachinesWayToLoadModules(t *testing.T) {
	f := filepath.Join(t.TempDir(), "os-release")
	for id, want := range map[string]string{"nixos": "boot.kernelModules", "debian": "(sudo modprobe tcp_diag)"} {
		if err := os.WriteFile(f, []byte("ID="+id+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		restore := nixos.UseOSRelease(f)
		got := noSockDiagWarning()
		restore()
		if !strings.Contains(got, want) {
			t.Errorf("%s: %s", id, got)
		}
	}
}
