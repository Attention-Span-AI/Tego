// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	bpfobj "github.com/attention-span-ai/tego/internal/bpf"
	"github.com/attention-span-ai/tego/internal/platform/nixos"
)

// onNixOS makes this test's machine NixOS for the words of a fix, through the os-release the package reads.
func onNixOS(t *testing.T, id string) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "os-release")
	if err := os.WriteFile(f, []byte("NAME=x\nID="+id+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nixos.UseOSRelease(f))
}

// A NixOS user is told the option of the system configuration, never a file NixOS generates or a tool it lacks.
func TestFixesOnNixOSNameOptionsNotGeneratedFiles(t *testing.T) {
	onNixOS(t, "nixos")
	f := yamaPersistentFix()
	if !strings.Contains(f, `boot.kernel.sysctl."kernel.yama.ptrace_scope" = 1`) || strings.Contains(f, "/etc/sysctl.d") {
		t.Errorf("yama: %s", f)
	}
	for name, got := range map[string]string{
		"delegate": nixos.DelegateFix,
		"yama":     f,
		"boot":     LSMState{Modules: []string{"capability", "landlock"}}.GRUBFixFor(bootNix),
	} {
		if !strings.Contains(got, "nixos-rebuild switch") {
			t.Errorf("%s: no rebuild step: %s", name, got)
		}
		for _, bad := range []string{"update-grub", "grubby", "/etc/default/grub", "/etc/systemd/system", "sysctl --system", "modules-load.d", "apt ", "dnf "} {
			if strings.Contains(got, bad) {
				t.Errorf("%s names %q, which NixOS has not: %s", name, bad, got)
			}
		}
	}
}

// Everywhere else the fix is what it was.
func TestFixesElsewhereAreUnchanged(t *testing.T) {
	onNixOS(t, "debian")
	if f := yamaPersistentFix(); !strings.Contains(f, "/etc/sysctl.d") || strings.Contains(f, "NixOS") {
		t.Errorf("yama on debian: %s", f)
	}
	if got := nixos.Or(delegateFix, nixos.DelegateFix); got != delegateFix {
		t.Errorf("delegate on debian: %s", got)
	}
}

// TestSysctlAndLSMAdviceOnNixOS: the doctor's lines that say `sysctl -w` (lost at the next boot) name the declared form
// on NixOS, and the Landlock line names the option that makes the kernel's list instead of its command line.
func TestSysctlAndLSMAdviceOnNixOS(t *testing.T) {
	for _, id := range []string{"nixos", "debian"} {
		t.Run(id, func(t *testing.T) {
			onNixOS(t, id)
			_, memfd := modePrecondition(bpfobj.PlaneLSM, PlaneEnv{MemfdNoexec: 2}, LSMState{})
			for name, tc := range map[string]struct{ got, base, nix string }{
				"memfd_noexec":    {memfd, "sysctl -w vm.memfd_noexec=0", `boot.kernel.sysctl."vm.memfd_noexec"`},
				"ftrace_enabled":  {ftraceFix(), "sysctl -w kernel.ftrace_enabled=1", `boot.kernel.sysctl."kernel.ftrace_enabled"`},
				"landlock in lsm": {landlockListFix(), "landlock", "security.lsm"},
			} {
				if !strings.Contains(tc.got, tc.base) && id != "nixos" {
					t.Errorf("%s: lost its words: %q", name, tc.got)
				}
				if has := strings.Contains(tc.got, tc.nix); has != (id == "nixos") {
					t.Errorf("%s on %s: %q", name, id, tc.got)
				}
			}
		})
	}
}
