// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/nixos"
)

func useOSRelease(t *testing.T, id string) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "os-release")
	if err := os.WriteFile(f, []byte("ID="+id+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nixos.UseOSRelease(f))
}

// An ordinary user missing cpu is told the options of the system configuration on NixOS, where /etc/systemd is
// generated; the line of every other system is unchanged (the existing EnableFix tests hold its words).
func TestEnableFixOnNixOS(t *testing.T) {
	cpu := []string{ControllerCPU}
	offered := map[string]bool{ControllerCPU: true}
	elsewhere := EnableFix(cpu, "/sys/fs/cgroup", false, offered)
	useOSRelease(t, "nixos")
	got := EnableFix(cpu, "/sys/fs/cgroup", false, offered)
	for _, want := range []string{`systemd.services."user@".serviceConfig.Delegate = "cpu memory pids"`, "nixos-rebuild switch"} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q: %s", want, got)
		}
	}
	// Measured on NixOS 26.11: a CPU weight on the user slice alone left cpu off, so the line leads with Delegate and
	// names no slice setting.
	if strings.Contains(got, "CPUWeight") {
		t.Errorf("names a slice setting that was measured not to enable cpu: %s", got)
	}
	for _, bad := range []string{"/etc/systemd/system/user@.service.d", "/etc/systemd/user/app.slice.d"} {
		if strings.Contains(got, bad) {
			t.Errorf("names %s, which NixOS generates: %s", bad, got)
		}
	}
	if !strings.Contains(elsewhere, "/etc/systemd/system/user@.service.d/") {
		t.Errorf("another system's line changed: %s", elsewhere)
	}
}

// Where user@.service already delegates what is missing, the Delegate line would be a no-op: it is not printed, and the
// line says why and what to do (a manager that started before it, or without it).
func TestEnableFixOnNixOSDoesNotSuggestAWriteThatChangesNothing(t *testing.T) {
	useOSRelease(t, "nixos")
	old := allDelegated
	allDelegated = func([]string) bool { return true }
	t.Cleanup(func() { allDelegated = old })
	got := EnableFix([]string{ControllerCPU}, "/sys/fs/cgroup", false, map[string]bool{ControllerCPU: true})
	if strings.Contains(got, `Delegate = "cpu memory pids"`) || !strings.Contains(got, "already in Delegate= of user@.service") ||
		!strings.Contains(got, "log out and in again") {
		t.Errorf("a no-op line is suggested: %s", got)
	}
}

// A root launcher on NixOS is not told to write the generated drop-in folder by hand: it gets the option of the system
// configuration for the same property; elsewhere the line is what it was.
func TestEnableFixForARootLauncherOnNixOS(t *testing.T) {
	cpu := []string{ControllerCPU}
	elsewhere := EnableFix(cpu, "/sys/fs/cgroup", true, nil)
	useOSRelease(t, "nixos")
	got := EnableFix(cpu, "/sys/fs/cgroup", true, nil)
	for _, want := range []string{"systemd.slices.system.sliceConfig.CPUWeight = 100;", "system.slice", "CPUWeight=", "nixos-rebuild switch"} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q: %s", want, got)
		}
	}
	if strings.Contains(got, "under [Slice] in /etc/systemd/system/system.slice.d/") {
		t.Errorf("tells a NixOS root to write the generated folder: %s", got)
	}
	if !strings.Contains(elsewhere, "CPUWeight=100 under [Slice] in /etc/systemd/system/system.slice.d/") {
		t.Errorf("another system's line changed: %s", elsewhere)
	}
}
