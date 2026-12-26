// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestUninstallNamesTheBootUnitOfMachineWarm: the unit examples/systemd/tego-warm.service is a system unit only root can
// remove, so the removal says what to type: stop and disable it, delete the file, and reload systemd. The match is the
// real list of system paths, so a rename of the unit or of the list is caught here.
func TestUninstallNamesTheBootUnitOfMachineWarm(t *testing.T) {
	matched := false
	for _, pat := range systemInstallPaths {
		if ok, _ := filepath.Match(pat, "/etc/systemd/system/tego-warm.service"); ok {
			matched = true
		}
	}
	if !matched {
		t.Fatalf("no system path of uninstall matches /etc/systemd/system/tego-warm.service: %q", systemInstallPaths)
	}
	r := newRig(t)
	sys := filepath.Join(filepath.Dir(r.home), "sys")
	unit := filepath.Join(sys, "etc/systemd/system/tego-warm.service")
	write(t, unit, "[Service]\nExecStart=/usr/local/bin/tego machine warm\n")
	r.env.systemPaths = []string{filepath.Join(sys, "etc/systemd/system/tego*.service")}
	r.env.yes, r.env.interactive = true, false
	if code := r.run(""); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	out := r.out.String()
	for _, want := range []string{"sudo systemctl disable --now tego-warm.service", "sudo rm '" + unit + "'", "sudo systemctl daemon-reload"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if !r.exists("../sys/etc/systemd/system/tego-warm.service") {
		t.Errorf("uninstall removed a root-owned system unit it only names")
	}
}
