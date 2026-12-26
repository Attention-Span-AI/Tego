// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"errors"
	"strings"
	"testing"
)

// A run folder named the Windows way gets the words tego setup gives, and stays a usage error (issue 95).
func TestAWindowsPathToARunSaysWhereTheFileIs(t *testing.T) {
	t.Setenv("TEGO_HOST_KIND", "windows")
	for ref, want := range map[string]string{
		`C:\work\runs\mine`:                "does not see your Windows drives",
		`\\wsl$\tego\home\tego\runs\mine`:  "type its Linux path here: /home/tego/runs/mine",
		`\\server\share\runs\mine`:         "does not see your Windows drives",
		"/home/tego/no-such-run-directory": "",
	} {
		_, err := resolveRunDir("events", ref, true, &machineOnce{stderr: &strings.Builder{}})
		if !errors.Is(err, errBadRunID) {
			t.Fatalf("%s: %v, want the usage error of a name that is no run", ref, err)
		}
		if said := err.Error(); want != "" && !strings.Contains(said, want) || want == "" && !strings.HasSuffix(said, "or a run directory") {
			t.Errorf("%s: %q, want %q", ref, said, want)
		}
	}
}

// The dashboard the guide starts in Tego's distribution holds that Linux up: the Ready panel says so and how to stop it.
func TestTheWindowsReadyPanelSaysTheDashboardKeepsLinuxRunning(t *testing.T) {
	for _, native := range []bool{true, false} {
		if got := strings.Join(dashboardReady(hostWindows, "http://127.0.0.1:8484/", native, "", ""), "\n"); !strings.Contains(got, "until tego dashboard --stop in Windows") {
			t.Errorf("native %v:\n%s", native, got)
		}
	}
	for _, host := range []guideHost{hostLinux, hostWSL, hostMac} {
		if got := strings.Join(dashboardReady(host, "http://127.0.0.1:8484/", false, "", ""), "\n"); strings.Contains(got, "Tego's Linux") {
			t.Errorf("%s: %s", host, got)
		}
	}
}
