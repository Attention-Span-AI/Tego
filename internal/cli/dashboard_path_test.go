// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestDashboardUnitGetsThePersonsPATH: the dashboard's unit runs with the user manager's environment, whose PATH often
// lacks the folder tego is installed in (~/.local/bin over SSH or in a Mac's VM). The dashboard names the tego a person
// types from its own PATH (ADR 0142), and with none found it used no stored check: its guide said "check this machine:
// tego setup" right after setup. So the unit gets the PATH of the tego that starts it; a PATH systemd could refuse is
// left out, and the unit still starts. The systemd-run here is a stand-in that records its arguments: systemd's own
// parsing of --setenv (split at the first '=', a value it takes as UTF-8) is not exercised.
func TestDashboardUnitGetsThePersonsPATH(t *testing.T) {
	for _, tc := range []struct {
		name, extra string
		passed      bool
	}{
		{"printable", "/home/dana/.local/bin", true},
		{"an equals sign", "/home/dana/a=b/bin", true},
		{"a control character", "/home/dana/odd\tbin", false},
		{"not UTF-8", "/home/dana/\xff\xfe/bin", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := onFixture(t, "fresh")
			s := dashboardStandIn(t)
			dir, _ := managerStandIn(t, "printf '%s\\n' \"$@\" > args\nprintf '%s\\n' '"+s.URL+"/?t=0123abcd'\n"+whileActive)
			args := filepath.Join(dir, "args")
			path := os.Getenv("PATH") + ":" + tc.extra
			t.Setenv("PATH", path)
			if got := guideDashboard(context.Background(), f.Home, io.Discard); got == "" {
				t.Fatal("the dashboard did not start")
			}
			b, err := os.ReadFile(args)
			if err != nil {
				t.Fatal(err)
			}
			argv := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
			serve := slices.Index(argv, "serve")
			if serve < 0 {
				t.Fatalf("no serve command in %q", argv)
			}
			at := slices.IndexFunc(argv, func(a string) bool { return strings.HasPrefix(a, "--setenv=PATH=") })
			switch {
			case tc.passed && (at < 0 || at > serve || argv[at] != "--setenv=PATH="+path):
				t.Errorf("the unit does not get this PATH as a systemd-run option: %q", argv)
			case !tc.passed && at >= 0:
				t.Errorf("a PATH systemd could refuse was passed: %q", argv[at])
			}
		})
	}
}
