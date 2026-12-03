// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeUserManager puts a systemctl and a systemd-run on PATH that behave like a user manager holding a failed transient
// unit: while the file "failed" exists, systemd-run refuses the name as systemd does ("already loaded or has a fragment
// file"), and `systemctl --user reset-failed tego-dashboard` removes it. Every systemctl call is written to calls.
// state is what `is-failed` prints.
func fakeUserManager(t *testing.T, link string, failed bool) (calls string) {
	t.Helper()
	dir := t.TempDir()
	calls = filepath.Join(dir, "calls")
	flag := filepath.Join(dir, "failed")
	if failed {
		if err := os.WriteFile(flag, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	scripts := map[string]string{
		"systemctl": `echo "$*" >> '` + calls + `'
case "$*" in
*reset-failed*tego-dashboard*) rm -f '` + flag + `' ;;
*is-failed*) if [ -e '` + flag + `' ]; then echo failed; exit 0; else echo inactive; exit 1; fi ;;
*is-active*) if [ -e '` + flag + `' ]; then echo failed; else echo inactive; fi; exit 3 ;;
esac
exit 0
`,
		"systemd-run": `echo "systemd-run $*" >> '` + calls + `'
if [ -e '` + flag + `' ]; then
	echo "Failed to start transient service unit: Unit tego-dashboard.service was already loaded or has a fragment file." >&2
	exit 1
fi
printf '%s\n' '` + link + `'
`,
	}
	for name, text := range scripts {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+text), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	return calls
}

func callsOf(t *testing.T, path string) []string {
	t.Helper()
	b, _ := os.ReadFile(path)
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

// TestDashboardStartsAfterItsUnitWasKilled is issue 130: a dashboard killed by SIGKILL or the memory killer leaves its
// transient unit failed; the next `tego dashboard` clears that unit of its own name and starts a new one.
func TestDashboardStartsAfterItsUnitWasKilled(t *testing.T) {
	server := dashboardStandIn(t)
	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	link := server.URL + "/?t=0123abcd"
	calls := fakeUserManager(t, link, true)
	if got := guideDashboard(context.Background(), home, io.Discard); got != link {
		t.Fatalf("the dashboard did not start after its unit failed: %q (calls %v)", got, callsOf(t, calls))
	}
	var sawReset, sawRun bool
	for _, c := range callsOf(t, calls) {
		switch {
		case strings.Contains(c, "reset-failed tego-dashboard"):
			sawReset = true
		case strings.HasPrefix(c, "systemd-run"):
			if !sawReset {
				t.Errorf("systemd-run came before the failed unit was cleared: %v", callsOf(t, calls))
			}
			sawRun = true
		}
	}
	if !sawReset || !sawRun {
		t.Errorf("calls %v", callsOf(t, calls))
	}
}

// TestRetentionTimerIsMadeAgainAfterItsUnitsFailed: the other transient unit Tego starts by name, tego-gc, is cleared
// of a failed leftover before a new one is made, so a failed unit never blocks the next start.
func TestRetentionTimerIsMadeAgainAfterItsUnitsFailed(t *testing.T) {
	f := &fakeUnits{}
	ensureRetentionTimer(t.Context(), machineWithGC(1), "/home/u/.local/bin/tego", "", f.run)
	var order []string
	for _, c := range f.calls {
		order = append(order, strings.Join(c.argv, " "))
	}
	reset, run := -1, -1
	for i, c := range order {
		if strings.Contains(c, "reset-failed") && strings.Contains(c, "tego-gc.timer") && strings.Contains(c, "tego-gc.service") {
			reset = i
		}
		if strings.HasPrefix(c, "systemd-run") {
			run = i
		}
	}
	if reset < 0 || run < 0 || reset > run {
		t.Errorf("the failed tego-gc units are not cleared before systemd-run: %v", order)
	}
}

// TestDashboardStopOnLinux: `tego dashboard --stop` stops the unit, clears it when it failed, and says which it found.
func TestDashboardStopOnLinux(t *testing.T) {
	for name, c := range map[string]struct {
		failed bool
		want   string
	}{
		"failed":  {true, "had failed"},
		"nothing": {false, "was not running"},
	} {
		t.Run(name, func(t *testing.T) {
			calls := fakeUserManager(t, "unused", c.failed)
			code, out, errs := run(t, "dashboard", "--stop")
			if code != 0 || !strings.Contains(out, c.want) {
				t.Fatalf("exit %d, out %q, err %q", code, out, errs)
			}
			all := strings.Join(callsOf(t, calls), "\n")
			if !strings.Contains(all, "stop tego-dashboard") || !strings.Contains(all, "reset-failed tego-dashboard") {
				t.Errorf("the unit was not stopped and cleared: %v", all)
			}
		})
	}
}

// TestDoctorSaysWhenTheDashboardUnitFailed: doctor names a failed dashboard unit, with the one command that fixes it, as a
// warning that never decides its exit; with no failed unit it says nothing.
func TestDoctorSaysWhenTheDashboardUnitFailed(t *testing.T) {
	saved := probeDashboardUnit
	t.Cleanup(func() { probeDashboardUnit = saved })
	probeDashboardUnit = realDashboardUnitFailed
	if os.Geteuid() == 0 {
		t.Skip("root has no user manager to ask")
	}
	fakeUserManager(t, "unused", true)
	c := checkDashboardUnit()
	if c == nil || !c.Failed || c.Fix == "" || !strings.HasPrefix(c.Fix, "tego dashboard") {
		t.Fatalf("check = %+v", c)
	}
	var out bytes.Buffer
	if err := writeDashboardUnitCheck(&out, *c); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); !strings.Contains(got, "warn dashboard unit:") || !strings.Contains(got, "fix: tego dashboard") || strings.Contains(got, "FAIL") {
		t.Errorf("line %q", got)
	}
	fakeUserManager(t, "unused", false)
	if c := checkDashboardUnit(); c != nil {
		t.Errorf("a dashboard that did not fail is reported: %+v", c)
	}
}
