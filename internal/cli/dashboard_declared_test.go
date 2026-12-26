// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/handoff"
)

// declaredManager puts a systemctl on PATH that holds a dashboard unit declared by a configuration (a fragment file in
// /etc), stopped, and whose `start` writes the link into the dashboard's log; systemd-run refuses as the real one does
// for a name that has a fragment file. started is the unit's state after the start. Its calls are in the returned file.
func declaredManager(t *testing.T, home, link, started string) string {
	t.Helper()
	bin := t.TempDir()
	calls := filepath.Join(t.TempDir(), "calls")
	files := map[string]string{
		"systemctl": `umask 077
echo "systemctl $*" >> ` + calls + `
unit=/etc/systemd/user/tego-dashboard.service
case "$*" in
*"show"*"--value"*) echo $unit ;;
*"show"*) if [ -e ` + calls + `.started ]; then printf '` + started + `'; else printf 'ActiveState=inactive\nSubState=dead\n'; fi; echo FragmentPath=$unit ;;
*"is-active"*) echo inactive; exit 3 ;;
*" start "*) : > ` + calls + `.started; printf '%s\n' '` + link + `' > ` + dashboardLog(home) + ` ;;
esac
exit 0
`,
		"systemd-run": `echo "systemd-run $*" >> ` + calls + `
echo 'Failed to start transient service unit: Unit tego-dashboard.service was already loaded or has a fragment file.' >&2
exit 1
`,
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+text), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	return calls
}

// TestDashboardStartsTheUnitAConfigurationDeclares: with a unit of the dashboard's name declared and stopped, tego
// dashboard starts that unit, never asks systemd-run for a transient one of the same name, returns the link the unit
// logged and says once that the dashboard is the declared one.
func TestDashboardStartsTheUnitAConfigurationDeclares(t *testing.T) {
	server := dashboardStandIn(t)
	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, ".tego"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := server.URL + "/?t=0123abcd"
	calls := declaredManager(t, home, link, `ActiveState=active\nSubState=running\n`)
	var out strings.Builder
	if got := guideDashboard(context.Background(), home, &out); got != link {
		t.Fatalf("link %q, want %q", got, link)
	}
	log, _ := os.ReadFile(calls)
	if strings.Contains(string(log), "systemd-run") || !strings.Contains(string(log), "systemctl --user start tego-dashboard.service") {
		t.Fatalf("the declared unit was not started with systemctl:\n%s", log)
	}
	if !strings.Contains(out.String(), "the one your system configuration declares") {
		t.Fatalf("no line about the declared unit: %q", out.String())
	}
}

// TestDeclaredDashboardThatFailsIsNotWaitedFor: a declared unit whose program ended is over, also while systemd waits to
// start it again (Restart=on-failure): the state says so, and no time is waited out.
func TestDeclaredDashboardThatFailsIsNotWaitedFor(t *testing.T) {
	for _, state := range []string{`ActiveState=failed\nSubState=failed\n`, `ActiveState=activating\nSubState=auto-restart\n`, `ActiveState=inactive\nSubState=dead\n`} {
		home := dashboardHome(t)
		if err := os.Mkdir(filepath.Join(home, ".tego"), 0o700); err != nil {
			t.Fatal(err)
		}
		declaredManager(t, home, "tego serve: the ledger folder is not yours", state)
		var looks int
		prev := dashboardAfter
		t.Cleanup(func() { dashboardAfter = prev })
		dashboardAfter = func(d time.Duration) <-chan time.Time {
			if d == dashboardLook {
				looks++
			}
			return time.After(d)
		}
		if got := guideDashboard(context.Background(), home, io.Discard); got != "" || looks != 0 {
			t.Errorf("%s: link %q after %d looks", state, got, looks)
		}
	}
}

// TestADeclaredStartThatNeverRanIsNotCalledStopped: a `systemctl start` that systemd refuses, or that a condition of the
// unit skips, leaves the log as an earlier `tego dashboard --stop` left it. That start did not happen, so the earlier
// stop's line is not read as this start's end.
func TestADeclaredStartThatNeverRanIsNotCalledStopped(t *testing.T) {
	for name, start := range map[string]string{"refused": "exit 1", "skipped by a condition": "exit 0"} {
		t.Run(name, func(t *testing.T) {
			home := dashboardHome(t)
			if err := os.Mkdir(filepath.Join(home, ".tego"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dashboardLog(home), []byte(handoff.StoppedLine+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			bin := t.TempDir()
			systemctl := `#!/bin/sh
unit=/etc/systemd/user/tego-dashboard.service
case "$*" in
*"show"*"--value"*) echo $unit ;;
*"show"*) printf 'ActiveState=inactive\nSubState=dead\n'; echo FragmentPath=$unit ;;
*"is-active"*) echo inactive; exit 3 ;;
*" start "*) ` + start + ` ;;
esac
exit 0
`
			if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte(systemctl), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
			if got := guideDashboard(t.Context(), home, io.Discard); got != "" {
				t.Fatalf("link %q", got)
			}
			if dashboardWasStopped(t.Context(), home) {
				t.Errorf("a start that never ran is called stopped; log %q", dashboardLogTail(home, dashboardLogLines))
			}
		})
	}
}

// TestCtrlCStopsOnlyTheDeclaredUnitsOwnStart:Ctrl-C stops the declared unit this command started, and leaves one that
// another terminal has started again since (its InvocationID is another).
func TestCtrlCStopsOnlyTheDeclaredUnitsOwnStart(t *testing.T) {
	for name, again := range map[string]bool{"its own": false, "started again": true} {
		t.Run(name, func(t *testing.T) {
			home := dashboardHome(t)
			if err := os.Mkdir(filepath.Join(home, ".tego"), 0o700); err != nil {
				t.Fatal(err)
			}
			life := filepath.Join(t.TempDir(), "life")
			if err := os.WriteFile(life, []byte("1"), 0o600); err != nil {
				t.Fatal(err)
			}
			calls := declaredManager(t, home, "no link yet", `ActiveState=active\nSubState=running\nInvocationID='"$(cat '`+life+`')"'\n`)
			ctx, ctrlC := context.WithCancel(t.Context())
			defer ctrlC()
			var out screen
			useStandInClock(t, clockEvent{time.Second, func() {
				if again {
					if err := os.WriteFile(life, []byte("2"), 0o600); err != nil {
						t.Error(err)
					}
				}
				ctrlC()
			}})
			if got := guideDashboard(ctx, home, &out); got != "" {
				t.Fatalf("link %q", got)
			}
			log, _ := os.ReadFile(calls)
			if stopped := strings.Contains(string(log), " stop "); stopped == again {
				t.Errorf("stopped: %v\n%s", stopped, log)
			}
			if said := strings.Contains(out.String(), "is left running"); said != again {
				t.Errorf("screen:\n%s", out.String())
			}
		})
	}
}

// TestATransientUnitIsNotADeclaration:the fragment path of a unit systemd-run made is under .../transient/.
func TestATransientUnitIsNotADeclaration(t *testing.T) {
	for out, want := range map[string]bool{
		"":   false,
		"\n": false,
		"/run/user/1000/systemd/transient/tego-dashboard.service\n": false,
		"/etc/systemd/user/tego-dashboard.service\n":                true,
		"/home/u/.config/systemd/user/tego-dashboard.service\n":     true,
	} {
		if got := declaredFragment(out); got != want {
			t.Errorf("declaredFragment(%q) = %v, want %v", out, got, want)
		}
	}
}

// TestDoctorSaysADeclaredDashboardIsStopped: doctor must not say all is fine while the declared dashboard is stopped.
func TestDoctorSaysADeclaredDashboardIsStopped(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("doctor asks no user manager as root")
	}
	home := t.TempDir()
	declaredManager(t, home, "", "")
	prev := probeDashboardUnit
	probeDashboardUnit = func() bool { return false }
	t.Cleanup(func() { probeDashboardUnit = prev })
	c := checkDashboardUnit(home)
	if c == nil || c.Failed || !strings.Contains(c.Detail, "is not running") || !strings.Contains(c.Fix, "systemctl --user start tego-dashboard") {
		t.Fatalf("check %+v", c)
	}
	line := briefExtras(dashboardCheck{OK: true}, c, nil, nil)
	if len(line) != 1 || !strings.Contains(line[0], "systemctl --user start tego-dashboard") {
		t.Fatalf("brief lines %q", line)
	}
}

// TestRetentionTimerIsLeftToTheConfigurationThatDeclaresIt: no transient tego-gc is asked for where a unit file of that
// name exists.
func TestRetentionTimerIsLeftToTheConfigurationThatDeclaresIt(t *testing.T) {
	var ran []string
	run := func(_ context.Context, argv ...string) ([]byte, error) {
		ran = append(ran, strings.Join(argv, " "))
		switch {
		case argv[0] == "systemd-run":
			return nil, nil
		case strings.Contains(strings.Join(argv, " "), "show"):
			return []byte("/etc/systemd/user/tego-gc.timer\n"), nil
		}
		return nil, errors.New("inactive")
	}
	if ensureRetentionTimer(t.Context(), machineWithGC(1), "/home/u/.local/bin/tego", "", run) {
		t.Fatal("made a timer beside a declared one")
	}
	for _, c := range ran {
		if strings.HasPrefix(c, "systemd-run") {
			t.Fatalf("asked systemd-run: %v", ran)
		}
	}
}
