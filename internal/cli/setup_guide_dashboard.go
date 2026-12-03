// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/platform/proc"
)

// guideDashboard starts the dashboard for this user as a systemd user unit (tego-dashboard), as the Mac's tego dashboard
// does, and returns its address from its log, or "" when it didn't start. On a Mac, the tego command there then opens
// it in the browser through Tego's VM. It tells out when it ignores the dashboard log. A variable so a test starts no
// unit.
var guideDashboard = func(ctx context.Context, home string, out io.Writer) string {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return ""
	}
	self, err := os.Executable()
	if err != nil {
		return ""
	}
	// The daily retention timer beside the dashboard's own unit (retain_timer.go): made even when the dashboard
	// already runs, since a machine set up before the timer existed has none.
	guideRetentionTimer(ctx)
	if u := runningDashboard(home); u != "" {
		return u // restarting it would sign out the tabs already open
	}
	if _, err := readGuideFile(home, ".tego/dashboard.log"); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(out, "Ignored dashboard log: %v\n", err)
	}
	if os.MkdirAll(filepath.Join(home, ".tego"), 0o700) != nil {
		return ""
	}
	quiet := func(argv ...string) ([]byte, error) {
		var out bytes.Buffer
		c := proc.Command(argv[0], argv[1:]...)
		c.Stdout = &out
		err := runGuideCommand(ctx, c)
		return out.Bytes(), err
	}
	_, _ = quiet("systemctl", "--user", "stop", "tego-dashboard")
	// A dashboard that was killed (SIGKILL, the kernel's memory killer, a crash) leaves its transient unit in the failed
	// state, where systemd keeps it loaded and refuses a new unit of the same name ("already loaded or has a fragment
	// file"): clear it, so a failed leftover never blocks the start.
	_, _ = quiet("systemctl", "--user", "reset-failed", "tego-dashboard")
	f, err := openDashboardLog(home)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	root, configFile, _, err := dashboardConfiguration()
	if err != nil {
		return ""
	}
	// This unit names the running program by os.Executable, without selfbin.Named's installation check, on purpose
	// (ADR 0142, same-user producers): a unit of the person's own service manager runs as that
	// person with no added authority, and anyone who can replace the program in its folder can already replace the
	// programs this person runs. A unit root or another account runs would be privileged and take the checked path.
	args := []string{"--user", "--unit=tego-dashboard", "--quiet", "--pipe", "--setenv=TEGO_CONFIG=" + configFile}
	// The option arrived in systemd 254. Probe its presence for backports too;
	// older service managers use the documented $$ escaping. --setenv is already literal.
	help, _ := quiet("systemd-run", "--help")
	command := []string{self, "serve", "--ledger", root}
	if strings.Contains(string(help), "--expand-environment") {
		args = append(args, "--expand-environment=no")
	} else {
		for i := 1; i < len(command); i++ {
			command[i] = strings.ReplaceAll(command[i], "$", "$$")
		}
	}
	c := proc.Command("systemd-run", append(args, command...)...)
	c.Stdout, c.Stderr = f, f
	p, err := startGuideCommand(ctx, c)
	if err != nil {
		return ""
	}
	started := false
	defer func() {
		if !started {
			p.stop()
			// The service lives in the user manager's cgroup, outside the
			// forwarding process group. Stop it even if startup was interrupted.
			cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			_ = runGuideCommand(cleanup, proc.Command("systemctl", "--user", "stop", "tego-dashboard"))
		}
	}()
	link := awaitDashboardLink(ctx, f)
	started = link != ""
	return link
}

// awaitDashboardLink polls the dashboard's log, every 250 ms for up to 15 s, for its link, and returns it once the
// dashboard answers there, or "" when it does not or ctx ends first. The dashboard records the program it runs itself,
// on the line after its link (handoff.ProgramLine): a later tego reuses the dashboard only when the program it would
// start has the same bytes (dashboardAt).
func awaitDashboardLink(ctx context.Context, f *os.File) string {
	for range 60 {
		if ctx.Err() != nil {
			return ""
		}
		b := make([]byte, 64*1024)
		n, err := f.ReadAt(b, 0)
		if err == nil || errors.Is(err, io.EOF) {
			b = b[:n]
			if u := dashboardLink.Find(b); u != nil && probeDashboard(string(u)) {
				if ctx.Err() != nil {
					return ""
				}
				return string(u)
			}
		}
		select {
		case <-ctx.Done():
			return ""
		case <-time.After(250 * time.Millisecond):
		}
	}
	return ""
}

// openDashboardLog creates the log privately before any sign-in link is written. The descriptor is handed to
// systemd-run --pipe, which passes it to the unit; no shell reopens a pathname.
func openDashboardLog(home string) (*os.File, error) {
	return publishGuideFile(home, ".tego/dashboard.log", nil, 0600)
}

// dashboardStep starts the dashboard when a person is at the terminal, and returns its link; with no user bus to start
// it in (userbus.go) it starts nothing and returns the problem, which the Ready panel prints before it.
func (g *walk) dashboardStep(ctx context.Context, home string) (string, userBusProblem) {
	if !g.tty {
		return "", userBusProblem{}
	}
	if p := classifyUserBus(userBusProbe()); p.found() {
		return "", p
	}
	return guideDashboard(ctx, home, g.out), userBusProblem{}
}

// dashboardRows is the Ready panel's Dashboard lines: dashboardReady's, or, when no dashboard could start for want of a
// user bus, that it did not and what to type after the fix.
func dashboardRows(host guideHost, url string, p userBusProblem, native bool, dim, off string) []string {
	if p.found() {
		return []string{"not started (see above); after the fix, type tego dashboard"}
	}
	return dashboardReady(host, url, native, dim, off)
}

// dashboardReady is the Ready panel's Dashboard lines: where it is, and, when the guide opens it, what to type if it
// did not open.
func dashboardReady(host guideHost, url string, native bool, dim, off string) []string {
	switch {
	case host == hostWindows && url != "" && native:
		// The Windows tego command opens it through its relay when the guide returns (ADR 0123).
		return []string{"opening in your browser", dim + "Did not open? Type tego dashboard in PowerShell or cmd." + off}
	case host == hostWindows:
		return []string{"tego dashboard in Windows opens it in your browser"}
	case url == "":
		return []string{"tego dashboard opens it"}
	case host == hostMac:
		return []string{url + "   " + dim + "opening in your browser" + off, dim + "Did not open? Type tego dashboard." + off}
	}
	return []string{url}
}
