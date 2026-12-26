// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// guideDashboard starts the dashboard for this user as a systemd user unit (tego-dashboard), as the Mac's tego dashboard
// does, and returns its address from its log, or "" when it didn't start. On a Mac, the tego command there then opens
// it in the browser through Tego's VM. It takes as long as the dashboard's unit takes (dashboard_unit.go) and tells out
// when that is long, and when it ignores the dashboard log. A variable so a test starts no unit.
var guideDashboard = func(ctx context.Context, home string, out io.Writer) string {
	if ctx.Err() != nil {
		return ""
	}
	if u, current := answeringDashboard(ctx, home, out); current {
		// The daily retention timer (retain_timer.go) is made even when the dashboard already runs, since a machine
		// set up before the timer existed has none.
		guideRetentionTimer(ctx)
		return u // restarting it would sign out the tabs already open
	}
	if ctx.Err() != nil {
		return "" // Ctrl-C while a busy dashboard was asked: it runs on, and its log keeps its link
	}
	out, started := sayWhenLong(out, dashboardStillStarting)
	defer started()
	guideRetentionTimer(ctx)
	if _, err := readGuideFile(home, ".tego/dashboard.log"); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(out, "Ignored dashboard log: %v\n", err)
	}
	if os.MkdirAll(filepath.Join(home, ".tego"), 0o700) != nil {
		return ""
	}
	unit := dashboardUnitState(ctx)
	if declaredFragment(unit.fragment) {
		return startDeclaredDashboard(ctx, home, unit, out)
	}
	return startDashboardOnFreePort(ctx, home, unit, out)
}

// startDashboardOnFreePort starts the dashboard at its usual port. When that port is held by another account's
// dashboard (two accounts of one machine), it starts it on the first free port after it, up to agent.DashboardPortLast:
// a fixed range, so the built-in refusal of a run's connections to Tego's own dashboard covers it, and this account's
// dashboard is then where the link in its log says (answeringDashboard reads it there), with nothing else to remember. unit is
// the state of the dashboard's unit before the start.
func startDashboardOnFreePort(ctx context.Context, home string, unit unitState, out io.Writer) string {
	if u := startDashboardUnit(ctx, home, "", unit, out); u != "" || !dashboardPortTaken(home) {
		return u
	}
	for port := agent.DashboardPort + 1; port <= agent.DashboardPortLast && ctx.Err() == nil; port++ {
		if !dashboardPortFree(port) {
			continue
		}
		// The unit that found its port taken has ended, and systemd holds it as failed.
		unit = unitState{known: true, active: "failed"}
		if u := startDashboardUnit(ctx, home, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), unit, out); u != "" || !dashboardPortTaken(home) {
			return u
		}
	}
	return ""
}

// dashboardPortFree says whether a listener can take port on 127.0.0.1 now. A variable so a test decides.
var dashboardPortFree = func(port int) bool {
	l, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = l.Close() // only a probe: the dashboard takes the port next
	return true
}

// startDashboardUnit starts the dashboard's unit, listening at addr ("" is tego serve's default), and returns its link
// from the log, or "" when it did not start. unit is the state of the unit of that name before the start. A variable so
// a test starts no unit.
var startDashboardUnit = func(ctx context.Context, home, addr string, unit unitState, out io.Writer) string {
	self, err := os.Executable()
	if err != nil {
		return ""
	}
	if !clearDashboardUnit(ctx, unit) {
		if ctx.Err() == nil {
			fmt.Fprintln(out, colTop+"The dashboard's old unit ("+unitDashboard+") still runs: systemctl --user stop did not end it.")
		}
		return ""
	}
	f, err := openDashboardLog(home)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	// The log is left empty only by a unit that was stopped before it said anything (dashboardWasStopped): a start
	// that fails here writes its reason into it.
	root, configFile, _, err := dashboardConfiguration()
	if err != nil {
		_, _ = fmt.Fprintf(f, "tego dashboard: the configuration was not read: %v\n", err)
		return ""
	}
	// This unit names the running program by os.Executable, without selfbin.Named's installation check, on purpose
	// (ADR 0142, same-user producers): a unit of the person's own service manager runs as that
	// person with no added authority, and anyone who can replace the program in its folder can already replace the
	// programs this person runs. A unit root or another account runs would be privileged and take the checked path.
	mark := newDashboardMark()
	args := []string{"--user", "--unit=tego-dashboard", "--description=" + mark, "--quiet", "--pipe", "--setenv=TEGO_CONFIG=" + configFile}
	// The unit gets the user manager's environment, whose PATH often lacks the folder tego is installed in
	// (~/.local/bin over SSH or in a Mac's VM). The dashboard names the tego a person types from its PATH (ADR 0142),
	// so it gets this person's. A PATH systemd could refuse would stop the unit from starting: it is left out.
	if path := os.Getenv("PATH"); path != "" && utf8.ValidString(path) && strings.IndexFunc(path, unicode.IsControl) < 0 {
		args = append(args, "--setenv=PATH="+path)
	}
	command := []string{self, "serve", "--ledger", root}
	if addr != "" {
		command = append(command, "--addr", addr)
	}
	if strings.Contains(strings.Join(command[1:], ""), "$") {
		// systemd expands a $ in an argument. The option that turns it off arrived in systemd 254, and distributions
		// backport it: ask for it; an older manager takes the documented $$. --setenv is already literal.
		var help bytes.Buffer
		c := proc.Command("systemd-run", "--help")
		c.Stdout = &help
		_ = runGuideCommand(ctx, c)
		if strings.Contains(help.String(), "--expand-environment") {
			args = append(args, "--expand-environment=no")
		} else {
			for i := 1; i < len(command); i++ {
				command[i] = strings.ReplaceAll(command[i], "$", "$$")
			}
		}
	}
	c := proc.Command("systemd-run", append(args, command...)...)
	c.Stdout, c.Stderr = f, f
	p, err := startGuideCommand(ctx, c)
	if err != nil {
		if ctx.Err() == nil {
			_, _ = fmt.Fprintf(f, "tego dashboard: systemd-run did not start: %v\n", err)
		}
		return ""
	}
	own := func(u unitState) bool { return u.mark == mark }
	link := awaitDashboard(ctx, home, f, p.done, own)
	if link == "" {
		// The service lives in the user manager's cgroup, outside the client's process group: end both.
		p.stop()
		leaveDashboard(ctx, out, own)
	}
	return link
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

// insideWSL says which browser opens the dashboard of a WSL distribution of the person's own.
const insideWSL = "inside this Linux; one on Windows cannot open it"

// dashboardReady is the Ready panel's Dashboard lines: where it is, and, when the guide opens it, what to type if it
// did not open.
func dashboardReady(host guideHost, url string, native bool, dim, off string) []string {
	// A dashboard the guide started in Tego's distribution holds that Linux up until it is stopped (issue 94).
	stays := dim + "It keeps Tego's Linux running until tego dashboard --stop in Windows." + off
	switch {
	case host == hostWindows && url != "" && native:
		// The Windows tego command opens it through its relay when the guide returns (ADR 0123).
		return []string{"opening in your browser", dim + "Did not open? Type tego dashboard in PowerShell or cmd." + off, stays}
	case host == hostWindows && url != "":
		return []string{"tego dashboard in Windows opens it in your browser", stays}
	case host == hostWindows:
		return []string{"tego dashboard in Windows opens it in your browser"}
	// On a Mac the guide ends in a shell inside Tego's VM, where tego dashboard only prints a link: the Mac's own
	// tego command is the one that opens the browser, so the person is sent back to the Mac first.
	case url == "" && host == hostMac:
		return []string{"tego dashboard on your Mac opens it in your browser"}
	case url == "":
		return []string{"tego dashboard prints the link to open"}
	case host == hostWSL:
		return []string{url, dim + "Open it in a browser " + insideWSL + "." + off}
	case host == hostMac:
		return []string{url + "   " + dim + "opening in your browser" + off, dim + "Did not open? Type exit, then run tego dashboard on your Mac." + off}
	}
	return []string{url}
}
