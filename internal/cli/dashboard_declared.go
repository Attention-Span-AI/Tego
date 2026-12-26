// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
)

// declaredUnitFile is the unit file a configuration declares for unit (NixOS's programs.tego.dashboard, home-manager's
// services), "" when none does. The transient unit that systemd-run makes has a fragment path too, under .../transient/:
// that one is Tego's own and is not a declaration. A variable so a test says.
var declaredUnitFile = func(ctx context.Context, unit string) string {
	out, err := userSystemctl(ctx, "show", "--property=FragmentPath", "--value", unit)
	if err != nil || !declaredFragment(out) {
		return ""
	}
	return strings.TrimSpace(out)
}

// declaredFragment says whether the FragmentPath systemctl printed names a file a configuration made.
func declaredFragment(out string) bool {
	path := strings.TrimSpace(out)
	return strings.HasPrefix(path, "/") && !strings.Contains(path, "/transient/")
}

// startDeclaredDashboard starts the dashboard unit a configuration declares (unit is its state), in place of asking
// systemd-run for a unit of the same name, which systemd refuses ("already loaded or has a fragment file"). It returns
// the dashboard's link, or "" when the unit did not start or ended. The unit's own address and log apply: Tego does not
// move it to another port.
func startDeclaredDashboard(ctx context.Context, home string, unit unitState, out io.Writer) string {
	fmt.Fprintln(out, "The dashboard is the one your system configuration declares ("+unitDashboard+"); starting it with systemctl --user.")
	verb := "start"
	switch {
	case unit.active == "failed":
		_, _ = askUserManager(ctx, "reset-failed", unitDashboard)
	case unit.runs():
		verb = "restart" // it runs another program than this tego: the unit starts again on this one
	}
	// A unit that is not running writes its log anew when it starts. A start that systemd refuses, or that a condition
	// of the unit skips, writes nothing, so what an earlier stop left there is taken out first: it would be read as this
	// start's end (dashboardWasStopped). The log of a unit that runs holds its link and stays.
	if unit.active == "inactive" || unit.active == "failed" {
		_ = replaceGuideFile(home, ".tego/dashboard.log", []byte("tego dashboard: asked systemctl --user to start "+unitDashboard+"\n"), 0o600)
	}
	link, life := "", ""
	own := func(u unitState) bool { return life == "" || u.life == life }
	if _, err := askUserManager(ctx, verb, unitDashboard); err == nil {
		life = dashboardUnitState(ctx).life
		// The log may still hold the link of an earlier start: no dashboard answers there any more.
		link = awaitDashboard(ctx, home, nil, nil, own)
	}
	if link == "" && ctx.Err() != nil {
		leaveDashboard(ctx, out, own)
	}
	return link
}

// declaredDashboardStopped is doctor's line for a declared dashboard unit that is not running: "" when none is declared
// or it runs.
func declaredDashboardStopped(ctx context.Context) string {
	if declaredUnitFile(ctx, unitDashboard) == "" {
		return ""
	}
	if state, _ := userSystemctl(ctx, "is-active", unitDashboard); strings.TrimSpace(state) == "active" {
		return ""
	}
	return "the dashboard your configuration declares (" + unitDashboard + ") is not running"
}

// declaredDashboardFix is the command that starts it.
const declaredDashboardFix = "systemctl --user start tego-dashboard (or tego dashboard)"
