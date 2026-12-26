// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/testutil"
)

// dashboardAt is answeringDashboard for a test with nobody to tell.
func dashboardAt(home string) (string, bool) {
	return answeringDashboard(context.Background(), home, io.Discard)
}

// runningDashboard is the link of a dashboard the next start reuses, or "".
func runningDashboard(home string) string {
	if u, current := dashboardAt(home); current {
		return u
	}
	return ""
}

func TestUnitStateRuns(t *testing.T) {
	for _, c := range []struct {
		s    unitState
		want bool
	}{
		{unitState{}, false}, // the manager did not answer
		{unitState{known: true, active: "active", sub: "running"}, true},
		{unitState{known: true, active: "activating", sub: "start"}, true},
		{unitState{known: true, active: "deactivating", sub: "stop-sigterm"}, true},
		{unitState{known: true, active: "activating", sub: "auto-restart"}, false},
		{unitState{known: true, active: "activating", sub: "auto-restart-queued"}, false},
		{unitState{known: true, active: "inactive", sub: "dead"}, false},
		{unitState{known: true, active: "failed", sub: "failed"}, false},
	} {
		if got := c.s.runs(); got != c.want {
			t.Errorf("%+v runs: %v, want %v", c.s, got, c.want)
		}
	}
}

// TestDashboardOutlivesItsClient: the systemd-run that started the unit may end alone (killed, or the bus restarted). The
// unit is then asked, and its link still counts.
func TestDashboardOutlivesItsClient(t *testing.T) {
	link := dashboardStandIn(t).URL + "/?t=0123abcd"
	dir, _ := managerStandIn(t, "(until [ -e later ]; do [ -e active ] || exit 1; sleep 0.01; done; printf '%s\\n' '"+link+"') &\nexit 0\n")
	useStandInClock(t, clockEvent{dashboardSayAfter, func() { touch(t, filepath.Join(dir, "later")) }})
	if got := guideDashboard(context.Background(), dashboardHome(t), io.Discard); got != link {
		t.Fatalf("link %q, want %q", got, link)
	}
}

// secondTerminal is a manager stand-in whose first unit prints nothing and whose second one runs second, and a first
// start that waits. The first unit's client ends once the second unit runs, as a slow systemd-run's does.
func secondTerminal(ctx context.Context, t *testing.T, home, second string, out io.Writer) (dir string, first <-chan string) {
	t.Helper()
	dir, calls := managerStandIn(t, `if [ "$(grep -c '^systemd-run' calls)" = 1 ]; then
	until [ -e active ] && [ "$(grep -c '^systemd-run' calls)" = 2 ]; do [ -d bin ] || exit 1; sleep 0.02; done
	exit 0
fi
`+second)
	answer := make(chan string, 1)
	go func() { answer <- guideDashboard(ctx, home, out) }()
	testutil.Eventually(t, func() bool {
		_, err := os.Stat(filepath.Join(dir, "active"))
		return err == nil && strings.Contains(strings.Join(callsOf(t, calls), "\n"), "systemd-run")
	}, "the first start's unit")
	return dir, answer
}

// TestAStartReplacedByAnotherTerminalsGivesItsLink: a second start stops the first one's unit and starts its own under the same
// name. The first start's wait then ends with that dashboard's link, and the dashboard runs on.
func TestAStartReplacedByAnotherTerminalsGivesItsLink(t *testing.T) {
	link := dashboardStandIn(t).URL + "/?t=0123abcd"
	home := dashboardHome(t)
	ctx, ctrlC := context.WithCancel(t.Context())
	defer ctrlC()
	var out screen
	dir, first := secondTerminal(ctx, t, home, "printf '%s\\n' '"+link+"'\n"+whileActive, &out)
	if got := guideDashboard(t.Context(), home, io.Discard); got != link {
		t.Fatalf("the second start: %q", got)
	}
	got := "none yet"
	testutil.Eventually(t, func() bool {
		select {
		case got = <-first:
			return true
		default:
			return false
		}
	}, "the end of the first start's wait")
	if got != link {
		t.Errorf("the first start: %q, want the second one's %q\n%s", got, link, out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "active")); err != nil {
		t.Error("the second start's dashboard was stopped")
	}
}

// TestCtrlCLeavesAnotherTerminalsDashboard: Ctrl-C in a start whose unit another terminal's start has replaced leaves that one
// running and says so.
func TestCtrlCLeavesAnotherTerminalsDashboard(t *testing.T) {
	home := dashboardHome(t)
	ctx, ctrlC := context.WithCancel(t.Context())
	defer ctrlC()
	var out screen
	dir, first := secondTerminal(ctx, t, home, whileActive, &out)
	theirs, leave := context.WithCancel(t.Context())
	second := make(chan string, 1)
	go func() { second <- guideDashboard(theirs, home, io.Discard) }()
	mark := func() string { b, _ := os.ReadFile(filepath.Join(dir, "active")); return string(b) }
	before := mark()
	testutil.Eventually(t, func() bool { m := mark(); return m != "" && m != before }, "the second start's unit")
	ctrlC()
	if got := <-first; got != "" || !strings.Contains(out.String(), "is left running") {
		t.Errorf("link %q, screen:\n%s", got, out.String())
	}
	if mark() == "" {
		t.Error("Ctrl-C in the first terminal stopped the second one's dashboard")
	}
	leave()
	<-second
	if mark() != "" {
		t.Error("Ctrl-C in the second terminal left its own half-started dashboard")
	}
}

// TestTwoStartsThatMeetEnd: the second start put its log at the name before the first one did, and its unit has the name. The first
// one's client is refused; no link will come into its own log, so it ends, and leaves the other's unit.
func TestTwoStartsThatMeetEnd(t *testing.T) {
	home := dashboardHome(t)
	dir, _ := managerStandIn(t, whileActive)
	theirs := filepath.Join(dir, "active")
	if err := os.WriteFile(theirs, []byte(newDashboardMark()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, ".tego"), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute) // only ends a wait that would never end
	defer cancel()
	log, err := openDashboardLog(home)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	client := make(chan struct{})
	close(client)
	mark := newDashboardMark()
	own := func(u unitState) bool { return u.mark == mark }
	if got := awaitDashboard(ctx, home, log, client, own); got != "" || ctx.Err() != nil {
		t.Errorf("link %q, %v", got, ctx.Err())
	}
	leaveDashboard(ctx, io.Discard, own)
	if _, err := os.Stat(theirs); err != nil {
		t.Error("the other start's unit was stopped")
	}
}

// TestCtrlCLeavesABusyDashboardAlone: Ctrl-C while a running dashboard is slow to answer leaves it as it is, its link in
// its log for the next start.
func TestCtrlCLeavesABusyDashboardAlone(t *testing.T) {
	ctx, ctrlC := context.WithCancel(t.Context())
	defer ctrlC()
	busy := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { ctrlC(); <-r.Context().Done() }))
	t.Cleanup(busy.Close)
	home := dashboardHome(t)
	if err := os.Mkdir(filepath.Join(home, ".tego"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := busy.URL + "/?t=0123abcd"
	startedBy(t, home, thisProgramFile(t), "Tego dashboard: "+link+"\n")
	dir, calls := managerStandIn(t, "echo a second dashboard\n")
	touch(t, filepath.Join(dir, "active"))
	if got := guideDashboard(ctx, home, io.Discard); got != "" {
		t.Errorf("link %q after Ctrl-C", got)
	}
	if b, _ := os.ReadFile(dashboardLog(home)); !strings.Contains(string(b), link) {
		t.Errorf("the running dashboard's log lost its link: %q", b)
	}
	if _, err := os.Stat(filepath.Join(dir, "active")); err != nil {
		t.Errorf("the running dashboard was stopped: %q", callsOf(t, calls))
	}
}

// TestOldUnitThatDoesNotStopIsNamed:a unit of the dashboard's name that systemctl stop leaves running is said, and
// nothing waits for a link its log will never hold.
func TestOldUnitThatDoesNotStopIsNamed(t *testing.T) {
	var out strings.Builder
	home := dashboardHome(t)
	dir, calls := managerStandIn(t, whileActive)
	touch(t, filepath.Join(dir, "active"))
	stuck := unitState{known: true, active: "failed"} // cleared as a failed one: the running one stays
	if got := startDashboardUnit(context.Background(), home, "", stuck, &out); got != "" {
		t.Fatalf("link %q", got)
	}
	if !strings.Contains(out.String(), "still runs") || strings.Contains(strings.Join(callsOf(t, calls), "\n"), "systemd-run") {
		t.Errorf("out %q, calls %q", out.String(), callsOf(t, calls))
	}
}
