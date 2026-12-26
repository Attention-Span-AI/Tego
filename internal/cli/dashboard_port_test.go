// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// A second account of one machine finds the default port held by the first account's dashboard. Its dashboard starts on
// the first free port of the fixed range after it (agent.DashboardPortLast ends it, and the built-in refusal of a run's
// connections covers the range), without being asked, and the link it printed is where every later command finds it.
func TestDashboardStartsOnAFreePortWhenTheDefaultIsTaken(t *testing.T) {
	for _, tc := range []struct {
		name  string
		taken map[int]bool
		want  []string
		link  string
	}{
		{"the next port", nil, []string{"", "127.0.0.1:8485"}, "http://127.0.0.1:8485/?t=aa"},
		{"the next free port", map[int]bool{8485: true, 8486: true}, []string{"", "127.0.0.1:8487"}, "http://127.0.0.1:8487/?t=aa"},
		{"none free", allDashboardPorts(), []string{""}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			var asked []string
			prevStart, prevFree := startDashboardUnit, dashboardPortFree
			t.Cleanup(func() { startDashboardUnit, dashboardPortFree = prevStart, prevFree })
			dashboardPortFree = func(port int) bool { return !tc.taken[port] }
			startDashboardUnit = func(_ context.Context, home, addr string, _ unitState, _ io.Writer) string {
				asked = append(asked, addr)
				if addr == "" {
					if err := os.MkdirAll(filepath.Join(home, ".tego"), 0o700); err != nil {
						t.Fatal(err)
					}
					log := "tego serve: listen: listen tcp 127.0.0.1:8484: bind: address already in use\n"
					if err := os.WriteFile(dashboardLog(home), []byte(log), 0o600); err != nil {
						t.Fatal(err)
					}
					return ""
				}
				return "http://" + addr + "/?t=aa"
			}
			got := startDashboardOnFreePort(context.Background(), home, unitState{}, io.Discard)
			if got != tc.link || strings.Join(asked, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("link %q, addresses asked %q, want %q %q", got, asked, tc.link, tc.want)
			}
		})
	}
}

// allDashboardPorts is every fallback port, all taken.
func allDashboardPorts() map[int]bool {
	m := map[int]bool{}
	for p := agent.DashboardPort + 1; p <= agent.DashboardPortLast; p++ {
		m[p] = true
	}
	return m
}

// Another failure to start is not retried on another port: the log says what it was.
func TestDashboardDoesNotMovePortForAnotherFailure(t *testing.T) {
	home := t.TempDir()
	asked := 0
	prev := startDashboardUnit
	t.Cleanup(func() { startDashboardUnit = prev })
	startDashboardUnit = func(context.Context, string, string, unitState, io.Writer) string { asked++; return "" }
	if got := startDashboardOnFreePort(context.Background(), home, unitState{}, io.Discard); got != "" || asked != 1 {
		t.Fatalf("link %q after %d starts", got, asked)
	}
}

// Doctor and the failed-start words name the port clash and the command that fixes it, not a crash.
func TestDashboardUnitCheckNamesAPortClash(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".tego"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dashboardLog(home), []byte("listen: address already in use\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := probeDashboardUnit
	t.Cleanup(func() { probeDashboardUnit = prev })
	probeDashboardUnit = func() bool { return true }
	c := checkDashboardUnit(home)
	if c == nil || strings.Contains(c.Detail, "crashed") || !strings.Contains(c.Detail, "port") || !strings.Contains(c.Fix, "free port") {
		t.Fatalf("check = %+v", c)
	}
}

// The run's "Watch it live" link names the port the dashboard answers on, read from the link the dashboard printed, and
// never the sign-in token of it; a dashboard that is gone, or none at all, gives no link.
func TestTheRunningDashboardsAddress(t *testing.T) {
	home := dashboardHome(t)
	if at := dashboardAddress(home); at != "" {
		t.Errorf("no log: %q", at)
	}
	dash := dashboardStandIn(t)
	write(t, dashboardLog(home), "Tego dashboard: "+dash.URL+"/?t=0123abcd\n")
	if at := dashboardAddress(home); at != dash.URL {
		t.Errorf("a running one: %q, want %q", at, dash.URL)
	}
	dash.Close()
	if at := dashboardAddress(home); at != "" {
		t.Errorf("one that is gone: %q", at)
	}
}
