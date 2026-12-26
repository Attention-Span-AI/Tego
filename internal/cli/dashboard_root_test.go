// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// tego dashboard as root (sudo or doas) says before anything is tried that the dashboard is the person's, and what to
// type, in the form the other commands that refuse root use; it starts nothing.
func TestDashboardRefusesRootBeforeStartingAnything(t *testing.T) {
	prev := dashboardEUID
	dashboardEUID = func() int { return 0 }
	t.Cleanup(func() { dashboardEUID = prev })
	started := false
	prevStart := guideDashboard
	t.Cleanup(func() { guideDashboard = prevStart })
	guideDashboard = func(context.Context, string, io.Writer) string { started = true; return "" }
	for _, args := range [][]string{{"dashboard"}, {"dashboard", "--stop"}} {
		code, _, errs := run(t, args...)
		if code != identity.ExitUsage || !strings.Contains(errs, "not as root") || !strings.Contains(errs, "without doas or sudo") {
			t.Errorf("%v: exit %d, stderr %q", args, code, errs)
		}
	}
	if started {
		t.Error("a dashboard was started as root")
	}
}
