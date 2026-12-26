// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"flag"
	"os"
	"testing"

	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/control/draftcompile"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// TestMain gives every test of this package a makeUndumpable that does nothing: the test binary is one process that
// runs every command in turn (TestProductionGeneralControlDispatch dispatches each one through mainWith), and a
// command that made it undumpable would leave it so for every test after. undumpable_test.go's tests give it their own
// recorder, and the integration test of the real dashboard (internal/control/web/e2e) runs the real hold in a real
// tego-control.
//
// It is also the compiler helper the rules service starts (draftcompile.Argument) when a test gives the service the real
// compiler, which an undo's direction is read from.
func TestMain(m *testing.M) {
	if handled, code := draftcompile.Helper(os.Args, os.Stdin, os.Stdout); handled {
		os.Exit(code)
	}
	makeUndumpable = func() error { return nil }
	// No test of this package holds the dashboard's lock in the developer's own ~/.tego unless it names a home itself.
	dashboardLockHome = func(*config.Machine) string { return "" }
	flag.Parse() // BinaryBudget reads -test.timeout as parsed
	// These tests judge what a check of a contract answers, not how fast this machine compiles and its disk writes.
	draftcompile.StretchBudget(testutil.BinaryBudget())
	contracts.StretchChecks(testutil.BinaryBudget())
	if os.Getenv(sealedRole) != "" {
		os.Exit(sealedControlMain())
	}
	os.Exit(m.Run())
}
