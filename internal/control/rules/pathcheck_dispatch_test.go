// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"os"

	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/control/draftcompile"
	"github.com/attention-span-ai/tego/internal/testutil"
)

// Tests re-execute their own image just as the control binary does. This test
// dispatch has no product startup, ledger, config or owner's log side effects.
func init() {
	// A race-built process sleeps one second as it exits (the race runtime's atexit_sleep_ms), and a check waits for the
	// exit of a compiler child and of a helper's launcher. A helper starts with an empty environment, so the helpers and
	// the compiler children are given the setting here, in every process of this binary, the helpers included.
	contracts.SetHelperEnvForTest([]string{"GORACE=atexit_sleep_ms=0"})
	draftcompile.SetChildEnvForTest([]string{"GORACE=atexit_sleep_ms=0"})
	if len(os.Args) > 1 && os.Args[1] == contracts.HelperCommand {
		// A helper compiles drafts too, and TestMain does not run in it: its compiles get the time TestMain gives the tests'.
		draftcompile.StretchBudget(testutil.BinaryBudget())
		os.Exit(contracts.HelperMain(os.Args[2:]))
	}
	// The tests' own helpers leave the user's pool, which the person's dashboard and every other test binary share.
	contracts.OwnHelperPool()
}
