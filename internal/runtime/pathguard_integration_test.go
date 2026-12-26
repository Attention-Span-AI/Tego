// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package runtime

import (
	"fmt"
	"os"

	"github.com/attention-span-ai/tego/internal/testutil"
)

// init ends the integration binary before its first test when a folder of PATH holds a git that is a script: the
// tests that start git (the exec rules' and the live words') fail with exec errors far from that cause, five at a time.
func init() {
	if msg := testutil.GitOnPathError(os.Getenv("PATH")); msg != "" {
		fmt.Fprintln(os.Stderr, "internal/runtime integration tests: "+msg)
		os.Exit(2)
	}
}
