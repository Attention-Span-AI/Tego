// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks

package cli

import (
	"os"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// othersFolder makes the folders the test locks (lockFolder) read as another account's for the rest of the test, so a
// walk that one stops keeps its answer, a root-tier prediction this user cannot make; true. Without the test hooks the
// folder is the test's own, which refuses the compile (lockedowner_hooks_off_test.go).
func othersFolder(t *testing.T) bool {
	t.Cleanup(agent.SetSearchOwnerForTest(os.Getuid() + 1))
	return true
}
