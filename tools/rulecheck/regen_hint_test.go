// SPDX-License-Identifier: AGPL-3.0-only

package main

import "testing"

// regenHint is the line a failing inventory test ends with. These tests are deterministic, not flaky: each compares a
// file the tree keeps in step with its code (an inventory, a certificate of digests, a table of calls) with what the
// code now says, and fails after any change that moves the code until the file is regenerated.
const regenHint = "this inventory follows the tree and is behind it; it is not a flaky test. scripts/regen.sh rewrites it " +
	"(scripts/regen.sh --check says which files are behind): read its REGEN lines and the diff, then commit the result"

// hintRegen has t end with regenHint when it fails.
func hintRegen(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(regenHint)
		}
	})
}
