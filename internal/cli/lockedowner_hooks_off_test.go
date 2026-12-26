// SPDX-License-Identifier: AGPL-3.0-only

//go:build !tegotesthooks

package cli

import "testing"

// othersFolder is false without the test hooks: a folder the test locks (lockFolder) is the test's own, which only its
// owner can make searchable again, so a walk through it refuses the compile (lockedowner_hooks_on_test.go).
func othersFolder(*testing.T) bool { return false }
