// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks

package runtime

import (
	"slices"
	"testing"
)

// A test-hooks build hands the agent the launcher's TEGO_TEST_* names, so a tego inside the run keeps the isolation
// its launcher has, and still none of the launcher's other TEGO_* names.
func TestHooksBuildPassesTheLaunchersTestHookNames(t *testing.T) {
	anchor := "TEGO_TEST_" + "CHAIN_ANCHOR=/x/chain.log"
	environ := []string{"HOME=/nonexistent", "PATH=/bin", nestedConfigEntry, anchor, "TEGO_ON_MAC=1"}
	for _, pass := range [][]string{nil, {"HOME", "PATH"}} {
		got := nestedRunner(pass, environ).agentEnv()
		if !slices.Contains(got, anchor) || !slices.Contains(got, nestedConfigEntry) || slices.Contains(got, "TEGO_ON_MAC=1") {
			t.Errorf("pass %v: agent environment %v", pass, got)
		}
	}
}
