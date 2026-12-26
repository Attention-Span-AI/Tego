// SPDX-License-Identifier: AGPL-3.0-only

//go:build !tegotesthooks

package runtime

import (
	"strings"
	"testing"
)

// A product build passes no test-hook name to the agent, with an env.pass list or without one.
func TestProductBuildPassesNoTestHookNameToTheAgent(t *testing.T) {
	environ := []string{"HOME=/nonexistent", "PATH=/bin", nestedConfigEntry, "TEGO_TEST_" + "PLANE=cgroup", "TEGO_TEST_" + "CHAIN_ANCHOR=/x"}
	for _, pass := range [][]string{nil, {"HOME", "PATH"}} {
		for _, kv := range nestedRunner(pass, environ).agentEnv() {
			if strings.HasPrefix(kv, "TEGO_TEST_") {
				t.Errorf("pass %v: the agent got %q", pass, kv)
			}
		}
	}
}
