// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks

package runtime

import "strings"

func init() {
	launcherTestNames = func(launcher []string) []string {
		var out []string
		for _, kv := range launcher {
			if strings.HasPrefix(kv, "TEGO_TEST_") && strings.Contains(kv, "=") {
				out = append(out, kv)
			}
		}
		return out
	}
}
