// SPDX-License-Identifier: AGPL-3.0-only

package runtime

// launcherTestNames picks, from the launcher's environment, the test-hook names a nested tego needs to find the
// same isolation the launcher has. A product build passes none; a build with -tags tegotesthooks passes every
// TEGO_TEST_* name (nestedenv_testhook.go).
var launcherTestNames = func(launcher []string) []string { return nil }
