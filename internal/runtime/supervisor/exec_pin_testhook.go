// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks && (amd64 || arm64)

package supervisor

import (
	"os"

	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// EnvTestExecPinSkip makes a binary built with -tags tegotesthooks write no pin for an exec whose image's basename
// is its value, and continue that exec (ADR 0048 P2's K6 unpinned cell: the plane refuses it, pin-missing).
const EnvTestExecPinSkip = "TEGO_TEST_EXEC_PIN_SKIP"

// EnvTestDenyWritePlaneOnly is the variable that, set to 1 in a binary built with -tags tegotesthooks, leaves the
// built-in and declared deny_write sets to the decision plane where one decides the run (ADR 0177's scene: the plane
// alone refuses).
const EnvTestDenyWritePlaneOnly = "TEGO_TEST_DENYWRITE_PLANE_ONLY"

func init() {
	// Never under AT_SECURE, where no environment variable may steer the capability-bearing binary.
	if secure, err := config.DetectSecureExec(); err != nil || secure {
		return
	}
	denyWritePlaneOnlyTestHook = os.Getenv(EnvTestDenyWritePlaneOnly) == "1"
	if skip := os.Getenv(EnvTestExecPinSkip); skip != "" {
		pinSkipTestHook = func(image string) bool { return image == skip }
	}
}
