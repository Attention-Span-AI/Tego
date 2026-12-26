// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks

package contracts

import (
	"os"
	"path/filepath"

	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// A binary built with -tags tegotesthooks keeps the kept slots' per-uid folders where EnvTestKeptSlots says, in place
// of logind's /run/user: the tests that start tego and tego-control as subprocesses run them as the developer, whose
// /run/user/<uid>/tego every run of the developer's own uses too. Unset or empty, it has no folder and takes the kept
// slots by their abstract names (fail closed: a test that forgets the variable never writes the developer's folder).
// A guest test that holds the product's own folder points it at /run/user on purpose. A product build does not contain
// this file. A value that is not an absolute, clean path (relative, with `..`, or ending in `/`) gives no folder
// either. A test build that cannot read whether it runs under AT_SECURE has no folder either; one that does run
// under AT_SECURE ignores the variable, since no variable may choose a path there, and keeps the product's folder.
func init() {
	keptSlotRoot = testKeptSlotRoot(keptSlotRoot, os.Getenv(EnvTestKeptSlots), config.DetectSecureExec)
}

// testKeptSlotRoot answers the folder a test build keeps the slots in: the variable's value, none when AT_SECURE cannot
// be read or when the value is not an absolute, clean path (a relative one would resolve against the working folder),
// the product's folder under AT_SECURE.
func testKeptSlotRoot(product, value string, detect func() (bool, error)) string {
	secure, err := detect()
	if err != nil {
		return ""
	}
	if secure {
		return product
	}
	if !filepath.IsAbs(value) || filepath.Clean(value) != value {
		return ""
	}
	return value
}
