// SPDX-License-Identifier: AGPL-3.0-only

package handoff

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// fromEnv names, in tego-control's environment, the file its sealed copy was made from: the tego-control beside the
// tego that handed off. The process itself runs from a memfd, and os.Executable answers "/memfd:tego-control", whose
// folder holds no tego: the dashboard whose service has a PATH without tego's folder could name no tego (ADR 0142).
const fromEnv = "TEGO_HANDOFF_FROM"

// Environ is env as tego-control is given it: from, the file its sealed copy was made from, stands in the place of
// whatever env said of that.
func Environ(env []string, from string) []string {
	env = slices.DeleteFunc(slices.Clone(env), func(kv string) bool { return strings.HasPrefix(kv, fromEnv+"=") })
	return append(env, fromEnv+"="+from)
}

// CopiedFrom is the file the sealed copy this process runs was made from, "" where no handoff said. It names a folder
// to look in and is no proof of what runs: a person who sets it says no more than their own PATH already does.
func CopiedFrom() string {
	if p := os.Getenv(fromEnv); filepath.IsAbs(p) {
		return p
	}
	return ""
}
