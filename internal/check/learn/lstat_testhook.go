// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks

package learn

import "os"

// SetLstatForTest makes the check of who owns the way to a program (the "a folder you own" note) read file ownership through
// fn, so a test of another package can have a fixture tree read as root's beside the compile's own seam
// (agent.SetWrapperSeamsForTest). Only a test build has it. It returns the function that restores the real lstat.
func SetLstatForTest(fn func(string) (os.FileInfo, error)) (restore func()) {
	prev := lstat
	lstat = fn
	return func() { lstat = prev }
}

// SetRootProfileDirsForTest makes the folders learn takes for a machine's root profile (a NixOS system profile's bin) the
// test's own, so a fixture's profile folder is written as one. Test builds only. It returns the function that restores them.
func SetRootProfileDirsForTest(dirs ...string) (restore func()) {
	prev := rootProfileDirs
	rootProfileDirs = dirs
	return func() { rootProfileDirs = prev }
}
