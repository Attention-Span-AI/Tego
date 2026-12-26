// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks

package agent

import "syscall"

// SetWrapperSeamsForTest points the Nix store the compile follows wrappers through at a folder of the test's own, and makes
// it read file ownership through lstat, so a test of another package (learn's real-compile check) can build a store chain
// out of files it owns and have them read as root's; a GNU coreutils file's ownership is read the same way. Only a test
// build has it. It returns the function that restores the real store and the real lstat.
func SetWrapperSeamsForTest(store string, lstat func(path string, st *syscall.Stat_t) error) (restore func()) {
	prevStore, prevLstat, prevDispatcher := wrapperStore, wrapperLstat, dispatcherStat
	wrapperStore, wrapperLstat, dispatcherStat = store, lstat, lstat
	return func() { wrapperStore, wrapperLstat, dispatcherStat = prevStore, prevLstat, prevDispatcher }
}
