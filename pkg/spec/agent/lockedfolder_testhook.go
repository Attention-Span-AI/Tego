// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks

package agent

import "golang.org/x/sys/unix"

// SetSearchOwnerForTest makes compile read the places it may not search, list or read as the account uid's
// (access.refused), and as older than the compile, as another account's places are, so a test of another package can
// lock a folder it just made and have it read as another account's, whose answer is kept. Only a test build has it. It
// returns the function that restores the agent's own uid and the compile's own start.
func SetSearchOwnerForTest(uid int) (restore func()) {
	prev, since := searchOwner, accessSince
	searchOwner = func() int { return uid }
	accessSince = func() unix.Timespec { return unix.Timespec{Sec: 1 << 40} }
	return func() { searchOwner, accessSince = prev, since }
}
