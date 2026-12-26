// SPDX-License-Identifier: AGPL-3.0-only

//go:build !race

package agentdiff

// raceEnabled is true in a -race build, where the long tests take minutes and the package has no goroutine to watch.
const raceEnabled = false
