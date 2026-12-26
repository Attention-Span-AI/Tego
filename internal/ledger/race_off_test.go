// SPDX-License-Identifier: AGPL-3.0-only

//go:build !race

package ledger

// raceEnabled is true in a -race build, where a test over a million lines runs ten times slower.
const raceEnabled = false
