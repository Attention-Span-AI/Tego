// SPDX-License-Identifier: AGPL-3.0-only

//go:build !race

package rules

// raceEnabled: no race detector, so the compile-heavy tests run all their rounds.
const raceEnabled = false
