// SPDX-License-Identifier: AGPL-3.0-only

//go:build !race

package contracts

// raceScale is 1 in every build without the race detector: the deadlines are exactly their written values
// (racescale.go says why a race build scales them).
const raceScale = 1
